package termsession

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"cyberstrike-ai/internal/sandbox"
	"cyberstrike-ai/internal/security"
	"github.com/google/uuid"
)

const (
	MaxSessionsPerConversation = 4
	DefaultIdleTTL             = 15 * time.Minute
	maxRawRingBytes            = 1 << 20 // 1 MiB raw ANSI ring buffer for xterm.js replay
	maxCleanBufBytes           = 2 << 20 // 2 MiB sanitized text buffer for LLM consumption
	promptStallQuietDuration   = 320 * time.Millisecond
)

const (
	StateIdle             = "idle"
	StateRunning          = "running"
	StateAwaitingInput    = "awaiting_input"
	StateOperatorTakeover = "operator_takeover"
	StateExited           = "exited"
)

// SessionSummary is the JSON-serializable metadata returned to both Agent tools and Web UI.
type SessionSummary struct {
	ID                string     `json:"id"`
	ConversationID    string     `json:"conversation_id"`
	ProjectID         string     `json:"project_id,omitempty"`
	OwnerUserID       string     `json:"owner_user_id"`
	Title             string     `json:"title"`
	Command           string     `json:"command"`
	CWD               string     `json:"cwd"`
	State             string     `json:"state"`
	Sandboxed         bool       `json:"sandboxed"`
	SandboxContainer  string     `json:"sandbox_container,omitempty"`
	LastExitCode      int        `json:"last_exit_code"`
	LastPrompt        string     `json:"last_prompt,omitempty"`
	TakeoverBy        string     `json:"takeover_by,omitempty"`
	TakeoverStartedAt *time.Time `json:"takeover_started_at,omitempty"`
	PendingHandback   bool       `json:"pending_handback,omitempty"`
	ObserverCount     int        `json:"observer_count"`
	CreatedAt         time.Time  `json:"created_at"`
	UpdatedAt         time.Time  `json:"updated_at"`
}

// StepResult is returned to the Agent after open / send / poll / signal / close.
type StepResult struct {
	Session         SessionSummary `json:"session"`
	Output          string         `json:"output"`
	HandbackDelta   string         `json:"handback_delta,omitempty"`
	HandbackReceipt string         `json:"handback_receipt_id,omitempty"`
	NextOffset      int64          `json:"next_offset"`
	Truncated       bool           `json:"truncated,omitempty"`
	OperatorLocked  bool           `json:"operator_locked,omitempty"`
	Backgrounded    bool           `json:"backgrounded,omitempty"`
}

// WSFrame represents an outgoing event to WebSocket observers/operators.
type WSFrame struct {
	IsBinary bool
	Data     []byte
}

// OpenRequest configures a new persistent PTY session.
type OpenRequest struct {
	OwnerUserID    string
	ConversationID string
	ProjectID      string
	WorkspaceRoot  string // Sandbox workspace root when sandbox is enabled
	Command        string // Optional initial command (e.g. "msfconsole -q" or empty for interactive shell)
	CWD            string
	WaitMS         int
	ExtraEnv       []string
}

// HandbackHook allows the host application to persist a formal tool_execution + deep_assessment_call
// receipt and sync discovered assets whenever an operator hands a session back to the Agent.
type HandbackHook func(summary SessionSummary, operatorUserID string, cleanDelta string) (receiptID string)

type Session struct {
	mu                sync.Mutex
	id                string
	ownerUserID       string
	conversationID    string
	projectID         string
	title             string
	command           string
	cwd               string
	sandboxed         bool
	sandboxContainer  string
	state             string
	lastExitCode      int
	lastPrompt        string
	takeoverBy        string
	takeoverStartedAt *time.Time
	takeoverOffset    int64
	pendingHandback   string
	pendingReceiptID  string
	createdAt         time.Time
	updatedAt         time.Time

	sentinelNonce string
	sentinelRe    *regexp.Regexp
	carryBuf      []byte

	rawRing         []byte
	cleanBuf        []byte
	cleanBaseOffset int64 // Monotonic offset of cleanBuf[0]
	agentCursor     int64 // Next unread clean byte offset for Agent calls
	lastOutputAt    time.Time

	cmd         *exec.Cmd
	cancel      context.CancelFunc
	pty         *ptyHandle
	notifyCh    chan struct{}
	exitedCh    chan struct{}
	subscribers map[chan WSFrame]struct{}
}

type Manager struct {
	mu           sync.RWMutex
	sessions     map[string]*Session
	idleTTL      time.Duration
	handbackHook HandbackHook
	stopReaper   chan struct{}
	closeOnce    sync.Once
}

var defaultManager atomic.Pointer[Manager]

func init() {
	m := NewManager(DefaultIdleTTL)
	defaultManager.Store(m)
}

func Default() *Manager { return defaultManager.Load() }

func SetDefault(m *Manager) { defaultManager.Store(m) }

func NewManager(idleTTL time.Duration) *Manager {
	if idleTTL <= 0 {
		idleTTL = DefaultIdleTTL
	}
	m := &Manager{
		sessions:   make(map[string]*Session),
		idleTTL:    idleTTL,
		stopReaper: make(chan struct{}),
	}
	go m.reapLoop()
	return m
}

func (m *Manager) SetHandbackHook(fn HandbackHook) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.handbackHook = fn
	m.mu.Unlock()
}

func (m *Manager) Close() {
	if m == nil {
		return
	}
	m.closeOnce.Do(func() {
		close(m.stopReaper)
		m.mu.Lock()
		all := make([]*Session, 0, len(m.sessions))
		for _, s := range m.sessions {
			all = append(all, s)
		}
		m.sessions = make(map[string]*Session)
		m.mu.Unlock()
		for _, s := range all {
			s.terminate()
		}
	})
}

func (m *Manager) reapLoop() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-m.stopReaper:
			return
		case <-ticker.C:
			now := time.Now().UTC()
			var stale []*Session
			m.mu.Lock()
			for id, s := range m.sessions {
				s.mu.Lock()
				expired := (s.state == StateExited && now.Sub(s.updatedAt) > 2*time.Minute) ||
					(s.takeoverBy == "" && len(s.subscribers) == 0 && now.Sub(s.updatedAt) > m.idleTTL)
				s.mu.Unlock()
				if expired {
					stale = append(stale, s)
					delete(m.sessions, id)
				}
			}
			m.mu.Unlock()
			for _, s := range stale {
				s.terminate()
			}
		}
	}
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return strings.ReplaceAll(uuid.NewString(), "-", "")
	}
	return hex.EncodeToString(b)
}

func resolveShellBinary() string {
	for _, candidate := range []string{"bash", "sh"} {
		if p, err := exec.LookPath(candidate); err == nil && p != "" {
			return p
		}
	}
	return "/bin/sh"
}

// Open spawns a new persistent interactive PTY session (host or sandboxed).
func (m *Manager) Open(ctx context.Context, req OpenRequest) (StepResult, error) {
	if m == nil {
		return StepResult{}, errors.New("terminal session manager unavailable")
	}
	convID := strings.TrimSpace(req.ConversationID)
	ownerID := strings.TrimSpace(req.OwnerUserID)
	if convID == "" || ownerID == "" {
		return StepResult{}, errors.New("persistent terminal sessions must be bound to an authenticated user and conversation")
	}

	m.mu.Lock()
	activeForConv := 0
	for _, existing := range m.sessions {
		existing.mu.Lock()
		alive := existing.conversationID == convID && existing.state != StateExited
		existing.mu.Unlock()
		if alive {
			activeForConv++
		}
	}
	if activeForConv >= MaxSessionsPerConversation {
		m.mu.Unlock()
		return StepResult{}, fmt.Errorf("当前会话活跃持久终端已达上限（%d 个），请复用已有 session_id 或先调用 close 释放闲置终端", MaxSessionsPerConversation)
	}
	m.mu.Unlock()

	nonce := randomHex(12)
	// Sentinel format: \x1eCSAI_DONE_<nonce>:<exit_code>:<pwd>\x1f
	sentinelRe := regexp.MustCompile(`\x1eCSAI_DONE_` + regexp.QuoteMeta(nonce) + `:(-?\d+):([^\x1f\r\n]*)\x1f\r?\n?`)

	sessCtx, cancel := context.WithCancel(context.Background())
	shellBin := resolveShellBinary()
	var cmd *exec.Cmd
	if strings.HasSuffix(shellBin, "bash") {
		cmd = exec.CommandContext(sessCtx, shellBin, "--norc", "--noprofile", "-i")
	} else {
		cmd = exec.CommandContext(sessCtx, shellBin, "-i")
	}
	cwd := strings.TrimSpace(req.CWD)
	if cwd == "" && req.WorkspaceRoot != "" {
		cwd = req.WorkspaceRoot
	}
	cmd.Dir = cwd

	// Build clean interactive environment with tamper-resistant PS1 sentinel.
	ps1 := fmt.Sprintf(`\x1eCSAI_DONE_%s:$?:$PWD\x1f$ `, nonce)
	// Use literal ASCII 0x1e and 0x1f inside PS1 so both bash and POSIX sh emit exact sentinel bytes!
	ps1Literal := fmt.Sprintf("\x1eCSAI_DONE_%s:$?:$PWD\x1f$ ", nonce)
	_ = ps1
	baseEnv := make([]string, 0, len(os.Environ())+12)
	for _, e := range security.ScrubChildEnv(os.Environ()) {
		if strings.HasPrefix(e, "PS1=") || strings.HasPrefix(e, "PROMPT_COMMAND=") || strings.HasPrefix(e, "TERM=") {
			continue
		}
		baseEnv = append(baseEnv, e)
	}
	if req.WorkspaceRoot != "" {
		baseEnv = security.ApplyIsolatedTempEnv(baseEnv, req.WorkspaceRoot)
	}
	baseEnv = append(baseEnv,
		"TERM=xterm-256color",
		"COLUMNS=120",
		"LINES=36",
		"PS1="+ps1Literal,
	)
	baseEnv = append(baseEnv, req.ExtraEnv...)
	cmd.Env = baseEnv

	sandboxed := false
	containerName := ""
	if sb := sandbox.Default(); sb != nil && sb.Enabled() {
		scopeKey := ownerID + "\x00" + convID
		// Inside container, use /bin/sh -i (guaranteed present in slim & kali images).
		cmd = exec.CommandContext(sessCtx, "/bin/sh", "-i")
		cmd.Dir = cwd
		cmd.Env = baseEnv
		var err error
		sandboxed, containerName, err = sb.PrepareInteractive(ctx, cmd, scopeKey, req.WorkspaceRoot, "PS1="+ps1Literal)
		if err != nil {
			cancel()
			return StepResult{}, err
		}
	}

	ptmx, err := startPlatformPTY(cmd, 120, 36)
	if err != nil {
		cancel()
		return StepResult{}, fmt.Errorf("启动交互式 PTY 终端失败: %w", err)
	}

	now := time.Now().UTC()
	initCmd := strings.TrimSpace(req.Command)
	title := "Interactive Shell"
	if initCmd != "" {
		title = initCmd
		if len([]rune(title)) > 48 {
			title = string([]rune(title)[:48]) + "…"
		}
	}

	sess := &Session{
		id:               "pty-" + randomHex(6),
		ownerUserID:      ownerID,
		conversationID:   convID,
		projectID:        strings.TrimSpace(req.ProjectID),
		title:            title,
		command:          initCmd,
		cwd:              cwd,
		sandboxed:        sandboxed,
		sandboxContainer: containerName,
		state:            StateRunning,
		createdAt:        now,
		updatedAt:        now,
		sentinelNonce:    nonce,
		sentinelRe:       sentinelRe,
		cmd:              cmd,
		cancel:           cancel,
		pty:              ptmx,
		notifyCh:         make(chan struct{}, 1),
		exitedCh:         make(chan struct{}),
		subscribers:      make(map[chan WSFrame]struct{}),
	}

	m.mu.Lock()
	m.sessions[sess.id] = sess
	m.mu.Unlock()

	go sess.readLoop()
	go sess.waitExit()

	// Disable terminal local echo of input lines (`stty -echo`)? NO: xterm.js human takeover & REPLs expect normal PTY echo,
	// and agents benefit from seeing command prompts naturally. Wait briefly for initial shell readiness, then run initial command if provided.
	if initCmd != "" {
		// Brief settle for initial shell prompt, then clear cursor and dispatch initial command.
		_ = sess.waitForSettle(ctx, 400*time.Millisecond)
		sess.mu.Lock()
		sess.agentCursor = sess.cleanBaseOffset + int64(len(sess.cleanBuf))
		sess.mu.Unlock()
		return m.Send(ctx, sess.id, ownerID, initCmd, true, clampWaitMS(req.WaitMS, 8000))
	}

	waitDur := clampWaitMS(req.WaitMS, 1500)
	_ = sess.waitForSettle(ctx, waitDur)
	return sess.consumeStepResult(false), nil
}

func clampWaitMS(ms int, fallback int) time.Duration {
	if ms <= 0 {
		ms = fallback
	}
	if ms < 150 {
		ms = 150
	}
	if ms > 60000 {
		ms = 60000
	}
	return time.Duration(ms) * time.Millisecond
}

func (s *Session) signalNotify() {
	select {
	case s.notifyCh <- struct{}{}:
	default:
	}
}

func (s *Session) broadcastLocked(frame WSFrame) {
	for ch := range s.subscribers {
		select {
		case ch <- frame:
		default:
		}
	}
}

func (s *Session) broadcastStateLocked() {
	payload, err := json.Marshal(map[string]any{
		"type":    "session_state",
		"session": s.summaryLocked(),
	})
	if err == nil {
		s.broadcastLocked(WSFrame{IsBinary: false, Data: payload})
	}
}

func (s *Session) readLoop() {
	buf := make([]byte, 4096)
	for {
		n, err := s.pty.Read(buf)
		if n > 0 {
			s.ingestChunk(buf[:n])
		}
		if err != nil {
			break
		}
	}
}

func (s *Session) waitExit() {
	exitCode := 0
	if s.cmd != nil {
		if err := s.cmd.Wait(); err != nil {
			if exitErr, ok := err.(*exec.ExitError); ok {
				exitCode = exitErr.ExitCode()
			} else {
				exitCode = -1
			}
		}
	}
	s.mu.Lock()
	s.lastExitCode = exitCode
	s.state = StateExited
	s.takeoverBy = ""
	s.updatedAt = time.Now().UTC()
	s.broadcastStateLocked()
	s.mu.Unlock()
	close(s.exitedCh)
	s.signalNotify()
}

func (s *Session) ingestChunk(chunk []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now().UTC()
	s.updatedAt = now
	s.lastOutputAt = now

	combined := append(s.carryBuf, chunk...)
	s.carryBuf = nil

	// Hold back any incomplete trailing sentinel prefix starting with 0x1e (`\x1eCSAI_DONE_...` without `\x1f`).
	if idx := bytes.LastIndexByte(combined, 0x1e); idx >= 0 {
		tail := combined[idx:]
		if !bytes.ContainsRune(tail, 0x1f) && len(tail) < 256 {
			s.carryBuf = append([]byte(nil), tail...)
			combined = combined[:idx]
		}
	}
	if len(combined) == 0 {
		return
	}

	sawSentinel := false
	matches := s.sentinelRe.FindAllSubmatchIndex(combined, -1)
	var stripped []byte
	if len(matches) == 0 {
		stripped = combined
	} else {
		sawSentinel = true
		cursor := 0
		for _, loc := range matches {
			stripped = append(stripped, combined[cursor:loc[0]]...)
			codeStr := string(combined[loc[2]:loc[3]])
			pwdStr := strings.TrimSpace(string(combined[loc[4]:loc[5]]))
			if code, err := strconv.Atoi(codeStr); err == nil {
				s.lastExitCode = code
			}
			if pwdStr != "" {
				s.cwd = pwdStr
			}
			cursor = loc[1]
		}
		stripped = append(stripped, combined[cursor:]...)
		// Replace internal sentinel with a clean "$ " prompt for xterm.js human observers!
		rawForDisplay := append([]byte(nil), stripped...)
		rawForDisplay = append(rawForDisplay, []byte("$ ")...)
		s.appendRawLocked(rawForDisplay)
		s.broadcastLocked(WSFrame{IsBinary: true, Data: rawForDisplay})
	}

	if !sawSentinel && len(stripped) > 0 {
		rawCopy := append([]byte(nil), stripped...)
		s.appendRawLocked(rawCopy)
		s.broadcastLocked(WSFrame{IsBinary: true, Data: rawCopy})
	}

	clean := StripTerminalNoise(string(stripped))
	if clean != "" {
		s.appendCleanLocked([]byte(clean))
	}

	prevState := s.state
	if s.state != StateExited && s.takeoverBy == "" {
		if sawSentinel {
			s.state = StateIdle
			s.lastPrompt = "$ "
		} else if prompt, ok := DetectInteractivePrompt(s.recentCleanTailLocked(512)); ok {
			s.lastPrompt = prompt
		}
	}
	if s.state != prevState || sawSentinel {
		s.broadcastStateLocked()
	}
	s.signalNotify()
}

func (s *Session) appendRawLocked(b []byte) {
	s.rawRing = append(s.rawRing, b...)
	if len(s.rawRing) > maxRawRingBytes {
		drop := len(s.rawRing) - maxRawRingBytes
		s.rawRing = append([]byte(nil), s.rawRing[drop:]...)
	}
}

func (s *Session) appendCleanLocked(b []byte) {
	s.cleanBuf = append(s.cleanBuf, b...)
	if len(s.cleanBuf) > maxCleanBufBytes {
		drop := len(s.cleanBuf) - maxCleanBufBytes
		s.cleanBuf = append([]byte(nil), s.cleanBuf[drop:]...)
		s.cleanBaseOffset += int64(drop)
	}
}

func (s *Session) recentCleanTailLocked(maxBytes int) string {
	if len(s.cleanBuf) == 0 {
		return ""
	}
	if len(s.cleanBuf) <= maxBytes {
		return string(s.cleanBuf)
	}
	return string(s.cleanBuf[len(s.cleanBuf)-maxBytes:])
}

// waitForSettle waits until:
// 1. Top-level shell sentinel fires (StateIdle) or process exits (StateExited), OR
// 2. Output pauses for promptStallQuietDuration AND trailing line matches an interactive REPL prompt -> StateAwaitingInput, OR
// 3. waitDur elapses -> returns true (backgrounded while still running).
func (s *Session) waitForSettle(ctx context.Context, waitDur time.Duration) (timedOut bool) {
	timer := time.NewTimer(waitDur)
	defer timer.Stop()
	stallTicker := time.NewTicker(80 * time.Millisecond)
	defer stallTicker.Stop()

	for {
		s.mu.Lock()
		st := s.state
		lastOut := s.lastOutputAt
		tail := s.recentCleanTailLocked(512)
		takeover := s.takeoverBy != ""
		s.mu.Unlock()

		if st == StateIdle || st == StateExited || takeover {
			return false
		}
		if !lastOut.IsZero() && time.Since(lastOut) >= promptStallQuietDuration {
			if prompt, ok := DetectInteractivePrompt(tail); ok {
				s.mu.Lock()
				if s.state == StateRunning && s.takeoverBy == "" {
					s.state = StateAwaitingInput
					s.lastPrompt = prompt
					s.broadcastStateLocked()
				}
				s.mu.Unlock()
				return false
			}
		}

		select {
		case <-ctx.Done():
			return false
		case <-s.exitedCh:
			return false
		case <-s.notifyCh:
			continue
		case <-stallTicker.C:
			continue
		case <-timer.C:
			return true
		}
	}
}

func (s *Session) summaryLocked() SessionSummary {
	return SessionSummary{
		ID:                s.id,
		ConversationID:    s.conversationID,
		ProjectID:         s.projectID,
		OwnerUserID:       s.ownerUserID,
		Title:             s.title,
		Command:           s.command,
		CWD:               s.cwd,
		State:             s.state,
		Sandboxed:         s.sandboxed,
		SandboxContainer:  s.sandboxContainer,
		LastExitCode:      s.lastExitCode,
		LastPrompt:        s.lastPrompt,
		TakeoverBy:        s.takeoverBy,
		TakeoverStartedAt: s.takeoverStartedAt,
		PendingHandback:   s.pendingHandback != "",
		ObserverCount:     len(s.subscribers),
		CreatedAt:         s.createdAt,
		UpdatedAt:         s.updatedAt,
	}
}

func (s *Session) consumeStepResult(timedOut bool) StepResult {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.consumeStepResultLocked(timedOut, nil)
}

func (s *Session) consumeStepResultLocked(timedOut bool, explicitOffset *int64) StepResult {
	readFrom := s.agentCursor
	if explicitOffset != nil && *explicitOffset >= 0 {
		readFrom = *explicitOffset
	}
	truncated := false
	if readFrom < s.cleanBaseOffset {
		readFrom = s.cleanBaseOffset
		truncated = true
	}
	endOffset := s.cleanBaseOffset + int64(len(s.cleanBuf))
	var out string
	if readFrom < endOffset {
		rel := int(readFrom - s.cleanBaseOffset)
		out = string(s.cleanBuf[rel:])
	}
	s.agentCursor = endOffset

	hbDelta := s.pendingHandback
	hbReceipt := s.pendingReceiptID
	s.pendingHandback = ""
	s.pendingReceiptID = ""

	return StepResult{
		Session:         s.summaryLocked(),
		Output:          out,
		HandbackDelta:   hbDelta,
		HandbackReceipt: hbReceipt,
		NextOffset:      endOffset,
		Truncated:       truncated,
		OperatorLocked:  s.takeoverBy != "",
		Backgrounded:    timedOut && (s.state == StateRunning),
	}
}

func (m *Manager) getSession(id string) (*Session, error) {
	if m == nil {
		return nil, errors.New("terminal session manager unavailable")
	}
	m.mu.RLock()
	sess, ok := m.sessions[strings.TrimSpace(id)]
	m.mu.RUnlock()
	if !ok || sess == nil {
		return nil, fmt.Errorf("未找到持久终端会话 %q（可能已关闭或超时回收）", id)
	}
	return sess, nil
}

// Send writes an Agent command/input line into an existing PTY session and waits for prompt/completion/timeout.
func (m *Manager) Send(ctx context.Context, sessionID, callerUserID, input string, pressEnter bool, waitDur time.Duration) (StepResult, error) {
	sess, err := m.getSession(sessionID)
	if err != nil {
		return StepResult{}, err
	}
	sess.mu.Lock()
	if sess.state == StateExited {
		res := sess.consumeStepResultLocked(false, nil)
		sess.mu.Unlock()
		return res, fmt.Errorf("持久终端会话 %s 已退出（exit_code=%d）", sessionID, res.Session.LastExitCode)
	}
	if sess.takeoverBy != "" {
		res := sess.consumeStepResultLocked(false, nil)
		res.OperatorLocked = true
		sess.mu.Unlock()
		return res, nil
	}
	payload := input
	if pressEnter && !strings.HasSuffix(payload, "\n") {
		payload += "\n"
	}
	sess.state = StateRunning
	sess.lastPrompt = ""
	sess.updatedAt = time.Now().UTC()
	sess.broadcastStateLocked()
	ptmx := sess.pty
	sess.mu.Unlock()

	if _, err := ptmx.Write([]byte(payload)); err != nil {
		return StepResult{}, fmt.Errorf("写入终端输入失败: %w", err)
	}
	timedOut := sess.waitForSettle(ctx, waitDur)
	return sess.consumeStepResult(timedOut), nil
}

// Poll reads unread output (or output from an explicit byte offset) from a PTY session.
func (m *Manager) Poll(ctx context.Context, sessionID string, offset *int64, waitDur time.Duration) (StepResult, error) {
	sess, err := m.getSession(sessionID)
	if err != nil {
		return StepResult{}, err
	}
	timedOut := false
	if waitDur > 0 {
		sess.mu.Lock()
		running := sess.state == StateRunning && sess.takeoverBy == ""
		hasUnread := (sess.cleanBaseOffset + int64(len(sess.cleanBuf))) > sess.agentCursor
		sess.mu.Unlock()
		if running && !hasUnread {
			timedOut = sess.waitForSettle(ctx, waitDur)
		}
	}
	sess.mu.Lock()
	defer sess.mu.Unlock()
	return sess.consumeStepResultLocked(timedOut, offset), nil
}

// Signal sends SIGINT (Ctrl+C), EOF (Ctrl+D), SIGTERM, or SIGKILL to a session.
func (m *Manager) Signal(ctx context.Context, sessionID, sigName string, waitDur time.Duration) (StepResult, error) {
	sess, err := m.getSession(sessionID)
	if err != nil {
		return StepResult{}, err
	}
	sess.mu.Lock()
	if sess.takeoverBy != "" {
		res := sess.consumeStepResultLocked(false, nil)
		res.OperatorLocked = true
		sess.mu.Unlock()
		return res, nil
	}
	ptmx := sess.pty
	cmd := sess.cmd
	sess.updatedAt = time.Now().UTC()
	sess.mu.Unlock()

	switch strings.ToUpper(strings.TrimSpace(sigName)) {
	case "", "SIGINT", "INT", "CTRL_C", "CTRL-C":
		_, _ = ptmx.Write([]byte{0x03})
	case "EOF", "CTRL_D", "CTRL-D":
		_, _ = ptmx.Write([]byte{0x04})
	case "SIGTERM", "TERM":
		killProcessTree(cmd, syscall.SIGTERM)
	case "SIGKILL", "KILL":
		killProcessTree(cmd, syscall.SIGKILL)
	default:
		return StepResult{}, fmt.Errorf("不支持的信号 %q（可选：SIGINT、EOF、SIGTERM、SIGKILL）", sigName)
	}
	timedOut := sess.waitForSettle(ctx, waitDur)
	return sess.consumeStepResult(timedOut), nil
}

func (s *Session) terminate() {
	s.mu.Lock()
	cancel := s.cancel
	ptmx := s.pty
	cmd := s.cmd
	subs := make([]chan WSFrame, 0, len(s.subscribers))
	for ch := range s.subscribers {
		subs = append(subs, ch)
	}
	s.subscribers = make(map[chan WSFrame]struct{})
	if s.state != StateExited {
		s.state = StateExited
	}
	s.takeoverBy = ""
	s.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	killProcessTree(cmd, syscall.SIGKILL)
	if ptmx != nil {
		_ = ptmx.Close()
	}
	for _, ch := range subs {
		close(ch)
	}
}

// CloseSession terminates one PTY session and returns its final unread output.
func (m *Manager) CloseSession(sessionID string) (StepResult, error) {
	sess, err := m.getSession(sessionID)
	if err != nil {
		return StepResult{}, err
	}
	m.mu.Lock()
	delete(m.sessions, sess.id)
	m.mu.Unlock()

	res := sess.consumeStepResult(false)
	sess.terminate()
	res.Session.State = StateExited
	return res, nil
}

// CloseByConversation terminates all PTY sessions bound to conversationID.
func (m *Manager) CloseByConversation(conversationID string) int {
	convID := strings.TrimSpace(conversationID)
	if m == nil || convID == "" {
		return 0
	}
	var matched []*Session
	m.mu.Lock()
	for id, s := range m.sessions {
		s.mu.Lock()
		same := s.conversationID == convID
		s.mu.Unlock()
		if same {
			matched = append(matched, s)
			delete(m.sessions, id)
		}
	}
	m.mu.Unlock()
	for _, s := range matched {
		s.terminate()
	}
	return len(matched)
}

// List returns active/recent sessions optionally filtered by conversationID or multiple conversationIDs.
func (m *Manager) List(conversationIDs ...string) []SessionSummary {
	if m == nil {
		return nil
	}
	filter := map[string]bool{}
	for _, cid := range conversationIDs {
		if t := strings.TrimSpace(cid); t != "" {
			filter[t] = true
		}
	}
	m.mu.RLock()
	out := make([]SessionSummary, 0, len(m.sessions))
	for _, s := range m.sessions {
		s.mu.Lock()
		sum := s.summaryLocked()
		s.mu.Unlock()
		if len(filter) > 0 && !filter[sum.ConversationID] {
			continue
		}
		out = append(out, sum)
	}
	m.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	return out
}

// GetSummary returns metadata for one session.
func (m *Manager) GetSummary(sessionID string) (SessionSummary, error) {
	sess, err := m.getSession(sessionID)
	if err != nil {
		return SessionSummary{}, err
	}
	sess.mu.Lock()
	defer sess.mu.Unlock()
	return sess.summaryLocked(), nil
}

// SetTakeover enables or releases operator manual takeover on a live PTY session.
// When releasing takeover (enable=false), it extracts the sanitized delta produced
// during takeover, invokes HandbackHook to mint an auditable receipt, and queues it for the Agent.
func (m *Manager) SetTakeover(sessionID, operatorUserID string, enable bool) (SessionSummary, string, string, error) {
	sess, err := m.getSession(sessionID)
	if err != nil {
		return SessionSummary{}, "", "", err
	}
	m.mu.RLock()
	hook := m.handbackHook
	m.mu.RUnlock()

	sess.mu.Lock()
	if sess.state == StateExited {
		sum := sess.summaryLocked()
		sess.mu.Unlock()
		return sum, "", "", errors.New("终端会话已退出，无法接管")
	}
	if enable {
		if sess.takeoverBy != "" && sess.takeoverBy != operatorUserID {
			sum := sess.summaryLocked()
			sess.mu.Unlock()
			return sum, "", "", fmt.Errorf("此终端正由其他操作员（%s）接管中", sess.takeoverBy)
		}
		now := time.Now().UTC()
		sess.takeoverBy = operatorUserID
		sess.takeoverStartedAt = &now
		sess.takeoverOffset = sess.cleanBaseOffset + int64(len(sess.cleanBuf))
		sess.state = StateOperatorTakeover
		sess.updatedAt = now
		sess.broadcastStateLocked()
		sum := sess.summaryLocked()
		sess.mu.Unlock()
		sess.signalNotify()
		return sum, "", "", nil
	}

	// Releasing takeover -> compute clean delta & hand back to Agent!
	if sess.takeoverBy == "" {
		sum := sess.summaryLocked()
		sess.mu.Unlock()
		return sum, "", "", nil
	}
	prevOperator := sess.takeoverBy
	startOff := sess.takeoverOffset
	if startOff < sess.cleanBaseOffset {
		startOff = sess.cleanBaseOffset
	}
	endOff := sess.cleanBaseOffset + int64(len(sess.cleanBuf))
	var cleanDelta string
	if startOff < endOff {
		cleanDelta = string(sess.cleanBuf[int(startOff-sess.cleanBaseOffset):])
	}
	// Advance agentCursor to endOff so the delta isn't duplicated raw, and store structured handback!
	sess.agentCursor = endOff
	sess.takeoverBy = ""
	sess.takeoverStartedAt = nil
	if prompt, ok := DetectInteractivePrompt(sess.recentCleanTailLocked(512)); ok {
		sess.lastPrompt = prompt
		if prompt == "$ " || strings.HasSuffix(prompt, "$") || strings.HasSuffix(prompt, "#") {
			sess.state = StateIdle
		} else {
			sess.state = StateAwaitingInput
		}
	} else {
		sess.state = StateIdle
	}
	sess.updatedAt = time.Now().UTC()
	sumSnapshot := sess.summaryLocked()
	sess.mu.Unlock()

	receiptID := ""
	if hook != nil && strings.TrimSpace(cleanDelta) != "" {
		receiptID = hook(sumSnapshot, prevOperator, cleanDelta)
	}

	sess.mu.Lock()
	if strings.TrimSpace(cleanDelta) != "" {
		if sess.pendingHandback != "" {
			sess.pendingHandback += "\n" + cleanDelta
		} else {
			sess.pendingHandback = cleanDelta
		}
		if receiptID != "" {
			sess.pendingReceiptID = receiptID
		}
	}
	sess.broadcastStateLocked()
	finalSum := sess.summaryLocked()
	sess.mu.Unlock()
	sess.signalNotify()
	return finalSum, cleanDelta, receiptID, nil
}

// Subscribe attaches a live WebSocket observer, returning the current raw ANSI replay snapshot,
// the current session summary, a live frame channel, and an unsubscribe function.
func (m *Manager) Subscribe(sessionID string) ([]byte, SessionSummary, <-chan WSFrame, func(), error) {
	sess, err := m.getSession(sessionID)
	if err != nil {
		return nil, SessionSummary{}, nil, nil, err
	}
	ch := make(chan WSFrame, 128)
	sess.mu.Lock()
	replay := append([]byte(nil), sess.rawRing...)
	sess.subscribers[ch] = struct{}{}
	sess.broadcastStateLocked()
	sum := sess.summaryLocked()
	sess.mu.Unlock()

	var once sync.Once
	unsub := func() {
		once.Do(func() {
			sess.mu.Lock()
			if _, ok := sess.subscribers[ch]; ok {
				delete(sess.subscribers, ch)
				close(ch)
				sess.broadcastStateLocked()
			}
			sess.mu.Unlock()
		})
	}
	return replay, sum, ch, unsub, nil
}

// WriteOperatorInput writes raw xterm.js keystrokes from the active takeover operator.
func (m *Manager) WriteOperatorInput(sessionID, operatorUserID string, data []byte) error {
	if len(data) == 0 {
		return nil
	}
	sess, err := m.getSession(sessionID)
	if err != nil {
		return err
	}
	sess.mu.Lock()
	if sess.state == StateExited {
		sess.mu.Unlock()
		return errors.New("终端会话已退出")
	}
	if sess.takeoverBy == "" || sess.takeoverBy != operatorUserID {
		sess.mu.Unlock()
		return errors.New("当前处于只读旁观模式；请先点击「接管终端」锁定控制权后再输入")
	}
	ptmx := sess.pty
	sess.updatedAt = time.Now().UTC()
	sess.mu.Unlock()
	_, err = ptmx.Write(data)
	return err
}

// Resize updates the PTY window dimensions when an operator is actively in takeover mode (or sole observer).
func (m *Manager) Resize(sessionID, callerUserID string, cols, rows uint16) error {
	sess, err := m.getSession(sessionID)
	if err != nil {
		return err
	}
	sess.mu.Lock()
	canResize := sess.takeoverBy == callerUserID || (sess.takeoverBy == "" && len(sess.subscribers) <= 1)
	ptmx := sess.pty
	sess.mu.Unlock()
	if !canResize || ptmx == nil {
		return nil
	}
	return ptmx.Resize(cols, rows)
}

// Stats returns operational health counters for GET /api/config/operations/health.
func (m *Manager) Stats() map[string]any {
	if m == nil {
		return map[string]any{"active_sessions": 0, "takeover_sessions": 0, "observers": 0}
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	active, takeover, observers := 0, 0, 0
	for _, s := range m.sessions {
		s.mu.Lock()
		if s.state != StateExited {
			active++
		}
		if s.takeoverBy != "" {
			takeover++
		}
		observers += len(s.subscribers)
		s.mu.Unlock()
	}
	return map[string]any{
		"active_sessions":   active,
		"total_retained":    len(m.sessions),
		"takeover_sessions": takeover,
		"observers":         observers,
	}
}
