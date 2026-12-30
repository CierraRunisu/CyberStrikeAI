// Package deepassessment coordinates durable objectives around the existing Agent runtime.
// It schedules bounded Agent runs; it does not implement a second tool loop.
package deepassessment

import (
	"context"
	"cyberstrike-ai/internal/config"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

type Task struct {
	// Derived by list/detail projections; never used as an execution authority.
	ReviewCount         int        `json:"review_count,omitempty"`
	Archived            bool       `json:"archived"`
	ArchivedAt          *time.Time `json:"archived_at,omitempty"`
	PlannedGraphVersion int64      `json:"planned_graph_version"`
	ActiveSeconds       int64      `json:"active_seconds"`
	// Legacy budget fields are decoded only to normalize old saved tasks.

	Deadline       *time.Time                `json:"deadline,omitempty"`
	AutoResume     bool                      `json:"auto_resume"`
	RestartPending bool                      `json:"restart_pending,omitempty"`
	NextWake       *time.Time                `json:"next_wake,omitempty"`
	RetryCount     int                       `json:"retry_count"`
	TokenBudget    int64                     `json:"token_budget,omitempty"`
	TokensUsed     int64                     `json:"tokens_used"`
	Metrics        map[string]SessionMetrics `json:"metrics,omitempty"`
	ID             string                    `json:"id"`
	OwnerID        string                    `json:"owner_id"`
	ExecutorID     string                    `json:"executor_id"`
	ProjectID      string                    `json:"project_id"`
	CollectionID   string                    `json:"collection_id,omitempty"`
	// SourceAssessmentIDs links prior deep assessments whose exploration graph,
	// observed facts, and cold digests are exposed read-only to Planner and Workers.
	SourceAssessmentIDs []string `json:"source_assessment_ids,omitempty"`
	Name                string   `json:"name"`
	Objective           string   `json:"objective"`
	Scope               string   `json:"scope"`
	Criteria            string   `json:"criteria"`
	// AcceptanceMode is "per_item" only when this task was created with its own
	// acceptance lines. Older tasks leave it empty and keep the previous verdict rule.
	AcceptanceMode         string                         `json:"acceptance_mode,omitempty"`
	NoiseProfile           string                         `json:"noise_profile,omitempty"`
	CapabilityPolicy       string                         `json:"capability_policy,omitempty"`
	FallbackModels         []string                       `json:"fallback_models,omitempty"`
	NoYieldMinutes         int                            `json:"no_yield_minutes,omitempty"`
	NoYieldMinSeverity     string                         `json:"no_yield_min_severity,omitempty"`
	NoYieldBaselineSeconds int64                          `json:"no_yield_baseline_seconds,omitempty"`
	ProxyMode              string                         `json:"proxy_mode,omitempty"`
	ProxyPolicy            *config.ProxyConfig            `json:"proxy_policy,omitempty"`
	DecomposeGoals         bool                           `json:"decompose_goals,omitempty"`
	GoalsDecomposed        bool                           `json:"goals_decomposed,omitempty"`
	Role                   string                         `json:"role"`
	Model                  string                         `json:"model"`
	ModelProfile           string                         `json:"model_profile,omitempty"`
	AgentProfile           string                         `json:"agent_profile,omitempty"`
	PinnedProfileSHA256    string                         `json:"pinned_profile_sha256,omitempty"`
	PinnedProfile          *config.PinnedPlaybookSnapshot `json:"pinned_profile,omitempty"`
	Language               string                         `json:"language,omitempty"`
	HITLPolicy             string                         `json:"hitl_policy"`
	Concurrency            int                            `json:"concurrency"`
	MaxRounds              int                            `json:"max_rounds,omitempty"`
	RemainingSeconds       int64                          `json:"remaining_seconds,omitempty"`
	Rounds                 int                            `json:"rounds"`
	Status                 string                         `json:"status"`
	Revision               int64                          `json:"revision"`
	Strategy               string                         `json:"strategy"`
	Summary                string                         `json:"summary"`
	Question               string                         `json:"question"`
	Guidance               []string                       `json:"guidance"`
	Steps                  []Step                         `json:"steps"`
	CreatedAt              time.Time                      `json:"created_at"`
	UpdatedAt              time.Time                      `json:"updated_at"`
	RunStartedAt           *time.Time                     `json:"run_started_at,omitempty"`
}

type Step struct {
	UserPaused             bool     `json:"user_paused,omitempty"`
	Guidance               []string `json:"guidance,omitempty"`
	AssetIDs               []string `json:"asset_ids,omitempty"`
	Priority               int      `json:"priority,omitempty"`
	Sources                []string `json:"source_ids,omitempty"`
	Evidence               []string `json:"evidence,omitempty"`
	HypothesisID           string   `json:"hypothesis_id,omitempty"`
	NewEvidence            string   `json:"new_evidence,omitempty"`
	ReopenReason           string   `json:"reopen_reason,omitempty"`
	Consumes               []string `json:"consumes,omitempty"`
	Gains                  []string `json:"gains,omitempty"`
	LastProgress           string   `json:"last_progress,omitempty"`
	StalledSegments        int      `json:"stalled_segments"`
	ExhaustedReason        string   `json:"exhausted_reason,omitempty"`
	LastSegmentDurationSec int64    `json:"last_segment_duration_sec,omitempty"`
	ID                     string   `json:"id"`
	Title                  string   `json:"title"`
	Instruction            string   `json:"instruction"`
	DependsOn              []string `json:"depends_on"`
	Status                 string   `json:"status"`
	Summary                string   `json:"summary"`
	ConversationID         string   `json:"conversation_id"`
	Conversations          []string `json:"conversations,omitempty"`
	Attempts               int      `json:"attempts"`
}

type StepRebind struct {
	ID        string   `json:"id"`
	DependsOn []string `json:"depends_on"`
}

type Proposal struct {
	Strategy string       `json:"strategy"`
	Summary  string       `json:"summary"`
	Steps    []Step       `json:"steps"`
	Rebind   []StepRebind `json:"rebind,omitempty"`
	Retire   []string     `json:"retire"`
	Question string       `json:"question"`
}

type UnmetDependency struct {
	ID         string `json:"id"`
	Status     string `json:"status"`
	Deadlocked bool   `json:"deadlocked,omitempty"`
}

type PendingDependencyBlock struct {
	ID             string            `json:"id"`
	Title          string            `json:"title,omitempty"`
	UnmetDependsOn []UnmetDependency `json:"unmet_depends_on"`
	Deadlocked     bool              `json:"deadlocked"`
}

type StallDiagnostic struct {
	ReadyCount        int                      `json:"ready_count"`
	RunningCount      int                      `json:"running_count"`
	CompletedCount    int                      `json:"completed_count"`
	DeadlockedPending []PendingDependencyBlock `json:"deadlocked_pending,omitempty"`
	WaitingPending    []PendingDependencyBlock `json:"waiting_pending,omitempty"`
	BlockedIDs        []string                 `json:"blocked_ids,omitempty"`
	FailedIDs         []string                 `json:"failed_ids,omitempty"`
	InterruptedIDs    []string                 `json:"interrupted_ids,omitempty"`
	PausedIDs         []string                 `json:"paused_ids,omitempty"`
	ReviewIDs         []string                 `json:"review_ids,omitempty"`
	CanAutoResolve    bool                     `json:"can_auto_resolve"`
	Summary           string                   `json:"summary,omitempty"`
}

type Outcome struct {
	Evidence               []string `json:"evidence,omitempty"`
	Progress               string   `json:"progress,omitempty"`
	Status                 string   `json:"status"` // completed or blocked; failed/interrupted are assigned by the host
	Summary                string   `json:"summary"`
	ConversationID         string   `json:"conversation_id"`
	ExhaustedReason        string   `json:"exhausted_reason,omitempty"`
	LastSegmentDurationSec int64    `json:"last_segment_duration_sec,omitempty"`
}

const MaxSourceAssessments = 8

const (
	ExhaustedWallClockSegment  = "wall_clock_segment"
	ExhaustedMaxTurns          = "max_turns"
	ExhaustedWorkerContinue    = "worker_continue"
	ExhaustedWrapupIncomplete  = "wrapup_incomplete"
	ExhaustedRoETimeWindow     = "roe_time_window"
	ExhaustedStalledNoEvidence = "stalled_no_new_evidence"
	ExhaustedModelOrTransport  = "model_or_transport_error"
	ExhaustedScopeOrGuardBlock = "scope_or_guard_blocked"
	ExhaustedTargetBlocked     = "target_or_control_blocked"
	ExhaustedOperatorPaused    = "operator_paused"
)

// NormalizeSourceAssessmentIDs deduplicates and trims source assessment IDs, excluding selfID.
func NormalizeSourceAssessmentIDs(selfID string, raw []string) []string {
	selfID = strings.TrimSpace(selfID)
	out := make([]string, 0, len(raw))
	seen := map[string]bool{}
	for _, item := range raw {
		id := strings.TrimSpace(item)
		if id == "" || id == selfID || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
		if len(out) >= MaxSourceAssessments {
			break
		}
	}
	return out
}

// ExhaustedReasonHint gives the Planner concise operational guidance based on why an intent stopped or yielded.
func ExhaustedReasonHint(reason string) string {
	switch strings.TrimSpace(reason) {
	case ExhaustedWallClockSegment:
		return "达到单段墙钟预算自动收尾写回事实，可继续续跑或拆小探测粒度"
	case ExhaustedMaxTurns:
		return "达到单段步数上限（MaxTurns）收尾，建议收窄意图范围或直接基于已有回执推进下游"
	case ExhaustedWorkerContinue:
		return "Worker 主动保存阶段进度请求跨段续跑（continue）"
	case ExhaustedWrapupIncomplete:
		return "运行触达预算或收尾打断且未完整调用 assessment_result；请先核对已有工具回执再决定续跑或换路"
	case ExhaustedRoETimeWindow:
		return "触达项目授权时间窗/封网期边界自动挂起，开放窗口内可继续执行"
	case ExhaustedStalledNoEvidence:
		return "连续 3 个分段无新增工具证据，方向已停滞，请换用新验证机理或 retire"
	case ExhaustedModelOrTransport:
		return "模型或网络传输层异常导致未完成有效探测，检查 trace 后可重派"
	case ExhaustedScopeOrGuardBlock:
		return "触发目标范围门禁或安全拦截规则，禁止原样重试越界目标"
	case ExhaustedTargetBlocked:
		return "Worker 实测确认当前路径受目标防护或前置缺失阻断，需换路或补齐前置能力"
	case ExhaustedOperatorPaused:
		return "操作员手动暂停，仅允许由操作员恢复"
	default:
		return ""
	}
}

func classifyStepRunError(err error) string {
	if err == nil {
		return ""
	}
	lower := strings.ToLower(err.Error())
	for _, kw := range []string{"安全规则拦截", "授权边界", "目标范围", "scope", "excluded", "prohibited", "rejected by user"} {
		if strings.Contains(lower, kw) {
			return ExhaustedScopeOrGuardBlock
		}
	}
	if strings.Contains(lower, "未提交 assessment_result") {
		return ExhaustedWrapupIncomplete
	}
	return ExhaustedModelOrTransport
}

type AcceptanceBinding struct {
	Criterion   int      `json:"criterion"`
	FactIDs     []string `json:"fact_ids,omitempty"`
	ReceiptIDs  []string `json:"receipt_ids,omitempty"`
	NeedsReview bool     `json:"needs_review,omitempty"`
	ReviewNote  string   `json:"review_note,omitempty"`
}

type Verdict struct {
	Complete   bool                `json:"complete"`
	Summary    string              `json:"summary"`
	Missing    string              `json:"missing"`
	Evidence   []string            `json:"evidence"` // completed step IDs, checked by the host
	Acceptance []AcceptanceBinding `json:"acceptance,omitempty"`
}

type Event struct {
	ID        int64     `json:"id"`
	StepID    string    `json:"step_id"`
	Kind      string    `json:"kind"`
	Message   string    `json:"message"`
	CreatedAt time.Time `json:"created_at"`
}

type Runtime interface {
	Plan(context.Context, *Task) (Proposal, error)
	Run(context.Context, *Task, Step, func(string, string) error) (Outcome, error)
	Review(context.Context, *Task) (Verdict, error)
}

// GoalDecomposer is an optional Runtime extension executed once before the
// first planning round on tasks opted into structured goal decomposition.
type GoalDecomposer interface {
	Decompose(context.Context, *Task) (question string, err error)
}

// AssetSynchronizer is an optional Runtime extension invoked before reading
// ChangeVersion so declared/shared asset bindings settle ahead of planning.
type AssetSynchronizer interface {
	SyncAssets(*Task) error
}

// TimeWindowHold describes an active testing-window suspension for a task.
type TimeWindowHold struct {
	Reason         string
	ResumeAt       *time.Time
	NoFutureWindow bool
}

// TimeWindowChecker is an optional Runtime extension checked before dispatching
// target-acting worker steps. Offline planning, goal decomposition, and final
// review of already-collected evidence remain permitted outside the window.
type TimeWindowChecker interface {
	CheckTimeWindow(*Task) *TimeWindowHold
}

func (t *Task) EffectiveScope() string {
	scope := strings.TrimSpace(t.Scope)
	if scope == "" || scope == strings.TrimSpace(t.Objective) {
		return ""
	}
	return scope
}

func (t *Task) Validate() error {
	criteriaLimit := 8000
	// Inheriting the objective must not truncate or reject an otherwise valid goal.
	if t.Criteria == t.Objective {
		criteriaLimit = 16000
	}
	for _, f := range []struct {
		value    string
		max      int
		name     string
		required bool
	}{
		{t.Name, 200, "name", true},
		{t.Objective, 16000, "objective", true},
		{t.Scope, 16000, "scope", false},
		{t.Criteria, criteriaLimit, "criteria", true},
	} {
		if (f.required && strings.TrimSpace(f.value) == "") || utf8.RuneCountInString(f.value) > f.max {
			return fmt.Errorf("%s is required (maximum %d characters)", f.name, f.max)
		}
	}
	if t.Concurrency < 1 || t.Concurrency > 16 {
		return fmt.Errorf("invalid concurrency (must be 1..16)")
	}
	if t.Language != "" {
		normalized := NormalizeLanguage(t.Language)
		if normalized == "" {
			return fmt.Errorf("invalid language (must be zh-CN, en-US, ru-RU, or ar-SA)")
		}
		t.Language = normalized
	}
	switch strings.TrimSpace(t.NoiseProfile) {
	case "", "off", "quiet", "balanced", "aggressive":
		t.NoiseProfile = strings.TrimSpace(t.NoiseProfile)
	default:
		return fmt.Errorf("invalid noise_profile")
	}
	switch strings.ToLower(strings.TrimSpace(t.CapabilityPolicy)) {
	case "", CapabilityPolicyShadow, CapabilityPolicyStrict:
		t.CapabilityPolicy = strings.ToLower(strings.TrimSpace(t.CapabilityPolicy))
	default:
		return fmt.Errorf("invalid capability_policy (must be shadow or strict)")
	}
	if t.NoYieldMinutes < 0 || t.NoYieldMinutes > 10080 {
		return fmt.Errorf("invalid no_yield_minutes (must be 0..10080)")
	}
	switch strings.ToLower(strings.TrimSpace(t.NoYieldMinSeverity)) {
	case "", "low", "medium", "high", "critical":
		t.NoYieldMinSeverity = strings.ToLower(strings.TrimSpace(t.NoYieldMinSeverity))
	default:
		return fmt.Errorf("invalid no_yield_min_severity")
	}
	switch strings.ToLower(strings.TrimSpace(t.ProxyMode)) {
	case "", "inherit", "direct":
		t.ProxyMode = strings.ToLower(strings.TrimSpace(t.ProxyMode))
	case "fixed", "pool":
		t.ProxyMode = strings.ToLower(strings.TrimSpace(t.ProxyMode))
		if t.ProxyPolicy == nil {
			return fmt.Errorf("proxy_policy is required when proxy_mode is %s", t.ProxyMode)
		}
		p := *t.ProxyPolicy
		p.Mode = t.ProxyMode
		if err := p.Validate(); err != nil {
			return err
		}
		t.ProxyPolicy = &p
	default:
		return fmt.Errorf("invalid proxy_mode (must be inherit, direct, fixed, or pool)")
	}
	switch strings.ToLower(strings.TrimSpace(t.ModelProfile)) {
	case "", "inherit", "eco", "max", "test":
		if strings.EqualFold(strings.TrimSpace(t.ModelProfile), "inherit") {
			t.ModelProfile = ""
		} else {
			t.ModelProfile = strings.ToLower(strings.TrimSpace(t.ModelProfile))
		}
	default:
		return fmt.Errorf("invalid model_profile (must be inherit, eco, max, or test)")
	}
	return nil
}

// EffectiveAcceptanceGateMode returns "objective_first" or "full_coverage" (default).
func (t *Task) EffectiveAcceptanceGateMode() string {
	if t != nil && t.PinnedProfile != nil && t.PinnedProfile.Policy != nil {
		if strings.EqualFold(strings.TrimSpace(t.PinnedProfile.Policy.AcceptanceGateMode), "objective_first") {
			return "objective_first"
		}
	}
	return "full_coverage"
}

// PlaybookDefaultNoiseProfile returns the pinned playbook's default noise profile when present.
func (t *Task) PlaybookDefaultNoiseProfile() string {
	if t != nil && t.PinnedProfile != nil && t.PinnedProfile.Policy != nil {
		return strings.TrimSpace(t.PinnedProfile.Policy.DefaultNoiseProfile)
	}
	return ""
}

// PlaybookDefaultModelProfile returns the pinned playbook's default model profile when present.
func (t *Task) PlaybookDefaultModelProfile() string {
	if t != nil && t.PinnedProfile != nil && t.PinnedProfile.Policy != nil {
		return strings.TrimSpace(t.PinnedProfile.Policy.DefaultModelProfile)
	}
	return ""
}

// PlaybookPlannerDirective returns the pinned playbook's custom planner/reviewer directive when present.
func (t *Task) PlaybookPlannerDirective() string {
	if t != nil && t.PinnedProfile != nil && t.PinnedProfile.Policy != nil {
		return strings.TrimSpace(t.PinnedProfile.Policy.PlannerDirective)
	}
	return ""
}

func (t *Task) Step(id string) *Step {
	for i := range t.Steps {
		if t.Steps[i].ID == id {
			return &t.Steps[i]
		}
	}
	return nil
}

func (t *Task) Ready(s Step) bool {
	if s.Status != "pending" {
		return false
	}
	for _, id := range s.DependsOn {
		if p := t.Step(id); p == nil || p.Status != "completed" {
			return false
		}
	}
	return true
}

func isDirectlyDeadlockedStatus(status string) bool {
	return status == "blocked" || status == "failed" || status == "retired" || status == "interrupted"
}

func (t *Task) stepDependencyDeadlocked(id string, memo map[string]int) bool {
	switch memo[id] {
	case 1:
		return true
	case 2:
		return false
	case 3:
		return true
	}
	st := t.Step(id)
	if st == nil {
		memo[id] = 3
		return true
	}
	if st.Status == "completed" {
		memo[id] = 2
		return false
	}
	if isDirectlyDeadlockedStatus(st.Status) {
		memo[id] = 3
		return true
	}
	if st.Status != "pending" || st.UserPaused {
		memo[id] = 2
		return false
	}
	memo[id] = 1
	for _, dep := range st.DependsOn {
		if t.stepDependencyDeadlocked(dep, memo) {
			memo[id] = 3
			return true
		}
	}
	memo[id] = 2
	return false
}

// UnmetDependencies returns non-completed direct dependencies for a pending step
// and reports whether any direct or transitive prerequisite is deadlocked.
func (t *Task) UnmetDependencies(s Step) ([]UnmetDependency, bool) {
	if s.Status != "pending" || len(s.DependsOn) == 0 {
		return nil, false
	}
	memo := map[string]int{}
	var unmet []UnmetDependency
	deadlocked := false
	for _, depID := range s.DependsOn {
		p := t.Step(depID)
		if p != nil && p.Status == "completed" {
			continue
		}
		st := "missing"
		if p != nil {
			st = p.Status
		}
		depDead := t.stepDependencyDeadlocked(depID, memo)
		if depDead {
			deadlocked = true
		}
		unmet = append(unmet, UnmetDependency{ID: depID, Status: st, Deadlocked: depDead})
	}
	return unmet, deadlocked
}

// DependedByPending returns pending step IDs that directly depend on stepID.
func (t *Task) DependedByPending(stepID string) []string {
	var out []string
	for _, s := range t.Steps {
		if s.Status != "pending" {
			continue
		}
		for _, dep := range s.DependsOn {
			if dep == stepID {
				out = append(out, s.ID)
				break
			}
		}
	}
	return out
}

func stepStatusLabelZH(status string) string {
	switch status {
	case "blocked":
		return "受阻"
	case "failed":
		return "失败"
	case "retired":
		return "已撤下"
	case "interrupted":
		return "已中断"
	case "paused", "pausing":
		return "手动暂停"
	case "pending":
		return "待执行"
	case "running":
		return "执行中"
	case "uncertain", "cleanup_unconfirmed":
		return "待核对"
	case "missing":
		return "不存在"
	default:
		return status
	}
}

func formatIDPreview(ids []string, limit int) string {
	if len(ids) <= limit {
		return strings.Join(ids, "、")
	}
	return fmt.Sprintf("%s 等 %d 项", strings.Join(ids[:limit], "、"), len(ids))
}

// StallDiagnostic inspects queue readiness, deadlocked pending chains, and
// unretired blocked/failed branches so the engine, planner, and UI share one diagnosis.
func (t *Task) StallDiagnostic() StallDiagnostic {
	var d StallDiagnostic
	if t == nil {
		return d
	}
	for _, s := range t.Queue() {
		switch s.Status {
		case "completed":
			d.CompletedCount++
		case "running", "pausing":
			d.RunningCount++
		case "blocked":
			d.BlockedIDs = append(d.BlockedIDs, s.ID)
		case "failed":
			d.FailedIDs = append(d.FailedIDs, s.ID)
		case "interrupted":
			d.InterruptedIDs = append(d.InterruptedIDs, s.ID)
		case "paused":
			d.PausedIDs = append(d.PausedIDs, s.ID)
		case "uncertain", "cleanup_unconfirmed":
			d.ReviewIDs = append(d.ReviewIDs, s.ID)
		case "pending":
			if s.UserPaused {
				d.PausedIDs = append(d.PausedIDs, s.ID)
				continue
			}
			if t.Ready(s) {
				d.ReadyCount++
				continue
			}
			unmet, dead := t.UnmetDependencies(s)
			blk := PendingDependencyBlock{
				ID:             s.ID,
				Title:          Clip(s.Title, 120),
				UnmetDependsOn: unmet,
				Deadlocked:     dead,
			}
			if dead {
				d.DeadlockedPending = append(d.DeadlockedPending, blk)
			} else if len(unmet) > 0 {
				d.WaitingPending = append(d.WaitingPending, blk)
			}
		}
	}
	unretiredDead := len(d.BlockedIDs) + len(d.FailedIDs) + len(d.InterruptedIDs)
	d.CanAutoResolve = len(d.DeadlockedPending) > 0 || (d.RunningCount == 0 && unretiredDead > 0 && (d.CompletedCount > 0 || d.ReadyCount > 0) && len(d.ReviewIDs) == 0)

	if d.RunningCount == 0 && len(t.Steps) > 0 {
		if d.ReadyCount > 0 {
			if unretiredDead > 0 {
				d.Summary = fmt.Sprintf("已有 %d 条待执行意图前置已就绪；队列另有 %d 条受阻/失败意图未撤下，可一键清理受阻分支并立即继续执行。", d.ReadyCount, unretiredDead)
			}
			return d
		}
		var parts []string
		if len(d.DeadlockedPending) > 0 {
			previews := make([]string, 0, min(len(d.DeadlockedPending), 3))
			for i, blk := range d.DeadlockedPending {
				if i >= 3 {
					break
				}
				depTags := make([]string, 0, len(blk.UnmetDependsOn))
				for _, u := range blk.UnmetDependsOn {
					depTags = append(depTags, fmt.Sprintf("%s:%s", u.ID, stepStatusLabelZH(u.Status)))
				}
				previews = append(previews, fmt.Sprintf("%s（等待 %s）", blk.ID, strings.Join(depTags, ", ")))
			}
			more := ""
			if len(d.DeadlockedPending) > 3 {
				more = fmt.Sprintf(" 等 %d 条", len(d.DeadlockedPending))
			}
			parts = append(parts, fmt.Sprintf("待执行意图 %s%s 因前置未完成无法启动", strings.Join(previews, "、"), more))
		}
		if len(d.WaitingPending) > 0 && len(d.DeadlockedPending) == 0 {
			ids := make([]string, 0, len(d.WaitingPending))
			for _, w := range d.WaitingPending {
				ids = append(ids, w.ID)
			}
			parts = append(parts, fmt.Sprintf("待执行意图 %s 正在等待前置方向恢复", formatIDPreview(ids, 3)))
		}
		if len(d.BlockedIDs) > 0 {
			parts = append(parts, fmt.Sprintf("%d 条受阻意图（%s）未撤下", len(d.BlockedIDs), formatIDPreview(d.BlockedIDs, 3)))
		}
		if len(d.FailedIDs) > 0 {
			parts = append(parts, fmt.Sprintf("%d 条失败意图（%s）未处理", len(d.FailedIDs), formatIDPreview(d.FailedIDs, 3)))
		}
		if len(d.InterruptedIDs) > 0 {
			parts = append(parts, fmt.Sprintf("%d 条中断意图（%s）未处理", len(d.InterruptedIDs), formatIDPreview(d.InterruptedIDs, 3)))
		}
		if len(d.PausedIDs) > 0 {
			parts = append(parts, fmt.Sprintf("存在手动暂停意图（%s）", formatIDPreview(d.PausedIDs, 3)))
		}
		if len(parts) > 0 {
			hint := "可补充新方向或调整意图状态后继续。"
			if d.CanAutoResolve {
				hint = "可一键解除阻塞并继续，或在意图队列中逐项处理。"
			} else if len(d.PausedIDs) > 0 && unretiredDead == 0 {
				hint = "可在意图队列中恢复已暂停意图，或补充新方向。"
			}
			d.Summary = "当前无就绪意图可执行：" + strings.Join(parts, "；") + "。" + hint
		}
	}
	return d
}

func Active(status string) bool {
	return status == "running" || status == "pausing" || status == "cancelling"
}

// Queue is independent of planner transcripts. Equal priorities keep insertion order.
func (t *Task) Queue() []Step {
	steps := append([]Step(nil), t.Steps...)
	sort.SliceStable(steps, func(i, j int) bool { return stepPriority(steps[i]) < stepPriority(steps[j]) })
	return steps
}
func stepPriority(s Step) int {
	if s.Priority == 0 {
		return 100
	}
	return s.Priority
}

func dedupeStepIDs(ids []string) []string {
	if len(ids) == 0 {
		return []string{}
	}
	out := make([]string, 0, len(ids))
	seen := map[string]bool{}
	for _, raw := range ids {
		id := strings.TrimSpace(raw)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	return out
}

// ApplyProposal only adds work, rebinds unstarted pending dependencies, or retires
// unstarted/blocked branches. It cannot rewrite observations, active work, user criteria, or user intent.
func ApplyProposal(t *Task, p Proposal) error {
	if len(p.Steps) > 8 {
		return fmt.Errorf("one planning update may add at most eight steps")
	}
	if len(p.Rebind) > 16 {
		return fmt.Errorf("one planning update may rebind at most sixteen pending steps")
	}
	if len(p.Strategy) > 12000 || len(p.Summary) > 12000 || len(p.Question) > 4000 {
		return fmt.Errorf("plan text is too large")
	}
	retireSet := map[string]bool{}
	for _, id := range p.Retire {
		s := t.Step(id)
		if s == nil || s.UserPaused || s.Status == "pausing" || s.Status == "running" || s.Status == "completed" || (s.Status == "cleanup_unconfirmed" || s.Status == "uncertain") {
			return fmt.Errorf("cannot retire step %s", id)
		}
		retireSet[id] = true
	}
	seen := map[string]bool{}
	for _, s := range t.Steps {
		if s.Attempts == 0 && (s.Status == "retired" || (s.Status == "pending" && retireSet[s.ID])) {
			continue
		}
		seen[strings.Join(strings.Fields(strings.ToLower(s.Instruction)), " ")] = true
	}
	all := append([]Step(nil), t.Steps...)
	newStepIDs := map[string]bool{}
	for _, s := range p.Steps {
		if s.ID == "" || len(s.ID) > 64 || strings.ContainsAny(s.ID, "/\\ \t\n") || t.Step(s.ID) != nil {
			return fmt.Errorf("invalid or duplicate step ID: %s", s.ID)
		}
		for _, existing := range all {
			if existing.ID == s.ID {
				return fmt.Errorf("duplicate step ID: %s", s.ID)
			}
		}
		if strings.TrimSpace(s.Title) == "" || len(s.Title) > 600 || strings.TrimSpace(s.Instruction) == "" || len(s.Instruction) > 16000 || len(s.DependsOn) > 16 || len(s.Sources) > 16 || len(s.AssetIDs) > 32 || s.Priority < 0 || s.Priority > 1000 {
			return fmt.Errorf("invalid step: %s", s.ID)
		}
		key := strings.Join(strings.Fields(strings.ToLower(s.Instruction)), " ")
		if seen[key] {
			return fmt.Errorf("repeated direction: %s; use a different approach or request an explicit retry", s.ID)
		}
		seen[key] = true
		s.DependsOn = dedupeStepIDs(s.DependsOn)
		s.Status = "pending"
		s.Summary = ""
		s.ConversationID = ""
		s.Conversations = nil
		s.Attempts = 0
		s.Evidence = nil
		s.LastProgress = ""
		s.StalledSegments = 0
		s.UserPaused = false
		s.Guidance = nil
		all = append(all, s)
		newStepIDs[s.ID] = true
	}
	reboundIDs := map[string]bool{}
	for _, rb := range p.Rebind {
		id := strings.TrimSpace(rb.ID)
		if id == "" || reboundIDs[id] {
			return fmt.Errorf("invalid or duplicate rebind step ID: %s", rb.ID)
		}
		orig := t.Step(id)
		if orig == nil || orig.Status != "pending" || orig.UserPaused || retireSet[id] {
			return fmt.Errorf("can only rebind unpaused pending step: %s", id)
		}
		if len(rb.DependsOn) > 16 {
			return fmt.Errorf("too many dependencies in rebind for step: %s", id)
		}
		reboundIDs[id] = true
		deps := dedupeStepIDs(rb.DependsOn)
		for i := range all {
			if all[i].ID == id {
				all[i].DependsOn = deps
				break
			}
		}
	}
	byID := map[string]Step{}
	for _, s := range all {
		if retireSet[s.ID] {
			s.Status = "retired"
		}
		byID[s.ID] = s
	}
	visiting, done := map[string]bool{}, map[string]bool{}
	var visit func(string) error
	visit = func(id string) error {
		if visiting[id] {
			return fmt.Errorf("cyclic step dependencies")
		}
		if done[id] {
			return nil
		}
		s, ok := byID[id]
		if !ok {
			return fmt.Errorf("missing dependency: %s", id)
		}
		visiting[id] = true
		for _, d := range s.DependsOn {
			if err := visit(d); err != nil {
				return err
			}
		}
		visiting[id] = false
		done[id] = true
		return nil
	}
	for id := range byID {
		if err := visit(id); err != nil {
			return err
		}
	}
	for _, s := range all {
		st := byID[s.ID]
		if newStepIDs[s.ID] || reboundIDs[s.ID] {
			for _, d := range st.DependsOn {
				if byID[d].Status == "retired" {
					return fmt.Errorf("step %s cannot depend on retired step %s", s.ID, d)
				}
			}
		}
		if st.Status == "pending" {
			for _, d := range st.DependsOn {
				if retireSet[d] {
					return fmt.Errorf("cannot retire step %s while pending step %s still depends on it; use rebind to update %s.depends_on or retire %s as well", d, s.ID, s.ID, s.ID)
				}
			}
		}
	}
	t.Steps = all
	for _, id := range p.Retire {
		t.Step(id).Status = "retired"
	}
	t.Strategy = p.Strategy
	t.Summary = p.Summary
	t.Question = p.Question
	return nil
}

func AcceptVerdict(t *Task, v Verdict) bool {
	if !v.Complete || strings.TrimSpace(v.Summary) == "" || strings.TrimSpace(v.Missing) != "" || len(v.Evidence) == 0 {
		return false
	}
	for _, s := range t.Steps {
		if s.Status != "completed" && s.Status != "retired" {
			return false
		}
	}
	for _, id := range v.Evidence {
		if s := t.Step(id); s == nil || s.Status != "completed" || s.ConversationID == "" || s.Summary == "" {
			return false
		}
	}
	return true
}

func Clip(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

// SessionMetrics is a monotonic snapshot from Pi, including compaction usage.
type SessionMetrics struct {
	ContextTokens       *int64 `json:"context_tokens"`
	ContextWindow       int64  `json:"context_window"`
	ToolDefinitionBytes int64  `json:"tool_definition_bytes"`
	StepID              string `json:"step_id"`
	Tokens              int64  `json:"tokens"`
	Compactions         int    `json:"compactions"`
	ToolCount           int    `json:"tool_count"`
}

// Continuous normalizes persisted pre-continuous tasks without starting them.
func (t *Task) Continuous() {
	t.Deadline = nil
	t.TokenBudget = 0
	t.MaxRounds = 0
	t.RemainingSeconds = 0
	if t.Status == "budget_exhausted" {
		t.Status = "paused"
	}
}
