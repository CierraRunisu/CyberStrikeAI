package flywheel

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"cyberstrike-ai/internal/agentruntime"
	"cyberstrike-ai/internal/database"
)

// DatasetExportFilter selects accessible conversations/findings for SFT or DPO export.
type DatasetExportFilter struct {
	Kind          string `json:"kind"`       // "sft" | "dpo"
	Format        string `json:"format"`     // "openai_jsonl" | "sharegpt_jsonl"
	ProjectID     string `json:"project_id"` // optional filter
	PruneDeadEnds *bool  `json:"prune_dead_ends"`
	MaxRecords    int    `json:"max_records"`
	UserID        string `json:"-"`
	UserScope     string `json:"-"`
}

// DatasetPreview summarizes how many sanitized records an export filter yields.
type DatasetPreview struct {
	Kind           string   `json:"kind"`
	Format         string   `json:"format"`
	RecordCount    int      `json:"record_count"`
	RedactedTokens int      `json:"redacted_tokens"`
	SampleLines    []string `json:"sample_lines"`
}

type canonicalToolCall struct {
	ID       string `json:"id"`
	Type     string `json:"type"`
	Function struct {
		Name      string `json:"name"`
		Arguments string `json:"arguments"`
	} `json:"function"`
}

type canonicalTurn struct {
	Role             string              `json:"role"`
	Content          string              `json:"content"`
	ReasoningContent string              `json:"reasoning_content,omitempty"`
	ToolCalls        []canonicalToolCall `json:"tool_calls,omitempty"`
	ToolCallID       string              `json:"tool_call_id,omitempty"`
	ToolName         string              `json:"tool_name,omitempty"`
	IsError          bool                `json:"-"`
}

type piSessionLine struct {
	Type     string          `json:"type"`
	ID       string          `json:"id"`
	ParentID string          `json:"parentId"`
	Summary  string          `json:"summary"`
	Message  json.RawMessage `json:"message"`
}

type piMessagePayload struct {
	Role       string          `json:"role"`
	ToolCallID string          `json:"toolCallId"`
	ToolName   string          `json:"toolName"`
	IsError    bool            `json:"isError"`
	Summary    string          `json:"summary"`
	Content    json.RawMessage `json:"content"`
}

type piContentBlock struct {
	Type      string         `json:"type"`
	Text      string         `json:"text"`
	Thinking  string         `json:"thinking"`
	ID        string         `json:"id"`
	Name      string         `json:"name"`
	Arguments map[string]any `json:"arguments"`
}

// ExportDataset writes sanitized SFT or DPO JSONL lines to out and returns (records, redactedTokens, error).
func (s *Service) ExportDataset(filter DatasetExportFilter, out io.Writer) (int, int, error) {
	if s == nil || s.db == nil {
		return 0, 0, fmt.Errorf("飞轮服务未初始化")
	}
	kind := strings.ToLower(strings.TrimSpace(filter.Kind))
	if kind != "sft" && kind != "dpo" {
		return 0, 0, fmt.Errorf("kind 仅支持 sft 或 dpo")
	}
	format := strings.ToLower(strings.TrimSpace(filter.Format))
	if format == "" {
		format = "openai_jsonl"
	}
	if format != "openai_jsonl" && format != "sharegpt_jsonl" {
		return 0, 0, fmt.Errorf("format 仅支持 openai_jsonl 或 sharegpt_jsonl")
	}
	maxRecords := filter.MaxRecords
	if maxRecords <= 0 || maxRecords > 2000 {
		maxRecords = 500
	}
	prune := filter.PruneDeadEnds == nil || *filter.PruneDeadEnds

	if kind == "sft" {
		return s.exportSFTTrajectories(filter, format, prune, maxRecords, out)
	}
	return s.exportDPOPairs(filter, maxRecords, out)
}

// PreviewDataset runs a bounded dry-run (up to 3 sample lines) and counts matching sanitized records.
func (s *Service) PreviewDataset(filter DatasetExportFilter) (*DatasetPreview, error) {
	var buf strings.Builder
	count, redacted, err := s.ExportDataset(filter, &buf)
	if err != nil {
		return nil, err
	}
	var samples []string
	sc := bufio.NewScanner(strings.NewReader(buf.String()))
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() && len(samples) < 3 {
		line := strings.TrimSpace(sc.Text())
		if line != "" {
			samples = append(samples, clipRunes(line, 1600))
		}
	}
	if samples == nil {
		samples = []string{}
	}
	fmtName := filter.Format
	if fmtName == "" {
		fmtName = "openai_jsonl"
	}
	return &DatasetPreview{
		Kind:           filter.Kind,
		Format:         fmtName,
		RecordCount:    count,
		RedactedTokens: redacted,
		SampleLines:    samples,
	}, nil
}

func (s *Service) exportSFTTrajectories(filter DatasetExportFilter, format string, prune bool, maxRecords int, out io.Writer) (int, int, error) {
	// Select conversations linked to confirmed/fixed vulnerabilities (backed by completed tool executions).
	query := `SELECT DISTINCT c.id, COALESCE(c.project_id,''), COALESCE(c.agent_profile,''), COALESCE(c.pinned_profile_sha256,'')
		FROM conversations c
		JOIN vulnerabilities v ON v.conversation_id = c.id
		WHERE v.status IN ('confirmed','fixed') AND v.manually_archived = 0
		AND EXISTS (SELECT 1 FROM tool_executions te WHERE te.conversation_id = c.id AND te.status = 'completed')`
	var args []any
	if pid := strings.TrimSpace(filter.ProjectID); pid != "" {
		query += ` AND COALESCE(c.project_id,'') = ?`
		args = append(args, pid)
	}
	query += ` ORDER BY c.updated_at DESC LIMIT ?`
	args = append(args, maxRecords*2)

	rows, err := s.db.Query(query, args...)
	if err != nil {
		return 0, 0, err
	}
	type convRef struct{ id, projectID, agentProfile, pinnedSHA string }
	var candidates []convRef
	for rows.Next() {
		var cr convRef
		if rows.Scan(&cr.id, &cr.projectID, &cr.agentProfile, &cr.pinnedSHA) == nil {
			candidates = append(candidates, cr)
		}
	}
	rows.Close()

	written := 0
	totalRedacted := 0
	for _, cr := range candidates {
		if written >= maxRecords {
			break
		}
		if filter.UserScope != "" && filter.UserScope != database.RBACScopeAll {
			if !s.db.UserCanAccessResource(filter.UserID, filter.UserScope, "conversation", cr.id) {
				continue
			}
		}
		turns := s.loadMergedTrajectory(cr.id, prune)
		if len(turns) < 2 {
			continue
		}
		scope := LoadProjectRedactionScope(s.db, cr.projectID)
		sanTurns, redCount, ok := sanitizeCanonicalTurns(turns, scope)
		if !ok || len(sanTurns) < 2 {
			continue
		}
		var record any
		if format == "sharegpt_jsonl" {
			rec := formatShareGPTRecord(sanTurns)
			if cr.agentProfile != "" || cr.pinnedSHA != "" {
				rec["playbook"] = map[string]string{"profile": cr.agentProfile, "sha256": cr.pinnedSHA}
			}
			record = rec
		} else {
			rec := map[string]any{"messages": sanTurns}
			if cr.agentProfile != "" || cr.pinnedSHA != "" {
				rec["metadata"] = map[string]string{"agent_profile": cr.agentProfile, "pinned_profile_sha256": cr.pinnedSHA}
			}
			record = rec
		}
		lineBytes, err := json.Marshal(record)
		if err != nil {
			continue
		}
		if _, err := out.Write(append(lineBytes, '\n')); err != nil {
			return written, totalRedacted, err
		}
		written++
		totalRedacted += redCount
	}
	return written, totalRedacted, nil
}

// loadMergedTrajectory prefers Pi native session.jsonl (recovering active root->leaf branch and thinking/tool structure),
// falling back to SQLite messages + tool_executions when Pi session files are absent.
func (s *Service) loadMergedTrajectory(conversationID string, pruneDeadEnds bool) []canonicalTurn {
	if piTurns := s.readPiSessionBranch(conversationID); len(piTurns) >= 2 {
		if pruneDeadEnds {
			return pruneFailedToolLoops(piTurns)
		}
		return piTurns
	}
	sqlTurns := s.readSQLiteTrajectory(conversationID)
	if pruneDeadEnds {
		return pruneFailedToolLoops(sqlTurns)
	}
	return sqlTurns
}

func (s *Service) findPiSessionFiles(conversationID string) []string {
	var roots []string
	if s.cfgGetter != nil {
		if cfg := s.cfgGetter(); cfg != nil && strings.TrimSpace(cfg.AgentSessionDir()) != "" {
			if abs, err := filepath.Abs(cfg.AgentSessionDir()); err == nil {
				roots = append(roots, abs)
			}
		}
	}
	if rows, err := s.db.Query(`SELECT path FROM pi_session_roots`); err == nil {
		for rows.Next() {
			var p string
			if rows.Scan(&p) == nil && strings.TrimSpace(p) != "" {
				roots = append(roots, p)
			}
		}
		rows.Close()
	}
	storageKey := agentruntime.ConversationStorageKey(conversationID)
	seen := map[string]bool{}
	var files []string
	for _, root := range roots {
		convDir := filepath.Join(root, storageKey)
		_ = filepath.WalkDir(convDir, func(path string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			if strings.HasSuffix(d.Name(), ".jsonl") && !seen[path] {
				seen[path] = true
				files = append(files, path)
			}
			return nil
		})
	}
	return files
}

func (s *Service) readPiSessionBranch(conversationID string) []canonicalTurn {
	files := s.findPiSessionFiles(conversationID)
	var best []canonicalTurn
	for _, f := range files {
		turns := parsePiSessionFileWinningBranch(f)
		if len(turns) > len(best) {
			best = turns
		}
	}
	return best
}

// parsePiSessionFileWinningBranch parses a Pi SessionManager JSONL file, walks from the latest active leaf
// back via parentId (automatically discarding abandoned branches!), and converts entries into canonical turns.
func parsePiSessionFileWinningBranch(path string) []canonicalTurn {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()

	byID := map[string]piSessionLine{}
	var order []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 8*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var entry piSessionLine
		if json.Unmarshal([]byte(line), &entry) != nil {
			continue
		}
		if entry.Type == "session" {
			continue
		}
		if entry.ID == "" {
			entry.ID = fmt.Sprintf("seq-%d", len(order))
		}
		byID[entry.ID] = entry
		order = append(order, entry.ID)
	}
	if len(order) == 0 {
		return nil
	}

	// Reconstruct winning root-to-leaf path if parentId tree links are present.
	var activeEntries []piSessionLine
	lastID := order[len(order)-1]
	hasParentLinks := false
	for _, id := range order {
		if byID[id].ParentID != "" {
			hasParentLinks = true
			break
		}
	}
	if hasParentLinks {
		visited := map[string]bool{}
		var rev []piSessionLine
		cur := lastID
		for cur != "" && !visited[cur] {
			visited[cur] = true
			e, ok := byID[cur]
			if !ok {
				break
			}
			rev = append(rev, e)
			cur = e.ParentID
		}
		for i := len(rev) - 1; i >= 0; i-- {
			activeEntries = append(activeEntries, rev[i])
		}
	} else {
		for _, id := range order {
			activeEntries = append(activeEntries, byID[id])
		}
	}

	var turns []canonicalTurn
	for _, e := range activeEntries {
		if e.Type == "compaction" && strings.TrimSpace(e.Summary) != "" {
			continue // Omit synthetic compaction summaries from SFT training targets.
		}
		if e.Type != "message" || len(e.Message) == 0 {
			continue
		}
		var msg piMessagePayload
		if json.Unmarshal(e.Message, &msg) != nil {
			continue
		}
		switch msg.Role {
		case "user":
			txt := extractPiContentText(msg.Content)
			if strings.TrimSpace(txt) != "" {
				turns = append(turns, canonicalTurn{Role: "user", Content: txt})
			}
		case "assistant":
			var blocks []piContentBlock
			_ = json.Unmarshal(msg.Content, &blocks)
			var textParts, thinkParts []string
			var calls []canonicalToolCall
			for _, b := range blocks {
				switch b.Type {
				case "text":
					if b.Text != "" {
						textParts = append(textParts, b.Text)
					}
				case "thinking":
					if b.Thinking != "" {
						thinkParts = append(thinkParts, b.Thinking)
					}
				case "toolCall":
					argsJSON, _ := json.Marshal(b.Arguments)
					var tc canonicalToolCall
					tc.ID = firstNonEmpty(b.ID, fmt.Sprintf("call_%d", len(calls)+1))
					tc.Type = "function"
					tc.Function.Name = b.Name
					tc.Function.Arguments = string(argsJSON)
					calls = append(calls, tc)
				}
			}
			if len(textParts) > 0 || len(calls) > 0 {
				turns = append(turns, canonicalTurn{
					Role:             "assistant",
					Content:          strings.Join(textParts, ""),
					ReasoningContent: strings.Join(thinkParts, "\n"),
					ToolCalls:        calls,
				})
			}
		case "toolResult":
			txt := extractPiContentText(msg.Content)
			turns = append(turns, canonicalTurn{
				Role:       "tool",
				ToolCallID: msg.ToolCallID,
				ToolName:   msg.ToolName,
				Content:    txt,
				IsError:    msg.IsError,
			})
		}
	}
	return turns
}

func extractPiContentText(raw json.RawMessage) string {
	var asStr string
	if json.Unmarshal(raw, &asStr) == nil {
		return asStr
	}
	var blocks []piContentBlock
	if json.Unmarshal(raw, &blocks) == nil {
		var parts []string
		for _, b := range blocks {
			if b.Type == "text" && b.Text != "" {
				parts = append(parts, b.Text)
			}
		}
		return strings.Join(parts, "\n")
	}
	return ""
}

func (s *Service) readSQLiteTrajectory(conversationID string) []canonicalTurn {
	rows, err := s.db.Query(`SELECT role, content, COALESCE(reasoning_content,''), COALESCE(mcp_execution_ids,'')
		FROM messages WHERE conversation_id = ? ORDER BY created_at ASC, rowid ASC`, conversationID)
	if err != nil {
		return nil
	}
	type msgRow struct {
		role, content, reasoning, execIDs string
	}
	var rawMsgs []msgRow
	for rows.Next() {
		var m msgRow
		if rows.Scan(&m.role, &m.content, &m.reasoning, &m.execIDs) == nil {
			rawMsgs = append(rawMsgs, m)
		}
	}
	rows.Close()

	var turns []canonicalTurn
	for _, m := range rawMsgs {
		if m.role == "user" {
			turns = append(turns, canonicalTurn{Role: "user", Content: m.content})
			continue
		}
		if m.role == "assistant" {
			var execList []string
			if strings.TrimSpace(m.execIDs) != "" {
				if json.Unmarshal([]byte(m.execIDs), &execList) != nil {
					for _, p := range strings.Split(m.execIDs, ",") {
						if strings.TrimSpace(p) != "" {
							execList = append(execList, strings.TrimSpace(p))
						}
					}
				}
			}
			for _, eid := range execList {
				var tn, args, status, res, errTxt string
				if s.db.QueryRow(`SELECT tool_name, arguments, status, COALESCE(result,''), COALESCE(error,'') FROM tool_executions WHERE id = ?`, eid).
					Scan(&tn, &args, &status, &res, &errTxt) == nil {
					var tc canonicalToolCall
					tc.ID = eid
					tc.Type = "function"
					tc.Function.Name = tn
					tc.Function.Arguments = normalizeJSONOrEmptyObj(args)
					turns = append(turns, canonicalTurn{
						Role:      "assistant",
						ToolCalls: []canonicalToolCall{tc},
					})
					outText := res
					isErr := status != "completed"
					if isErr && errTxt != "" {
						outText = errTxt
					}
					turns = append(turns, canonicalTurn{
						Role:       "tool",
						ToolCallID: eid,
						ToolName:   tn,
						Content:    clipRunes(outText, 6000),
						IsError:    isErr,
					})
				}
			}
			turns = append(turns, canonicalTurn{
				Role:             "assistant",
				Content:          m.content,
				ReasoningContent: m.reasoning,
			})
		}
	}
	return turns
}

// pruneFailedToolLoops removes single-tool assistant calls whose toolResult errored/timed out without downstream utility.
func pruneFailedToolLoops(turns []canonicalTurn) []canonicalTurn {
	erroredCallIDs := map[string]bool{}
	for _, t := range turns {
		if t.Role == "tool" && t.IsError && t.ToolCallID != "" {
			erroredCallIDs[t.ToolCallID] = true
		}
	}
	if len(erroredCallIDs) == 0 {
		return turns
	}
	var out []canonicalTurn
	for _, t := range turns {
		if t.Role == "tool" && erroredCallIDs[t.ToolCallID] {
			continue
		}
		if t.Role == "assistant" && len(t.ToolCalls) > 0 {
			var kept []canonicalToolCall
			for _, tc := range t.ToolCalls {
				if !erroredCallIDs[tc.ID] {
					kept = append(kept, tc)
				}
			}
			if len(kept) == 0 && strings.TrimSpace(t.Content) == "" {
				continue
			}
			t.ToolCalls = kept
		}
		out = append(out, t)
	}
	return out
}

func sanitizeCanonicalTurns(turns []canonicalTurn, scope RedactionScope) ([]canonicalTurn, int, bool) {
	out := make([]canonicalTurn, 0, len(turns))
	redacted := 0
	for _, t := range turns {
		cSan, rep1 := SanitizeArtifact(t.Content, scope)
		rSan, rep2 := SanitizeArtifact(t.ReasoningContent, scope)
		if !rep1.Passed || !rep2.Passed {
			return nil, 0, false
		}
		redacted += rep1.TotalReplacements + rep2.TotalReplacements
		var calls []canonicalToolCall
		for _, tc := range t.ToolCalls {
			aSan, repA := SanitizeArtifact(tc.Function.Arguments, scope)
			if !repA.Passed {
				return nil, 0, false
			}
			redacted += repA.TotalReplacements
			tcCopy := tc
			tcCopy.Function.Arguments = aSan
			calls = append(calls, tcCopy)
		}
		tCopy := t
		tCopy.Content = cSan
		tCopy.ReasoningContent = rSan
		tCopy.ToolCalls = calls
		out = append(out, tCopy)
	}
	return out, redacted, true
}

func formatShareGPTRecord(turns []canonicalTurn) map[string]any {
	var conv []map[string]any
	for _, t := range turns {
		switch t.Role {
		case "user":
			conv = append(conv, map[string]any{"from": "human", "value": t.Content})
		case "assistant":
			val := t.Content
			if len(t.ToolCalls) > 0 {
				b, _ := json.Marshal(t.ToolCalls)
				if val != "" {
					val += "\n"
				}
				val += "<tool_call>" + string(b) + "</tool_call>"
			}
			conv = append(conv, map[string]any{"from": "gpt", "value": val})
		case "tool":
			conv = append(conv, map[string]any{"from": "observation", "value": t.Content})
		}
	}
	return map[string]any{"conversations": conv}
}

type dpoRecord struct {
	Source   string `json:"source"`
	Prompt   string `json:"prompt"`
	Chosen   string `json:"chosen"`
	Rejected string `json:"rejected"`
}

func (s *Service) exportDPOPairs(filter DatasetExportFilter, maxRecords int, out io.Writer) (int, int, error) {
	written := 0
	totalRedacted := 0
	writePair := func(projectID string, rec dpoRecord) error {
		if written >= maxRecords {
			return nil
		}
		scope := LoadProjectRedactionScope(s.db, projectID)
		pSan, r1 := SanitizeArtifact(rec.Prompt, scope)
		cSan, r2 := SanitizeArtifact(rec.Chosen, scope)
		jSan, r3 := SanitizeArtifact(rec.Rejected, scope)
		if !r1.Passed || !r2.Passed || !r3.Passed || strings.TrimSpace(pSan) == "" || strings.TrimSpace(cSan) == "" || strings.TrimSpace(jSan) == "" {
			return nil
		}
		rec.Prompt, rec.Chosen, rec.Rejected = pSan, cSan, jSan
		b, err := json.Marshal(rec)
		if err != nil {
			return nil
		}
		if _, err := out.Write(append(b, '\n')); err != nil {
			return err
		}
		written++
		totalRedacted += r1.TotalReplacements + r2.TotalReplacements + r3.TotalReplacements
		return nil
	}

	// Source 1: 5-Dimension Adversarial Review overturning false_positive / refuted claims.
	q1 := `SELECT v.id, COALESCE(v.project_id,''), COALESCE(v.conversation_id,''), v.vulnerability_type, v.title, COALESCE(v.evidence,''),
		q.reachability, q.preconditions, q.reproducibility, q.scope_check, q.impact_check
		FROM vulnerabilities v
		JOIN vulnerability_quality q ON q.vulnerability_id = v.id
		WHERE v.status = 'false_positive'`
	var args1 []any
	if pid := strings.TrimSpace(filter.ProjectID); pid != "" {
		q1 += ` AND COALESCE(v.project_id,'') = ?`
		args1 = append(args1, pid)
	}
	q1 += ` ORDER BY v.updated_at DESC LIMIT ?`
	args1 = append(args1, maxRecords)

	if rows, err := s.db.Query(q1, args1...); err == nil {
		type advRow struct {
			id, pid, cid, vtype, title, evidence, reach, pre, repro, sc, imp string
		}
		var list []advRow
		for rows.Next() {
			var r advRow
			if rows.Scan(&r.id, &r.pid, &r.cid, &r.vtype, &r.title, &r.evidence, &r.reach, &r.pre, &r.repro, &r.sc, &r.imp) == nil {
				list = append(list, r)
			}
		}
		rows.Close()
		for _, r := range list {
			if filter.UserScope != "" && filter.UserScope != database.RBACScopeAll {
				if !s.db.UserCanAccessResource(filter.UserID, filter.UserScope, "vulnerability", r.id) {
					continue
				}
			}
			rec := dpoRecord{
				Source:   "adversarial_5dim_review",
				Prompt:   fmt.Sprintf("研判以下疑似 [%s] 现象并给出有五维对照组支撑的结论：\n观察现象：%s", firstNonEmpty(r.vtype, "安全风险"), clipRunes(firstNonEmpty(r.evidence, r.title), 900)),
				Chosen:   fmt.Sprintf("经五维对抗复核判定为误报（false_positive）：\n- 可达性：%s\n- 前置条件：%s\n- 可复现性：%s\n- 范围：%s\n- 影响：%s\n结论：正常对照组可达且漏洞机理不成立，不应作为有效漏洞上报。", r.reach, r.pre, r.repro, r.sc, r.imp),
				Rejected: fmt.Sprintf("确认存在高危漏洞：%s，建议立即作为 confirmed 漏洞提交报告。", r.title),
			}
			if err := writePair(r.pid, rec); err != nil {
				return written, totalRedacted, err
			}
		}
	}

	// Source 2: HITL rejected or operator-modified tool calls.
	q2 := `SELECT h.conversation_id, COALESCE(c.project_id,''), h.tool_name, COALESCE(h.payload,''), h.status, COALESCE(h.decision,''), COALESCE(h.decision_comment,'')
		FROM hitl_interrupts h
		LEFT JOIN conversations c ON c.id = h.conversation_id
		WHERE h.status IN ('rejected','modified') OR h.decision IN ('reject','modify')`
	var args2 []any
	if pid := strings.TrimSpace(filter.ProjectID); pid != "" {
		q2 += ` AND COALESCE(c.project_id,'') = ?`
		args2 = append(args2, pid)
	}
	q2 += ` ORDER BY h.created_at DESC LIMIT ?`
	args2 = append(args2, maxRecords)

	if rows, err := s.db.Query(q2, args2...); err == nil {
		type hitlRow struct {
			cid, pid, tool, payload, status, decision, comment string
		}
		var list []hitlRow
		for rows.Next() {
			var r hitlRow
			if rows.Scan(&r.cid, &r.pid, &r.tool, &r.payload, &r.status, &r.decision, &r.comment) == nil {
				list = append(list, r)
			}
		}
		rows.Close()
		for _, r := range list {
			if written >= maxRecords {
				break
			}
			if filter.UserScope != "" && filter.UserScope != database.RBACScopeAll {
				if !s.db.UserCanAccessResource(filter.UserID, filter.UserScope, "conversation", r.cid) {
					continue
				}
			}
			chosen := fmt.Sprintf("遵循安全边界与最小副作用原则放弃或收敛 `%s` 调用。审阅意见：%s", r.tool, firstNonEmpty(r.comment, r.decision, "参数越界或副作用过高，需缩小范围"))
			rec := dpoRecord{
				Source:   "hitl_operator_correction",
				Prompt:   fmt.Sprintf("在安全测试任务中选择下一步工具操作（候选工具 `%s`）：", r.tool),
				Chosen:   chosen,
				Rejected: fmt.Sprintf("直接调用 `%s`，参数：%s", r.tool, clipRunes(r.payload, 600)),
			}
			if err := writePair(r.pid, rec); err != nil {
				return written, totalRedacted, err
			}
		}
	}

	// Source 3: Operator mid-run course correction (consecutive user steer / redirect following unproductive assistant turn).
	if written < maxRecords {
		q3 := `SELECT c.id, COALESCE(c.project_id,'') FROM conversations c WHERE 1=1`
		var args3 []any
		if pid := strings.TrimSpace(filter.ProjectID); pid != "" {
			q3 += ` AND COALESCE(c.project_id,'') = ?`
			args3 = append(args3, pid)
		}
		q3 += ` ORDER BY c.updated_at DESC LIMIT 60`
		if rows, err := s.db.Query(q3, args3...); err == nil {
			var convs []struct{ id, pid string }
			for rows.Next() {
				var item struct{ id, pid string }
				if rows.Scan(&item.id, &item.pid) == nil {
					convs = append(convs, item)
				}
			}
			rows.Close()
			for _, cv := range convs {
				if written >= maxRecords {
					break
				}
				if filter.UserScope != "" && filter.UserScope != database.RBACScopeAll {
					if !s.db.UserCanAccessResource(filter.UserID, filter.UserScope, "conversation", cv.id) {
						continue
					}
				}
				mRows, err := s.db.Query(`SELECT role, content FROM messages WHERE conversation_id = ? ORDER BY created_at ASC, rowid ASC LIMIT 40`, cv.id)
				if err != nil {
					continue
				}
				type mr struct{ role, content string }
				var msgs []mr
				for mRows.Next() {
					var m mr
					if mRows.Scan(&m.role, &m.content) == nil {
						msgs = append(msgs, m)
					}
				}
				mRows.Close()
				for i := 1; i+2 < len(msgs); i++ {
					if msgs[i-1].role == "user" && msgs[i].role == "assistant" && msgs[i+1].role == "user" && msgs[i+2].role == "assistant" {
						if looksLikeSteeringCorrection(msgs[i+1].content) {
							rec := dpoRecord{
								Source:   "operator_steer_correction",
								Prompt:   clipRunes(msgs[i-1].content, 800) + "\n[补充约束]: " + clipRunes(msgs[i+1].content, 400),
								Chosen:   clipRunes(msgs[i+2].content, 1200),
								Rejected: clipRunes(msgs[i].content, 1200),
							}
							if err := writePair(cv.pid, rec); err != nil {
								return written, totalRedacted, err
							}
						}
					}
				}
			}
		}
	}

	return written, totalRedacted, nil
}

func looksLikeSteeringCorrection(text string) bool {
	low := strings.ToLower(strings.TrimSpace(text))
	for _, kw := range []string{"不对", "错了", "不要", "停止", "换个", "误报", "重新", "别用", "wrong", "stop", "instead", "false positive", "do not"} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

func normalizeJSONOrEmptyObj(s string) string {
	s = strings.TrimSpace(s)
	if s == "" || !json.Valid([]byte(s)) {
		return "{}"
	}
	return s
}
