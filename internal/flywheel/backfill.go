package flywheel

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"cyberstrike-ai/internal/database"

	"go.uber.org/zap"
)

// InitialBackfillSyncKey marks completion of the one-time historical flywheel bootstrap on upgraded instances.
const InitialBackfillSyncKey = "initial_backfill_v1"

// BackfillOptions controls historical data deposition into the Data Flywheel.
type BackfillOptions struct {
	UseLLM      bool   `json:"use_llm"`
	AIChannelID string `json:"ai_channel_id,omitempty"`
	ActorUserID string `json:"actor_user_id,omitempty"`
	UserScope   string `json:"-"`
	Trigger     string `json:"trigger,omitempty"`
}

// BackfillResult summarizes one historical Data Flywheel backfill run.
type BackfillResult struct {
	ExposuresBackfilled    int       `json:"exposures_backfilled"`
	ToolOutcomesBackfilled int       `json:"tool_outcomes_backfilled"`
	FindingsAttributed     int       `json:"findings_attributed"`
	CandidatesCreated      int       `json:"candidates_created"`
	CandidatesRefined      int       `json:"candidates_refined"`
	UsedLLM                bool      `json:"used_llm"`
	CompletedAt            time.Time `json:"completed_at"`
}

// EnsureInitialBackfill runs a one-time zero-Token historical deposition on startup for upgraded installations
// so existing adjudicated findings, tool executions, knowledge retrievals, skills, and project lessons immediately populate the flywheel.
func (s *Service) EnsureInitialBackfill(ctx context.Context) {
	if s == nil || s.db == nil {
		return
	}
	if !s.currentConfig().EnabledEffective() {
		return
	}
	s.backfillMu.Lock()
	defer s.backfillMu.Unlock()

	if ctx.Err() != nil {
		return
	}
	_, _, done, err := s.db.GetFlywheelSyncState(InitialBackfillSyncKey)
	if err != nil {
		s.logger.Debug("读取数据飞轮首次沉积状态失败", zap.Error(err))
		return
	}
	if done {
		return
	}

	res, err := s.backfillLocked(ctx, BackfillOptions{
		UseLLM:    false,
		UserScope: database.RBACScopeAll,
		Trigger:   "startup_auto",
	})
	if err != nil {
		if ctx.Err() == nil {
			s.logger.Warn("数据飞轮首次历史存量沉积未完成", zap.Error(err))
		}
		return
	}
	if res != nil && (res.CandidatesCreated > 0 || res.ToolOutcomesBackfilled > 0 || res.FindingsAttributed > 0 || res.ExposuresBackfilled > 0) {
		s.logger.Info("数据飞轮首次历史存量沉积完成",
			zap.Int("candidatesCreated", res.CandidatesCreated),
			zap.Int("toolOutcomes", res.ToolOutcomesBackfilled),
			zap.Int("findingsAttributed", res.FindingsAttributed),
			zap.Int("exposures", res.ExposuresBackfilled),
		)
	}
}

// BackfillHistorical idempotently deposits historical exposures, tool telemetry, verdict attributions,
// and sanitized candidate drafts into the Data Flywheel.
func (s *Service) BackfillHistorical(ctx context.Context, opts BackfillOptions) (*BackfillResult, error) {
	if s == nil || s.db == nil {
		return nil, fmt.Errorf("飞轮服务尚未初始化")
	}
	s.backfillMu.Lock()
	defer s.backfillMu.Unlock()
	return s.backfillLocked(ctx, opts)
}

func (s *Service) backfillLocked(ctx context.Context, opts BackfillOptions) (*BackfillResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	isGlobal := opts.UserScope == "" || opts.UserScope == database.RBACScopeAll
	res := &BackfillResult{
		UsedLLM: opts.UseLLM,
	}

	canAccess := func(resourceType, id string) bool {
		if isGlobal {
			return true
		}
		id = strings.TrimSpace(id)
		if id == "" {
			return false
		}
		return s.db.UserCanAccessResource(opts.ActorUserID, opts.UserScope, resourceType, id)
	}

	// Preload lightweight conversation -> project and deep assessment -> project lookup maps.
	convProjects := map[string]string{}
	if rows, err := s.db.Query(`SELECT id, COALESCE(project_id,'') FROM conversations`); err == nil {
		for rows.Next() {
			var cid, pid string
			if rows.Scan(&cid, &pid) == nil && cid != "" {
				convProjects[cid] = pid
			}
		}
		rows.Close()
	}

	assessmentProjects := map[string]string{}
	if rows, err := s.db.Query(`SELECT id, COALESCE(project_id,'') FROM deep_assessments`); err == nil {
		for rows.Next() {
			var aid, pid string
			if rows.Scan(&aid, &pid) == nil && aid != "" {
				assessmentProjects[aid] = pid
			}
		}
		rows.Close()
	}

	convAssessments := map[string]string{}
	if rows, err := s.db.Query(`SELECT conversation_id, task_id FROM deep_assessment_sessions WHERE conversation_id <> ''`); err == nil {
		for rows.Next() {
			var cid, tid string
			if rows.Scan(&cid, &tid) == nil && cid != "" && tid != "" {
				convAssessments[cid] = tid
				if convProjects[cid] == "" && assessmentProjects[tid] != "" {
					convProjects[cid] = assessmentProjects[tid]
				}
			}
		}
		rows.Close()
	}

	execAssessments := map[string]string{}
	if rows, err := s.db.Query(`SELECT execution_id, task_id FROM deep_assessment_calls WHERE execution_id <> ''`); err == nil {
		for rows.Next() {
			var eid, tid string
			if rows.Scan(&eid, &tid) == nil && eid != "" && tid != "" {
				execAssessments[eid] = tid
			}
		}
		rows.Close()
	}

	if ctx.Err() != nil {
		return nil, ctx.Err()
	}

	var beforeAttributions, beforeToolOutcomes int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM flywheel_attributions WHERE outcome='exposed'`).Scan(&beforeAttributions)
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM flywheel_tool_outcomes`).Scan(&beforeToolOutcomes)

	// -------------------------------------------------------------------------
	// Phase 1: Historical Exposures (Knowledge retrievals, Skills, Project Lessons)
	// -------------------------------------------------------------------------
	s.backfillKnowledgeExposures(ctx, isGlobal, canAccess, convProjects, convAssessments)
	s.backfillSkillExposures(ctx, isGlobal, canAccess, convProjects, convAssessments, execAssessments, assessmentProjects)
	s.backfillLessonExposures(ctx, isGlobal, canAccess, convProjects)

	var afterAttributions int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM flywheel_attributions WHERE outcome='exposed'`).Scan(&afterAttributions)
	if afterAttributions > beforeAttributions {
		res.ExposuresBackfilled = afterAttributions - beforeAttributions
	}

	if ctx.Err() != nil {
		return nil, ctx.Err()
	}

	// -------------------------------------------------------------------------
	// Phase 2: Historical Tool Tactical Routing Telemetry (Loop C)
	// -------------------------------------------------------------------------
	s.backfillToolOutcomes(ctx, isGlobal, canAccess, convProjects, convAssessments, execAssessments, assessmentProjects)
	var afterToolOutcomes int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM flywheel_tool_outcomes`).Scan(&afterToolOutcomes)
	if afterToolOutcomes > beforeToolOutcomes {
		res.ToolOutcomesBackfilled = afterToolOutcomes - beforeToolOutcomes
	}

	if ctx.Err() != nil {
		return nil, ctx.Err()
	}

	// -------------------------------------------------------------------------
	// Phase 3 & 4: Historical Verdict Attribution + Sanitized Candidate Drafts
	// -------------------------------------------------------------------------
	type findingRef struct {
		id     string
		projID string
		convID string
		status string
	}
	var findings []findingRef
	vRows, err := s.db.Query(`SELECT id, COALESCE(project_id,''), COALESCE(conversation_id,''), status
		FROM vulnerabilities
		WHERE manually_archived = 0 AND status IN ('confirmed','fixed','false_positive')
		ORDER BY updated_at ASC`)
	if err == nil {
		for vRows.Next() {
			var f findingRef
			if vRows.Scan(&f.id, &f.projID, &f.convID, &f.status) == nil && f.id != "" {
				findings = append(findings, f)
			}
		}
		vRows.Close()
	}

	existingVulnCands := map[string]struct {
		id         string
		status     string
		reviewerID string
	}{}
	if cRows, cErr := s.db.Query(`SELECT id, source_vulnerability_id, status, COALESCE(reviewer_user_id,'')
		FROM flywheel_candidates WHERE source_vulnerability_id <> ''`); cErr == nil {
		for cRows.Next() {
			var cid, vid, st, rev string
			if cRows.Scan(&cid, &vid, &st, &rev) == nil && vid != "" {
				existingVulnCands[vid] = struct {
					id         string
					status     string
					reviewerID string
				}{id: cid, status: st, reviewerID: rev}
			}
		}
		cRows.Close()
	}

	assessmentsWithFindings := map[string]bool{}
	for _, f := range findings {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if !isGlobal && !canAccess("vulnerability", f.id) {
			continue
		}
		var assessmentID string
		_ = s.db.QueryRow(`SELECT assessment_id FROM vulnerability_assessment_sources WHERE vulnerability_id = ? LIMIT 1`, f.id).Scan(&assessmentID)
		if assessmentID != "" {
			assessmentsWithFindings[assessmentID] = true
			if f.projID == "" {
				f.projID = assessmentProjects[assessmentID]
			}
		}
		if f.projID == "" && f.convID != "" {
			f.projID = convProjects[f.convID]
		}

		// Attribute historical verdict to exposed knowledge/skills/lessons.
		if attrErr := s.db.AttributeFlywheelVerdict(f.id, f.projID, f.convID, assessmentID, f.status); attrErr == nil {
			res.FindingsAttributed++
		}

		// Upgrade cited tool receipts to productive.
		if f.status == "confirmed" || f.status == "fixed" {
			if fullV, vErr := s.db.GetVulnerability(f.id); vErr == nil && fullV != nil && len(fullV.EvidenceReceiptIDs) > 0 {
				_ = s.db.MarkExecutionProductive(fullV.EvidenceReceiptIDs...)
			}
			if f.convID != "" {
				s.markConversationReceiptsProductive(f.convID)
			}
		}

		existing, hasCand := existingVulnCands[f.id]
		if hasCand {
			// Only refine existing unreviewed draft candidates when the user explicitly opts into LLM refinement.
			if opts.UseLLM && existing.status == database.FlywheelStatusDraft && existing.reviewerID == "" {
				cand, dErr := s.distillFromVulnerabilityWithOpts(ctx, DistillRequest{
					VulnerabilityID: f.id,
					AIChannelID:     opts.AIChannelID,
					ActorUserID:     firstNonEmpty(opts.ActorUserID, s.resourceOwner("vulnerabilities", f.id)),
				}, distillExecOptions{disableLLM: false, allowLegacyVerified: true})
				if dErr == nil && cand != nil {
					res.CandidatesRefined++
				}
			}
			continue
		}

		cand, dErr := s.distillFromVulnerabilityWithOpts(ctx, DistillRequest{
			VulnerabilityID: f.id,
			AIChannelID:     opts.AIChannelID,
			ActorUserID:     firstNonEmpty(opts.ActorUserID, s.resourceOwner("vulnerabilities", f.id)),
		}, distillExecOptions{
			disableLLM:          !opts.UseLLM,
			allowLegacyVerified: true,
		})
		if dErr == nil && cand != nil {
			res.CandidatesCreated++
		}
	}

	// Also deposit completed/settled Deep Assessments that recorded observed facts without separate vulnerability drafts.
	existingAssessmentCands := map[string]struct {
		status     string
		reviewerID string
	}{}
	if aRows, aErr := s.db.Query(`SELECT source_assessment_id, status, COALESCE(reviewer_user_id,'')
		FROM flywheel_candidates WHERE source_kind = 'deep_assessment' AND source_assessment_id <> ''`); aErr == nil {
		for aRows.Next() {
			var aid, st, rev string
			if aRows.Scan(&aid, &st, &rev) == nil && aid != "" {
				existingAssessmentCands[aid] = struct {
					status     string
					reviewerID string
				}{status: st, reviewerID: rev}
			}
		}
		aRows.Close()
	}

	daRows, daErr := s.db.Query(`SELECT DISTINCT da.id
		FROM deep_assessments da
		JOIN deep_assessment_facts f ON f.task_id = da.id AND f.confidence = 'observed'
		WHERE da.status IN ('completed','settled','paused','stopped')
		ORDER BY da.updated_at ASC`)
	if daErr == nil {
		var taskIDs []string
		for daRows.Next() {
			var tid string
			if daRows.Scan(&tid) == nil && tid != "" {
				taskIDs = append(taskIDs, tid)
			}
		}
		daRows.Close()

		for _, tid := range taskIDs {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if assessmentsWithFindings[tid] {
				continue
			}
			if !isGlobal && !canAccess("deep_assessment", tid) {
				continue
			}
			existing, hasCand := existingAssessmentCands[tid]
			if hasCand {
				if opts.UseLLM && existing.status == database.FlywheelStatusDraft && existing.reviewerID == "" {
					if cand, err := s.distillFromAssessmentWithOpts(ctx, DistillRequest{
						AssessmentID: tid,
						AIChannelID:  opts.AIChannelID,
						ActorUserID:  opts.ActorUserID,
					}, distillExecOptions{disableLLM: false}); err == nil && cand != nil {
						res.CandidatesRefined++
					}
				}
				continue
			}
			if cand, err := s.distillFromAssessmentWithOpts(ctx, DistillRequest{
				AssessmentID: tid,
				AIChannelID:  opts.AIChannelID,
				ActorUserID:  opts.ActorUserID,
			}, distillExecOptions{disableLLM: !opts.UseLLM}); err == nil && cand != nil {
				res.CandidatesCreated++
			}
		}
	}

	res.CompletedAt = time.Now().UTC()
	if isGlobal && ctx.Err() == nil {
		summaryBytes, _ := json.Marshal(map[string]any{
			"trigger":                  firstNonEmpty(opts.Trigger, "manual"),
			"used_llm":                 res.UsedLLM,
			"exposures_backfilled":     res.ExposuresBackfilled,
			"tool_outcomes_backfilled": res.ToolOutcomesBackfilled,
			"findings_attributed":      res.FindingsAttributed,
			"candidates_created":       res.CandidatesCreated,
			"candidates_refined":       res.CandidatesRefined,
		})
		_ = s.db.SaveFlywheelSyncState(InitialBackfillSyncKey, string(summaryBytes))
	}
	return res, nil
}

func (s *Service) backfillKnowledgeExposures(
	ctx context.Context,
	isGlobal bool,
	canAccess func(resourceType, id string) bool,
	convProjects map[string]string,
	convAssessments map[string]string,
) {
	kbMgr, _ := s.knowledgeBackend()
	titleCache := map[string]string{}
	resolveTitle := func(itemID string) string {
		if t, ok := titleCache[itemID]; ok {
			return t
		}
		title := ""
		if kbMgr != nil {
			if it, err := kbMgr.GetItem(itemID); err == nil && it != nil {
				title = strings.TrimSpace(it.Title)
			}
		}
		if title == "" {
			title = itemID
		}
		titleCache[itemID] = title
		return title
	}

	recordLog := func(convID string, items []string) {
		convID = strings.TrimSpace(convID)
		if convID == "" || len(items) == 0 {
			return
		}
		if !isGlobal && !canAccess("conversation", convID) {
			return
		}
		projID := convProjects[convID]
		assessID := convAssessments[convID]
		for _, itemID := range items {
			itemID = strings.TrimSpace(itemID)
			if itemID == "" {
				continue
			}
			_ = s.db.RecordFlywheelExposure("knowledge", itemID, resolveTitle(itemID), projID, convID, assessID)
		}
	}

	if kbMgr != nil {
		if logs, err := kbMgr.GetRetrievalLogs("", "", 5000); err == nil {
			for _, lg := range logs {
				if ctx.Err() != nil {
					return
				}
				if lg != nil {
					recordLog(lg.ConversationID, lg.RetrievedItems)
				}
			}
		}
	}

	// Also inspect application DB knowledge_retrieval_logs in case single-DB mode or legacy rows exist there.
	if rows, err := s.db.Query(`SELECT COALESCE(conversation_id,''), COALESCE(retrieved_items,'')
		FROM knowledge_retrieval_logs WHERE COALESCE(conversation_id,'') <> '' ORDER BY created_at DESC LIMIT 5000`); err == nil {
		defer rows.Close()
		for rows.Next() {
			if ctx.Err() != nil {
				return
			}
			var convID, rawItems string
			if rows.Scan(&convID, &rawItems) == nil && rawItems != "" {
				var items []string
				if json.Unmarshal([]byte(rawItems), &items) == nil {
					recordLog(convID, items)
				}
			}
		}
	}
}

func (s *Service) backfillSkillExposures(
	ctx context.Context,
	isGlobal bool,
	canAccess func(resourceType, id string) bool,
	convProjects map[string]string,
	convAssessments map[string]string,
	execAssessments map[string]string,
	assessmentProjects map[string]string,
) {
	skillToolName := "skill"
	if s.cfgGetter != nil {
		if cfg := s.cfgGetter(); cfg != nil && strings.TrimSpace(cfg.MultiAgent.Skills.SkillToolName) != "" {
			skillToolName = strings.TrimSpace(cfg.MultiAgent.Skills.SkillToolName)
		}
	}
	skillsDir := ""
	if s.skillsRoot != nil {
		if dir := strings.TrimSpace(s.skillsRoot()); dir != "" {
			if abs, err := filepath.Abs(dir); err == nil {
				skillsDir = abs
			}
		}
	}

	if rows, err := s.db.Query(`SELECT id, COALESCE(conversation_id,''), tool_name, arguments
		FROM tool_executions
		WHERE status = 'completed' AND (LOWER(tool_name) = 'read_file' OR LOWER(tool_name) = 'skill' OR LOWER(tool_name) = LOWER(?))
		ORDER BY start_time DESC LIMIT 5000`, skillToolName); err == nil {
		for rows.Next() {
			if ctx.Err() != nil {
				rows.Close()
				return
			}
			var execID, convID, toolName, rawArgs string
			if rows.Scan(&execID, &convID, &toolName, &rawArgs) != nil {
				continue
			}
			skillName := extractSkillNameFromToolInvocation(toolName, rawArgs, skillToolName, skillsDir)
			if skillName == "" {
				continue
			}
			assessID := execAssessments[execID]
			if assessID == "" && convID != "" {
				assessID = convAssessments[convID]
			}
			if !isGlobal {
				if convID != "" && !canAccess("conversation", convID) {
					continue
				}
				if convID == "" && assessID != "" && !canAccess("deep_assessment", assessID) {
					continue
				}
			}
			projID := convProjects[convID]
			if projID == "" && assessID != "" {
				projID = assessmentProjects[assessID]
			}
			_ = s.db.RecordFlywheelExposure("skill", skillName, skillName, projID, convID, assessID)
		}
		rows.Close()
	}

	if daRows, err := s.db.Query(`SELECT task_id, tool, arguments
		FROM deep_assessment_calls
		WHERE status = 'completed' AND (LOWER(tool) = 'read_file' OR LOWER(tool) = 'skill' OR LOWER(tool) = LOWER(?))
		ORDER BY updated_at DESC LIMIT 5000`, skillToolName); err == nil {
		for daRows.Next() {
			if ctx.Err() != nil {
				daRows.Close()
				return
			}
			var taskID, toolName, rawArgs string
			if daRows.Scan(&taskID, &toolName, &rawArgs) != nil {
				continue
			}
			if !isGlobal && !canAccess("deep_assessment", taskID) {
				continue
			}
			if skillName := extractSkillNameFromToolInvocation(toolName, rawArgs, skillToolName, skillsDir); skillName != "" {
				_ = s.db.RecordFlywheelExposure("skill", skillName, skillName, assessmentProjects[taskID], "", taskID)
			}
		}
		daRows.Close()
	}

	// Seed aggregate skill_stats exposures for skills whose individual tool_executions were rotated out.
	if isGlobal {
		if stRows, err := s.db.Query(`SELECT skill_name, success_calls FROM skill_stats WHERE success_calls > 0`); err == nil {
			type statItem struct {
				name  string
				calls int
			}
			var stats []statItem
			for stRows.Next() {
				var it statItem
				if stRows.Scan(&it.name, &it.calls) == nil && strings.TrimSpace(it.name) != "" {
					stats = append(stats, it)
				}
			}
			stRows.Close()
			for _, it := range stats {
				if existing, err := s.db.GetFlywheelItemMetric("skill", it.name); err == nil && existing == nil {
					_, _ = s.db.Exec(`INSERT INTO flywheel_item_metrics (item_kind, item_id, title, exposures, utility_score, health_status, updated_at)
						VALUES ('skill', ?, ?, ?, 0.5, 'healthy', CURRENT_TIMESTAMP)
						ON CONFLICT(item_kind, item_id) DO NOTHING`, it.name, it.name, it.calls)
				}
			}
		}
	}
}

func extractSkillNameFromToolInvocation(toolName, rawArgs, configuredSkillTool, skillsDir string) string {
	tn := strings.TrimSpace(toolName)
	if tn == "" || strings.TrimSpace(rawArgs) == "" {
		return ""
	}
	var args map[string]any
	if err := json.Unmarshal([]byte(rawArgs), &args); err != nil || len(args) == 0 {
		return ""
	}
	if strings.EqualFold(tn, "skill") || strings.EqualFold(tn, configuredSkillTool) {
		for _, k := range []string{"skill_name", "skillName", "name", "skill", "id", "skill_id", "skillId"} {
			if v, ok := args[k]; ok {
				switch vv := v.(type) {
				case string:
					if s := strings.TrimSpace(vv); s != "" {
						return s
					}
				case map[string]any:
					for _, nk := range []string{"name", "id", "skill_name", "skillId"} {
						if nv, nok := vv[nk].(string); nok && strings.TrimSpace(nv) != "" {
							return strings.TrimSpace(nv)
						}
					}
				}
			}
		}
		return ""
	}
	if strings.EqualFold(tn, "read_file") {
		var rawPath string
		for _, k := range []string{"path", "Path", "file_path", "filePath"} {
			if v, ok := args[k].(string); ok && strings.TrimSpace(v) != "" {
				rawPath = strings.TrimSpace(v)
				break
			}
		}
		if rawPath == "" || !strings.EqualFold(filepath.Base(rawPath), "SKILL.md") {
			return ""
		}
		if skillsDir != "" {
			if absPath, err := filepath.Abs(rawPath); err == nil {
				if rel, relErr := filepath.Rel(skillsDir, absPath); relErr == nil && rel != "" && !strings.HasPrefix(rel, "..") {
					parts := strings.Split(filepath.ToSlash(rel), "/")
					if len(parts) == 2 && parts[0] != "" && parts[0] != "." {
						return parts[0]
					}
				}
			}
		}
		slash := filepath.ToSlash(rawPath)
		parts := strings.Split(slash, "/")
		if len(parts) >= 3 && strings.EqualFold(parts[len(parts)-1], "SKILL.md") && strings.EqualFold(parts[len(parts)-3], "skills") {
			if slug := strings.TrimSpace(parts[len(parts)-2]); slug != "" && slug != "." && slug != ".." {
				return slug
			}
		}
	}
	return ""
}

func (s *Service) backfillLessonExposures(
	ctx context.Context,
	isGlobal bool,
	canAccess func(resourceType, id string) bool,
	convProjects map[string]string,
) {
	lessonTitles := map[string]string{}
	type lessonRow struct {
		id         string
		projectID  string
		title      string
		helpful    int
		misleading int
		status     string
	}
	var lessons []lessonRow
	if rows, err := s.db.Query(`SELECT id, project_id, COALESCE(summary,''), COALESCE(cue,''), helpful_hits, misleading_hits, status FROM project_lessons`); err == nil {
		for rows.Next() {
			var id, pid, sum, cue, st string
			var help, mis int
			if rows.Scan(&id, &pid, &sum, &cue, &help, &mis, &st) == nil && id != "" {
				label := firstNonEmpty(sum, cue, id)
				lessonTitles[id] = label
				lessons = append(lessons, lessonRow{
					id: id, projectID: pid, title: label, helpful: help, misleading: mis, status: st,
				})
			}
		}
		rows.Close()
	}

	if uRows, err := s.db.Query(`SELECT project_id, lesson_id, COALESCE(conversation_id,'')
		FROM project_lesson_usage WHERE mode = 'inject' ORDER BY id DESC LIMIT 5000`); err == nil {
		for uRows.Next() {
			if ctx.Err() != nil {
				uRows.Close()
				return
			}
			var pid, lid, cid string
			if uRows.Scan(&pid, &lid, &cid) != nil || lid == "" {
				continue
			}
			if pid == "" && cid != "" {
				pid = convProjects[cid]
			}
			if !isGlobal && !canAccess("project", pid) {
				continue
			}
			_ = s.db.RecordFlywheelExposure("lesson", lid, firstNonEmpty(lessonTitles[lid], lid), pid, cid, "")
		}
		uRows.Close()
	}

	for _, l := range lessons {
		if ctx.Err() != nil {
			return
		}
		if !isGlobal && !canAccess("project", l.projectID) {
			continue
		}
		if l.status == "active" || l.helpful > 0 || l.misleading > 0 {
			_ = s.db.RecordFlywheelExposure("lesson", l.id, l.title, l.projectID, "", "")
		}
	}
}

func (s *Service) backfillToolOutcomes(
	ctx context.Context,
	isGlobal bool,
	canAccess func(resourceType, id string) bool,
	convProjects map[string]string,
	convAssessments map[string]string,
	execAssessments map[string]string,
	assessmentProjects map[string]string,
) {
	if !s.currentConfig().TacticalRouting.EnabledEffective() {
		return
	}

	fpCache := map[string][]string{}
	resolveFingerprints := func(projectID string) []string {
		if cached, ok := fpCache[projectID]; ok {
			return cached
		}
		var fps []string
		if projectID != "" {
			fps = s.InferProjectTechFingerprints(projectID)
		}
		if len(fps) == 0 {
			fps = []string{"surface:general"}
		}
		selected := selectPrimaryFingerprints(fps, 4)
		fpCache[projectID] = selected
		return selected
	}

	seenExecIDs := map[string]bool{}
	if rows, err := s.db.Query(`SELECT id, COALESCE(conversation_id,''), tool_name, status, COALESCE(result,''), COALESCE(error,''), COALESCE(duration_ms, 0)
		FROM tool_executions
		WHERE status IN ('completed','failed','error','timeout')
		ORDER BY start_time DESC LIMIT 5000`); err == nil {
		type execRow struct {
			id, convID, tool, status, res, errText string
			dur                                    int64
		}
		var batch []execRow
		for rows.Next() {
			var r execRow
			if rows.Scan(&r.id, &r.convID, &r.tool, &r.status, &r.res, &r.errText, &r.dur) == nil {
				batch = append(batch, r)
			}
		}
		rows.Close()

		for _, r := range batch {
			if ctx.Err() != nil {
				return
			}
			r.tool = strings.TrimSpace(r.tool)
			if r.tool == "" || isBookkeepingTool(r.tool) {
				continue
			}
			seenExecIDs[r.id] = true
			assessID := execAssessments[r.id]
			if assessID == "" && r.convID != "" {
				assessID = convAssessments[r.convID]
			}
			projID := convProjects[r.convID]
			if projID == "" && assessID != "" {
				projID = assessmentProjects[assessID]
			}
			if !isGlobal {
				if projID != "" && !canAccess("project", projID) {
					continue
				}
				if projID == "" && r.convID != "" && !canAccess("conversation", r.convID) {
					continue
				}
				if projID == "" && r.convID == "" && assessID != "" && !canAccess("deep_assessment", assessID) {
					continue
				}
			}
			outcome := ClassifyToolExecutionOutcome(r.status, r.res, r.errText)
			for _, fp := range resolveFingerprints(projID) {
				_ = s.db.RecordFlywheelToolOutcome(r.id, projID, r.convID, assessID, fp, r.tool, outcome, r.dur)
			}
		}
	}

	// Also backfill deep_assessment_calls that did not pass through tool_executions.
	if daRows, err := s.db.Query(`SELECT id, task_id, tool, status, COALESCE(result,''), COALESCE(execution_id,'')
		FROM deep_assessment_calls
		WHERE status IN ('completed','failed')
		ORDER BY updated_at DESC LIMIT 5000`); err == nil {
		type daCall struct {
			id, taskID, tool, status, res, execID string
		}
		var calls []daCall
		for daRows.Next() {
			var c daCall
			if daRows.Scan(&c.id, &c.taskID, &c.tool, &c.status, &c.res, &c.execID) == nil {
				calls = append(calls, c)
			}
		}
		daRows.Close()

		for _, c := range calls {
			if ctx.Err() != nil {
				return
			}
			c.tool = strings.TrimSpace(c.tool)
			if c.tool == "" || isBookkeepingTool(c.tool) {
				continue
			}
			if c.execID != "" && seenExecIDs[c.execID] {
				continue
			}
			if !isGlobal && !canAccess("deep_assessment", c.taskID) {
				continue
			}
			execKey := c.execID
			if execKey == "" {
				execKey = "dac:" + c.id
			}
			projID := assessmentProjects[c.taskID]
			outcome := ClassifyToolExecutionOutcome(c.status, c.res, "")
			for _, fp := range resolveFingerprints(projID) {
				_ = s.db.RecordFlywheelToolOutcome(execKey, projID, "", c.taskID, fp, c.tool, outcome, 0)
			}
		}
	}

	// Upgrade receipts cited by observed Deep Assessment facts to productive.
	if fRows, err := s.db.Query(`SELECT task_id, evidence_json FROM deep_assessment_facts WHERE confidence = 'observed'`); err == nil {
		var productiveRefs []string
		for fRows.Next() {
			var tid, rawEv string
			if fRows.Scan(&tid, &rawEv) == nil && rawEv != "" {
				if !isGlobal && !canAccess("deep_assessment", tid) {
					continue
				}
				var ids []string
				if json.Unmarshal([]byte(rawEv), &ids) == nil {
					productiveRefs = append(productiveRefs, ids...)
				}
			}
		}
		fRows.Close()
		if len(productiveRefs) > 0 {
			_ = s.db.MarkExecutionProductive(productiveRefs...)
		}
	}
}
