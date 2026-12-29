package handler

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"cyberstrike-ai/internal/audit"
	"cyberstrike-ai/internal/database"
	"cyberstrike-ai/internal/flywheel"
	"cyberstrike-ai/internal/security"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

// FlywheelHandler exposes REST APIs for Data Flywheel overview, Loop A candidate review/publish/rollback,
// Loop C tactical tool routing profiles, and Loop B trajectory dataset export + offline replay benchmarks.
type FlywheelHandler struct {
	svc    *flywheel.Service
	db     *database.DB
	audit  *audit.Service
	logger *zap.Logger
}

func NewFlywheelHandler(svc *flywheel.Service, db *database.DB, auditSvc *audit.Service, logger *zap.Logger) *FlywheelHandler {
	if logger == nil {
		logger = zap.NewNop()
	}
	return &FlywheelHandler{
		svc:    svc,
		db:     db,
		audit:  auditSvc,
		logger: logger,
	}
}

func (h *FlywheelHandler) GetOverview(c *gin.Context) {
	stats, err := h.db.GetFlywheelOverviewStats()
	if err != nil {
		h.logger.Error("读取数据飞轮总览失败", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "读取数据飞轮总览失败"})
		return
	}
	c.JSON(http.StatusOK, stats)
}

func (h *FlywheelHandler) Backfill(c *gin.Context) {
	session, ok := security.CurrentSession(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "未登录"})
		return
	}
	var req struct {
		UseLLM      bool   `json:"use_llm"`
		AIChannelID string `json:"ai_channel_id"`
	}
	if c.Request.ContentLength > 0 {
		if err := c.ShouldBindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
	}
	res, err := h.svc.BackfillHistorical(c.Request.Context(), flywheel.BackfillOptions{
		UseLLM:      req.UseLLM,
		AIChannelID: strings.TrimSpace(req.AIChannelID),
		ActorUserID: session.UserID,
		UserScope:   session.Scope,
		Trigger:     "manual",
	})
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if h.audit != nil && res != nil {
		h.audit.RecordOK(c, "flywheel", "backfill_history", "同步历史存量数据至数据飞轮", "flywheel", "backfill", map[string]any{
			"used_llm":                 res.UsedLLM,
			"exposures_backfilled":     res.ExposuresBackfilled,
			"tool_outcomes_backfilled": res.ToolOutcomesBackfilled,
			"findings_attributed":      res.FindingsAttributed,
			"candidates_created":       res.CandidatesCreated,
			"candidates_refined":       res.CandidatesRefined,
		})
	}
	c.JSON(http.StatusOK, res)
}

func (h *FlywheelHandler) Distill(c *gin.Context) {
	var req flywheel.DistillRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	session, ok := security.CurrentSession(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "未登录"})
		return
	}
	// Verify caller has access to the requested source artifact.
	if session.Scope != database.RBACScopeAll {
		if id := strings.TrimSpace(req.VulnerabilityID); id != "" && !h.db.UserCanAccessResource(session.UserID, session.Scope, "vulnerability", id) {
			c.JSON(http.StatusForbidden, gin.H{"error": "无权访问该漏洞记录"})
			return
		}
		if id := strings.TrimSpace(req.AssessmentID); id != "" && !h.db.UserCanAccessResource(session.UserID, session.Scope, "deep_assessment", id) {
			c.JSON(http.StatusForbidden, gin.H{"error": "无权访问该深度测评任务"})
			return
		}
		if id := strings.TrimSpace(req.ConversationID); id != "" && !h.db.UserCanAccessResource(session.UserID, session.Scope, "conversation", id) {
			c.JSON(http.StatusForbidden, gin.H{"error": "无权访问该会话"})
			return
		}
	}
	req.ActorUserID = session.UserID

	cand, err := h.svc.Distill(c.Request.Context(), req)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if h.audit != nil && cand != nil {
		h.audit.RecordOK(c, "flywheel", "distill_candidate", "提炼数据飞轮候选草稿", "flywheel_candidate", cand.ID, map[string]any{
			"target_kind": cand.TargetKind,
			"source_kind": cand.SourceKind,
			"title":       cand.Title,
		})
	}
	c.JSON(http.StatusOK, gin.H{"candidate": cand})
}

func (h *FlywheelHandler) ListCandidates(c *gin.Context) {
	session, _ := security.CurrentSession(c)
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "50"))
	offset, _ := strconv.Atoi(c.DefaultQuery("offset", "0"))
	items, total, err := h.db.ListFlywheelCandidates(database.FlywheelCandidateFilter{
		Status:     c.Query("status"),
		TargetKind: c.Query("target_kind"),
		ProjectID:  c.Query("project_id"),
		Search:     c.Query("search"),
		Limit:      limit,
		Offset:     offset,
	}, session.UserID, session.Scope)
	if err != nil {
		h.logger.Error("查询飞轮候选列表失败", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "查询飞轮候选列表失败"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": items, "total": total, "limit": limit, "offset": offset})
}

func (h *FlywheelHandler) GetCandidate(c *gin.Context) {
	id := strings.TrimSpace(c.Param("id"))
	cand, err := h.db.GetFlywheelCandidate(id)
	if errors.Is(err, database.ErrFlywheelCandidateNotFound) {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "查询候选条目失败"})
		return
	}
	session, _ := security.CurrentSession(c)
	allowed, canReadSource := h.db.UserCanAccessFlywheelCandidate(session.UserID, session.Scope, cand)
	if !allowed {
		c.JSON(http.StatusForbidden, gin.H{"error": "无权查看该飞轮草稿"})
		return
	}
	if !canReadSource {
		cand.SourceProjectID = ""
		cand.SourceVulnerabilityID = ""
		cand.SourceConversationID = ""
		cand.SourceAssessmentID = ""
	}
	var rev *database.FlywheelRevision
	if cand.PublishedRevisionID != "" {
		rev, _ = h.db.GetFlywheelRevision(cand.PublishedRevisionID)
	}
	c.JSON(http.StatusOK, gin.H{"candidate": cand, "revision": rev})
}

func (h *FlywheelHandler) UpdateCandidate(c *gin.Context) {
	id := strings.TrimSpace(c.Param("id"))
	cur, err := h.db.GetFlywheelCandidate(id)
	if errors.Is(err, database.ErrFlywheelCandidateNotFound) {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "读取候选条目失败"})
		return
	}
	session, _ := security.CurrentSession(c)
	allowed, _ := h.db.UserCanAccessFlywheelCandidate(session.UserID, session.Scope, cur)
	if !allowed {
		c.JSON(http.StatusForbidden, gin.H{"error": "无权编辑该飞轮草稿"})
		return
	}
	var req struct {
		Category string `json:"category"`
		Slug     string `json:"slug"`
		Title    string `json:"title"`
		Summary  string `json:"summary"`
		Content  string `json:"sanitized_content"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	updated, err := h.svc.UpdateCandidateDraft(id, req.Category, req.Slug, req.Title, req.Summary, req.Content)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"candidate": updated})
}

func (h *FlywheelHandler) PublishCandidate(c *gin.Context) {
	id := strings.TrimSpace(c.Param("id"))
	cand, err := h.db.GetFlywheelCandidate(id)
	if errors.Is(err, database.ErrFlywheelCandidateNotFound) {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "读取候选条目失败"})
		return
	}
	// Require corresponding global capability write permission (knowledge:write or skills:write).
	if cand.TargetKind == database.FlywheelTargetKnowledge && !security.SessionHasPermission(c, "knowledge:write") {
		c.JSON(http.StatusForbidden, gin.H{"error": "发布到全局知识库需要 knowledge:write 权限"})
		return
	}
	if cand.TargetKind == database.FlywheelTargetSkill && !security.SessionHasPermission(c, "skills:write") {
		c.JSON(http.StatusForbidden, gin.H{"error": "发布到全局 Skills 需要 skills:write 权限"})
		return
	}
	var req struct {
		Note string `json:"note"`
	}
	_ = c.ShouldBindJSON(&req)
	session, _ := security.CurrentSession(c)

	res, err := h.svc.PublishCandidate(c.Request.Context(), id, session.UserID, req.Note)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if h.audit != nil && res != nil && res.Candidate != nil {
		h.audit.RecordOK(c, "flywheel", "publish_candidate", "发布飞轮经验至全局能力库", "flywheel_candidate", id, map[string]any{
			"target_kind": res.Candidate.TargetKind,
			"target_id":   res.Candidate.TargetID,
			"revision_id": res.Candidate.PublishedRevisionID,
		})
	}
	c.JSON(http.StatusOK, res)
}

func (h *FlywheelHandler) RejectCandidate(c *gin.Context) {
	id := strings.TrimSpace(c.Param("id"))
	cur, err := h.db.GetFlywheelCandidate(id)
	if errors.Is(err, database.ErrFlywheelCandidateNotFound) {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "读取候选条目失败"})
		return
	}
	session, _ := security.CurrentSession(c)
	allowed, _ := h.db.UserCanAccessFlywheelCandidate(session.UserID, session.Scope, cur)
	if !allowed {
		c.JSON(http.StatusForbidden, gin.H{"error": "无权操作该飞轮草稿"})
		return
	}
	var req struct {
		Note string `json:"note"`
	}
	_ = c.ShouldBindJSON(&req)
	if err := h.db.MarkFlywheelCandidateRejected(id, session.UserID, req.Note); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	updated, _ := h.db.GetFlywheelCandidate(id)
	c.JSON(http.StatusOK, gin.H{"candidate": updated})
}

func (h *FlywheelHandler) RollbackRevision(c *gin.Context) {
	revID := strings.TrimSpace(c.Param("id"))
	rev, err := h.db.GetFlywheelRevision(revID)
	if errors.Is(err, database.ErrFlywheelRevisionNotFound) {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "读取版本记录失败"})
		return
	}
	if rev.TargetKind == database.FlywheelTargetKnowledge && !security.SessionHasPermission(c, "knowledge:write") {
		c.JSON(http.StatusForbidden, gin.H{"error": "回滚知识库条目需要 knowledge:write 权限"})
		return
	}
	if rev.TargetKind == database.FlywheelTargetSkill && !security.SessionHasPermission(c, "skills:write") {
		c.JSON(http.StatusForbidden, gin.H{"error": "回滚 Skill 条目需要 skills:write 权限"})
		return
	}
	rolled, err := h.svc.RollbackRevision(c.Request.Context(), revID)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if h.audit != nil {
		h.audit.RecordOK(c, "flywheel", "rollback_revision", "回滚飞轮已发布条目", "flywheel_revision", revID, map[string]any{
			"target_kind": rev.TargetKind,
			"target_id":   rev.TargetID,
		})
	}
	c.JSON(http.StatusOK, gin.H{"revision": rolled})
}

func (h *FlywheelHandler) SubmitItemFeedback(c *gin.Context) {
	var req struct {
		ItemKind       string `json:"item_kind" binding:"required"`
		ItemID         string `json:"item_id" binding:"required"`
		Title          string `json:"title"`
		Vote           string `json:"vote"`            // "upvote" | "downvote" | ""
		ManualOverride string `json:"manual_override"` // "healthy" | "boosted" | "needs_review" | "deprecated" | "clear"
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	session, _ := security.CurrentSession(c)
	if req.ManualOverride != "" && session.Scope != database.RBACScopeAll {
		c.JSON(http.StatusForbidden, gin.H{"error": "全局状态覆写仅允许全局管理员操作"})
		return
	}
	metric, err := h.db.RecordFlywheelItemFeedback(req.ItemKind, req.ItemID, req.Title, req.Vote, req.ManualOverride)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"metric": metric})
}

func (h *FlywheelHandler) ListRoutingProfiles(c *gin.Context) {
	minCalls, _ := strconv.Atoi(c.DefaultQuery("min_calls", "1"))
	var fps []string
	if fp := strings.TrimSpace(c.Query("fingerprint")); fp != "" {
		fps = []string{fp}
	}
	stats, err := h.db.ListFlywheelToolRoutingStats(fps, minCalls)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "查询战术路由统计失败"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": stats})
}

func (h *FlywheelHandler) UpdateRoutingProfile(c *gin.Context) {
	var req struct {
		TechFingerprint string `json:"tech_fingerprint" binding:"required"`
		ToolName        string `json:"tool_name"`
		Disabled        bool   `json:"disabled"`
		CustomHint      string `json:"custom_hint"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	session, _ := security.CurrentSession(c)
	if err := h.db.UpsertFlywheelRoutingOverride(req.TechFingerprint, req.ToolName, req.Disabled, req.CustomHint, session.UserID); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (h *FlywheelHandler) ListDatasets(c *gin.Context) {
	items, err := h.db.ListFlywheelDatasets(30)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "读取数据集导出记录失败"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": items})
}

func (h *FlywheelHandler) PreviewDataset(c *gin.Context) {
	var filter flywheel.DatasetExportFilter
	if err := c.ShouldBindJSON(&filter); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	session, _ := security.CurrentSession(c)
	filter.UserID = session.UserID
	filter.UserScope = session.Scope
	preview, err := h.svc.PreviewDataset(filter)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, preview)
}

func (h *FlywheelHandler) ExportDataset(c *gin.Context) {
	var filter flywheel.DatasetExportFilter
	if err := c.ShouldBindJSON(&filter); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	session, _ := security.CurrentSession(c)
	filter.UserID = session.UserID
	filter.UserScope = session.Scope

	tmp, err := os.CreateTemp("", "flywheel-dataset-*.jsonl")
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "创建临时导出文件失败"})
		return
	}
	if rmErr := os.Remove(tmp.Name()); rmErr != nil {
		defer os.Remove(tmp.Name())
	}
	defer tmp.Close()

	buf := bufio.NewWriterSize(tmp, 64*1024)
	count, redacted, err := h.svc.ExportDataset(filter, buf)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if err := buf.Flush(); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "写入导出文件失败"})
		return
	}
	size, err := tmp.Seek(0, io.SeekCurrent)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "读取导出文件大小失败"})
		return
	}

	filterBytes, _ := json.Marshal(filter)
	fmtName := filter.Format
	if fmtName == "" {
		fmtName = "openai_jsonl"
	}
	_, _ = h.db.RecordFlywheelDatasetExport(filter.Kind, fmtName, count, redacted, string(filterBytes), session.UserID)
	if h.audit != nil {
		h.audit.RecordOK(c, "flywheel", "export_dataset", "导出脱敏飞轮轨迹数据集", "flywheel_dataset", filter.Kind, map[string]any{
			"kind":            filter.Kind,
			"format":          fmtName,
			"record_count":    count,
			"redacted_tokens": redacted,
		})
	}

	filename := fmt.Sprintf("csai_flywheel_%s_%s.jsonl", filter.Kind, time.Now().Format("20060102-150405"))
	c.Header("Cache-Control", "private, no-store")
	c.Header("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": filename}))
	c.DataFromReader(http.StatusOK, size, "application/x-ndjson; charset=utf-8", io.NewSectionReader(tmp, 0, size), nil)
}

func (h *FlywheelHandler) ListEvalCases(c *gin.Context) {
	items, err := h.db.ListFlywheelEvalCases(100)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "查询离线评测用例失败"})
		return
	}
	session, _ := security.CurrentSession(c)
	if session.Scope != database.RBACScopeAll {
		for i := range items {
			canSrc := false
			switch {
			case items[i].SourceProjectID != "":
				canSrc = h.db.UserCanAccessResource(session.UserID, session.Scope, "project", items[i].SourceProjectID)
			case items[i].SourceVulnerabilityID != "":
				canSrc = h.db.UserCanAccessResource(session.UserID, session.Scope, "vulnerability", items[i].SourceVulnerabilityID)
			case items[i].SourceAssessmentID != "":
				canSrc = h.db.UserCanAccessResource(session.UserID, session.Scope, "deep_assessment", items[i].SourceAssessmentID)
			case items[i].OwnerUserID != "" && items[i].OwnerUserID == session.UserID:
				canSrc = true
			}
			if !canSrc {
				items[i].SourceProjectID = ""
				items[i].SourceVulnerabilityID = ""
				items[i].SourceConversationID = ""
				items[i].SourceAssessmentID = ""
			}
		}
	}
	c.JSON(http.StatusOK, gin.H{"items": items})
}

func (h *FlywheelHandler) GetAssessmentCapabilityLadder(c *gin.Context) {
	aid := strings.TrimSpace(c.Param("id"))
	if aid == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "assessment id 不能为空"})
		return
	}
	session, _ := security.CurrentSession(c)
	if session.Scope != database.RBACScopeAll && !h.db.UserCanAccessResource(session.UserID, session.Scope, "deep_assessment", aid) {
		c.JSON(http.StatusForbidden, gin.H{"error": "无权访问该深度测评任务"})
		return
	}
	ladder, err := h.svc.EvaluateAssessmentCapabilityLadder(aid, c.Query("canary_nonce"), c.Query("challenge_id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ladder": ladder})
}

func (h *FlywheelHandler) CreateEvalCase(c *gin.Context) {
	var req struct {
		VulnerabilityID string `json:"vulnerability_id"`
		AssessmentID    string `json:"assessment_id"`
		Title           string `json:"title"`
		VulnType        string `json:"vulnerability_type"`
		ExpectedVerdict string `json:"expected_verdict"`
		PromptText      string `json:"prompt_text"`
		FixturesJSON    string `json:"fixtures_json"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	session, _ := security.CurrentSession(c)
	if aid := strings.TrimSpace(req.AssessmentID); aid != "" {
		if session.Scope != database.RBACScopeAll && !h.db.UserCanAccessResource(session.UserID, session.Scope, "deep_assessment", aid) {
			c.JSON(http.StatusForbidden, gin.H{"error": "无权访问该深度测评任务"})
			return
		}
		ec, ladder, err := h.svc.CreateEvalCaseFromAssessment(aid, session.UserID)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error(), "ladder": ladder})
			return
		}
		c.JSON(http.StatusOK, gin.H{"eval_case": ec, "ladder": ladder})
		return
	}
	if vid := strings.TrimSpace(req.VulnerabilityID); vid != "" {
		if session.Scope != database.RBACScopeAll && !h.db.UserCanAccessResource(session.UserID, session.Scope, "vulnerability", vid) {
			c.JSON(http.StatusForbidden, gin.H{"error": "无权访问该漏洞记录"})
			return
		}
		ec, err := h.svc.CreateEvalCaseFromVulnerability(vid, session.UserID)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusOK, gin.H{"eval_case": ec})
		return
	}
	sanPrompt, rep := flywheel.SanitizeArtifact(req.PromptText, flywheel.RedactionScope{})
	sanFix, repF := flywheel.SanitizeArtifact(req.FixturesJSON, flywheel.RedactionScope{})
	repBytes, _ := json.Marshal(rep)
	_ = repF
	ec, err := h.db.CreateFlywheelEvalCase(&database.FlywheelEvalCase{
		Title:               req.Title,
		VulnerabilityType:   req.VulnType,
		ExpectedVerdict:     req.ExpectedVerdict,
		PromptText:          sanPrompt,
		FixturesJSON:        sanFix,
		RedactionReportJSON: string(repBytes),
		OwnerUserID:         session.UserID,
	})
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"eval_case": ec})
}

func (h *FlywheelHandler) DeleteEvalCase(c *gin.Context) {
	id := strings.TrimSpace(c.Param("id"))
	session, _ := security.CurrentSession(c)
	if session.Scope != database.RBACScopeAll {
		ec, err := h.db.GetFlywheelEvalCase(id)
		if errors.Is(err, database.ErrFlywheelEvalCaseNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
			return
		}
		if ec == nil || ec.OwnerUserID != session.UserID {
			c.JSON(http.StatusForbidden, gin.H{"error": "无权删除该评测用例"})
			return
		}
	}
	if err := h.db.DeleteFlywheelEvalCase(id); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (h *FlywheelHandler) ListEvalRuns(c *gin.Context) {
	items, err := h.db.ListFlywheelEvalRuns(30)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "查询离线评测历史失败"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": items})
}

func (h *FlywheelHandler) GetEvalRun(c *gin.Context) {
	run, err := h.db.GetFlywheelEvalRun(c.Param("id"))
	if errors.Is(err, database.ErrFlywheelEvalRunNotFound) {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "读取评测详情失败"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"eval_run": run})
}

func (h *FlywheelHandler) RunEvaluation(c *gin.Context) {
	var req flywheel.StartEvalRunRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	session, _ := security.CurrentSession(c)
	req.ActorUserID = session.UserID
	run, err := h.svc.RunOfflineEvaluation(c.Request.Context(), req, nil)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if h.audit != nil && run != nil {
		h.audit.RecordOK(c, "flywheel", "run_offline_eval", "执行飞轮离线回归评测", "flywheel_eval_run", run.ID, map[string]any{
			"flywheel_enabled":     run.FlywheelEnabled,
			"case_count":           run.CaseCount,
			"recall_rate":          run.RecallRate,
			"fp_rejection_rate":    run.FPRejectionRate,
			"avg_capability_score": run.AvgCapabilityScore,
		})
	}
	c.JSON(http.StatusOK, gin.H{"eval_run": run})
}
