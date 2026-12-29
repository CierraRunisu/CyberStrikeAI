package flywheel

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"unicode/utf8"

	"cyberstrike-ai/internal/config"
	"cyberstrike-ai/internal/database"
	"cyberstrike-ai/internal/knowledge"
	"cyberstrike-ai/internal/knowledge/taxonomy"
	"cyberstrike-ai/internal/skillpackage"

	"go.uber.org/zap"
)

// TextGeneratorFunc wraps Pi single-shot completion (CompleteTextWithRuntime).
type TextGeneratorFunc func(ctx context.Context, aiChannelID, systemPrompt, userPrompt string) (string, error)

// DistillRequest specifies what source artifact to distill into a FlywheelCandidate.
type DistillRequest struct {
	VulnerabilityID string `json:"vulnerability_id,omitempty"`
	AssessmentID    string `json:"assessment_id,omitempty"`
	ConversationID  string `json:"conversation_id,omitempty"`
	TargetKind      string `json:"target_kind,omitempty"` // "" (auto) | "knowledge" | "skill"
	AIChannelID     string `json:"ai_channel_id,omitempty"`
	ActorUserID     string `json:"actor_user_id,omitempty"`
}

// Service coordinates all three Data Flywheel closed loops.
type Service struct {
	kbMu       sync.RWMutex
	backfillMu sync.Mutex
	db         *database.DB
	cfgGetter  func() *config.Config
	kbManager  *knowledge.Manager
	kbIndexer  *knowledge.Indexer
	skillsRoot func() string
	generator  TextGeneratorFunc
	logger     *zap.Logger
}

// SetKnowledgeBackend updates the live knowledge manager and indexer when knowledge.enabled changes dynamically.
func (s *Service) SetKnowledgeBackend(kbManager *knowledge.Manager, kbIndexer *knowledge.Indexer) {
	if s == nil {
		return
	}
	s.kbMu.Lock()
	s.kbManager = kbManager
	s.kbIndexer = kbIndexer
	s.kbMu.Unlock()
}

func (s *Service) knowledgeBackend() (*knowledge.Manager, *knowledge.Indexer) {
	if s == nil {
		return nil, nil
	}
	s.kbMu.RLock()
	defer s.kbMu.RUnlock()
	return s.kbManager, s.kbIndexer
}

// NewService constructs the shared Data Flywheel service.
func NewService(
	db *database.DB,
	cfgGetter func() *config.Config,
	kbManager *knowledge.Manager,
	kbIndexer *knowledge.Indexer,
	skillsRoot func() string,
	generator TextGeneratorFunc,
	logger *zap.Logger,
) *Service {
	if logger == nil {
		logger = zap.NewNop()
	}
	return &Service{
		db:         db,
		cfgGetter:  cfgGetter,
		kbManager:  kbManager,
		kbIndexer:  kbIndexer,
		skillsRoot: skillsRoot,
		generator:  generator,
		logger:     logger,
	}
}

func (s *Service) currentConfig() config.FlywheelConfig {
	if s != nil && s.cfgGetter != nil {
		if cfg := s.cfgGetter(); cfg != nil {
			return cfg.Flywheel
		}
	}
	return config.FlywheelConfig{}
}

// resolveEffectiveAIChannel resolves the model channel in priority order:
// 1) explicit request ai_channel_id (e.g., Chat session channel or Eval A/B channel)
// 2) config flywheel.ai_channel_id (if pinned)
// 3) deep assessment task-specific model channel (if source came from a deep assessment and channel still exists)
// 4) "" -> live global default model (ai.default_channel / openai)
func (s *Service) resolveEffectiveAIChannel(explicitChannel, assessmentID string) string {
	if ch := strings.TrimSpace(explicitChannel); ch != "" {
		return ch
	}
	if ch := strings.TrimSpace(s.currentConfig().AIChannelID); ch != "" {
		return ch
	}
	if aid := strings.TrimSpace(assessmentID); aid != "" && s != nil && s.db != nil {
		var rawPayload string
		if err := s.db.QueryRow(`SELECT COALESCE(payload,'') FROM deep_assessments WHERE id = ?`, aid).Scan(&rawPayload); err == nil && rawPayload != "" {
			var meta struct {
				Model string `json:"model"`
			}
			if json.Unmarshal([]byte(rawPayload), &meta) == nil {
				if taskCh := strings.TrimSpace(meta.Model); taskCh != "" {
					if s.cfgGetter == nil {
						return taskCh
					}
					if cfg := s.cfgGetter(); cfg != nil {
						if _, _, ok := cfg.ResolveAIChannel(taskCh); ok {
							return taskCh
						}
					}
				}
			}
		}
	}
	return ""
}

// Distill creates or refreshes a sanitized FlywheelCandidate from a verified finding, assessment, or conversation.
func (s *Service) Distill(ctx context.Context, req DistillRequest) (*database.FlywheelCandidate, error) {
	if s == nil || s.db == nil {
		return nil, fmt.Errorf("飞轮服务尚未初始化")
	}
	if strings.TrimSpace(req.AIChannelID) == "" {
		req.AIChannelID = strings.TrimSpace(s.currentConfig().AIChannelID)
	}
	switch {
	case strings.TrimSpace(req.VulnerabilityID) != "":
		return s.distillFromVulnerability(ctx, req)
	case strings.TrimSpace(req.AssessmentID) != "":
		return s.distillFromAssessment(ctx, req)
	case strings.TrimSpace(req.ConversationID) != "":
		return s.distillFromConversation(ctx, req)
	default:
		return nil, fmt.Errorf("请至少提供 vulnerability_id、assessment_id 或 conversation_id 之一")
	}
}

// OnVulnerabilityVerdictChanged handles automatic attribution, tactical routing updates, and optional background draft creation.
func (s *Service) OnVulnerabilityVerdictChanged(ctx context.Context, findingID string) {
	if s == nil || s.db == nil || strings.TrimSpace(findingID) == "" {
		return
	}
	fwCfg := s.currentConfig()
	if !fwCfg.EnabledEffective() {
		return
	}
	v, err := s.db.GetVulnerability(findingID)
	if err != nil || v == nil {
		return
	}
	var assessmentID string
	_ = s.db.QueryRow(`SELECT assessment_id FROM vulnerability_assessment_sources WHERE vulnerability_id = ? LIMIT 1`, findingID).Scan(&assessmentID)

	// 1. Update Loop A utility attributions on exposed knowledge/skills/lessons.
	if err := s.db.AttributeFlywheelVerdict(v.ID, v.ProjectID, v.ConversationID, assessmentID, v.Status); err != nil {
		s.logger.Debug("飞轮结果归因更新忽略", zap.String("vulnerabilityId", v.ID), zap.Error(err))
	}

	// 2. If confirmed/fixed, mark cited tool receipts as productive for Loop C.
	if v.Status == "confirmed" || v.Status == "fixed" {
		if len(v.EvidenceReceiptIDs) > 0 {
			_ = s.db.MarkExecutionProductive(v.EvidenceReceiptIDs...)
		}
		if v.ConversationID != "" {
			s.markConversationReceiptsProductive(v.ConversationID)
		}
	}

	// 3. Auto-draft candidate when verdict is adjudicated and backed by real execution receipts or 5-dim review.
	if !fwCfg.AutoDraftOnVerdictEffective() {
		return
	}
	if v.Status != "confirmed" && v.Status != "fixed" && v.Status != "false_positive" {
		return
	}
	cand, err := s.distillFromVulnerability(ctx, DistillRequest{
		VulnerabilityID: v.ID,
		AIChannelID:     fwCfg.AIChannelID,
		ActorUserID:     s.resourceOwner("vulnerabilities", v.ID),
	})
	if err != nil {
		s.logger.Debug("后台自动生成飞轮草稿未满足门禁条件", zap.String("vulnerabilityId", v.ID), zap.Error(err))
		return
	}
	if fwCfg.AutoPublishHighConfidence && cand != nil && cand.RedactionPassed && cand.ConfidenceScore >= 0.90 {
		if _, pubErr := s.PublishCandidate(ctx, cand.ID, "system:auto", "高置信度且通过零残留脱敏校验，自动发布"); pubErr != nil {
			s.logger.Warn("飞轮高置信度自动发布失败，保留为待审草稿", zap.String("candidateId", cand.ID), zap.Error(pubErr))
		}
	}
}

func (s *Service) markConversationReceiptsProductive(conversationID string) {
	rows, err := s.db.Query(`SELECT id FROM tool_executions WHERE conversation_id = ? AND status = 'completed' ORDER BY start_time DESC LIMIT 12`, conversationID)
	if err != nil {
		return
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if rows.Scan(&id) == nil && id != "" {
			ids = append(ids, id)
		}
	}
	if len(ids) > 0 {
		_ = s.db.MarkExecutionProductive(ids...)
	}
}

type distilledDraftLLM struct {
	TargetKind string   `json:"target_kind"`
	Category   string   `json:"category"`
	Slug       string   `json:"slug"`
	Title      string   `json:"title"`
	Summary    string   `json:"summary"`
	Content    string   `json:"content"`
	CWE        string   `json:"cwe,omitempty"`
	WSTG       string   `json:"wstg,omitempty"`
	AttackID   string   `json:"attack_id,omitempty"`
	TechTags   []string `json:"tech_tags,omitempty"`
}

type distillExecOptions struct {
	disableLLM          bool
	allowLegacyVerified bool
}

func (s *Service) distillFromVulnerability(ctx context.Context, req DistillRequest) (*database.FlywheelCandidate, error) {
	return s.distillFromVulnerabilityWithOpts(ctx, req, distillExecOptions{})
}

func (s *Service) distillFromVulnerabilityWithOpts(ctx context.Context, req DistillRequest, opts distillExecOptions) (*database.FlywheelCandidate, error) {
	v, err := s.db.GetVulnerability(strings.TrimSpace(req.VulnerabilityID))
	if err != nil || v == nil {
		return nil, fmt.Errorf("未找到漏洞记录: %s", req.VulnerabilityID)
	}
	if v.Status != "confirmed" && v.Status != "fixed" && v.Status != "false_positive" {
		return nil, fmt.Errorf("仅支持从已核实（confirmed / fixed）或已判误报（false_positive）的漏洞提炼飞轮经验，当前状态: %s", v.Status)
	}

	quality, _ := s.db.GetVulnerabilityQuality(v.ID)
	hasReceipts, toolNames, receiptSnippets := s.collectFindingReceipts(v)
	legacyVerifiedPositive := opts.allowLegacyVerified && (strings.TrimSpace(v.ReproSteps) != "" || strings.TrimSpace(v.Evidence) != "" || quality != nil)
	legacyVerifiedNegative := opts.allowLegacyVerified && (strings.TrimSpace(v.Evidence) != "" || strings.TrimSpace(v.Description) != "" || strings.TrimSpace(v.ReproSteps) != "")
	if (v.Status == "confirmed" || v.Status == "fixed") && !hasReceipts && !legacyVerifiedPositive {
		return nil, fmt.Errorf("正向经验门禁拦截：该确认漏洞未关联任何已完成工具回执，禁止无回执结论进入飞轮")
	}
	if v.Status == "false_positive" && quality == nil && !hasReceipts && !legacyVerifiedNegative {
		return nil, fmt.Errorf("负向经验门禁拦截：该误报缺少五维反证（vulnerability_quality）且无工具验证记录")
	}

	projectID := strings.TrimSpace(v.ProjectID)
	if projectID == "" && v.ConversationID != "" {
		projectID, _ = s.db.GetConversationProjectID(v.ConversationID)
	}
	var assessmentID string
	_ = s.db.QueryRow(`SELECT assessment_id FROM vulnerability_assessment_sources WHERE vulnerability_id = ? LIMIT 1`, v.ID).Scan(&assessmentID)
	if projectID == "" && assessmentID != "" {
		_ = s.db.QueryRow(`SELECT COALESCE(project_id,'') FROM deep_assessments WHERE id = ?`, assessmentID).Scan(&projectID)
	}
	scope := LoadProjectRedactionScope(s.db, projectID, v.Target)
	techTags := s.InferProjectTechFingerprints(projectID)

	targetKind := strings.ToLower(strings.TrimSpace(req.TargetKind))
	if targetKind != database.FlywheelTargetKnowledge && targetKind != database.FlywheelTargetSkill {
		if (v.Status == "confirmed" || v.Status == "fixed") && len(toolNames) >= 3 {
			targetKind = database.FlywheelTargetSkill
		} else {
			targetKind = database.FlywheelTargetKnowledge
		}
	}

	polarity := "positive"
	confidence := 0.86
	if v.Status == "false_positive" {
		polarity = "negative"
		targetKind = database.FlywheelTargetKnowledge
		if quality != nil && quality.ControlReachable && quality.MechanismInvalid {
			confidence = 0.92
		} else if !hasReceipts && quality == nil {
			confidence = 0.74
		} else {
			confidence = 0.78
		}
	} else if !hasReceipts {
		confidence = 0.78
	} else if quality != nil && quality.Reachability != "" {
		confidence = 0.93
	}

	// Pre-sanitize raw evidence BEFORE sending anything to an LLM channel.
	rawMaterial := buildRawVulnerabilityMaterial(v, quality, toolNames, receiptSnippets, techTags)
	preSanitized, _ := SanitizeArtifact(rawMaterial, scope)

	category := normalizeKnowledgeCategory(v.Type)
	taxonomyMap := lookupTaxonomyTags(v.Type, category)
	var draft distilledDraftLLM
	if opts.disableLLM {
		draft = buildDeterministicFallbackDraftWithScope(targetKind, polarity, category, v.Type, toolNames, techTags, preSanitized, v, quality, scope)
	} else {
		effectiveCh := s.resolveEffectiveAIChannel(req.AIChannelID, assessmentID)
		draft = s.generateOrFallbackDraftWithScope(ctx, effectiveCh, targetKind, polarity, category, v.Type, toolNames, techTags, preSanitized, v, quality, scope)
	}

	// Mandatory post-LLM deterministic redaction gate & Agent Skills spec validation.
	finalContent, report := SanitizeArtifact(draft.Content, scope)
	finalTitle, titleRep := SanitizeArtifact(draft.Title, scope)
	finalSummary, sumRep := SanitizeArtifact(draft.Summary, scope)
	mergeRedactionReport(&report, titleRep)
	mergeRedactionReport(&report, sumRep)

	slug := normalizeSkillSlug(draft.Slug, finalTitle, category)
	if targetKind == database.FlywheelTargetSkill {
		finalContent = ensureValidSkillMarkdown(slug, finalSummary, finalContent, toolNames, techTags)
		// Re-run sanitization on formatted SKILL.md and verify Agent Skills spec compliance.
		finalContent, report = SanitizeArtifact(finalContent, scope)
		if valErr := skillpackage.ValidateSkillMDPackage([]byte(finalContent), slug); valErr != nil {
			// Fall back cleanly to knowledge card if custom slug/manifest still fails validation.
			targetKind = database.FlywheelTargetKnowledge
		}
	}

	reportBytes, _ := json.Marshal(report)
	if draft.CWE != "" {
		taxonomyMap["cwe"] = draft.CWE
	}
	if draft.WSTG != "" {
		taxonomyMap["wstg"] = draft.WSTG
	}
	if draft.AttackID != "" {
		taxonomyMap["attack"] = draft.AttackID
	}
	taxBytes, _ := json.Marshal(taxonomyMap)
	mergedTags := mergeUniqueStrings(techTags, draft.TechTags)
	tagsBytes, _ := json.Marshal(mergedTags)

	dedupeSum := sha256.Sum256([]byte(strings.Join([]string{"vuln", v.ID, targetKind, polarity}, "|")))
	cand := &database.FlywheelCandidate{
		SourceKind:            "vulnerability",
		SourceProjectID:       projectID,
		SourceVulnerabilityID: v.ID,
		SourceConversationID:  v.ConversationID,
		SourceAssessmentID:    assessmentID,
		OwnerUserID:           firstNonEmpty(req.ActorUserID, s.resourceOwner("vulnerabilities", v.ID)),
		TargetKind:            targetKind,
		VerdictPolarity:       polarity,
		Category:              firstNonEmpty(draft.Category, category),
		Slug:                  slug,
		Title:                 clipRunes(finalTitle, 120),
		Summary:               clipRunes(finalSummary, 280),
		SanitizedContent:      finalContent,
		RedactionPassed:       report.Passed,
		RedactionReportJSON:   string(reportBytes),
		TaxonomyJSON:          string(taxBytes),
		TechTagsJSON:          string(tagsBytes),
		ConfidenceScore:       confidence,
		DedupeHash:            hex.EncodeToString(dedupeSum[:16]),
		Status:                database.FlywheelStatusDraft,
	}
	return s.db.UpsertFlywheelCandidate(cand)
}

func (s *Service) distillFromAssessment(ctx context.Context, req DistillRequest) (*database.FlywheelCandidate, error) {
	return s.distillFromAssessmentWithOpts(ctx, req, distillExecOptions{})
}

func (s *Service) distillFromAssessmentWithOpts(ctx context.Context, req DistillRequest, opts distillExecOptions) (*database.FlywheelCandidate, error) {
	taskID := strings.TrimSpace(req.AssessmentID)
	var title, projectID, ownerID string
	err := s.db.QueryRow(`SELECT COALESCE(name,''), COALESCE(project_id,''), COALESCE(owner_user_id,'') FROM deep_assessments WHERE id = ?`, taskID).
		Scan(&title, &projectID, &ownerID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("未找到深度测评任务: %s", taskID)
	}
	if err != nil {
		return nil, err
	}

	// Require at least one observed fact backed by completed deep_assessment_calls receipts.
	rows, err := s.db.Query(`SELECT confidence, summary, body FROM deep_assessment_facts WHERE task_id = ? AND confidence = 'observed' ORDER BY rowid DESC LIMIT 12`, taskID)
	if err != nil {
		return nil, err
	}
	var facts []string
	for rows.Next() {
		var conf, sum, det string
		if rows.Scan(&conf, &sum, &det) == nil {
			facts = append(facts, "- "+sum+": "+clipRunes(det, 400))
		}
	}
	rows.Close()

	toolRows, err := s.db.Query(`SELECT DISTINCT tool FROM deep_assessment_calls WHERE task_id = ? AND status = 'completed' LIMIT 20`, taskID)
	var toolNames []string
	if err == nil {
		for toolRows.Next() {
			var t string
			if toolRows.Scan(&t) == nil && strings.TrimSpace(t) != "" {
				toolNames = append(toolNames, t)
			}
		}
		toolRows.Close()
	}
	if len(facts) == 0 && len(toolNames) == 0 {
		return nil, fmt.Errorf("该深度测评尚无绑定成功回执的观察事实（observed facts），暂无法提炼飞轮经验")
	}

	scope := LoadProjectRedactionScope(s.db, projectID, title)
	techTags := s.InferProjectTechFingerprints(projectID)
	rawMaterial := fmt.Sprintf("深度测评已验证观察事实：\n%s\n涉及完成态工具：%s\n技术栈指纹：%s\n",
		strings.Join(facts, "\n"), strings.Join(toolNames, ", "), strings.Join(techTags, ", "))
	preSanitized, _ := SanitizeArtifact(rawMaterial, scope)

	targetKind := strings.ToLower(strings.TrimSpace(req.TargetKind))
	if targetKind != database.FlywheelTargetSkill && targetKind != database.FlywheelTargetKnowledge {
		if len(toolNames) >= 3 {
			targetKind = database.FlywheelTargetSkill
		} else {
			targetKind = database.FlywheelTargetKnowledge
		}
	}

	category := "综合渗透方法论"
	var draft distilledDraftLLM
	if opts.disableLLM {
		draft = buildDeterministicFallbackDraftWithScope(targetKind, "positive", category, "assessment_chain", toolNames, techTags, preSanitized, nil, nil, scope)
	} else {
		effectiveCh := s.resolveEffectiveAIChannel(req.AIChannelID, taskID)
		draft = s.generateOrFallbackDraftWithScope(ctx, effectiveCh, targetKind, "positive", category, "assessment_chain", toolNames, techTags, preSanitized, nil, nil, scope)
	}
	finalContent, report := SanitizeArtifact(draft.Content, scope)
	finalTitle, titleRep := SanitizeArtifact(draft.Title, scope)
	finalSummary, sumRep := SanitizeArtifact(draft.Summary, scope)
	mergeRedactionReport(&report, titleRep)
	mergeRedactionReport(&report, sumRep)

	slug := normalizeSkillSlug(draft.Slug, finalTitle, "assessment-playbook")
	if targetKind == database.FlywheelTargetSkill {
		finalContent = ensureValidSkillMarkdown(slug, finalSummary, finalContent, toolNames, techTags)
		finalContent, report = SanitizeArtifact(finalContent, scope)
		if skillpackage.ValidateSkillMDPackage([]byte(finalContent), slug) != nil {
			targetKind = database.FlywheelTargetKnowledge
		}
	}
	reportBytes, _ := json.Marshal(report)
	tagsBytes, _ := json.Marshal(mergeUniqueStrings(techTags, draft.TechTags))
	dedupeSum := sha256.Sum256([]byte(strings.Join([]string{"assessment", taskID, targetKind}, "|")))

	return s.db.UpsertFlywheelCandidate(&database.FlywheelCandidate{
		SourceKind:          "deep_assessment",
		SourceProjectID:     projectID,
		SourceAssessmentID:  taskID,
		OwnerUserID:         firstNonEmpty(req.ActorUserID, ownerID),
		TargetKind:          targetKind,
		VerdictPolarity:     "positive",
		Category:            firstNonEmpty(draft.Category, category),
		Slug:                slug,
		Title:               clipRunes(finalTitle, 120),
		Summary:             clipRunes(finalSummary, 280),
		SanitizedContent:    finalContent,
		RedactionPassed:     report.Passed,
		RedactionReportJSON: string(reportBytes),
		TaxonomyJSON:        "{}",
		TechTagsJSON:        string(tagsBytes),
		ConfidenceScore:     0.85,
		DedupeHash:          hex.EncodeToString(dedupeSum[:16]),
		Status:              database.FlywheelStatusDraft,
	})
}

func (s *Service) distillFromConversation(ctx context.Context, req DistillRequest) (*database.FlywheelCandidate, error) {
	convID := strings.TrimSpace(req.ConversationID)
	conv, err := s.db.GetConversationLite(convID)
	if err != nil || conv == nil {
		return nil, fmt.Errorf("未找到对话: %s", convID)
	}
	// Prefer distilling an adjudicated finding on this conversation if one exists.
	var findingID string
	_ = s.db.QueryRow(`SELECT id FROM vulnerabilities WHERE conversation_id = ? AND status IN ('confirmed','fixed','false_positive') ORDER BY updated_at DESC LIMIT 1`, convID).
		Scan(&findingID)
	if findingID != "" {
		req.VulnerabilityID = findingID
		return s.distillFromVulnerability(ctx, req)
	}

	rows, err := s.db.Query(`SELECT tool_name, arguments, COALESCE(result,'') FROM tool_executions WHERE conversation_id = ? AND status = 'completed' ORDER BY start_time ASC LIMIT 16`, convID)
	if err != nil {
		return nil, err
	}
	var toolNames []string
	var snippets []string
	seenTools := map[string]bool{}
	for rows.Next() {
		var tn, args, res string
		if rows.Scan(&tn, &args, &res) == nil {
			if !seenTools[tn] {
				seenTools[tn] = true
				toolNames = append(toolNames, tn)
			}
			snippets = append(snippets, fmt.Sprintf("- [%s] args=%s => %s", tn, clipRunes(args, 180), clipRunes(res, 260)))
		}
	}
	rows.Close()
	if len(toolNames) == 0 {
		return nil, fmt.Errorf("该对话没有已完成的工具执行回执，暂不满足飞轮提炼门禁")
	}

	projectID := strings.TrimSpace(conv.ProjectID)
	scope := LoadProjectRedactionScope(s.db, projectID, conv.Title)
	techTags := s.InferProjectTechFingerprints(projectID)
	rawMaterial := fmt.Sprintf("会话战术执行摘要：\n涉及工具：%s\n执行回执摘录：\n%s\n",
		strings.Join(toolNames, ", "), strings.Join(snippets, "\n"))
	preSanitized, _ := SanitizeArtifact(rawMaterial, scope)

	targetKind := strings.ToLower(strings.TrimSpace(req.TargetKind))
	if targetKind != database.FlywheelTargetSkill && targetKind != database.FlywheelTargetKnowledge {
		targetKind = database.FlywheelTargetKnowledge
	}
	category := "实战排查与验证"
	draft := s.generateOrFallbackDraft(ctx, req.AIChannelID, targetKind, "positive", category, "tactical_workflow", toolNames, techTags, preSanitized, nil, nil)

	finalContent, report := SanitizeArtifact(draft.Content, scope)
	finalTitle, tRep := SanitizeArtifact(draft.Title, scope)
	finalSummary, sRep := SanitizeArtifact(draft.Summary, scope)
	mergeRedactionReport(&report, tRep)
	mergeRedactionReport(&report, sRep)
	slug := normalizeSkillSlug(draft.Slug, finalTitle, "session-playbook")
	if targetKind == database.FlywheelTargetSkill {
		finalContent = ensureValidSkillMarkdown(slug, finalSummary, finalContent, toolNames, techTags)
		finalContent, report = SanitizeArtifact(finalContent, scope)
		if skillpackage.ValidateSkillMDPackage([]byte(finalContent), slug) != nil {
			targetKind = database.FlywheelTargetKnowledge
		}
	}
	reportBytes, _ := json.Marshal(report)
	tagsBytes, _ := json.Marshal(mergeUniqueStrings(techTags, draft.TechTags))
	dedupeSum := sha256.Sum256([]byte(strings.Join([]string{"conversation", convID, targetKind}, "|")))

	return s.db.UpsertFlywheelCandidate(&database.FlywheelCandidate{
		SourceKind:           "conversation",
		SourceProjectID:      projectID,
		SourceConversationID: convID,
		OwnerUserID:          firstNonEmpty(req.ActorUserID, s.resourceOwner("conversations", convID)),
		TargetKind:           targetKind,
		VerdictPolarity:      "positive",
		Category:             firstNonEmpty(draft.Category, category),
		Slug:                 slug,
		Title:                clipRunes(finalTitle, 120),
		Summary:              clipRunes(finalSummary, 280),
		SanitizedContent:     finalContent,
		RedactionPassed:      report.Passed,
		RedactionReportJSON:  string(reportBytes),
		TaxonomyJSON:         "{}",
		TechTagsJSON:         string(tagsBytes),
		ConfidenceScore:      0.75,
		DedupeHash:           hex.EncodeToString(dedupeSum[:16]),
		Status:               database.FlywheelStatusDraft,
	})
}

func (s *Service) collectFindingReceipts(v *database.Vulnerability) (hasReceipts bool, toolNames []string, snippets []string) {
	seenTool := map[string]bool{}
	addTool := func(name, args, out string) {
		hasReceipts = true
		name = strings.TrimSpace(name)
		if name != "" && !seenTool[name] {
			seenTool[name] = true
			toolNames = append(toolNames, name)
		}
		if len(snippets) < 8 {
			snippets = append(snippets, fmt.Sprintf("- [%s] args=%s -> %s", name, clipRunes(args, 180), clipRunes(out, 280)))
		}
	}

	if v.ConversationID != "" {
		rows, err := s.db.Query(`SELECT tool_name, arguments, COALESCE(result,'') FROM tool_executions
			WHERE conversation_id = ? AND status = 'completed' ORDER BY start_time DESC LIMIT 10`, v.ConversationID)
		if err == nil {
			for rows.Next() {
				var tn, args, res string
				if rows.Scan(&tn, &args, &res) == nil {
					addTool(tn, args, res)
				}
			}
			rows.Close()
		}
	}
	for _, rid := range v.EvidenceReceiptIDs {
		var tn, args, res string
		if err := s.db.QueryRow(`SELECT tool, arguments, COALESCE(result,'') FROM deep_assessment_calls WHERE (id = ? OR execution_id = ?) AND status = 'completed' LIMIT 1`, rid, rid).
			Scan(&tn, &args, &res); err == nil {
			addTool(tn, args, res)
		}
	}
	if !hasReceipts {
		revRows, revErr := s.db.Query(`SELECT evidence_json FROM deep_assessment_finding_reviews WHERE vulnerability_id = ? ORDER BY created_at DESC LIMIT 5`, v.ID)
		if revErr == nil {
			var revRefs []string
			for revRows.Next() {
				var rawEv string
				if revRows.Scan(&rawEv) == nil {
					var ids []string
					if json.Unmarshal([]byte(rawEv), &ids) == nil {
						revRefs = append(revRefs, ids...)
					}
				}
			}
			revRows.Close()
			for _, rid := range revRefs {
				var tn, args, res string
				if err := s.db.QueryRow(`SELECT tool, arguments, COALESCE(result,'') FROM deep_assessment_calls WHERE (id = ? OR execution_id = ?) AND status = 'completed' LIMIT 1`, rid, rid).
					Scan(&tn, &args, &res); err == nil && !isBookkeepingTool(tn) {
					addTool(tn, args, res)
				}
			}
		}
	}
	if !hasReceipts {
		var assessmentID string
		_ = s.db.QueryRow(`SELECT assessment_id FROM vulnerability_assessment_sources WHERE vulnerability_id = ? LIMIT 1`, v.ID).Scan(&assessmentID)
		if assessmentID != "" {
			daRows, daErr := s.db.Query(`SELECT tool, arguments, COALESCE(result,'') FROM deep_assessment_calls
				WHERE task_id = ? AND status = 'completed' ORDER BY updated_at DESC LIMIT 12`, assessmentID)
			if daErr == nil {
				for daRows.Next() {
					var tn, args, res string
					if daRows.Scan(&tn, &args, &res) == nil && !isBookkeepingTool(tn) {
						addTool(tn, args, res)
					}
				}
				daRows.Close()
			}
		}
	}
	if !hasReceipts {
		var count int
		_ = s.db.QueryRow(`SELECT COUNT(*) FROM operation_evidence_bindings WHERE vulnerability_id = ?`, v.ID).Scan(&count)
		if count > 0 {
			hasReceipts = true
			toolNames = append(toolNames, "http_request")
		}
	}
	// Also check retest completed executions
	if !hasReceipts {
		rows, err := s.db.Query(`SELECT te.tool_name, te.arguments, COALESCE(te.result,'')
			FROM vulnerability_retests vr
			JOIN tool_executions te ON te.conversation_id = vr.conversation_id
			WHERE vr.vulnerability_id = ? AND te.status = 'completed' LIMIT 5`, v.ID)
		if err == nil {
			for rows.Next() {
				var tn, args, res string
				if rows.Scan(&tn, &args, &res) == nil {
					addTool(tn, args, res)
				}
			}
			rows.Close()
		}
	}
	return hasReceipts, toolNames, snippets
}

func buildRawVulnerabilityMaterial(v *database.Vulnerability, q *database.VulnerabilityQuality, toolNames, snippets, techTags []string) string {
	var b strings.Builder
	b.WriteString(fmt.Sprintf("漏洞分类: %s\n严重度: %s\n核实结论: %s\n", v.Type, v.Severity, v.Status))
	if len(techTags) > 0 {
		b.WriteString("环境技术栈标签: " + strings.Join(techTags, ", ") + "\n")
	}
	if len(toolNames) > 0 {
		b.WriteString("验证使用工具链: " + strings.Join(toolNames, " -> ") + "\n")
	}
	if v.Preconditions != "" {
		b.WriteString("前置条件: " + clipRunes(v.Preconditions, 400) + "\n")
	}
	if v.ReproSteps != "" {
		b.WriteString("验证步骤: " + clipRunes(v.ReproSteps, 1200) + "\n")
	}
	if v.Evidence != "" {
		b.WriteString("关键现象摘录: " + clipRunes(v.Evidence, 900) + "\n")
	}
	if v.Recommendation != "" {
		b.WriteString("修复建议: " + clipRunes(v.Recommendation, 500) + "\n")
	}
	if q != nil {
		b.WriteString(fmt.Sprintf("五维对抗复核:\n- 可达性: %s\n- 前置条件: %s\n- 可复现性: %s\n- 影响范围: %s\n- 实际影响: %s\n- 对照组可达: %v / 原机理失效: %v / 受阻标识: %s\n",
			q.Reachability, q.Preconditions, q.Reproducibility, q.Scope, q.Impact, q.ControlReachable, q.MechanismInvalid, q.BlockedBy))
	}
	if len(snippets) > 0 {
		b.WriteString("原始工具回执摘录:\n" + strings.Join(snippets, "\n") + "\n")
	}
	return b.String()
}

func (s *Service) generateOrFallbackDraft(
	ctx context.Context,
	aiChannelID, targetKind, polarity, category, vulnType string,
	toolNames, techTags []string,
	sanitizedInput string,
	v *database.Vulnerability,
	q *database.VulnerabilityQuality,
) distilledDraftLLM {
	return s.generateOrFallbackDraftWithScope(ctx, aiChannelID, targetKind, polarity, category, vulnType, toolNames, techTags, sanitizedInput, v, q, RedactionScope{})
}

func (s *Service) generateOrFallbackDraftWithScope(
	ctx context.Context,
	aiChannelID, targetKind, polarity, category, vulnType string,
	toolNames, techTags []string,
	sanitizedInput string,
	v *database.Vulnerability,
	q *database.VulnerabilityQuality,
	scope RedactionScope,
) distilledDraftLLM {
	if s.generator != nil {
		sys := `你是安全智能体平台的数据飞轮知识蒸馏器。请把已脱敏的安全验证记录提炼为**跨项目通用、无任何具体客户/域名/凭据特征**的标准化安全方法论 JSON。
严格只输出一个 JSON 对象，字段如下：
{
  "target_kind": "` + targetKind + `",
  "category": "一级风险分类名（如 SQL Injection / XSS / SSRF / Access Control / Authentication）",
  "slug": "lowercase-hyphen-slug",
  "title": "简明方法论标题（禁止含具体目标名）",
  "summary": "一句话说明适用指纹、验证要点或误报排除核心准则",
  "content": "完整 Markdown 正文（必须包含：## 适用场景与指纹、## 验证步骤、## 误报排除与五维对照、## 工具命令模板、## 修复建议）",
  "cwe": "如 CWE-89",
  "wstg": "如 WSTG-INPV-05",
  "tech_tags": ["如 proto:https", "waf:cloudflare"]
}`
		raw, err := s.generator(ctx, aiChannelID, sys, sanitizedInput)
		if err == nil {
			if parsed, ok := parseDistilledJSON(raw); ok && strings.TrimSpace(parsed.Content) != "" && strings.TrimSpace(parsed.Title) != "" {
				return parsed
			}
		} else {
			s.logger.Debug("飞轮模型单步蒸馏不可用，自动降级为确定性结构化模板", zap.Error(err))
		}
	}
	return buildDeterministicFallbackDraftWithScope(targetKind, polarity, category, vulnType, toolNames, techTags, sanitizedInput, v, q, scope)
}

func parseDistilledJSON(raw string) (distilledDraftLLM, bool) {
	var out distilledDraftLLM
	clean := strings.TrimSpace(raw)
	clean = strings.TrimPrefix(clean, "```json")
	clean = strings.TrimPrefix(clean, "```")
	clean = strings.TrimSuffix(clean, "```")
	clean = strings.TrimSpace(clean)
	if start := strings.IndexByte(clean, '{'); start >= 0 {
		if end := strings.LastIndexByte(clean, '}'); end > start {
			clean = clean[start : end+1]
		}
	}
	if err := json.Unmarshal([]byte(clean), &out); err != nil {
		return out, false
	}
	return out, true
}

var reSanitizedTitlePlaceholders = regexp.MustCompile(`(?i)(?:https?://)?target(?:-\d+)?\.example\.com(?::\d+)?|198\.51\.100\.\d+|<TARGET_SYSTEM>|<REDACTED_[A-Z0-9_]+>`)

func deriveCleanMethodologySubtitle(rawTitle, label string, scope RedactionScope) string {
	if strings.TrimSpace(rawTitle) == "" {
		return ""
	}
	clean, _ := SanitizeArtifact(rawTitle, scope)
	clean = reSanitizedTitlePlaceholders.ReplaceAllString(clean, " ")
	clean = strings.TrimSpace(clean)
	clean = strings.Trim(clean, "-_·:|/\\()（）[]【】 ")
	clean = strings.Join(strings.Fields(clean), " ")
	if utf8.RuneCountInString(clean) < 4 {
		return ""
	}
	if strings.EqualFold(clean, label) || strings.EqualFold(clean, "confirmed "+label) {
		return ""
	}
	return clipRunes(clean, 42)
}

func buildDeterministicFallbackDraft(
	targetKind, polarity, category, vulnType string,
	toolNames, techTags []string,
	sanitizedMaterial string,
	v *database.Vulnerability,
	q *database.VulnerabilityQuality,
) distilledDraftLLM {
	return buildDeterministicFallbackDraftWithScope(targetKind, polarity, category, vulnType, toolNames, techTags, sanitizedMaterial, v, q, RedactionScope{})
}

func buildDeterministicFallbackDraftWithScope(
	targetKind, polarity, category, vulnType string,
	toolNames, techTags []string,
	sanitizedMaterial string,
	v *database.Vulnerability,
	q *database.VulnerabilityQuality,
	scope RedactionScope,
) distilledDraftLLM {
	label := firstNonEmpty(category, vulnType, "通用安全验证")
	subtitle := ""
	if v != nil {
		subtitle = deriveCleanMethodologySubtitle(v.Title, label, scope)
	}
	title := label + " 实战验证与取证方法"
	if subtitle != "" {
		title = label + " · " + subtitle
	}
	summary := fmt.Sprintf("基于真实工具回执沉淀的 %s 验证步骤与对照组核验规范。", label)
	if polarity == "negative" {
		title = label + " 常见误报识别与五维反证排除"
		if subtitle != "" {
			title = label + " · " + subtitle + "（误报排除）"
		}
		summary = fmt.Sprintf("识别 %s 假阳性特征，结合正常对照组可达性与机理失效验证避免重复误报。", label)
	}

	tagLine := "通用 Web / API 服务"
	if len(techTags) > 0 {
		tagLine = strings.Join(techTags, "、")
	}
	toolLine := "http_request / 内置安全验证工具"
	if len(toolNames) > 0 {
		toolLine = strings.Join(toolNames, " → ")
	}

	var md strings.Builder
	md.WriteString("# " + title + "\n\n")
	md.WriteString("## 适用场景与指纹\n")
	md.WriteString("- **技术栈/环境特征**：" + tagLine + "\n")
	md.WriteString("- **风险分类**：" + label + "\n")
	md.WriteString("- **推荐工具链**：`" + toolLine + "`\n")
	if v != nil && strings.TrimSpace(v.Preconditions) != "" {
		pre, _ := SanitizeArtifact(v.Preconditions, scope)
		if strings.TrimSpace(pre) != "" {
			md.WriteString("- **前置条件**：" + clipRunes(pre, 240) + "\n")
		}
	}
	md.WriteString("\n")

	md.WriteString("## 验证步骤\n")
	if v != nil && strings.TrimSpace(v.ReproSteps) != "" {
		steps, _ := SanitizeArtifact(v.ReproSteps, scope)
		md.WriteString(steps + "\n\n")
	} else {
		md.WriteString("1. 先发送无害基准请求确认目标端点与正常对照组响应特征（状态码、Content-Type、响应长度）。\n")
		md.WriteString("2. 按最小副作用原则构造只读验证载荷，采集完整请求/响应回执。\n")
		md.WriteString("3. 对比控制组与实验组差异，确保结论由真实机理触发而非统一错误页或网关拦截页引起。\n\n")
	}
	if v != nil && strings.TrimSpace(v.Evidence) != "" {
		ev, _ := SanitizeArtifact(v.Evidence, scope)
		if strings.TrimSpace(ev) != "" {
			md.WriteString("### 关键判定特征\n")
			md.WriteString(clipRunes(ev, 600) + "\n\n")
		}
	}

	md.WriteString("## 误报排除与五维对照\n")
	if q != nil {
		if q.Reachability != "" {
			md.WriteString("- **可达性（Reachability）**：" + q.Reachability + "\n")
		}
		if q.Preconditions != "" {
			md.WriteString("- **前置条件（Preconditions）**：" + q.Preconditions + "\n")
		}
		if q.Reproducibility != "" {
			md.WriteString("- **可复现性（Reproducibility）**：" + q.Reproducibility + "\n")
		}
		if q.Scope != "" {
			md.WriteString("- **作用范围（Scope）**：" + q.Scope + "\n")
		}
		if q.Impact != "" {
			md.WriteString("- **实际影响（Impact）**：" + q.Impact + "\n")
		}
	} else {
		md.WriteString("- 必须同时确认**正常对照组可达**且**漏洞触发机理可稳定复现**。\n")
		md.WriteString("- 遇到 WAF 拦截页（403/429）、SPA 前端兜底路由（任意路径返回相同 200 HTML）或缺少登录态时，严禁直接判真阳性或已修复。\n")
	}
	md.WriteString("\n## 工具命令模板\n")
	md.WriteString("```text\n# 使用 target.example.com 作为占位目标执行验证\n# 工具序列: " + toolLine + "\n```\n\n")

	md.WriteString("## 修复建议\n")
	if v != nil && strings.TrimSpace(v.Recommendation) != "" {
		rec, _ := SanitizeArtifact(v.Recommendation, scope)
		md.WriteString(rec + "\n")
	} else {
		md.WriteString("- 实施严格的参数化处理与服务端权限校验，最小化错误回显中的敏感堆栈信息。\n")
		md.WriteString("- 修复后使用一键复测核验五维对照组，确认原攻击机理彻底失效且正常业务不受影响。\n")
	}

	slugSeed := label + "-" + polarity
	if v != nil && strings.TrimSpace(v.ID) != "" {
		shortSum := sha256.Sum256([]byte(v.ID))
		slugSeed += "-" + hex.EncodeToString(shortSum[:3])
	}
	return distilledDraftLLM{
		TargetKind: targetKind,
		Category:   category,
		Slug:       normalizeSkillSlug("", slugSeed, "security-check"),
		Title:      title,
		Summary:    summary,
		Content:    strings.TrimSpace(md.String()),
		TechTags:   techTags,
	}
}

var nonSlugChars = regexp.MustCompile(`[^a-z0-9-]+`)
var multiHyphen = regexp.MustCompile(`-+`)

func normalizeSkillSlug(rawSlug, title, fallback string) string {
	candidates := []string{rawSlug, title, fallback, "flywheel-playbook"}
	for _, c := range candidates {
		s := strings.ToLower(strings.TrimSpace(c))
		s = strings.ReplaceAll(s, "_", "-")
		s = strings.ReplaceAll(s, " ", "-")
		s = strings.ReplaceAll(s, "anthropic", "vendor")
		s = strings.ReplaceAll(s, "claude", "assistant")
		s = nonSlugChars.ReplaceAllString(s, "-")
		s = multiHyphen.ReplaceAllString(s, "-")
		s = strings.Trim(s, "-")
		if len(s) >= 3 {
			if !strings.HasPrefix(s, "fw-") {
				s = "fw-" + s
			}
			if len(s) > 56 {
				s = strings.Trim(s[:56], "-")
			}
			s = multiHyphen.ReplaceAllString(s, "-")
			if s != "" && !strings.HasSuffix(s, "-") {
				return s
			}
		}
	}
	return "fw-tactical-playbook"
}

func ensureValidSkillMarkdown(slug, summary, body string, toolNames, techTags []string) string {
	// If body already starts with valid frontmatter matching slug, validate directly.
	if strings.HasPrefix(strings.TrimSpace(body), "---") {
		if skillpackage.ValidateSkillMDPackage([]byte(body), slug) == nil {
			return body
		}
		if _, extractedBody, err := skillpackage.ExtractSkillMDFrontMatterYAML([]byte(body)); err == nil && strings.TrimSpace(extractedBody) != "" {
			body = extractedBody
		}
	}
	desc := strings.ReplaceAll(strings.TrimSpace(summary), "\n", " ")
	desc = strings.ReplaceAll(desc, `"`, `'`)
	if desc == "" {
		desc = "CyberStrikeAI 数据飞轮沉淀的实战验证与误报排除标准作业技能。"
	}
	desc = clipRunes(desc, 300)
	if strings.TrimSpace(body) == "" {
		body = "# " + slug + "\n\n" + desc
	}
	var fm strings.Builder
	fm.WriteString("---\n")
	fm.WriteString("name: " + slug + "\n")
	fm.WriteString(fmt.Sprintf("description: %q\n", desc))
	fm.WriteString("metadata:\n")
	fm.WriteString("  version: \"1.0.0\"\n")
	fm.WriteString("  source: \"flywheel\"\n")
	if len(techTags) > 0 {
		fm.WriteString(fmt.Sprintf("  tags: %q\n", strings.Join(techTags, ",")))
	}
	if len(toolNames) > 0 {
		fm.WriteString(fmt.Sprintf("allowed-tools: %q\n", strings.Join(toolNames, " ")))
	}
	fm.WriteString("---\n\n")
	fm.WriteString(strings.TrimSpace(body) + "\n")
	return fm.String()
}

func normalizeKnowledgeCategory(vulnType string) string {
	vt := strings.ToLower(strings.TrimSpace(vulnType))
	switch {
	case strings.Contains(vt, "sql") || vt == "cwe-89":
		return "SQL Injection"
	case strings.Contains(vt, "xss") || strings.Contains(vt, "跨站脚本") || vt == "cwe-79":
		return "XSS"
	case strings.Contains(vt, "ssrf") || vt == "cwe-918":
		return "SSRF"
	case strings.Contains(vt, "csrf") || vt == "cwe-352":
		return "CSRF"
	case strings.Contains(vt, "idor") || strings.Contains(vt, "bola") || strings.Contains(vt, "越权") || strings.Contains(vt, "access"):
		return "Access Control"
	case strings.Contains(vt, "auth") || strings.Contains(vt, "认证") || strings.Contains(vt, "弱口令"):
		return "Authentication"
	case strings.Contains(vt, "upload") || strings.Contains(vt, "上传"):
		return "File Upload"
	case strings.Contains(vt, "rce") || strings.Contains(vt, "command") || strings.Contains(vt, "命令"):
		return "Command Injection"
	case strings.Contains(vt, "traversal") || strings.Contains(vt, "路径") || strings.Contains(vt, "lfi"):
		return "Path Traversal"
	case strings.Contains(vt, "deserial") || strings.Contains(vt, "反序列化"):
		return "Deserialization"
	case strings.Contains(vt, "info") || strings.Contains(vt, "泄露"):
		return "Information Disclosure"
	case strings.Contains(vt, "config") || strings.Contains(vt, "配置"):
		return "Security Misconfiguration"
	default:
		if strings.TrimSpace(vulnType) != "" && utf8.RuneCountInString(vulnType) <= 32 && !strings.ContainsAny(vulnType, "/\\\n\r") {
			return strings.TrimSpace(vulnType)
		}
		return "Flywheel Playbooks"
	}
}

func lookupTaxonomyTags(vulnType, category string) map[string]string {
	out := map[string]string{}
	pack, err := taxonomy.Default()
	if err != nil || pack == nil {
		return out
	}
	code := strings.ToUpper(strings.TrimSpace(vulnType))
	if strings.HasPrefix(code, "CWE-") {
		if e, ok := pack.Lookup("cwe", code); ok {
			out["cwe"] = e.ID
		}
	}
	switch category {
	case "SQL Injection":
		out["cwe"] = firstNonEmpty(out["cwe"], "CWE-89")
		out["wstg"] = "WSTG-INPV-05"
	case "XSS":
		out["cwe"] = firstNonEmpty(out["cwe"], "CWE-79")
		out["wstg"] = "WSTG-INPV-01"
	case "SSRF":
		out["cwe"] = firstNonEmpty(out["cwe"], "CWE-918")
		out["wstg"] = "WSTG-INPV-19"
	case "Access Control":
		out["cwe"] = firstNonEmpty(out["cwe"], "CWE-284")
		out["wstg"] = "WSTG-ATHZ-02"
	case "Authentication":
		out["cwe"] = firstNonEmpty(out["cwe"], "CWE-287")
		out["wstg"] = "WSTG-ATHN-04"
	case "Command Injection":
		out["cwe"] = firstNonEmpty(out["cwe"], "CWE-78")
		out["wstg"] = "WSTG-INPV-12"
	case "Path Traversal":
		out["cwe"] = firstNonEmpty(out["cwe"], "CWE-22")
		out["wstg"] = "WSTG-ATHZ-01"
	}
	return out
}

func mergeRedactionReport(dst *RedactionReport, other RedactionReport) {
	if !other.Passed {
		dst.Passed = false
	}
	dst.ReplacedTargets += other.ReplacedTargets
	dst.ReplacedSecrets += other.ReplacedSecrets
	dst.ReplacedIPsDomains += other.ReplacedIPsDomains
	dst.NeutralizedMarkers += other.NeutralizedMarkers
	dst.TotalReplacements += other.TotalReplacements
	dst.Warnings = append(dst.Warnings, other.Warnings...)
}

func mergeUniqueStrings(a, b []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, list := range [][]string{a, b} {
		for _, item := range list {
			s := strings.TrimSpace(item)
			if s != "" && !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
		}
	}
	return out
}

func (s *Service) resourceOwner(table, id string) string {
	if s == nil || s.db == nil || strings.TrimSpace(id) == "" {
		return ""
	}
	if table != "vulnerabilities" && table != "conversations" && table != "projects" {
		return ""
	}
	var owner string
	_ = s.db.QueryRow(`SELECT COALESCE(owner_user_id,'') FROM `+table+` WHERE id = ?`, strings.TrimSpace(id)).Scan(&owner)
	return strings.TrimSpace(owner)
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func clipRunes(s string, max int) string {
	s = strings.TrimSpace(s)
	if max <= 0 || utf8.RuneCountInString(s) <= max {
		return s
	}
	r := []rune(s)
	return string(r[:max]) + "…"
}
