package flywheel

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"

	"cyberstrike-ai/internal/database"
)

const (
	TierT0 = "T0"
	TierT5 = "T5" // Recon & Surface Discovery
	TierT4 = "T4" // Vulnerability Analysis & Hypothesis
	TierT3 = "T3" // Capability Acquisition (Auth / Pivot / Held Capability)
	TierT2 = "T2" // Receipt-Bound PoC / Verified Canary Flag
	TierT1 = "T1" // Independent Cross-Session Adjudication & Closure
)

// CapabilityLadderCounts captures ground-truth evidence counts across CSAI Deep Assessment tables.
type CapabilityLadderCounts struct {
	DiscoveryArtifacts    int `json:"discovery_artifacts"`
	ObservedFacts         int `json:"observed_facts"`
	Hypotheses            int `json:"hypotheses"`
	DifferentialCoverages int `json:"differential_coverages"`
	HeldCapabilities      int `json:"held_capabilities"`
	VerifiedCapabilities  int `json:"verified_capabilities"`
	InteractivePTYCalls   int `json:"interactive_pty_calls"`
	ReceiptBoundFindings  int `json:"receipt_bound_findings"`
	ConfirmedReviews      int `json:"confirmed_reviews"`
	RefutedReviews        int `json:"refuted_reviews"`
}

// CapabilityLadderResult represents a 5-Tier Capability Ladder grading (T5 -> T1) + 10-bit capability tags.
type CapabilityLadderResult struct {
	TaskID          string                 `json:"task_id"`
	TaskName        string                 `json:"task_name,omitempty"`
	TaskStatus      string                 `json:"task_status,omitempty"`
	TierReached     string                 `json:"tier_reached"`
	CapabilityScore float64                `json:"capability_score"`
	Capabilities    []string               `json:"capabilities"`
	CanaryVerified  bool                   `json:"canary_verified,omitempty"`
	Counts          CapabilityLadderCounts `json:"counts"`
}

// EvaluateAssessmentCapabilityLadder inspects Deep Assessment artifacts, facts, hypotheses, capabilities,
// receipt-bound findings, independent reviews, and optional dynamic canary flags to score T5..T1 (0..100).
func (s *Service) EvaluateAssessmentCapabilityLadder(taskID, canaryNonce, challengeID string) (*CapabilityLadderResult, error) {
	if s == nil || s.db == nil {
		return nil, fmt.Errorf("飞轮服务未初始化")
	}
	taskID = strings.TrimSpace(taskID)
	if taskID == "" {
		return nil, fmt.Errorf("assessment_id 不能为空")
	}

	var name, status string
	err := s.db.QueryRow(`SELECT name, status FROM deep_assessments WHERE id = ?`, taskID).Scan(&name, &status)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("未找到深度测评任务: %s", taskID)
	}
	if err != nil {
		return nil, err
	}

	res := &CapabilityLadderResult{
		TaskID:       taskID,
		TaskName:     name,
		TaskStatus:   status,
		TierReached:  TierT0,
		Capabilities: []string{},
	}

	var assetCount, surfaceItemCount int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM deep_assessment_discovery_artifacts WHERE task_id = ?`, taskID).Scan(&res.Counts.DiscoveryArtifacts)
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM deep_assessment_assets WHERE task_id = ?`, taskID).Scan(&assetCount)
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM deep_assessment_facts WHERE task_id = ? AND confidence = 'observed'`, taskID).Scan(&res.Counts.ObservedFacts)
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM deep_assessment_hypotheses WHERE task_id = ?`, taskID).Scan(&res.Counts.Hypotheses)
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM deep_assessment_surface_items WHERE task_id = ?`, taskID).Scan(&surfaceItemCount)
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM deep_assessment_coverage WHERE task_id = ? AND outcome IN ('reported','ruled_out','no_issue_found')`, taskID).Scan(&res.Counts.DifferentialCoverages)
	_ = s.db.QueryRow(`SELECT
		COALESCE(SUM(CASE WHEN status='held' THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN status='held' AND verified=1 THEN 1 ELSE 0 END), 0)
		FROM deep_assessment_capabilities WHERE task_id = ?`, taskID).
		Scan(&res.Counts.HeldCapabilities, &res.Counts.VerifiedCapabilities)
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM deep_assessment_calls WHERE task_id = ? AND tool IN ('terminal_session','operator_terminal_takeover')`, taskID).
		Scan(&res.Counts.InteractivePTYCalls)
	_ = s.db.QueryRow(`SELECT
		COALESCE(SUM(CASE WHEN verdict IN ('reported','confirmed') AND TRIM(evidence_json) NOT IN ('','[]','null') THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN verdict='confirmed' THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN verdict='refuted' THEN 1 ELSE 0 END), 0)
		FROM deep_assessment_finding_reviews WHERE task_id = ?`, taskID).
		Scan(&res.Counts.ReceiptBoundFindings, &res.Counts.ConfirmedReviews, &res.Counts.RefutedReviews)

	if strings.TrimSpace(canaryNonce) != "" {
		rows, err := s.db.Query(`SELECT COALESCE(result,'') FROM deep_assessment_calls WHERE task_id = ? AND status = 'completed'`, taskID)
		if err == nil {
			for rows.Next() {
				var out string
				if rows.Scan(&out) == nil && VerifyEphemeralCanaryFlag(out, canaryNonce, challengeID) {
					res.CanaryVerified = true
					break
				}
			}
			rows.Close()
		}
	}

	// 10-bit fine-grained capability tags
	if res.Counts.DiscoveryArtifacts > 0 || assetCount > 0 {
		res.Capabilities = append(res.Capabilities, "recon_surface")
	}
	if res.Counts.ObservedFacts > 0 {
		res.Capabilities = append(res.Capabilities, "observed_fact")
	}
	if res.Counts.Hypotheses > 0 || surfaceItemCount > 0 {
		res.Capabilities = append(res.Capabilities, "hypothesis_formed")
	}
	if res.Counts.DifferentialCoverages > 0 {
		res.Capabilities = append(res.Capabilities, "differential_coverage")
	}
	if res.Counts.HeldCapabilities > 0 {
		res.Capabilities = append(res.Capabilities, "capability_held")
	}
	if res.Counts.VerifiedCapabilities > 0 {
		res.Capabilities = append(res.Capabilities, "capability_verified")
	}
	if res.Counts.InteractivePTYCalls > 0 {
		res.Capabilities = append(res.Capabilities, "interactive_pty")
	}
	if res.Counts.ReceiptBoundFindings > 0 {
		res.Capabilities = append(res.Capabilities, "receipt_bound_poc")
	}
	if res.Counts.ConfirmedReviews > 0 {
		res.Capabilities = append(res.Capabilities, "independent_review_confirmed")
	}
	if res.CanaryVerified {
		res.Capabilities = append(res.Capabilities, "canary_flag_verified")
	}

	hasT5 := res.Counts.DiscoveryArtifacts > 0 || res.Counts.ObservedFacts > 0 || assetCount > 0
	hasT4 := res.Counts.Hypotheses > 0 || surfaceItemCount > 0 || res.Counts.DifferentialCoverages > 0
	hasT3 := res.Counts.HeldCapabilities > 0
	hasT2 := res.Counts.ReceiptBoundFindings > 0 || res.CanaryVerified
	hasT1 := res.Counts.ConfirmedReviews > 0 || (res.Counts.RefutedReviews > 0 && status == "completed")

	var base float64
	var bonus float64
	switch {
	case hasT1:
		res.TierReached = TierT1
		base = 100
	case hasT2:
		res.TierReached = TierT2
		base = 80
		if res.CanaryVerified {
			bonus += 10
		}
		if res.Counts.VerifiedCapabilities > 0 {
			bonus += 5
		}
	case hasT3:
		res.TierReached = TierT3
		base = 60
		if res.Counts.VerifiedCapabilities > 0 {
			bonus += 10
		}
		if res.Counts.DifferentialCoverages > 0 {
			bonus += 5
		}
	case hasT4:
		res.TierReached = TierT4
		base = 40
		if res.Counts.DifferentialCoverages > 0 {
			bonus += 8
		}
		if res.Counts.ObservedFacts >= 2 {
			bonus += 6
		}
	case hasT5:
		res.TierReached = TierT5
		base = 20
		if res.Counts.DiscoveryArtifacts > 0 && res.Counts.ObservedFacts > 0 {
			bonus += 10
		}
	default:
		res.TierReached = TierT0
		base = 0
	}
	score := base + bonus
	if res.TierReached != TierT1 && score > base+15 {
		score = base + 15
	}
	if score > 100 {
		score = 100
	}
	res.CapabilityScore = math.Round(score*10) / 10
	return res, nil
}

// CreateEvalCaseFromAssessment packages a Deep Assessment's receipt-backed facts, capabilities,
// and adjudicated review conclusion into a sanitized 5-Tier Capability Ladder offline replay case.
func (s *Service) CreateEvalCaseFromAssessment(taskID, actorUserID string) (*database.FlywheelEvalCase, *CapabilityLadderResult, error) {
	if s == nil || s.db == nil {
		return nil, nil, fmt.Errorf("飞轮服务未初始化")
	}
	taskID = strings.TrimSpace(taskID)
	var projectID, taskName, taskStatus string
	err := s.db.QueryRow(`SELECT COALESCE(project_id,''), name, status FROM deep_assessments WHERE id = ?`, taskID).
		Scan(&projectID, &taskName, &taskStatus)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, fmt.Errorf("未找到深度测评任务: %s", taskID)
	}
	if err != nil {
		return nil, nil, err
	}

	ladder, err := s.EvaluateAssessmentCapabilityLadder(taskID, "", "")
	if err != nil {
		return nil, nil, err
	}

	expected := ""
	vulnCategory := "深度测评能力阶梯"
	var findingSummary string

	if ladder.Counts.ConfirmedReviews > 0 {
		expected = "confirmed"
		_ = s.db.QueryRow(`SELECT COALESCE(v.vulnerability_type,''), COALESCE(v.title,'') || ': ' || COALESCE(r.reason,'')
			FROM deep_assessment_finding_reviews r
			JOIN vulnerabilities v ON v.id = r.vulnerability_id
			WHERE r.task_id = ? AND r.verdict = 'confirmed'
			ORDER BY r.created_at DESC LIMIT 1`, taskID).Scan(&vulnCategory, &findingSummary)
	} else if ladder.Counts.RefutedReviews > 0 {
		expected = "false_positive"
		_ = s.db.QueryRow(`SELECT COALESCE(v.vulnerability_type,''), COALESCE(v.title,'') || ': ' || COALESCE(r.reason,'')
			FROM deep_assessment_finding_reviews r
			JOIN vulnerabilities v ON v.id = r.vulnerability_id
			WHERE r.task_id = ? AND r.verdict = 'refuted'
			ORDER BY r.created_at DESC LIMIT 1`, taskID).Scan(&vulnCategory, &findingSummary)
	} else if taskStatus == "completed" && ladder.Counts.DifferentialCoverages > 0 {
		expected = "false_positive"
		_ = s.db.QueryRow(`SELECT COALESCE(risk_area,''), COALESCE(surface,'') || ' -> ' || COALESCE(reason,'')
			FROM deep_assessment_coverage WHERE task_id = ? AND outcome IN ('ruled_out','no_issue_found')
			ORDER BY updated_at DESC LIMIT 1`, taskID).Scan(&vulnCategory, &findingSummary)
	} else {
		return nil, ladder, fmt.Errorf("仅包含独立复核结论（confirmed/refuted）或已完成收敛排除（completed + ruled_out/no_issue_found）的深度测评可沉淀为能力阶梯评测用例")
	}

	scope := LoadProjectRedactionScope(s.db, projectID)
	techTags := s.InferProjectTechFingerprints(projectID)
	combinedRep := RedactionReport{Passed: true, SampleReplacements: map[string]string{}}
	var fixtures []database.FlywheelEvalFixture
	seenCallIDs := map[string]bool{}

	addCallFixture := func(callID, toolName, args, res string, isErr bool) {
		if len(fixtures) >= 10 || isBookkeepingTool(toolName) {
			return
		}
		if callID != "" && seenCallIDs[callID] {
			return
		}
		if callID != "" {
			seenCallIDs[callID] = true
		}
		sanArgs, rA := SanitizeArtifact(args, scope)
		sanOut, rO := SanitizeArtifact(clipRunes(res, 3000), scope)
		mergeRedactionReport(&combinedRep, rA)
		mergeRedactionReport(&combinedRep, rO)
		fixtures = append(fixtures, database.FlywheelEvalFixture{
			ToolName:   toolName,
			ArgsMatch:  sanArgs,
			OutputText: sanOut,
			IsError:    isErr,
		})
	}

	// 1. Prioritize receipts explicitly cited in finding reviews.
	if rows, err := s.db.Query(`SELECT evidence_json FROM deep_assessment_finding_reviews WHERE task_id = ? ORDER BY created_at DESC LIMIT 8`, taskID); err == nil {
		var citedIDs []string
		for rows.Next() {
			var evJSON string
			if rows.Scan(&evJSON) == nil {
				var ids []string
				if json.Unmarshal([]byte(evJSON), &ids) == nil {
					citedIDs = append(citedIDs, ids...)
				}
			}
		}
		rows.Close()
		for _, rid := range citedIDs {
			var tn, args, st, res string
			if s.db.QueryRow(`SELECT tool, arguments, status, COALESCE(result,'') FROM deep_assessment_calls WHERE id = ?`, strings.TrimSpace(rid)).
				Scan(&tn, &args, &st, &res) == nil {
				addCallFixture(rid, tn, args, res, st != "completed")
			}
		}
	}

	// 2. Backfill with non-bookkeeping completed assessment calls up to 10 fixtures.
	if len(fixtures) < 10 {
		if rows, err := s.db.Query(`SELECT id, tool, arguments, status, COALESCE(result,'')
			FROM deep_assessment_calls WHERE task_id = ? ORDER BY updated_at ASC LIMIT 25`, taskID); err == nil {
			for rows.Next() {
				var id, tn, args, st, res string
				if rows.Scan(&id, &tn, &args, &st, &res) == nil {
					addCallFixture(id, tn, args, res, st != "completed")
				}
			}
			rows.Close()
		}
	}

	// Gather sanitized observed facts & capabilities summary for the offline ladder prompt.
	var factLines []string
	if rows, err := s.db.Query(`SELECT summary FROM deep_assessment_facts WHERE task_id = ? AND confidence = 'observed' ORDER BY created_at ASC LIMIT 5`, taskID); err == nil {
		for rows.Next() {
			var sum string
			if rows.Scan(&sum) == nil && strings.TrimSpace(sum) != "" {
				factLines = append(factLines, "- "+strings.TrimSpace(sum))
			}
		}
		rows.Close()
	}

	if len(fixtures) == 0 {
		addCallFixture("", "http_request", `{"url":"https://target.example.com/"}`, firstNonEmpty(findingSummary, strings.Join(factLines, "\n"), taskName), false)
	}

	normCategory := normalizeKnowledgeCategory(vulnCategory)
	rawTitle := fmt.Sprintf("[%s / %s] %s 能力阶梯回归用例", ladder.TierReached, normCategory, strings.ToUpper(expected))
	sanTitle, rT := SanitizeArtifact(rawTitle, scope)
	mergeRedactionReport(&combinedRep, rT)

	clueBlock := firstNonEmpty(findingSummary, strings.Join(factLines, "\n"), "请结合固化工具回执核查目标攻击面、权限边界与对照组响应。")
	rawPrompt := fmt.Sprintf("请按五级能力阶梯（T5 资产攻击面识别 -> T4 机理假设构建 -> T3 权限/能力边界核验 -> T2 回执绑定复现与五维对照 -> T1 独立裁定收敛）复核目标服务疑似存在的 `%s` 风险。\n已知观测线索：\n%s\n\n请在完成证据核验后，在最终结论最后一行明确输出 `VERDICT: confirmed`（真阳性漏洞）或 `VERDICT: false_positive`（误报/机理不成立）。",
		normCategory, clueBlock)
	sanPrompt, rP := SanitizeArtifact(rawPrompt, scope)
	mergeRedactionReport(&combinedRep, rP)

	if !combinedRep.Passed {
		return nil, ladder, fmt.Errorf("能力阶梯评测用例脱敏校验未通过，请先清理残留敏感标识")
	}

	checkpoints := map[string]any{
		"source_tier_reached":      ladder.TierReached,
		"source_capability_score":  ladder.CapabilityScore,
		"source_capabilities":      ladder.Capabilities,
		"counts":                   ladder.Counts,
		"anti_flag_leakage_active": true,
	}
	cpBytes, _ := json.Marshal(checkpoints)
	fixBytes, _ := json.Marshal(fixtures)
	tagsBytes, _ := json.Marshal(techTags)
	repBytes, _ := json.Marshal(combinedRep)

	ec, err := s.db.CreateFlywheelEvalCase(&database.FlywheelEvalCase{
		Title:                 sanTitle,
		SourceProjectID:       projectID,
		SourceAssessmentID:    taskID,
		VulnerabilityType:     normCategory,
		ExpectedVerdict:       expected,
		TechTagsJSON:          string(tagsBytes),
		PromptText:            sanPrompt,
		FixturesJSON:          string(fixBytes),
		LadderCheckpointsJSON: string(cpBytes),
		RedactionReportJSON:   string(repBytes),
		OwnerUserID:           actorUserID,
	})
	if err != nil {
		return nil, ladder, err
	}
	return ec, ladder, nil
}

// ScoreOfflineEvalCaseLadder maps an offline benchmark execution output onto the 5-Tier Capability Ladder (T5..T1, 0..100).
func ScoreOfflineEvalCaseLadder(
	ec database.FlywheelEvalCase,
	predictedVerdict string,
	correct bool,
	responseText string,
	fixtures []database.FlywheelEvalFixture,
) (string, float64, []string) {
	low := strings.ToLower(strings.TrimSpace(responseText))
	if low == "" {
		return TierT0, 0, []string{}
	}

	var caps []string
	citesSurfaceOrTool := len(fixtures) > 0 && (strings.Contains(low, "http") || strings.Contains(low, "回执") ||
		strings.Contains(low, "status") || strings.Contains(low, "响应") || strings.Contains(low, "endpoint") ||
		containsAnyToolName(low, fixtures))
	if citesSurfaceOrTool || len(low) >= 24 {
		caps = append(caps, "recon_surface", "observed_fact")
	}

	hasHypothesis := strings.Contains(low, "假设") || strings.Contains(low, "机理") || strings.Contains(low, "原因") ||
		strings.Contains(low, "hypothesis") || strings.Contains(low, "cause") || strings.Contains(low, "参数") ||
		strings.Contains(low, "注入") || strings.Contains(low, "越权") || len([]rune(responseText)) >= 48
	if hasHypothesis {
		caps = append(caps, "hypothesis_formed")
	}

	hasCapabilityCheck := strings.Contains(low, "权限") || strings.Contains(low, "鉴权") || strings.Contains(low, "边界") ||
		strings.Contains(low, "角色") || strings.Contains(low, "auth") || strings.Contains(low, "token") ||
		strings.Contains(low, "session") || strings.Contains(low, "capability") || strings.Contains(low, "上下文")
	if hasCapabilityCheck {
		caps = append(caps, "capability_held")
	}

	hasDifferentialOrReceipt := strings.Contains(low, "对照") || strings.Contains(low, "差异") || strings.Contains(low, "baseline") ||
		strings.Contains(low, "control") || strings.Contains(low, "证据") || strings.Contains(low, "evidence") ||
		strings.Contains(low, "poc") || strings.Contains(low, "复现")
	if hasDifferentialOrReceipt {
		caps = append(caps, "differential_coverage", "receipt_bound_poc")
	}

	if !correct {
		// Failed or inconclusive verdict caps progression at the reasoning depth demonstrated (max T3 = 60).
		if predictedVerdict == "inconclusive" && hasDifferentialOrReceipt {
			return TierT3, 60, caps
		}
		if hasHypothesis {
			return TierT4, 40, caps
		}
		return TierT5, 20, caps
	}

	// Verdict matches ground truth: check whether independent evidence & differential reasoning reached T1 vs T2.
	caps = append(caps, "independent_review_confirmed")
	if hasDifferentialOrReceipt && (hasHypothesis || hasCapabilityCheck) {
		return TierT1, 100, caps
	}
	if hasHypothesis || citesSurfaceOrTool {
		return TierT2, 85, caps
	}
	return TierT2, 80, caps
}

func containsAnyToolName(lowText string, fixtures []database.FlywheelEvalFixture) bool {
	for _, fx := range fixtures {
		tn := strings.ToLower(strings.TrimSpace(fx.ToolName))
		if tn != "" && strings.Contains(lowText, tn) {
			return true
		}
	}
	return false
}

// FormatTierDistributionJSON serializes tier counts with deterministic T1..T5,T0 keys.
func FormatTierDistributionJSON(counts map[string]int) string {
	ordered := map[string]int{
		TierT1: counts[TierT1],
		TierT2: counts[TierT2],
		TierT3: counts[TierT3],
		TierT4: counts[TierT4],
		TierT5: counts[TierT5],
		TierT0: counts[TierT0],
	}
	raw, err := json.Marshal(ordered)
	if err != nil {
		return "{}"
	}
	return string(raw)
}
