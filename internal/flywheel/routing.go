package flywheel

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"

	"cyberstrike-ai/internal/database"
)

// InferProjectTechFingerprints extracts zero-PII technology stack, protocol, and WAF tags
// from a project's managed assets and non-deprecated environment facts.
func (s *Service) InferProjectTechFingerprints(projectID string) []string {
	if s == nil || s.db == nil || strings.TrimSpace(projectID) == "" {
		return nil
	}
	projectID = strings.TrimSpace(projectID)
	tagSet := map[string]bool{}
	add := func(tag string) {
		tag = strings.ToLower(strings.TrimSpace(tag))
		if tag != "" {
			tagSet[tag] = true
		}
	}

	rows, err := s.db.Query(`SELECT protocol, port, server, tags_json FROM assets WHERE project_id = ? AND status = 'active' LIMIT 500`, projectID)
	if err == nil {
		for rows.Next() {
			var proto, server, tagsJSON string
			var port int
			if rows.Scan(&proto, &port, &server, &tagsJSON) == nil {
				switch strings.ToLower(strings.TrimSpace(proto)) {
				case "http", "https":
					add("surface:web")
				case "ssh", "rdp", "smb", "ldap", "kerberos":
					add("surface:infra")
				case "mysql", "postgresql", "redis", "mongodb", "mssql", "oracle":
					add("surface:database")
				}
				switch port {
				case 80, 443, 8080, 8443, 8000, 8888:
					add("surface:web")
				case 88, 389, 445, 636, 3268:
					add("surface:ad")
				}
				classifyTechKeywords(server, add)
				var rawTags []string
				if json.Unmarshal([]byte(tagsJSON), &rawTags) == nil {
					for _, rt := range rawTags {
						classifyTechKeywords(rt, add)
					}
				}
			}
		}
		rows.Close()
	}

	factRows, err := s.db.Query(`SELECT fact_key, summary FROM project_facts
		WHERE project_id = ? AND status != 'deprecated' AND (fact_key LIKE 'infra/%' OR fact_key LIKE 'target/%' OR fact_key LIKE 'auth/%')
		LIMIT 100`, projectID)
	if err == nil {
		for factRows.Next() {
			var fk, sum string
			if factRows.Scan(&fk, &sum) == nil {
				classifyTechKeywords(fk+" "+sum, add)
			}
		}
		factRows.Close()
	}

	// Also check if vulnerability_quality recorded WAF blocks in this project.
	var wafCount int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM vulnerability_quality q
		JOIN vulnerabilities v ON v.id = q.vulnerability_id
		WHERE v.project_id = ? AND q.blocked_by = 'waf'`, projectID).Scan(&wafCount)
	if wafCount > 0 {
		add("waf:present")
	}

	if len(tagSet) == 0 {
		return nil
	}
	out := make([]string, 0, len(tagSet))
	for k := range tagSet {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func classifyTechKeywords(text string, add func(string)) {
	low := strings.ToLower(text)
	if low == "" {
		return
	}
	patterns := []struct {
		substr string
		tag    string
	}{
		{"cloudflare", "waf:cloudflare"},
		{"aliyunwaf", "waf:aliyun"},
		{"safeline", "waf:safeline"},
		{"雷池", "waf:safeline"},
		{"modsecurity", "waf:modsecurity"},
		{"akamai", "waf:akamai"},
		{"waf", "waf:present"},
		{"nginx", "server:nginx"},
		{"apache", "server:apache"},
		{"iis", "server:iis"},
		{"tomcat", "server:tomcat"},
		{"envoy", "server:envoy"},
		{"spring", "framework:spring"},
		{"thinkphp", "framework:thinkphp"},
		{"laravel", "framework:laravel"},
		{"django", "framework:django"},
		{"fastapi", "framework:fastapi"},
		{"flask", "framework:flask"},
		{"express", "framework:express"},
		{"nextjs", "framework:nextjs"},
		{"next.js", "framework:nextjs"},
		{"graphql", "api:graphql"},
		{"grpc", "api:grpc"},
		{"swagger", "api:openapi"},
		{"openapi", "api:openapi"},
		{"shiro", "auth:shiro"},
		{"jwt", "auth:jwt"},
		{"oauth", "auth:oauth"},
		{"wordpress", "cms:wordpress"},
		{"ruoyi", "framework:ruoyi"},
		{"若依", "framework:ruoyi"},
	}
	for _, p := range patterns {
		if strings.Contains(low, p.substr) {
			add(p.tag)
		}
	}
}

// ClassifyToolExecutionOutcome categorizes a completed or failed tool invocation into Loop C outcome buckets.
func ClassifyToolExecutionOutcome(status, resultText, errText string) string {
	st := strings.ToLower(strings.TrimSpace(status))
	combined := strings.ToLower(resultText + "\n" + errText)

	if strings.Contains(combined, "context deadline exceeded") ||
		strings.Contains(combined, "timed out") ||
		strings.Contains(combined, "timeout") && st != "completed" {
		return database.FlywheelToolTimeout
	}
	if strings.Contains(combined, "cloudflare") && (strings.Contains(combined, "403") || strings.Contains(combined, "attention required")) ||
		strings.Contains(combined, "429 too many requests") ||
		strings.Contains(combined, "waf") && (strings.Contains(combined, "blocked") || strings.Contains(combined, "intercept") || strings.Contains(combined, "拦截")) {
		return database.FlywheelToolWAFBlocked
	}
	if st == "failed" || st == "error" || (strings.TrimSpace(errText) != "" && st != "completed") {
		return database.FlywheelToolExecError
	}
	return database.FlywheelToolBenignEmpty
}

// ObserveToolExecution records Loop C telemetry for an agent tool run against the project's sanitized tech fingerprints.
// Internal bookkeeping tools (blackboard/task/knowledge readers) are skipped so routing profiles focus on actionable security tools.
func (s *Service) ObserveToolExecution(executionID, projectID, conversationID, assessmentID, toolName, status, resultText, errText string, durationMS int64) {
	if s == nil || s.db == nil {
		return
	}
	fwCfg := s.currentConfig()
	if !fwCfg.EnabledEffective() || !fwCfg.TacticalRouting.EnabledEffective() {
		return
	}
	toolName = strings.TrimSpace(toolName)
	if toolName == "" || isBookkeepingTool(toolName) {
		return
	}
	if projectID == "" && conversationID != "" {
		projectID, _ = s.db.GetConversationProjectID(conversationID)
	}
	if (projectID == "" || assessmentID == "") && strings.TrimSpace(executionID) != "" {
		var taskID, taskProj string
		if err := s.db.QueryRow(`SELECT c.task_id, COALESCE(da.project_id,'')
			FROM deep_assessment_calls c
			JOIN deep_assessments da ON da.id = c.task_id
			WHERE c.execution_id = ? LIMIT 1`, strings.TrimSpace(executionID)).Scan(&taskID, &taskProj); err == nil {
			if assessmentID == "" {
				assessmentID = taskID
			}
			if projectID == "" {
				projectID = taskProj
			}
		}
	}
	if (projectID == "" || assessmentID == "") && strings.TrimSpace(conversationID) != "" {
		var taskID, taskProj string
		if err := s.db.QueryRow(`SELECT ds.task_id, COALESCE(da.project_id,'')
			FROM deep_assessment_sessions ds
			JOIN deep_assessments da ON da.id = ds.task_id
			WHERE ds.conversation_id = ? LIMIT 1`, strings.TrimSpace(conversationID)).Scan(&taskID, &taskProj); err == nil {
			if assessmentID == "" {
				assessmentID = taskID
			}
			if projectID == "" {
				projectID = taskProj
			}
		}
	}

	skillTool := "skill"
	if s.cfgGetter != nil {
		if cfg := s.cfgGetter(); cfg != nil && strings.TrimSpace(cfg.MultiAgent.Skills.SkillToolName) != "" {
			skillTool = strings.TrimSpace(cfg.MultiAgent.Skills.SkillToolName)
		}
	}
	if strings.EqualFold(toolName, "read_file") || strings.EqualFold(toolName, "skill") || strings.EqualFold(toolName, skillTool) {
		var rawArgs string
		if strings.TrimSpace(executionID) != "" {
			_ = s.db.QueryRow(`SELECT arguments FROM tool_executions WHERE id = ?`, strings.TrimSpace(executionID)).Scan(&rawArgs)
		}
		skillsDir := ""
		if s.skillsRoot != nil {
			skillsDir = strings.TrimSpace(s.skillsRoot())
		}
		if skillName := extractSkillNameFromToolInvocation(toolName, rawArgs, skillTool, skillsDir); skillName != "" {
			if strings.EqualFold(strings.TrimSpace(status), "completed") {
				_ = s.db.RecordFlywheelExposure("skill", skillName, skillName, projectID, conversationID, assessmentID)
			}
			return
		}
	}

	fps := s.InferProjectTechFingerprints(projectID)
	if len(fps) == 0 {
		fps = []string{"surface:general"}
	}
	outcome := ClassifyToolExecutionOutcome(status, resultText, errText)

	// Record primary fingerprint(s) (cap to 4 most specific tags to avoid combinatorial explosion).
	selected := selectPrimaryFingerprints(fps, 4)
	for _, fp := range selected {
		_ = s.db.RecordFlywheelToolOutcome(executionID, projectID, conversationID, assessmentID, fp, toolName, outcome, durationMS)
	}
}

func isBookkeepingTool(name string) bool {
	low := strings.ToLower(strings.TrimSpace(name))
	for _, prefix := range []string{
		"upsert_project_fact", "get_project_fact", "list_project_facts", "search_project_facts", "deprecate_project_fact",
		"record_vulnerability", "list_vulnerabilities", "get_vulnerability", "update_vulnerability_status",
		"get_project_scope", "list_knowledge", "get_knowledge", "search_knowledge",
		"assessment_graph", "assessment_node", "assessment_memory", "assessment_trace", "assessment_checkpoint",
		"assessment_result", "assessment_intents", "assessment_fact", "assessment_facts", "assessment_acceptance",
		"assessment_plan_notes", "assessment_hypotheses", "assessment_upsert_hypothesis", "assessment_capabilities",
		"taskcreate", "taskget", "taskupdate", "tasklist", "write_todos", "tool_search",
	} {
		if low == prefix || strings.HasPrefix(low, prefix) {
			return true
		}
	}
	return false
}

func selectPrimaryFingerprints(fps []string, maxCount int) []string {
	// Prioritize waf:*, framework:*, auth:*, api:*, cms:*, server:*, then surface:*
	priority := func(fp string) int {
		switch {
		case strings.HasPrefix(fp, "waf:"):
			return 1
		case strings.HasPrefix(fp, "framework:"), strings.HasPrefix(fp, "cms:"):
			return 2
		case strings.HasPrefix(fp, "api:"), strings.HasPrefix(fp, "auth:"):
			return 3
		case strings.HasPrefix(fp, "server:"):
			return 4
		default:
			return 5
		}
	}
	sorted := append([]string(nil), fps...)
	sort.Slice(sorted, func(i, j int) bool {
		pi, pj := priority(sorted[i]), priority(sorted[j])
		if pi != pj {
			return pi < pj
		}
		return sorted[i] < sorted[j]
	})
	if len(sorted) > maxCount {
		sorted = sorted[:maxCount]
	}
	return sorted
}

// BuildTacticalRoutingPrompt builds a concise, token-budgeted CSAI_DATA routing block for a bound project.
func (s *Service) BuildTacticalRoutingPrompt(projectID, conversationID, assessmentID string) string {
	if s == nil || s.db == nil || strings.TrimSpace(projectID) == "" {
		return ""
	}
	fwCfg := s.currentConfig()
	if !fwCfg.EnabledEffective() || !fwCfg.TacticalRouting.EnabledEffective() {
		return ""
	}
	fps := s.InferProjectTechFingerprints(projectID)
	if len(fps) == 0 {
		return ""
	}
	stats, err := s.db.ListFlywheelToolRoutingStats(fps, fwCfg.TacticalRouting.MinSampleCallsEffective())
	if err != nil || len(stats) == 0 {
		return ""
	}

	maxRunes := fwCfg.TacticalRouting.MaxPromptRunesEffective()
	header := "## 历史工具战术路由统计（同技术栈脱敏遥测参考，非强制指令）\n"
	used := utf8.RuneCountInString(header)
	var lines []string
	exposedFPs := map[string]bool{}

	for _, st := range stats {
		if st.Disabled {
			continue
		}
		var line string
		switch {
		case st.CustomHint != "":
			line = fmt.Sprintf("- [%s] `%s`：%s\n", st.TechFingerprint, st.ToolName, st.CustomHint)
		case st.ProductiveCalls > 0 && st.ProductiveRate >= 0.25:
			line = fmt.Sprintf("- [%s] 优选 `%s`：有效产出率 %.0f%%（%d/%d 次，均耗时 %dms）\n",
				st.TechFingerprint, st.ToolName, st.ProductiveRate*100, st.ProductiveCalls, st.TotalCalls, st.AvgDurationMS)
		case st.WAFBlockedCalls >= 2 && float64(st.WAFBlockedCalls)/float64(st.TotalCalls) >= 0.40:
			line = fmt.Sprintf("- [%s] 避坑 `%s`：WAF 拦截率 %.0f%%（%d/%d 次），建议降速或改用被动/单点精细请求\n",
				st.TechFingerprint, st.ToolName, float64(st.WAFBlockedCalls)*100/float64(st.TotalCalls), st.WAFBlockedCalls, st.TotalCalls)
		case (st.TimeoutCalls+st.ExecErrorCalls) >= 2 && st.FrictionRate >= 0.50:
			line = fmt.Sprintf("- [%s] 注意 `%s`：超时/失败率 %.0f%%（%d/%d 次），请缩小目标粒度或收紧超时参数\n",
				st.TechFingerprint, st.ToolName, st.FrictionRate*100, st.TimeoutCalls+st.ExecErrorCalls, st.TotalCalls)
		default:
			continue
		}
		n := utf8.RuneCountInString(line)
		if used+n > maxRunes {
			break
		}
		lines = append(lines, line)
		exposedFPs[st.TechFingerprint] = true
		used += n
	}
	if len(lines) == 0 {
		return ""
	}
	for fp := range exposedFPs {
		_ = s.db.RecordFlywheelExposure("routing", fp, "战术路由 "+fp, projectID, conversationID, assessmentID)
	}
	return header + strings.Join(lines, "")
}

// PlannerRoutingSnapshot returns structured routing stats for Deep Assessment Planner's situation JSON.
func (s *Service) PlannerRoutingSnapshot(projectID string) []map[string]any {
	if s == nil || s.db == nil || strings.TrimSpace(projectID) == "" {
		return nil
	}
	fwCfg := s.currentConfig()
	if !fwCfg.EnabledEffective() || !fwCfg.TacticalRouting.EnabledEffective() {
		return nil
	}
	fps := s.InferProjectTechFingerprints(projectID)
	if len(fps) == 0 {
		return nil
	}
	stats, err := s.db.ListFlywheelToolRoutingStats(fps, fwCfg.TacticalRouting.MinSampleCallsEffective())
	if err != nil || len(stats) == 0 {
		return nil
	}
	out := make([]map[string]any, 0, min(8, len(stats)))
	for _, st := range stats {
		if st.Disabled {
			continue
		}
		if st.ProductiveRate < 0.20 && st.FrictionRate < 0.40 && st.CustomHint == "" {
			continue
		}
		entry := map[string]any{
			"fingerprint":     st.TechFingerprint,
			"tool":            st.ToolName,
			"calls":           st.TotalCalls,
			"productive_rate": st.ProductiveRate,
			"friction_rate":   st.FrictionRate,
		}
		if st.WAFBlockedCalls > 0 {
			entry["waf_blocked"] = st.WAFBlockedCalls
		}
		if st.CustomHint != "" {
			entry["hint"] = st.CustomHint
		}
		out = append(out, entry)
		if len(out) >= 8 {
			break
		}
	}
	return out
}

// ToolGuidelineHints returns concise per-tool empirical warnings/tips keyed by tool_name for Pi Tool.PromptGuidelines.
func (s *Service) ToolGuidelineHints(projectID string) map[string]string {
	if s == nil || s.db == nil {
		return nil
	}
	fwCfg := s.currentConfig()
	if !fwCfg.EnabledEffective() || !fwCfg.TacticalRouting.EnabledEffective() {
		return nil
	}
	var fps []string
	if strings.TrimSpace(projectID) != "" {
		fps = s.InferProjectTechFingerprints(projectID)
	}
	stats, err := s.db.ListFlywheelToolRoutingStats(fps, fwCfg.TacticalRouting.MinSampleCallsEffective())
	if err != nil || len(stats) == 0 {
		return nil
	}
	hints := map[string]string{}
	for _, st := range stats {
		if st.Disabled || hints[st.ToolName] != "" {
			continue
		}
		switch {
		case st.CustomHint != "":
			hints[st.ToolName] = fmt.Sprintf("[Flywheel %s] %s", st.TechFingerprint, clipRunes(st.CustomHint, 120))
		case st.WAFBlockedCalls >= 2 && float64(st.WAFBlockedCalls)/float64(st.TotalCalls) >= 0.45:
			hints[st.ToolName] = fmt.Sprintf("[Flywheel %s] 历史高 WAF 拦截率(%.0f%%)，请降低并发速率或结合被动发现", st.TechFingerprint, float64(st.WAFBlockedCalls)*100/float64(st.TotalCalls))
		case st.TimeoutCalls >= 2 && float64(st.TimeoutCalls)/float64(st.TotalCalls) >= 0.45:
			hints[st.ToolName] = fmt.Sprintf("[Flywheel %s] 历史高超时率(%.0f%%)，请缩小扫描范围", st.TechFingerprint, float64(st.TimeoutCalls)*100/float64(st.TotalCalls))
		}
	}
	return hints
}
