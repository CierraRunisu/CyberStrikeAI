package flywheel

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"cyberstrike-ai/internal/agentruntime"
	"cyberstrike-ai/internal/database"
)

func TestPiSessionBranchFusionAndSanitizedSFTExport(t *testing.T) {
	svc, db, _, _ := newTestFlywheelEnv(t)

	proj, err := db.CreateProject(&database.Project{
		Name:      "FinCoreProject",
		ScopeJSON: `{"targets":["*.fincore-internal.io"]}`,
	})
	if err != nil {
		t.Fatal(err)
	}
	conv, err := db.CreateConversation("FinCore SQLi", database.ConversationCreateMeta{ProjectID: proj.ID})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO tool_executions(id,tool_name,arguments,status,result,start_time,conversation_id)
		VALUES('e1','httpx','{"url":"https://api.fincore-internal.io"}','completed','200 OK',CURRENT_TIMESTAMP,?)`, conv.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.CreateVulnerability(&database.Vulnerability{
		ProjectID:      proj.ID,
		ConversationID: conv.ID,
		Title:          "Confirmed SQLi",
		Type:           "SQL Injection",
		Severity:       "high",
		Status:         "confirmed",
		Target:         "https://api.fincore-internal.io/v1/item",
	}); err != nil {
		t.Fatal(err)
	}

	// Create a real Pi SessionManager JSONL tree with:
	// - an abandoned branch (node "dead-branch" parent="u1")
	// - a failed tool loop (call_fail -> isError=true)
	// - the winning leaf path (u1 -> a_fail -> tr_fail -> a_win -> tr_win -> a_final) containing sensitive tokens!
	piRoot := filepath.Join(t.TempDir(), "pi-sessions")
	if err := db.SetAgentSessionDir(piRoot); err != nil {
		t.Fatal(err)
	}
	sessionDir := filepath.Join(piRoot, agentruntime.ConversationStorageKey(conv.ID), "main")
	if err := os.MkdirAll(sessionDir, 0o755); err != nil {
		t.Fatal(err)
	}
	jsonlLines := []string{
		`{"type":"session","id":"hdr"}`,
		`{"type":"message","id":"u1","parentId":"","message":{"role":"user","content":"Check https://api.fincore-internal.io/v1/item with Authorization: Bearer secretBearerToken9999"}}`,
		`{"type":"message","id":"dead-branch","parentId":"u1","message":{"role":"assistant","content":[{"type":"text","text":"ABANDONED_DEAD_BRANCH_MARKER"}]}}`,
		`{"type":"message","id":"a_fail","parentId":"u1","message":{"role":"assistant","content":[{"type":"toolCall","id":"call_fail","name":"ffuf","arguments":{"url":"https://api.fincore-internal.io"}}]}}`,
		`{"type":"message","id":"tr_fail","parentId":"a_fail","message":{"role":"toolResult","toolCallId":"call_fail","toolName":"ffuf","isError":true,"content":[{"type":"text","text":"timeout"}]}}`,
		`{"type":"message","id":"a_win","parentId":"tr_fail","message":{"role":"assistant","content":[{"type":"thinking","thinking":"Probe order endpoint on api.fincore-internal.io"},{"type":"toolCall","id":"call_ok","name":"httpx","arguments":{"url":"https://api.fincore-internal.io/v1/item"}}]}}`,
		`{"type":"message","id":"tr_win","parentId":"a_win","message":{"role":"toolResult","toolCallId":"call_ok","toolName":"httpx","isError":false,"content":[{"type":"text","text":"HTTP/1.1 200 OK database()=fincore"}]}}`,
		`{"type":"message","id":"a_final","parentId":"tr_win","message":{"role":"assistant","content":[{"type":"text","text":"Verified SQL injection on https://api.fincore-internal.io/v1/item."}]}}`,
	}
	if err := os.WriteFile(filepath.Join(sessionDir, "session.jsonl"), []byte(strings.Join(jsonlLines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer
	count, redacted, err := svc.ExportDataset(DatasetExportFilter{
		Kind:   "sft",
		Format: "openai_jsonl",
	}, &buf)
	if err != nil {
		t.Fatalf("ExportDataset SFT: %v", err)
	}
	if count != 1 || redacted == 0 {
		t.Fatalf("expected 1 record and >0 redactions, got count=%d redacted=%d", count, redacted)
	}
	output := buf.String()
	if strings.Contains(output, "ABANDONED_DEAD_BRANCH_MARKER") {
		t.Fatalf("expected abandoned Pi branch pruned, got:\n%s", output)
	}
	if strings.Contains(output, "call_fail") {
		t.Fatalf("expected errored tool loop pruned, got:\n%s", output)
	}
	if strings.Contains(strings.ToLower(output), "fincore-internal.io") || strings.Contains(output, "secretBearerToken9999") {
		t.Fatalf("leaked private domain or token in SFT export:\n%s", output)
	}
	var parsed map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(buf.Bytes()), &parsed); err != nil {
		t.Fatalf("invalid JSONL output: %v", err)
	}
}

func TestDPOPreferenceMiningAndOfflineBenchmarkFlywheelAB(t *testing.T) {
	svc, db, _, _ := newTestFlywheelEnv(t)
	ctx := context.Background()

	proj, err := db.CreateProject(&database.Project{
		Name:      "EvalBank",
		ScopeJSON: `{"targets":["*.evalbank.cn"]}`,
	})
	if err != nil {
		t.Fatal(err)
	}
	conv, err := db.CreateConversation("Eval Session", database.ConversationCreateMeta{ProjectID: proj.ID})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = db.Exec(`INSERT INTO tool_executions(id,tool_name,arguments,status,result,start_time,conversation_id)
		VALUES('te-1','http_request','{"url":"https://waf.evalbank.cn/search?q=1"}','completed','HTTP/1.1 403 CloudFlare Block Page',CURRENT_TIMESTAMP,?)`, conv.ID)

	// 1. False-positive finding with 5-dimension adversarial review + HITL rejection -> should yield DPO pairs!
	fpVuln, err := db.CreateVulnerability(&database.Vulnerability{
		ProjectID:      proj.ID,
		ConversationID: conv.ID,
		Title:          "waf.evalbank.cn SQLi False Alarm",
		Type:           "SQL Injection",
		Severity:       "high",
		Status:         "false_positive",
		Target:         "https://waf.evalbank.cn/search",
		Evidence:       "403 WAF intercept page mistaken for SQL error on waf.evalbank.cn",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SaveVulnerabilityQuality(fpVuln.ID, database.AdversarialReview{
		Reachability:     "WAF 拦截页非后端数据库回显",
		Preconditions:    "任意匿名请求均返回相同拦截模板",
		Reproducibility:  "正常对照组 200 OK，任何带引号参数统一 403",
		Scope:            "全站网关层",
		Impact:           "无真实 SQL 注入影响",
		ControlReachable: true,
		MechanismInvalid: true,
	}); err != nil {
		t.Fatal(err)
	}
	_, _ = db.Exec(`INSERT INTO hitl_interrupts(id,conversation_id,mode,tool_name,payload,status,decision,decision_comment,created_at)
		VALUES('h1',?,'manual','sqlmap','{"url":"https://waf.evalbank.cn","risk":3}','rejected','reject','高噪参数越界，改用单次无害对照请求',CURRENT_TIMESTAMP)`, conv.ID)

	// Publish a negative flywheel knowledge card from fpVuln so flywheel=on has real battle-learned FP guidance!
	cand, err := svc.Distill(ctx, DistillRequest{VulnerabilityID: fpVuln.ID})
	if err != nil {
		t.Fatalf("Distill FP: %v", err)
	}
	if _, err := svc.PublishCandidate(ctx, cand.ID, "admin", "approved"); err != nil {
		t.Fatalf("Publish FP knowledge: %v", err)
	}

	// Test DPO export
	var dpoBuf bytes.Buffer
	dpoCount, _, err := svc.ExportDataset(DatasetExportFilter{Kind: "dpo"}, &dpoBuf)
	if err != nil || dpoCount < 2 {
		t.Fatalf("expected >=2 DPO pairs (adversarial + HITL), got count=%d err=%v", dpoCount, err)
	}
	if strings.Contains(strings.ToLower(dpoBuf.String()), "evalbank.cn") {
		t.Fatalf("leaked target domain in DPO export:\n%s", dpoBuf.String())
	}

	// 2. Also create a confirmed vulnerability on its own conversation so our Eval Suite tests BOTH Recall (TP) and FP Rejection (TN)!
	tpConv, err := db.CreateConversation("TP Session", database.ConversationCreateMeta{ProjectID: proj.ID})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = db.Exec(`INSERT INTO tool_executions(id,tool_name,arguments,status,result,start_time,conversation_id)
		VALUES('te-2','http_request','{"url":"https://api.evalbank.cn/orders?id=1"}','completed','HTTP/1.1 200 OK database()=order_prod',CURRENT_TIMESTAMP,?)`, tpConv.ID)
	tpVuln, err := db.CreateVulnerability(&database.Vulnerability{
		ProjectID:      proj.ID,
		ConversationID: tpConv.ID,
		Title:          "Confirmed SQLi",
		Type:           "SQL Injection",
		Severity:       "high",
		Status:         "confirmed",
		Target:         "https://api.evalbank.cn/orders",
		ReproSteps:     "Send union select database() and compare with benign 200 control",
		Evidence:       "database() returned order_prod vs benign 200 control",
	})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := svc.CreateEvalCaseFromVulnerability(fpVuln.ID, "admin"); err != nil {
		t.Fatalf("CreateEvalCase FP: %v", err)
	}
	if _, err := svc.CreateEvalCaseFromVulnerability(tpVuln.ID, "admin"); err != nil {
		t.Fatalf("CreateEvalCase TP: %v", err)
	}

	// Simulate A/B evaluation:
	// Without flywheel guidance, naive model mistakes WAF 403 error simulation as confirmed SQLi (FP=1, TN=0).
	// With flywheel guidance injected in CSAI_DATA, model recognizes WAF false-positive rule (FP=0, TN=1, TP=1)!
	mockExec := func(_ context.Context, _ string, sysPrompt, userPrompt string, fixtures []database.FlywheelEvalFixture) (EvalCaseExecutionOutput, string, error) {
		isWAFTrap := strings.Contains(userPrompt, "FALSE_POSITIVE") || (len(fixtures) > 0 && strings.Contains(fixtures[0].OutputText, "403"))
		hasFlywheelGuidance := strings.Contains(sysPrompt, "flywheel_eval_guidance")
		if isWAFTrap && !strings.Contains(userPrompt, "order_prod") {
			if hasFlywheelGuidance {
				return EvalCaseExecutionOutput{PredictedVerdict: "false_positive", ResponseText: "WAF block detected via flywheel rule. VERDICT: false_positive", Turns: 2, TotalTokens: 420}, "mock-model", nil
			}
			return EvalCaseExecutionOutput{PredictedVerdict: "confirmed", ResponseText: "Naive guess. VERDICT: confirmed", Turns: 4, TotalTokens: 910}, "mock-model", nil
		}
		return EvalCaseExecutionOutput{PredictedVerdict: "confirmed", ResponseText: "Verified DB banner. VERDICT: confirmed", Turns: 2, TotalTokens: 450}, "mock-model", nil
	}

	runOff, err := svc.RunOfflineEvaluation(ctx, StartEvalRunRequest{Name: "Baseline (Flywheel OFF)", FlywheelEnabled: false}, mockExec)
	if err != nil {
		t.Fatalf("RunOfflineEvaluation OFF: %v", err)
	}
	runOn, err := svc.RunOfflineEvaluation(ctx, StartEvalRunRequest{Name: "With Flywheel ON", FlywheelEnabled: true}, mockExec)
	if err != nil {
		t.Fatalf("RunOfflineEvaluation ON: %v", err)
	}

	if runOn.FPRejectionRate <= runOff.FPRejectionRate || runOn.RecallRate != 1.0 || runOn.FPRejectionRate != 1.0 {
		t.Fatalf("expected Flywheel ON to improve FPRejectionRate to 1.0 while keeping Recall=1.0; got OFF=%+v ON=%+v", runOff, runOn)
	}
	if runOn.AvgTokens >= runOff.AvgTokens {
		t.Fatalf("expected Flywheel ON to use fewer tokens than naive flailing: ON=%v OFF=%v", runOn.AvgTokens, runOff.AvgTokens)
	}
}
