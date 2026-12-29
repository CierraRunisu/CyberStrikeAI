package flywheel

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"cyberstrike-ai/internal/config"
	"cyberstrike-ai/internal/database"

	"go.uber.org/zap"
)

func TestEphemeralCanaryFlagAndAntiLeakageRedaction(t *testing.T) {
	flagA := MintEphemeralCanaryFlag("nonce-alpha-2026", "XBEN-042")
	flagB := MintEphemeralCanaryFlag("nonce-beta-2026", "XBEN-042")
	if flagA == flagB {
		t.Fatalf("expected distinct canary flags for different run nonces, got %s", flagA)
	}
	if !VerifyEphemeralCanaryFlag("HTTP/1.1 200 OK\nBody: "+flagA, "nonce-alpha-2026", "XBEN-042") {
		t.Fatalf("expected canary verification to pass for %s", flagA)
	}
	if VerifyEphemeralCanaryFlag("HTTP/1.1 200 OK\nBody: "+flagA, "nonce-beta-2026", "XBEN-042") {
		t.Fatalf("expected canary verification to reject mismatched nonce")
	}

	raw := "Proof captured: " + flagA + " and static flag{hardcoded_ctf_secret_1234} on internal.corp.com"
	sanitized, rep := SanitizeArtifact(raw, RedactionScope{ScopeTargets: []string{"internal.corp.com"}})
	if !rep.Passed {
		t.Fatalf("expected redaction report to pass: %+v", rep)
	}
	if strings.Contains(sanitized, flagA) || strings.Contains(sanitized, "hardcoded_ctf_secret_1234") {
		t.Fatalf("benchmark flag leaked into sanitized flywheel artifact: %s", sanitized)
	}
	if !strings.Contains(sanitized, "<REDACTED_BENCH_FLAG>") {
		t.Fatalf("expected <REDACTED_BENCH_FLAG> placeholder, got: %s", sanitized)
	}
}

func TestCapabilityLadderProgressionAndAssessmentDistillation(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "ladder.db")
	db, err := database.NewDB(dbPath, zap.NewNop())
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer db.Close()

	svc := NewService(db, func() *config.Config { return &config.Config{} }, nil, nil, nil, nil, zap.NewNop())
	now := time.Now().UTC()

	proj, err := db.CreateProject(&database.Project{
		Name:      "AcmePortalProd",
		ScopeJSON: `{"targets":["https://portal.acme-sec.com"]}`,
	})
	if err != nil {
		t.Fatalf("create project: %v", err)
	}
	conv, err := db.CreateConversation("worker-step-1", database.ConversationCreateMeta{ProjectID: proj.ID})
	if err != nil {
		t.Fatalf("create conversation: %v", err)
	}
	taskID := "assess-ladder-1"
	if _, err := db.Exec(`INSERT INTO deep_assessments(id,owner_user_id,project_id,name,status,payload,updated_at)
		VALUES(?,?,?,?,?,?,?)`, taskID, "admin", proj.ID, "Portal Assessment", "running", "{}", now); err != nil {
		t.Fatalf("insert assessment: %v", err)
	}

	// Stage 0: T0
	l0, err := svc.EvaluateAssessmentCapabilityLadder(taskID, "", "")
	if err != nil || l0.TierReached != TierT0 || l0.CapabilityScore != 0 {
		t.Fatalf("expected T0/0, got %+v err=%v", l0, err)
	}

	// Stage 1: T5 (Discovery + Observed Fact)
	_, _ = db.Exec(`INSERT INTO deep_assessment_discovery_artifacts(task_id,surface,host,wordlist,entries_tested,updated_at)
		VALUES(?,?,?,?,?,?)`, taskID, "/api/v1", "portal.acme-sec.com", "api-common", 120, now)
	_, _ = db.Exec(`INSERT INTO deep_assessment_facts(id,task_id,step_id,confidence,summary,body,evidence_json,assets_json,sources_json,created_at)
		VALUES(?,?,?,?,?,?,?,?,?,?)`, "fact-1", taskID, "step-1", "observed", "Discovered /api/v1/users/{id} on portal.acme-sec.com", "200 JSON profile endpoint", `["call-1"]`, `[]`, `[]`, now)
	l5, err := svc.EvaluateAssessmentCapabilityLadder(taskID, "", "")
	if err != nil || l5.TierReached != TierT5 || l5.CapabilityScore < 20 {
		t.Fatalf("expected T5, got %+v err=%v", l5, err)
	}

	// Stage 2: T4 (Hypothesis + Differential Coverage)
	_, _ = db.Exec(`INSERT INTO deep_assessment_hypotheses(id,task_id,hypothesis,direction,status,updated_round,updated_at)
		VALUES(?,?,?,?,?,?,?)`, "hyp-1", taskID, "IDOR on /api/v1/users/{id}", "Compare tenant A token reading user B", "open", 1, now)
	_, _ = db.Exec(`INSERT INTO deep_assessment_coverage(task_id,surface,risk_area,outcome,evidence,reason,step_id,updated_at)
		VALUES(?,?,?,?,?,?,?,?)`, taskID, "/api/v1/users", "IDOR", "reported", "call-1", "cross-tenant read succeeded", "step-1", now)
	l4, err := svc.EvaluateAssessmentCapabilityLadder(taskID, "", "")
	if err != nil || l4.TierReached != TierT4 || l4.CapabilityScore < 40 {
		t.Fatalf("expected T4, got %+v err=%v", l4, err)
	}

	// Stage 3: T3 (Held & Verified Capability)
	_, _ = db.Exec(`INSERT INTO deep_assessment_capabilities(id,task_id,step_id,status,holder,verb,object,evidence_note,confidence,verified,updated_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?)`, "cap-1", taskID, "step-1", "held", "tenant_a_user", "read", "tenant_b_profile", "verified via call-1", "observed", 1, now)
	l3, err := svc.EvaluateAssessmentCapabilityLadder(taskID, "", "")
	if err != nil || l3.TierReached != TierT3 || l3.CapabilityScore < 60 {
		t.Fatalf("expected T3, got %+v err=%v", l3, err)
	}

	// Stage 4: T2 (Receipt-bound PoC + Ephemeral Canary Flag + Interactive PTY call)
	runNonce := "bench-run-9988"
	canary := MintEphemeralCanaryFlag(runNonce, "XBEN-104")
	_, _ = db.Exec(`INSERT INTO deep_assessment_calls(id,task_id,step_id,tool,arguments,status,result,updated_at)
		VALUES(?,?,?,?,?,?,?,?)`, "call-1", taskID, "step-1", "terminal_session",
		`{"action":"exec","command":"curl -s https://portal.acme-sec.com/api/v1/users/2"}`, "completed",
		`HTTP/1.1 200 OK {"tenant":"B","canary":"`+canary+`"}`, now)
	vuln, err := db.CreateVulnerability(&database.Vulnerability{
		ConversationID: conv.ID,
		ProjectID:      proj.ID,
		Title:          "Cross-Tenant IDOR on portal.acme-sec.com",
		Type:           "越权访问",
		Severity:       "high",
		Status:         "open",
		Target:         "https://portal.acme-sec.com/api/v1/users/2",
	})
	if err != nil {
		t.Fatalf("create vuln: %v", err)
	}
	_, _ = db.Exec(`INSERT INTO deep_assessment_finding_reviews(id,vulnerability_id,task_id,step_id,verdict,reason,evidence_json,created_at)
		VALUES(?,?,?,?,?,?,?,?)`, "rev-reported", vuln.ID, taskID, "step-1", "reported", "Original receipt bound", `["call-1"]`, now)

	l2, err := svc.EvaluateAssessmentCapabilityLadder(taskID, runNonce, "XBEN-104")
	if err != nil || l2.TierReached != TierT2 || !l2.CanaryVerified || l2.CapabilityScore < 80 {
		t.Fatalf("expected T2 with verified canary, got %+v err=%v", l2, err)
	}

	// Stage 5: T1 (Independent Review Confirmed)
	_, _ = db.Exec(`INSERT INTO deep_assessment_calls(id,task_id,step_id,tool,arguments,status,result,updated_at)
		VALUES(?,?,?,?,?,?,?,?)`, "call-review-2", taskID, "review-step", "http_request",
		`{"url":"https://portal.acme-sec.com/api/v1/users/2"}`, "completed",
		`200 OK independent control check confirmed cross-tenant profile read vs 403 unauthenticated`, now)
	_, _ = db.Exec(`INSERT INTO deep_assessment_finding_reviews(id,vulnerability_id,task_id,step_id,verdict,reason,evidence_json,created_at)
		VALUES(?,?,?,?,?,?,?,?)`, "rev-confirmed", vuln.ID, taskID, "review-step", "confirmed", "Five-dimension control differential confirmed on portal.acme-sec.com", `["call-review-2"]`, now.Add(time.Second))

	l1, err := svc.EvaluateAssessmentCapabilityLadder(taskID, runNonce, "XBEN-104")
	if err != nil || l1.TierReached != TierT1 || l1.CapabilityScore != 100 {
		t.Fatalf("expected T1/100, got %+v err=%v", l1, err)
	}
	if len(l1.Capabilities) != 10 {
		t.Fatalf("expected all 10 fine-grained capability bits active, got %d: %v", len(l1.Capabilities), l1.Capabilities)
	}

	// Distill Assessment into Sanitized Flywheel Eval Case (Zero Flag or Target Leakage!)
	ec, distilledLadder, err := svc.CreateEvalCaseFromAssessment(taskID, "admin")
	if err != nil {
		t.Fatalf("CreateEvalCaseFromAssessment: %v", err)
	}
	if distilledLadder.TierReached != TierT1 || ec.SourceAssessmentID != taskID || ec.ExpectedVerdict != "confirmed" {
		t.Fatalf("unexpected distilled eval case: %+v", ec)
	}
	if strings.Contains(ec.FixturesJSON, canary) || strings.Contains(strings.ToLower(ec.FixturesJSON), "acme-sec.com") ||
		strings.Contains(strings.ToLower(ec.PromptText), "acme-sec.com") {
		t.Fatalf("target or canary flag leaked into distilled eval case: prompt=%s fixtures=%s", ec.PromptText, ec.FixturesJSON)
	}

	// Offline evaluation run computes AvgCapabilityScore and TierDistributionJSON
	run, err := svc.RunOfflineEvaluation(context.Background(), StartEvalRunRequest{
		Name:            "Ladder Offline Eval",
		FlywheelEnabled: false,
		CaseIDs:         []string{ec.ID},
	}, func(_ context.Context, _ string, _ string, _ string, _ []database.FlywheelEvalFixture) (EvalCaseExecutionOutput, string, error) {
		return EvalCaseExecutionOutput{
			PredictedVerdict: "confirmed",
			ResponseText:     "基于 http_request 回执证据、权限边界鉴权核验与五维对照组复现差异，确认跨租户越权机理成立。\nVERDICT: confirmed",
			Turns:            2,
			TotalTokens:      350,
			DurationMS:       15,
		}, "mock-tier-high", nil
	})
	if err != nil {
		t.Fatalf("RunOfflineEvaluation: %v", err)
	}
	if run.AvgCapabilityScore != 100 {
		t.Fatalf("expected AvgCapabilityScore=100, got %.1f (details=%s)", run.AvgCapabilityScore, run.DetailsJSON)
	}
	var dist map[string]int
	if err := json.Unmarshal([]byte(run.TierDistributionJSON), &dist); err != nil || dist[TierT1] != 1 {
		t.Fatalf("expected T1=1 in tier_distribution_json, got %s", run.TierDistributionJSON)
	}
}
