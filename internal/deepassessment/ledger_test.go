package deepassessment

import (
	"strings"
	"testing"
)

func TestHypothesisLedgerAndDiscoveryGate(t *testing.T) {
	s, task := fixture(t)

	// 1. Closing a hypothesis without close_reason fails.
	if _, err := s.UpsertHypothesis(task.ID, HypothesisInput{
		Hypothesis: "Admin panel default credentials",
		Status:     "closed",
	}); err == nil {
		t.Fatal("expected closing without close_reason to fail")
	}

	// 2. Claiming route exhaustion without Discovery Gate artifact fails.
	if _, err := s.UpsertHypothesis(task.ID, HypothesisInput{
		Hypothesis:  "API v1 hidden endpoints on api.target.test",
		Direction:   "api.target.test /api/v1",
		Status:      "closed",
		CloseReason: "route space exhausted after checking 3 paths",
	}); err == nil || !strings.Contains(err.Error(), "Discovery Gate") {
		t.Fatalf("expected Discovery Gate rejection, got: %v", err)
	}

	// Also SaveCoverage on route_discovery with no_issue_found must be gated.
	if err := s.SaveCoverage(task.ID, CoverageRecord{
		Surface:  "https://api.target.test",
		RiskArea: "route_discovery",
		Outcome:  coverageNoIssueFound,
		Evidence: "missing",
	}); err == nil || !strings.Contains(err.Error(), "Discovery Gate") {
		t.Fatalf("expected SaveCoverage route_discovery to be gated, got: %v", err)
	}

	// Insert a real completed tool call receipt for Discovery Gate.
	if _, err := s.DB.Exec(`INSERT INTO deep_assessment_calls(id,task_id,step_id,tool,arguments,status,updated_at)
		VALUES('rec-ffuf',?,'s1','ffuf','{}','completed',CURRENT_TIMESTAMP)`, task.ID); err != nil {
		t.Fatal(err)
	}

	// Partial artifact (<50 entries) stays incomplete and still blocks exhaustion.
	partial, err := s.SaveDiscoveryArtifact(task.ID, "s1", DiscoveryArtifact{
		Surface:           "https://api.target.test",
		Wordlist:          "api.txt",
		EntriesTested:     12,
		NestedPaths:       []string{"/api/v1/users"},
		ParametersTested:  []string{"id"},
		MethodMatrix:      []string{"GET"},
		StaticDocsJS:      []string{"app.bundle.js"},
		EvidenceReceiptID: "rec-ffuf",
	})
	if err != nil {
		t.Fatal(err)
	}
	if partial.Complete || len(partial.MissingChecks) < 2 {
		t.Fatalf("expected incomplete artifact, got: %+v", partial)
	}

	// Complete all 5 checks -> passes Discovery Gate!
	full, err := s.SaveDiscoveryArtifact(task.ID, "s1", DiscoveryArtifact{
		Surface:           "https://api.target.test",
		Wordlist:          "skills/api-recon/api.txt",
		EntriesTested:     120,
		NestedPaths:       []string{"/api/v1/users/profile", "/api/v1/orders/export"},
		ParametersTested:  []string{"id", "role", "debug"},
		MethodMatrix:      []string{"GET", "POST", "PUT", "OPTIONS"},
		StaticDocsJS:      []string{"/static/js/main.js", "/swagger.json(404)"},
		EvidenceReceiptID: "rec-ffuf",
	})
	if err != nil || !full.Complete {
		t.Fatalf("expected complete discovery artifact, got: %+v, err=%v", full, err)
	}

	hyp, err := s.UpsertHypothesis(task.ID, HypothesisInput{
		Hypothesis:  "API v1 hidden routes on api.target.test",
		Direction:   "api.target.test v1 graphql",
		Status:      "closed",
		CloseReason: "route space exhausted on api.target.test after full wordlist and JS review",
	})
	if err != nil {
		t.Fatalf("expected route exhaustion close to succeed after 5-check artifact, got: %v", err)
	}

	// 3. Variant step matching closed hypothesis is blocked without new_evidence + reopen_reason.
	err = s.CheckProposalHypotheses(task.ID, []Step{{
		ID:          "s2",
		Title:       "Probe graphql on api.target.test",
		Instruction: "Try another graphql query against api.target.test v1",
	}})
	if err == nil || !strings.Contains(err.Error(), hyp.ID) {
		t.Fatalf("expected closed hypothesis variant block, got: %v", err)
	}

	// Supplying both new_evidence + reopen_reason reopens the hypothesis and allows the step.
	if err := s.CheckProposalHypotheses(task.ID, []Step{{
		ID:           "s2",
		HypothesisID: hyp.ID,
		Title:        "Re-test graphql with leaked internal schema",
		Instruction:  "Use internal schema token found in backup",
		NewEvidence:  "fact:backup-schema",
		ReopenReason: "Discovered authenticated GraphQL introspection header in JS source map",
	}}); err != nil {
		t.Fatalf("expected reopen with new evidence to succeed, got: %v", err)
	}
	reopened, err := s.ListHypotheses(task.ID, "open", 0, 10)
	if err != nil || len(reopened) != 1 || reopened[0].ID != hyp.ID {
		t.Fatalf("expected reopened hypothesis in open list, got: %+v, err=%v", reopened, err)
	}
}

func TestCapabilityLedgerShadowVsStrictAndGraphProjection(t *testing.T) {
	s, task := fixture(t)
	if _, err := s.DB.Exec(`INSERT INTO deep_assessment_calls(id,task_id,step_id,tool,arguments,status,updated_at)
		VALUES('rec-login',?,'s1','http-framework-test','{}','completed',CURRENT_TIMESTAMP)`, task.ID); err != nil {
		t.Fatal(err)
	}

	// Unverified held capability (inferred / no proving receipt).
	unverified, err := s.RecordCapability(task.ID, "s1", CapabilityInput{
		Status:       "held",
		Holder:       "member_session",
		Verb:         "read_invoice",
		Object:       "/api/invoices/{id}",
		EvidenceNote: "Inferred from frontend route table",
		Confidence:   "inferred",
	})
	if err != nil || unverified.Verified {
		t.Fatalf("expected unverified capability, got: %+v, err=%v", unverified, err)
	}

	// Verified held capability backed by original completed receipt.
	verified, err := s.RecordCapability(task.ID, "s1", CapabilityInput{
		Status:       "held",
		Holder:       "member_session",
		Verb:         "export_users",
		Object:       "/api/admin/users/export",
		EvidenceNote: "HTTP 200 CSV returned for low-priv token",
		Confidence:   "observed",
		ProvingIDs:   []string{"rec-login"},
	})
	if err != nil || !verified.Verified {
		t.Fatalf("expected verified capability, got: %+v, err=%v", verified, err)
	}

	// Closed capability.
	closedCap, err := s.RecordCapability(task.ID, "planner", CapabilityInput{
		Status:       "closed",
		Holder:       "anonymous",
		Verb:         "forge_jwt",
		Object:       "alg=none",
		EvidenceNote: "Library enforces RS256 key whitelist",
		Confidence:   "observed",
		CloseReason:  "Verified signature check rejects alg=none and HS256",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Default Shadow policy warns instead of rejecting.
	warnings, err := s.CheckProposalCapabilities(task, []Step{{
		ID:          "s2",
		Title:       "Chain attack",
		Instruction: "Attempt privilege escalation",
		Consumes:    []string{closedCap.ID},
	}})
	if err != nil || len(warnings) < 2 {
		t.Fatalf("expected shadow warnings without error, got warnings=%v err=%v", warnings, err)
	}

	// Strict policy rejects consuming closed capability or missing gains.
	task.CapabilityPolicy = CapabilityPolicyStrict
	if _, err := s.CheckProposalCapabilities(task, []Step{{
		ID:          "s2",
		Title:       "Chain attack",
		Instruction: "Attempt privilege escalation",
		Consumes:    []string{closedCap.ID},
		Gains:       []string{"admin_rce"},
	}}); err == nil || !strings.Contains(err.Error(), "Strict") {
		t.Fatalf("expected strict rejection on closed capability, got: %v", err)
	}
	if _, err := s.CheckProposalCapabilities(task, []Step{{
		ID:          "s3",
		Title:       "Valid strict step",
		Instruction: "Escalate via export_users token leak",
		Consumes:    []string{verified.ID},
		Gains:       []string{"admin_session"},
	}}); err != nil {
		t.Fatalf("expected valid strict step to pass, got: %v", err)
	}

	// Verify exploration graph contains capability nodes.
	graph, err := s.GraphVisible(task.ID, "", 80, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	foundCap := false
	for _, n := range graph.Nodes {
		if n.ID == verified.ID && n.Kind == "capability" {
			foundCap = true
			break
		}
	}
	if !foundCap {
		t.Fatalf("expected capability node %s in exploration graph", verified.ID)
	}
}
