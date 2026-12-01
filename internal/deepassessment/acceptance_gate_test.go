package deepassessment

import (
	"strings"
	"testing"

	"cyberstrike-ai/internal/agentruntime"
)

func TestPerItemAcceptanceFourStatesUseOneVersion(t *testing.T) {
	s, task := perItemTask(t)
	if gate := mustGate(t, s, task.ID); !gate.Blocking || gate.Legacy || !strings.Contains(gate.Reason, "没有对应证据") {
		t.Fatalf("all empty: %+v", gate)
	}
	if err := s.BeginCall(task.ID, "s", agentruntime.ToolCall{ID: "receipt-1", Name: "fixture_read"}); err != nil {
		t.Fatal(err)
	}
	if err := s.FinishCall(agentruntime.ToolCall{ID: "receipt-1"}, agentruntime.ToolResult{Content: "observed"}, false); err != nil {
		t.Fatal(err)
	}
	current := mustTask(t, s, task.ID)
	if err := s.SaveAcceptanceMapping(current, 1, AcceptanceMapping{ReceiptIDs: []string{"receipt-1"}}); err != nil {
		t.Fatal(err)
	}
	if gate := mustGate(t, s, task.ID); !gate.Blocking || !strings.Contains(gate.Reason, "没有对应证据") {
		t.Fatalf("partial: %+v", gate)
	}
	current = mustTask(t, s, task.ID)
	if err := s.SaveAcceptanceMapping(current, 2, AcceptanceMapping{ReceiptIDs: []string{"receipt-1"}, NeedsReview: true}); err != nil {
		t.Fatal(err)
	}
	if gate := mustGate(t, s, task.ID); !gate.Blocking || !strings.Contains(gate.Reason, "待复核") {
		t.Fatalf("needs review: %+v", gate)
	}
	current = mustTask(t, s, task.ID)
	if err := s.SaveAcceptanceMapping(current, 2, AcceptanceMapping{Revision: 1, ReceiptIDs: []string{"receipt-1"}}); err != nil {
		t.Fatal(err)
	}
	satisfied := mustGate(t, s, task.ID)
	if satisfied.Blocking || satisfied.Legacy || satisfied.Version == "" {
		t.Fatalf("all satisfied: %+v", satisfied)
	}
	current = mustTask(t, s, task.ID)
	if err := s.SaveAcceptanceMapping(current, 1, AcceptanceMapping{Revision: 1, ReceiptIDs: []string{"receipt-1"}, NeedsReview: true}); err != nil {
		t.Fatal(err)
	}
	if err := s.CompleteAtGate(task.ID, 0, current.Revision, "should not finish", satisfied); err != ErrConflict {
		t.Fatalf("stale acceptance snapshot finished the task: %v", err)
	}
	if got := mustTask(t, s, task.ID); got.Status != "running" {
		t.Fatalf("stale completion changed status to %s", got.Status)
	}
	current = mustTask(t, s, task.ID)
	if err := s.SaveAcceptanceMapping(current, 1, AcceptanceMapping{Revision: 2, ReceiptIDs: []string{"receipt-1"}}); err != nil {
		t.Fatal(err)
	}
	fresh := mustGate(t, s, task.ID)
	current = mustTask(t, s, task.ID)
	if err := s.CompleteAtGate(task.ID, 0, current.Revision, "every line has evidence", fresh); err != nil {
		t.Fatal(err)
	}
	if got := mustTask(t, s, task.ID); got.Status != "completed" || got.Summary != "every line has evidence" {
		t.Fatalf("current acceptance snapshot did not complete: %+v", got)
	}
}

func TestAgentAcceptanceAutoLinkAndManualOverrideProtection(t *testing.T) {
	// 1. Single-criterion inherited task auto-links observed facts immediately.
	s, inherited := fixture(t)
	if err := s.Change(inherited.ID, "", "run", "", func(v *Task) error {
		v.Status = "running"
		v.Steps = []Step{{ID: "s1", Status: "running"}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	call := agentruntime.ToolCall{ID: "call-inh", Name: "httpx"}
	if err := s.BeginCall(inherited.ID, "s1", call); err != nil {
		t.Fatal(err)
	}
	if err := s.FinishCall(call, agentruntime.ToolResult{Content: "HTTP 200"}, false); err != nil {
		t.Fatal(err)
	}
	if err := s.AddFact(inherited.ID, &Fact{ID: "fact:inh", StepID: "s1", Confidence: "observed", Summary: "port 9080 open", Body: "200 OK", Evidence: []string{"call-inh"}}); err != nil {
		t.Fatal(err)
	}
	rows, err := s.AcceptanceMatrix(mustTask(t, s, inherited.ID))
	if err != nil || len(rows) != 1 || rows[0].Status != "has_evidence" || rows[0].Source != AcceptanceSourceAgent || len(rows[0].Facts) != 1 {
		t.Fatalf("inherited single criterion did not auto-link observed fact: %+v %v", rows, err)
	}
	if gate := mustGate(t, s, inherited.ID); !gate.Legacy || gate.Blocking {
		t.Fatalf("agent auto-link should not lock legacy gate: %+v", gate)
	}

	// 2. Per-item multi-criterion task: provisional inferred upgrades to observed, Fact.Criteria links directly, and manual lock prevents agent overwrite.
	s2, perItem := perItemTask(t)
	if err := s2.Change(perItem.ID, "", "step", "", func(v *Task) error {
		v.Steps = []Step{{ID: "s", Status: "running"}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	c1 := agentruntime.ToolCall{ID: "r-1", Name: "fixture_probe"}
	if err := s2.BeginCall(perItem.ID, "s", c1); err != nil {
		t.Fatal(err)
	}
	if err := s2.FinishCall(c1, agentruntime.ToolResult{Content: "ok", ExecutionID: "exec-r-1"}, false); err != nil {
		t.Fatal(err)
	}
	if err := s2.AddFact(perItem.ID, &Fact{ID: "fact:inf", StepID: "s", Confidence: "inferred", Summary: "provisional", Body: "maybe", Evidence: []string{"r-1"}}); err != nil {
		t.Fatal(err)
	}
	current := mustTask(t, s2, perItem.ID)
	if ok, err := s2.UpsertAgentAcceptanceMapping(current, 1, AcceptanceMapping{FactIDs: []string{"fact:inf"}}); err != nil || !ok {
		t.Fatalf("provisional bind: %v %v", ok, err)
	}
	if rows, _ := s2.AcceptanceMatrix(current); rows[0].Status != "needs_review" {
		t.Fatalf("expected provisional inferred to require review: %+v", rows[0])
	}
	// Observed fact on criterion 1 upgrades status to has_evidence and drops provisional inferred fact; criteria=[1,2] binds both.
	if err := s2.AddFact(perItem.ID, &Fact{ID: "fact:obs", StepID: "s", Confidence: "observed", Summary: "confirmed", Body: "verified", Evidence: []string{"exec-r-1"}, Criteria: []int{1, 2}}); err != nil {
		t.Fatal(err)
	}
	current = mustTask(t, s2, perItem.ID)
	rows, err = s2.AcceptanceMatrix(current)
	if err != nil || rows[0].Status != "has_evidence" || rows[1].Status != "has_evidence" || len(rows[0].Facts) != 1 || rows[0].Facts[0].ID != "fact:obs" {
		t.Fatalf("expected both per-item criteria to be satisfied by observed fact: %+v %v", rows, err)
	}
	if gate := mustGate(t, s2, perItem.ID); gate.Blocking {
		t.Fatalf("expected per-item gate to clear once agent bound observed facts: %+v", gate)
	}
	// Human reviewer marks criterion 1 as needs_review -> source becomes manual and blocks agent overwrite.
	if err := s2.SaveAcceptanceMapping(current, 1, AcceptanceMapping{Revision: rows[0].Revision, FactIDs: []string{"fact:obs"}, NeedsReview: true, ReviewNote: "human check"}); err != nil {
		t.Fatal(err)
	}
	if ok, err := s2.UpsertAgentAcceptanceMapping(current, 1, AcceptanceMapping{ReceiptIDs: []string{"exec-r-1"}, NeedsReview: false}); err != nil || ok {
		t.Fatalf("agent overwrote manual mapping: ok=%v err=%v", ok, err)
	}
	rows, _ = s2.AcceptanceMatrix(current)
	if rows[0].Source != AcceptanceSourceManual || !rows[0].NeedsReview || rows[0].Status != "needs_review" {
		t.Fatalf("manual review lock lost: %+v", rows[0])
	}
}

func TestLegacyAcceptanceStaysOpenUntilAMappingIsSaved(t *testing.T) {
	s, task := fixture(t)
	gate := mustGate(t, s, task.ID)
	if !gate.Legacy || gate.Blocking {
		t.Fatalf("old task without a saved mapping: %+v", gate)
	}
	if err := s.SaveAcceptanceMapping(task, 1, AcceptanceMapping{NeedsReview: true}); err != nil {
		t.Fatal(err)
	}
	gate = mustGate(t, s, task.ID)
	if gate.Legacy || !gate.Blocking || !strings.Contains(gate.Reason, "待复核") {
		t.Fatalf("saved mapping did not enable the gate: %+v", gate)
	}
}

func perItemTask(t *testing.T) (*Store, *Task) {
	t.Helper()
	s, task := fixture(t)
	if err := s.Change(task.ID, "", "mode", "", func(v *Task) error {
		v.AcceptanceMode = AcceptanceModePerItem
		v.Criteria = "inventory holds\nreview holds"
		v.Status = "running"
		v.Steps = []Step{{ID: "s", Status: "completed", Summary: "done", ConversationID: "c"}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return s, mustTask(t, s, task.ID)
}

func mustTask(t *testing.T, s *Store, id string) *Task {
	t.Helper()
	task, err := s.Get(id)
	if err != nil {
		t.Fatal(err)
	}
	return task
}

func mustGate(t *testing.T, s *Store, id string) AcceptanceGate {
	t.Helper()
	gate, err := s.AcceptanceGate(mustTask(t, s, id))
	if err != nil {
		t.Fatal(err)
	}
	return gate
}

func TestAgentAcceptanceRejectsFailedReceipt(t *testing.T) {
	s, task := perItemTask(t)
	call := agentruntime.ToolCall{ID: "failed-receipt", Name: "httpx"}
	if err := s.BeginCall(task.ID, "s", call); err != nil {
		t.Fatal(err)
	}
	if err := s.FinishCall(call, agentruntime.ToolResult{Content: "connection refused", IsError: true}, false); err != nil {
		t.Fatal(err)
	}
	current := mustTask(t, s, task.ID)
	if _, err := s.UpsertAgentAcceptanceMapping(current, 1, AcceptanceMapping{ReceiptIDs: []string{"failed-receipt"}}); err == nil {
		t.Fatal("agent bound a failed receipt as acceptance evidence")
	}
	rows, err := s.AcceptanceMatrix(current)
	if err != nil {
		t.Fatal(err)
	}
	if rows[0].Status != "missing" {
		t.Fatalf("failed receipt changed the acceptance state: %+v", rows[0])
	}
	// Manual review may still attach a failed receipt for inspection; it stays needs_review.
	if err := s.SaveAcceptanceMapping(current, 1, AcceptanceMapping{ReceiptIDs: []string{"failed-receipt"}, NeedsReview: true}); err != nil {
		t.Fatalf("manual reviewer could not attach failed receipt: %v", err)
	}
}
