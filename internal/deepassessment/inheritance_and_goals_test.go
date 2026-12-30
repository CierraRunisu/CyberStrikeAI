package deepassessment

import (
	"strings"
	"testing"
)

func TestSaveGoalsIdempotencyDeduplicationAndAntiObjectiveEcho(t *testing.T) {
	s, task := fixture(t)
	longObj := "对企业订单管理系统进行全量鉴权核验；重点检查水平越权、垂直越权与多租户隔离缺陷"
	if err := s.Change(task.ID, "", "set_obj", "", func(cur *Task) error {
		cur.Objective = longObj
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// 1. Verbatim echo of multi-clause/long task objective must be rejected
	if err := s.SaveGoals(task.ID, []AssessmentGoal{{ID: "g1", Text: longObj}}); err == nil {
		t.Fatal("expected verbatim echo of overall task objective to be rejected")
	}

	// 2. Duplicate sub-goals in same call are deduplicated idempotently
	if err := s.SaveGoals(task.ID, []AssessmentGoal{
		{ID: "g1", Text: "核验订单详情接口水平越权"},
		{ID: "g2", Text: "核验订单详情接口水平越权！", RiskClass: "WSTG-ATHZ-02"},
	}); err != nil {
		t.Fatalf("unexpected SaveGoals error: %v", err)
	}
	cov, err := s.Coverage(task.ID)
	if err != nil || len(cov.Goals) != 1 || cov.Goals[0].RiskClass != "WSTG-ATHZ-02" {
		t.Fatalf("expected 1 deduplicated goal with merged RiskClass, got %+v (err=%v)", cov.Goals, err)
	}

	// 3. Re-saving identical goals is a true no-op (does not advance ChangeVersion)
	ver1, err := s.ChangeVersion(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SaveGoals(task.ID, []AssessmentGoal{
		{ID: "g1", Text: "核验订单详情接口水平越权", RiskClass: "WSTG-ATHZ-02"},
	}); err != nil {
		t.Fatal(err)
	}
	ver2, err := s.ChangeVersion(task.ID)
	if err != nil || ver2 != ver1 {
		t.Fatalf("expected idempotent SaveGoals to keep ChangeVersion=%d, got %d", ver1, ver2)
	}
}

func TestSourceAssessmentsOverviewAndExhaustedReasonHints(t *testing.T) {
	s, srcTask := fixture(t)
	if err := s.Change(srcTask.ID, "", "running", "", func(cur *Task) error {
		cur.Name = "Phase 1 Recon"
		cur.Status = "running"
		cur.Steps = []Step{
			{ID: "s1", Title: "Enumerate API gateway", Status: "running"},
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB.Exec(`INSERT INTO deep_assessment_calls(id,task_id,step_id,tool,arguments,status,updated_at) VALUES('call-src-1',?,'s1','httpx','{}','completed',CURRENT_TIMESTAMP)`, srcTask.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.AddFact(srcTask.ID, &Fact{
		StepID:     "s1",
		Confidence: "observed",
		Summary:    "API gateway exposes /api/v2/orders with RS256 JWT",
		Evidence:   []string{"call-src-1"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Change(srcTask.ID, "", "done", "", func(cur *Task) error {
		cur.Status = "completed"
		cur.Summary = "Identified 3 internal APIs and JWT auth gateway"
		cur.Steps[0].Status = "completed"
		cur.Steps[0].Summary = "Found /api/v2/orders"
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	overviews := s.SourceAssessmentsOverview("child-task-id", []string{srcTask.ID, "child-task-id", srcTask.ID}, func(id string) bool {
		return id == srcTask.ID
	}, nil)
	if len(overviews) != 1 || overviews[0].Name != "Phase 1 Recon" || len(overviews[0].RecentFacts) != 1 || len(overviews[0].SettledIntents) != 1 {
		t.Fatalf("unexpected source assessments overview: %+v", overviews)
	}

	for _, reason := range []string{
		ExhaustedWallClockSegment, ExhaustedMaxTurns, ExhaustedWrapupIncomplete,
		ExhaustedModelOrTransport, ExhaustedScopeOrGuardBlock,
	} {
		if hint := ExhaustedReasonHint(reason); !strings.Contains(hint, "") || len(hint) == 0 {
			t.Fatalf("missing hint for %s", reason)
		}
	}
}
