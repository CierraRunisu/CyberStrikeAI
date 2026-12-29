package project

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"cyberstrike-ai/internal/database"
	"go.uber.org/zap"
)

func TestTimeWindowValidationAndOvernightPrecedence(t *testing.T) {
	// 1. Reject timezone-naive absolute timestamps
	err := ValidateTimeWindowRules([]TimeWindowRule{
		{Start: "2027-01-15T00:00:00", End: "2027-01-15T06:00:00"},
	}, nil)
	if err == nil {
		t.Fatal("expected naive timestamp without UTC offset to be rejected")
	}

	// 2. Reject end <= start
	err = ValidateTimeWindowRules([]TimeWindowRule{
		{Start: "2027-01-15T06:00:00Z", End: "2027-01-15T06:00:00Z"},
	}, nil)
	if err == nil {
		t.Fatal("expected non-positive interval to be rejected")
	}

	// 3. Overnight recurring schedule: Mon-Fri 22:00 -> 06:00 Asia/Shanghai (+08:00)
	auth := []TimeWindowRule{
		{
			Label:      "护网夜间窗口",
			Timezone:   "Asia/Shanghai",
			Days:       []string{"mon", "tue", "wed", "thu", "fri"},
			StartClock: "22:00",
			EndClock:   "06:00",
		},
	}
	// Blackout: Wednesday 01:00 -> 03:00 Asia/Shanghai (2027-01-13 is Wednesday)
	blackout := []TimeWindowRule{
		{
			Label: "凌晨变更封网",
			Start: "2027-01-13T01:00:00+08:00",
			End:   "2027-01-13T03:00:00+08:00",
		},
	}

	// Tuesday 23:30 +08:00 -> inside authorized, outside blackout => ALLOWED
	tTueNight, _ := time.Parse(time.RFC3339, "2027-01-12T23:30:00+08:00")
	if v := EvaluateTimeWindows(tTueNight, auth, blackout); v != nil {
		t.Fatalf("expected Tuesday 23:30+08 to be allowed, got: %v", v)
	}

	// Wednesday 02:00 +08:00 -> spilled over from Tuesday 22:00 authorized, BUT inside blackout => BLOCKED until 03:00+08
	tWedBlackout, _ := time.Parse(time.RFC3339, "2027-01-13T02:00:00+08:00")
	vBlack := EvaluateTimeWindows(tWedBlackout, auth, blackout)
	if vBlack == nil || vBlack.Kind != "blackout" {
		t.Fatalf("expected blackout violation at Wed 02:00+08, got: %+v", vBlack)
	}
	wantResumeBlack, _ := time.Parse(time.RFC3339, "2027-01-13T03:00:00+08:00")
	if vBlack.ResumeAt == nil || !vBlack.ResumeAt.Equal(wantResumeBlack.UTC()) {
		t.Fatalf("expected ResumeAt=%s, got %+v", wantResumeBlack.UTC(), vBlack.ResumeAt)
	}

	// Saturday 02:00 +08:00 -> spilled over from Friday 22:00+08 => ALLOWED!
	tSatSpill, _ := time.Parse(time.RFC3339, "2027-01-16T02:00:00+08:00")
	if v := EvaluateTimeWindows(tSatSpill, auth, blackout); v != nil {
		t.Fatalf("expected Saturday 02:00+08 (spillover from Friday 22:00) to be allowed, got: %v", v)
	}

	// Saturday 23:00 +08:00 -> Saturday is not in Days => BLOCKED until Monday 22:00+08 (2027-01-18T22:00:00+08:00)
	tSatNight, _ := time.Parse(time.RFC3339, "2027-01-16T23:00:00+08:00")
	vSat := EvaluateTimeWindows(tSatNight, auth, blackout)
	if vSat == nil || vSat.Kind != "outside_window" {
		t.Fatalf("expected outside_window on Saturday 23:00+08, got: %+v", vSat)
	}
	wantMonNight, _ := time.Parse(time.RFC3339, "2027-01-18T22:00:00+08:00")
	if vSat.ResumeAt == nil || !vSat.ResumeAt.Equal(wantMonNight.UTC()) {
		t.Fatalf("expected ResumeAt=%s, got %+v", wantMonNight.UTC(), vSat.ResumeAt)
	}
}

func TestEvaluateProjectScopeTimeWindowFailClosedAndOfflineExemption(t *testing.T) {
	db, err := database.NewDB(filepath.Join(t.TempDir(), "tw.db"), zap.NewNop())
	if err != nil {
		t.Fatalf("NewDB: %v", err)
	}
	defer db.Close()

	proj, err := db.CreateProject(&database.Project{
		Name: "Window Guarded Project",
		ScopeJSON: `{
			"targets": ["app.example.com"],
			"authorized_windows": [
				{"label":"Night Window","start":"2027-02-01T00:00:00Z","end":"2027-02-01T04:00:00Z"}
			]
		}`,
	})
	if err != nil {
		t.Fatalf("CreateProject: %v", err)
	}

	outsideClock, _ := time.Parse(time.RFC3339, "2027-01-31T12:00:00Z")
	ctxOutside := WithTimeWindowClock(context.Background(), outsideClock)

	// Active target-touching tools (http_request, execute, nmap) MUST be blocked outside window
	if err := EvaluateProjectScope(db, ctxOutside, proj.ID, "", "http_request", map[string]any{"url": "https://app.example.com/"}); err == nil {
		t.Fatal("expected http_request to be blocked outside authorized window")
	}
	if err := EvaluateProjectScope(db, ctxOutside, proj.ID, "", "execute", map[string]any{"command": "curl https://app.example.com/"}); err == nil {
		t.Fatal("expected execute to be blocked outside authorized window")
	}

	// Offline/bookkeeping and public reference tools MUST remain allowed outside window ("停打不停思")
	for _, offlineTool := range []string{"lookup_security_taxonomy", "get_project_scope", "record_vulnerability", "web_search"} {
		if err := EvaluateProjectScope(db, ctxOutside, proj.ID, "", offlineTool, map[string]any{"query": "CVE-2026"}); err != nil {
			t.Fatalf("expected offline/public tool %s to be allowed outside window, got: %v", offlineTool, err)
		}
	}

	// Inside window -> active tools succeed
	insideClock, _ := time.Parse(time.RFC3339, "2027-02-01T02:00:00Z")
	ctxInside := WithTimeWindowClock(context.Background(), insideClock)
	if err := EvaluateProjectScope(db, ctxInside, proj.ID, "", "http_request", map[string]any{"url": "https://app.example.com/"}); err != nil {
		t.Fatalf("expected http_request inside window to be allowed, got: %v", err)
	}

	// Corrupted time-window config in DB -> Fail-Closed!
	badScope := `{"targets":["app.example.com"],"authorized_windows":"not-an-array"}`
	if _, err := db.UpdateProject(proj.ID, database.ProjectUpdate{ScopeJSON: &badScope}); err != nil {
		t.Fatalf("UpdateProject: %v", err)
	}
	err = EvaluateProjectScope(db, ctxInside, proj.ID, "", "http_request", map[string]any{"url": "https://app.example.com/"})
	if err == nil || !strings.Contains(err.Error(), "配置无效") {
		t.Fatalf("expected corrupted time-window JSON to fail closed, got: %v", err)
	}
}
