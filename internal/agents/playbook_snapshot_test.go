package agents

import (
	"path/filepath"
	"runtime"
	"testing"
)

func TestBuiltInPlaybookProfilesAndImmutableSnapshotHash(t *testing.T) {
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	repoAgentsDir := filepath.Join(filepath.Dir(thisFile), "..", "..", "agents")
	load, err := LoadMarkdownAgentsDir(repoAgentsDir)
	if err != nil {
		t.Fatalf("LoadMarkdownAgentsDir: %v", err)
	}
	if len(load.Warnings) > 0 {
		t.Fatalf("expected zero warnings loading built-in agents/*.md, got: %v", load.Warnings)
	}
	if err := ValidateProfileSet(load); err != nil {
		t.Fatalf("ValidateProfileSet: %v", err)
	}

	// Verify all 4 Deep playbooks exist with valid subagents and policies
	subIDs := map[string]bool{}
	for _, sub := range load.SubAgents {
		subIDs[sub.ID] = true
	}
	for _, wantID := range []string{"cyberstrike-deep", "bug-bounty-hunter", "stealth-red-team", "whitebox-patch-audit"} {
		p := load.Profile(wantID)
		if p == nil {
			t.Fatalf("missing built-in playbook profile %q", wantID)
		}
		if p.PlaybookPolicy == nil {
			t.Fatalf("expected playbook_policy on %q", wantID)
		}
		for _, sid := range p.SubAgents {
			if !subIDs[sid] {
				t.Fatalf("playbook %q references unknown subagent %q", wantID, sid)
			}
		}
		snap1 := p.Snapshot()
		snap2 := p.Snapshot()
		if snap1 == nil || len(snap1.SHA256) != 64 || snap1.SHA256 != snap2.SHA256 {
			t.Fatalf("expected deterministic 64-hex SHA256 on %q, got %+v vs %+v", wantID, snap1, snap2)
		}
		restored := OrchestratorFromSnapshot(snap1)
		if restored == nil || restored.AgentName != p.AgentName || restored.PlaybookPolicy == nil {
			t.Fatalf("failed to restore OrchestratorFromSnapshot for %q: %+v", wantID, restored)
		}
	}
}
