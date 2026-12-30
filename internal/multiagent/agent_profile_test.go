package multiagent

import (
	"context"
	"strings"
	"testing"

	"cyberstrike-ai/internal/agents"
	"cyberstrike-ai/internal/config"
	"cyberstrike-ai/internal/modeltier"
	"cyberstrike-ai/internal/reasoning"
)

func TestSelectAgentProfile(t *testing.T) {
	deepDefault := &agents.OrchestratorMarkdown{AgentName: "cyberstrike-deep", Mode: agents.ModeDeep, IsDefault: true}
	web := &agents.OrchestratorMarkdown{AgentName: "web-orch", Mode: agents.ModeSupervisor, SubAgents: []string{"recon"}}
	load := &agents.MarkdownDirLoad{Orchestrator: deepDefault, Profiles: []*agents.OrchestratorMarkdown{deepDefault, web}}

	p, mode, err := SelectAgentProfile(load, "", "deep")
	if err != nil || p != deepDefault || mode != "deep" {
		t.Fatalf("default: %v %v %v", p, mode, err)
	}
	p, mode, err = SelectAgentProfile(load, "WEB-ORCH", "deep")
	if err != nil || p != web || mode != "supervisor" {
		t.Fatalf("profile mode must override request: %v %v %v", p, mode, err)
	}
	if _, _, err = SelectAgentProfile(load, "missing", "deep"); err == nil {
		t.Fatal("unknown profile must fail instead of running outside the expected scope")
	}
	if p, mode, err = SelectAgentProfile(nil, "", "plan_execute"); err != nil || p != nil || mode != "plan_execute" {
		t.Fatalf("no agents dir: %v %v %v", p, mode, err)
	}
}

func TestScopeSubAgentsToProfile(t *testing.T) {
	subs := []config.MultiAgentSubConfig{{ID: "recon"}, {ID: "exploit"}, {ID: "report"}}
	out, missing, err := scopeSubAgentsToProfile(subs, &agents.OrchestratorMarkdown{AgentName: "p", SubAgents: []string{"report", "gone"}})
	if err != nil || len(out) != 1 || out[0].ID != "report" || len(missing) != 1 {
		t.Fatalf("out=%v missing=%v err=%v", out, missing, err)
	}
	if out, _, _ = scopeSubAgentsToProfile(subs, &agents.OrchestratorMarkdown{AgentName: "p"}); len(out) != 3 {
		t.Fatal("empty allowlist keeps every sub-agent")
	}
	if _, _, err = scopeSubAgentsToProfile(subs, &agents.OrchestratorMarkdown{AgentName: "p", SubAgents: []string{"gone"}}); err == nil || !strings.Contains(err.Error(), "gone") {
		t.Fatalf("allowlist without any available sub-agent must fail: %v", err)
	}
}

func TestResolveAgentProfileIDPrefersExplicitOverride(t *testing.T) {
	if got := ResolveAgentProfileID(WithAgentProfile(context.Background(), " web-orch "), nil, "c", "p"); got != "web-orch" {
		t.Fatalf("override: %q", got)
	}
	if got := ResolveAgentProfileID(context.Background(), nil, "c", "p"); got != "" {
		t.Fatalf("no db: %q", got)
	}
}

func TestResolveEffectiveModelProfileWithReasoning(t *testing.T) {
	playbook := &agents.OrchestratorMarkdown{
		AgentName:      "red-team",
		PlaybookPolicy: &config.PlaybookPolicyConfig{DefaultModelProfile: "eco"},
	}

	// Default / unset effort falls through to playbook policy.
	if got := ResolveEffectiveModelProfileWithReasoning(context.Background(), nil, "", "", playbook, &reasoning.ClientIntent{Mode: "default"}, true); got != modeltier.ProfileEco {
		t.Fatalf("expected playbook fallback eco, got %q", got)
	}

	// Reasoning effort automatically activates matching tier profile when following default channel.
	if got := ResolveEffectiveModelProfileWithReasoning(context.Background(), nil, "", "", playbook, &reasoning.ClientIntent{Mode: "on", Effort: "max"}, true); got != modeltier.ProfileMax {
		t.Fatalf("expected max from ultra effort, got %q", got)
	}
	if got := ResolveEffectiveModelProfileWithReasoning(context.Background(), nil, "", "", playbook, &reasoning.ClientIntent{Mode: "on", Effort: "low"}, true); got != modeltier.ProfileTest {
		t.Fatalf("expected test from low effort, got %q", got)
	}
	if got := ResolveEffectiveModelProfileWithReasoning(context.Background(), nil, "", "", nil, &reasoning.ClientIntent{Mode: "on", Effort: "high"}, true); got != modeltier.ProfileEco {
		t.Fatalf("expected eco from high effort, got %q", got)
	}

	// Explicit AI channel or blocked client reasoning suppresses automatic tier override.
	pinnedCtx := WithExplicitAIChannel(context.Background(), "custom-deepseek")
	if got := ResolveEffectiveModelProfileWithReasoning(pinnedCtx, nil, "", "", nil, &reasoning.ClientIntent{Mode: "on", Effort: "max"}, true); got != modeltier.ProfileInherit {
		t.Fatalf("expected inherit when explicit AI channel pinned, got %q", got)
	}
	if got := ResolveEffectiveModelProfileWithReasoning(context.Background(), nil, "", "", nil, &reasoning.ClientIntent{Mode: "on", Effort: "max"}, false); got != modeltier.ProfileInherit {
		t.Fatalf("expected inherit when client reasoning blocked, got %q", got)
	}

	// Explicit WithModelProfile takes highest precedence.
	if got := ResolveEffectiveModelProfileWithReasoning(WithModelProfile(context.Background(), "test"), nil, "", "", playbook, &reasoning.ClientIntent{Mode: "on", Effort: "max"}, true); got != modeltier.ProfileTest {
		t.Fatalf("expected explicit WithModelProfile test, got %q", got)
	}
}
