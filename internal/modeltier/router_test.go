package modeltier

import (
	"testing"

	"cyberstrike-ai/internal/config"
)

func TestResolveCandidatesEcoMaxTestAndSmoothCollapse(t *testing.T) {
	cfg := &config.Config{
		AI: config.AIConfig{
			DefaultChannel: "sonnet-mid",
			Channels: map[string]config.AIChannelConfig{
				"opus-high-1": {
					Name:         "Opus Sub",
					Provider:     "anthropic",
					BaseURL:      "https://api.anthropic.com",
					APIKey:       "key-sub",
					Model:        "claude-opus-4-7",
					Tier:         "high",
					TierPriority: 10,
				},
				"opus-high-2": {
					Name:         "Opus Paid Backup",
					Provider:     "anthropic",
					BaseURL:      "https://api.anthropic.com",
					APIKey:       "key-paid", // Distinct physical key on same model -> MUST be preserved!
					Model:        "claude-opus-4-7",
					Tier:         "high",
					TierPriority: 20,
				},
				"sonnet-mid": {
					Name:         "Sonnet Mid",
					Provider:     "anthropic",
					BaseURL:      "https://api.anthropic.com",
					APIKey:       "key-mid",
					Model:        "claude-sonnet-4-6",
					Tier:         "mid",
					TierPriority: 10,
				},
				"haiku-low": {
					Name:         "Haiku Low",
					Provider:     "anthropic",
					BaseURL:      "https://api.anthropic.com",
					APIKey:       "key-low",
					Model:        "claude-haiku-4-5",
					Tier:         "low",
					TierPriority: 10,
				},
			},
		},
	}

	// 1. inherit mode keeps default channel primary
	inh, err := ResolveCandidates(cfg, ResolveOptions{Profile: ProfileInherit, RequestedTier: TierHigh})
	if err != nil || len(inh) == 0 || inh[0].ChannelID != "sonnet-mid" {
		t.Fatalf("expected inherit primary=sonnet-mid, got %+v (err=%v)", inh, err)
	}

	// 2. eco mode routes recon -> haiku-low with cross-tier sticky failover (low -> mid -> high-1 -> high-2)
	ecoLow, err := ResolveCandidates(cfg, ResolveOptions{Profile: ProfileEco, RequestedTier: DefaultSpecialistTier("recon")})
	if err != nil || len(ecoLow) != 4 {
		t.Fatalf("expected 4 candidates for eco LOW, got %d (%+v, err=%v)", len(ecoLow), ecoLow, err)
	}
	wantLowOrder := []string{"haiku-low", "sonnet-mid", "opus-high-1", "opus-high-2"}
	for i, want := range wantLowOrder {
		if ecoLow[i].ChannelID != want {
			t.Fatalf("ecoLow[%d] = %s, want %s", i, ecoLow[i].ChannelID, want)
		}
	}

	// 3. eco mode routes planner -> opus-high-1 -> opus-high-2 -> sonnet-mid -> haiku-low
	ecoHigh, err := ResolveCandidates(cfg, ResolveOptions{Profile: ProfileEco, RequestedTier: DefaultSpecialistTier("planner")})
	if err != nil || ecoHigh[0].ChannelID != "opus-high-1" || ecoHigh[1].ChannelID != "opus-high-2" {
		t.Fatalf("unexpected eco HIGH order: %+v (err=%v)", ecoHigh, err)
	}

	// 4. max mode forces recon onto HIGH tier
	maxRecon, err := ResolveCandidates(cfg, ResolveOptions{Profile: ProfileMax, RequestedTier: DefaultSpecialistTier("recon")})
	if err != nil || maxRecon[0].ChannelID != "opus-high-1" {
		t.Fatalf("expected max mode to force HIGH primary, got %+v", maxRecon)
	}

	// 5. test mode forces planner onto LOW tier
	testPlanner, err := ResolveCandidates(cfg, ResolveOptions{Profile: ProfileTest, RequestedTier: DefaultSpecialistTier("planner")})
	if err != nil || testPlanner[0].ChannelID != "haiku-low" {
		t.Fatalf("expected test mode to force LOW primary, got %+v", testPlanner)
	}

	// 6. Smooth single-local-model collapse (only HIGH or untiered local model configured)
	localOnly := &config.Config{
		AI: config.AIConfig{
			DefaultChannel: "ollama-local",
			Channels: map[string]config.AIChannelConfig{
				"ollama-local": {
					Name:     "Local Qwen",
					Provider: "openai",
					BaseURL:  "http://127.0.0.1:11434/v1",
					Model:    "qwen3-coder:30b",
					Tier:     "mid",
				},
			},
		},
	}
	for _, tier := range []string{TierHigh, TierMid, TierLow} {
		cands, err := ResolveCandidates(localOnly, ResolveOptions{Profile: ProfileEco, RequestedTier: tier})
		if err != nil || len(cands) != 1 || cands[0].ChannelID != "ollama-local" {
			t.Fatalf("expected single local model to collapse cleanly for tier %s, got %+v (err=%v)", tier, cands, err)
		}
	}
}

func TestProfileFromReasoningAndSingleAgentTier(t *testing.T) {
	cases := []struct {
		mode        string
		effort      string
		wantProfile string
		wantTier    string
	}{
		{"default", "", "", ""},
		{"auto", "", "", ""},
		{"on", "", "", ""},
		{"off", "", ProfileTest, TierLow},
		{"off", "max", ProfileTest, TierLow},
		{"on", "minimal", ProfileTest, TierLow},
		{"on", "low", ProfileTest, TierLow},
		{"on", "medium", ProfileEco, TierMid},
		{"auto", "high", ProfileEco, TierHigh},
		{"on", "xhigh", ProfileMax, TierHigh},
		{"auto", "max", ProfileMax, TierHigh},
	}
	for _, tc := range cases {
		gotProfile := ProfileFromReasoning(tc.mode, tc.effort)
		if gotProfile != tc.wantProfile {
			t.Fatalf("ProfileFromReasoning(%q, %q) = %q, want %q", tc.mode, tc.effort, gotProfile, tc.wantProfile)
		}
		gotTier := SingleAgentTier(tc.mode, tc.effort, gotProfile)
		if gotTier != tc.wantTier {
			t.Fatalf("SingleAgentTier(%q, %q, %q) = %q, want %q", tc.mode, tc.effort, gotProfile, gotTier, tc.wantTier)
		}
	}
}

func TestDefaultChannelAutoClassifiedAsHighWhenUntiered(t *testing.T) {
	cfg := &config.Config{
		AI: config.AIConfig{
			DefaultChannel: "flagship-default",
			Channels: map[string]config.AIChannelConfig{
				"flagship-default": {
					Name:     "Default Flagship",
					Provider: "openai",
					BaseURL:  "https://api.example.com/v1",
					APIKey:   "key-main",
					Model:    "flagship-pro",
					Tier:     "", // UI default: auto-classify (default primary channel)
				},
				"cheap-fast": {
					Name:     "Cheap Fast",
					Provider: "openai",
					BaseURL:  "https://api.example.com/v1",
					APIKey:   "key-low",
					Model:    "fast-mini",
					Tier:     "low",
				},
			},
		},
	}

	// Flagship / planner must use flagship-default rather than downgrading to cheap-fast.
	maxCands, err := ResolveCandidates(cfg, ResolveOptions{Profile: ProfileMax, RequestedTier: TierHigh})
	if err != nil || len(maxCands) < 2 || maxCands[0].ChannelID != "flagship-default" {
		t.Fatalf("expected untiered default channel to anchor HIGH tier, got %+v (err=%v)", maxCands, err)
	}
	// Recon / test tier still routes to cheap-fast primary with flagship-default failover.
	lowCands, err := ResolveCandidates(cfg, ResolveOptions{Profile: ProfileEco, RequestedTier: TierLow})
	if err != nil || len(lowCands) < 2 || lowCands[0].ChannelID != "cheap-fast" || lowCands[1].ChannelID != "flagship-default" {
		t.Fatalf("expected cheap-fast primary + flagship-default failover for LOW, got %+v (err=%v)", lowCands, err)
	}
}
