// Package modeltier resolves cognitive tiers (HIGH / MID / LOW) and model profiles
// (inherit / eco / max / test) against configured AI channels without external proxies.
package modeltier

import (
	"fmt"
	"maps"
	"sort"
	"strings"

	"cyberstrike-ai/internal/config"
)

const (
	TierHigh = "high"
	TierMid  = "mid"
	TierLow  = "low"

	ProfileInherit = "inherit"
	ProfileEco     = "eco"
	ProfileMax     = "max"
	ProfileTest    = "test"
)

// Candidate represents one ordered AI channel in a resolved primary + failover chain.
type Candidate struct {
	ChannelID string
	Name      string
	Tier      string
	OpenAI    config.OpenAIConfig
}

// ResolveOptions controls how a model channel and its sticky failover chain are built.
type ResolveOptions struct {
	Profile           string   // "inherit" (default) | "eco" | "max" | "test"
	RequestedTier     string   // "high" | "mid" | "low"
	ExplicitChannelID string   // task.Model or req.AIChannelID when explicitly specified
	TaskFallbacks     []string // task.FallbackModels (optional)
}

// DefaultSpecialistTier returns the built-in cognitive tier for a known role, phase, or specialist ID.
func DefaultSpecialistTier(id string) string {
	switch strings.ToLower(strings.TrimSpace(id)) {
	case "main", "orchestrator", "planner", "reviewer", "decomposer", "goals", "consolidate",
		"penetration", "vulnerability-triage", "impact-exfiltration":
		return TierHigh
	case "recon", "intel-collection", "attack-surface-enumeration", "autolink":
		return TierLow
	default:
		return TierMid
	}
}

// EffectiveModelProfile resolves the active model profile by precedence:
// explicitoverride > playbookDefault > projectDefault > "inherit".
func EffectiveModelProfile(overrides ...string) string {
	for _, raw := range overrides {
		s := strings.ToLower(strings.TrimSpace(raw))
		if s == "" || s == ProfileInherit || s == "default" {
			if s == ProfileInherit {
				return ProfileInherit
			}
			continue
		}
		if norm := config.NormalizeModelProfile(s); norm != "" && norm != ProfileInherit {
			return norm
		}
	}
	return ProfileInherit
}

// ProfileFromReasoning maps a user-selected reasoning mode/effort (thinking intensity)
// to the corresponding cognitive model routing profile when no explicit modelProfile is specified:
//   - mode="off" or effort in {"minimal","low"} -> ProfileTest (fast lightweight tier across stages)
//   - effort in {"medium","high"}               -> ProfileEco  (role-tiered routing: HIGH plan / MID exec / LOW recon)
//   - effort in {"xhigh","max"}                 -> ProfileMax  (flagship HIGH tier across all stages)
//   - default / unset effort                    -> ""          (no override; inherit playbook/project/default channel)
func ProfileFromReasoning(mode, effort string) string {
	m := strings.ToLower(strings.TrimSpace(mode))
	if m == "off" {
		return ProfileTest
	}
	switch strings.ToLower(strings.TrimSpace(effort)) {
	case "minimal", "low":
		return ProfileTest
	case "medium", "high":
		return ProfileEco
	case "xhigh", "max":
		return ProfileMax
	default:
		return ""
	}
}

// SingleAgentTier resolves the target cognitive channel tier for single-agent chat turns
// when automatic tier routing is active.
func SingleAgentTier(mode, effort, effectiveProfile string) string {
	m := strings.ToLower(strings.TrimSpace(mode))
	if m == "off" {
		return TierLow
	}
	switch strings.ToLower(strings.TrimSpace(effort)) {
	case "minimal", "low":
		return TierLow
	case "medium":
		return TierMid
	case "high", "xhigh", "max":
		return TierHigh
	}
	switch config.NormalizeModelProfile(effectiveProfile) {
	case ProfileTest:
		return TierLow
	case ProfileEco:
		return TierMid
	case ProfileMax:
		return TierHigh
	default:
		return ""
	}
}

// SamePhysicalChannel matches multiagent.SamePhysicalAIChannel so multi-key accounts remain distinct
// while identical physical endpoints are deduplicated across tiers and fallback lists.
func SamePhysicalChannel(a, b config.OpenAIConfig) bool {
	provA := strings.ToLower(strings.TrimSpace(a.Provider))
	if provA == "" || provA == "openai_compatible" {
		provA = "openai"
	}
	provB := strings.ToLower(strings.TrimSpace(b.Provider))
	if provB == "" || provB == "openai_compatible" {
		provB = "openai"
	}
	if provA != provB {
		return false
	}
	if strings.TrimRight(strings.TrimSpace(a.BaseURL), "/") != strings.TrimRight(strings.TrimSpace(b.BaseURL), "/") {
		return false
	}
	if strings.TrimSpace(a.Model) != strings.TrimSpace(b.Model) {
		return false
	}
	if strings.TrimSpace(a.APIKey) != strings.TrimSpace(b.APIKey) {
		return false
	}
	return maps.Equal(a.Headers, b.Headers)
}

type rankedChannel struct {
	id        string
	name      string
	tier      string
	priority  int
	isDefault bool
	oa        config.OpenAIConfig
}

func collectTierBuckets(cfg *config.Config) map[string][]rankedChannel {
	buckets := map[string][]rankedChannel{
		TierHigh: {},
		TierMid:  {},
		TierLow:  {},
	}
	if cfg == nil || len(cfg.AI.Channels) == 0 {
		return buckets
	}
	defID := config.NormalizeAIChannelID(cfg.AI.DefaultChannel)
	var untieredDefault *rankedChannel
	hasExplicitTier := false
	for rawID, ch := range cfg.AI.Channels {
		if strings.TrimSpace(ch.Model) == "" {
			continue
		}
		prio := ch.TierPriority
		if prio <= 0 {
			prio = 100
		}
		name := strings.TrimSpace(ch.Name)
		if name == "" {
			name = rawID
		}
		isDef := config.NormalizeAIChannelID(rawID) == defID
		tier := config.NormalizeModelTier(ch.Tier)
		if tier == "" {
			if isDef {
				rc := rankedChannel{
					id:        rawID,
					name:      name,
					tier:      TierHigh,
					priority:  prio,
					isDefault: true,
					oa:        ch.ToOpenAIConfig(),
				}
				untieredDefault = &rc
			}
			continue
		}
		hasExplicitTier = true
		buckets[tier] = append(buckets[tier], rankedChannel{
			id:        rawID,
			name:      name,
			tier:      tier,
			priority:  prio,
			isDefault: isDef,
			oa:        ch.ToOpenAIConfig(),
		})
	}
	// When other channels are explicitly tiered (e.g. a secondary LOW/MID channel) while the
	// default main channel stays on "auto-classify (default primary)", anchor it into HIGH
	// whenever HIGH has no explicit channel so flagship/planner phases never downgrade to secondary tiers.
	if hasExplicitTier && len(buckets[TierHigh]) == 0 && untieredDefault != nil {
		buckets[TierHigh] = append(buckets[TierHigh], *untieredDefault)
	}
	for tier := range buckets {
		list := buckets[tier]
		sort.Slice(list, func(i, j int) bool {
			if list[i].priority != list[j].priority {
				return list[i].priority < list[j].priority
			}
			if list[i].isDefault != list[j].isDefault {
				return list[i].isDefault
			}
			return list[i].id < list[j].id
		})
		buckets[tier] = list
	}
	return buckets
}

// ResolveCandidates computes the ordered primary + cross-tier sticky failover candidates.
func ResolveCandidates(cfg *config.Config, opts ResolveOptions) ([]Candidate, error) {
	if cfg == nil {
		return nil, fmt.Errorf("配置不可用")
	}
	profile := config.NormalizeModelProfile(opts.Profile)
	if profile == "" {
		profile = ProfileInherit
	}
	reqTier := config.NormalizeModelTier(opts.RequestedTier)
	if reqTier == "" {
		reqTier = TierMid
	}

	var out []Candidate
	seenIDs := map[string]bool{}
	var seenPhysical []config.OpenAIConfig

	appendCandidate := func(id, name, tier string, oa config.OpenAIConfig) bool {
		if strings.TrimSpace(oa.Model) == "" && strings.TrimSpace(oa.BaseURL) == "" {
			return false
		}
		idKey := strings.ToLower(strings.TrimSpace(id))
		if idKey != "" && seenIDs[idKey] {
			return false
		}
		for _, prev := range seenPhysical {
			if SamePhysicalChannel(oa, prev) {
				return false
			}
		}
		if idKey != "" {
			seenIDs[idKey] = true
		}
		if strings.TrimSpace(name) == "" {
			name = id
		}
		seenPhysical = append(seenPhysical, oa)
		out = append(out, Candidate{
			ChannelID: id,
			Name:      name,
			Tier:      tier,
			OpenAI:    oa,
		})
		return true
	}

	appendByID := func(rawID string) bool {
		trimmed := strings.TrimSpace(rawID)
		if trimmed != "" && seenIDs[strings.ToLower(trimmed)] {
			return false
		}
		oa, resolvedID, ok := cfg.ResolveAIChannel(trimmed)
		if !ok {
			return false
		}
		name := resolvedID
		tier := ""
		if ch, exists := cfg.AI.Channels[resolvedID]; exists {
			if strings.TrimSpace(ch.Name) != "" {
				name = strings.TrimSpace(ch.Name)
			}
			tier = config.NormalizeModelTier(ch.Tier)
		}
		added := appendCandidate(resolvedID, name, tier, oa)
		if trimmed != "" {
			seenIDs[strings.ToLower(trimmed)] = true
		}
		return added
	}

	buckets := collectTierBuckets(cfg)
	hasAnyTiered := len(buckets[TierHigh]) > 0 || len(buckets[TierMid]) > 0 || len(buckets[TierLow]) > 0

	if profile != ProfileInherit && hasAnyTiered {
		targetTier := reqTier
		switch profile {
		case ProfileMax:
			targetTier = TierHigh
		case ProfileTest:
			targetTier = TierLow
		}
		var tierOrder []string
		switch targetTier {
		case TierHigh:
			tierOrder = []string{TierHigh, TierMid, TierLow}
		case TierLow:
			tierOrder = []string{TierLow, TierMid, TierHigh}
		default: // TierMid collapses upward to HIGH before dropping to LOW
			tierOrder = []string{TierMid, TierHigh, TierLow}
		}
		// 1. Primary tier bucket first
		for _, rc := range buckets[tierOrder[0]] {
			appendCandidate(rc.id, rc.name, rc.tier, rc.oa)
		}
		// 2. Adjacent preferred tier bucket (e.g., MID -> HIGH, LOW -> MID)
		for _, rc := range buckets[tierOrder[1]] {
			appendCandidate(rc.id, rc.name, rc.tier, rc.oa)
		}
		// 3. Explicit / default anchor before dropping to lowest/distant tier
		if strings.TrimSpace(opts.ExplicitChannelID) != "" {
			appendByID(opts.ExplicitChannelID)
		} else {
			appendByID("")
		}
		// 4. Remaining tier bucket
		for _, rc := range buckets[tierOrder[2]] {
			appendCandidate(rc.id, rc.name, rc.tier, rc.oa)
		}
	} else {
		// Legacy / inherit mode (or no tiered channels configured yet)
		if strings.TrimSpace(opts.ExplicitChannelID) != "" {
			appendByID(opts.ExplicitChannelID)
		} else {
			appendByID("")
		}
	}

	// Task-scoped fallbacks
	for _, fb := range opts.TaskFallbacks {
		if strings.TrimSpace(fb) != "" {
			appendByID(fb)
		}
	}

	// Global configured failover channels (honoring ModelFailoverMaxRetries cap)
	globalCap := cfg.MultiAgent.Runtime.ModelFailoverMaxRetries
	globalAdded := 0
	for _, rawGlobal := range cfg.MultiAgent.Runtime.ModelFailoverChannels {
		if globalCap > 0 && globalAdded >= globalCap {
			break
		}
		if strings.TrimSpace(rawGlobal) == "" {
			continue
		}
		if appendByID(rawGlobal) {
			globalAdded++
		}
	}

	// Ultimate fallback to cfg.OpenAI if channels map was empty
	if len(out) == 0 && (strings.TrimSpace(cfg.OpenAI.Model) != "" || strings.TrimSpace(cfg.OpenAI.BaseURL) != "") {
		appendCandidate("default", "default", "", cfg.OpenAI)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("模型渠道不可用")
	}
	return out, nil
}
