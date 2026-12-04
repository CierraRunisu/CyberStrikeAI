package deepassessment

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
)

type ExclusionGuard struct {
	domains []string       // normalized lowercase domain (matches exact + subdomains)
	ips     map[string]bool
	cidrs   []netip.Prefix
}

type ExclusionViolation struct {
	Matched string `json:"matched"`
	Rule    string `json:"rule"`
}

func (v *ExclusionViolation) Error() string {
	if v == nil {
		return ""
	}
	return fmt.Sprintf("目标范围硬门禁拦截：%q 命中本次测评排除范围 (%s)", v.Matched, v.Rule)
}

var (
	guardCIDRRe     = regexp.MustCompile(`\b((?:\d{1,3}\.){3}\d{1,3}/\d{1,2}|[0-9a-fA-F:]+/\d{1,3})\b`)
	guardWildcardRe = regexp.MustCompile(`(?i)\*\.((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,24})`)
	guardURLRe      = regexp.MustCompile(`(?i)\bhttps?://[^\s"'<>\])]+`)
	guardIPRe       = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	guardHostRe     = regexp.MustCompile(`(?i)\b((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24})\b`)
)

// BuildExclusionGuard compiles all out-of-scope rules from task objective/scope exclusions,
// project exclude list, and decomposed deny constraints.
func BuildExclusionGuard(t *Task, denyConstraints []AssessmentConstraint, projectExcludeText string) *ExclusionGuard {
	g := &ExclusionGuard{ips: map[string]bool{}}
	seenDom := map[string]bool{}
	seenCIDR := map[string]bool{}

	addDomain := func(d string) {
		d = strings.TrimPrefix(strings.TrimSuffix(strings.ToLower(strings.TrimSpace(d)), "."), "*.")
		if d == "" || seenDom[d] {
			return
		}
		seenDom[d] = true
		g.domains = append(g.domains, d)
	}
	addIP := func(raw string) {
		if addr, err := netip.ParseAddr(strings.TrimSpace(raw)); err == nil {
			g.ips[addr.Unmap().String()] = true
		}
	}
	addText := func(raw string) {
		if strings.TrimSpace(raw) == "" {
			return
		}
		for _, m := range guardCIDRRe.FindAllString(raw, 64) {
			if pfx, err := netip.ParsePrefix(m); err == nil {
				norm := pfx.Masked().String()
				if !seenCIDR[norm] {
					seenCIDR[norm] = true
					g.cidrs = append(g.cidrs, pfx.Masked())
				}
			}
		}
		for _, m := range guardWildcardRe.FindAllStringSubmatch(raw, 64) {
			if len(m) == 2 {
				addDomain(m[1])
			}
		}
		for _, hit := range ExtractDeclaredTargets(raw) {
			if hit.Domain != "" {
				addDomain(hit.Domain)
			}
			if hit.IP != "" {
				addIP(hit.IP)
			}
		}
	}

	if t != nil {
		for _, seed := range ExcludedTargets(t.Objective, t.Scope) {
			if seed.Domain != "" {
				addDomain(seed.Domain)
			}
			if seed.Host != "" {
				if _, err := netip.ParseAddr(seed.Host); err == nil {
					addIP(seed.Host)
				} else {
					addDomain(seed.Host)
				}
			}
			if seed.IP != "" {
				addIP(seed.IP)
			}
		}
		// Also extract CIDRs/wildcards explicitly mentioned in supplementary Scope exclusion lines.
		for _, line := range strings.Split(t.Scope, "\n") {
			lower := strings.ToLower(line)
			if strings.Contains(lower, "排除") || strings.Contains(lower, "禁止") || strings.Contains(lower, "不得") ||
				strings.Contains(lower, "exclud") || strings.Contains(lower, "out of scope") || strings.Contains(lower, "deny") || strings.Contains(lower, "forbid") {
				addText(line)
			}
		}
	}
	addText(projectExcludeText)
	for _, c := range denyConstraints {
		if strings.EqualFold(c.Kind, "deny") {
			addText(c.Text)
		}
	}
	return g
}

func (g *ExclusionGuard) Empty() bool {
	return g == nil || (len(g.domains) == 0 && len(g.ips) == 0 && len(g.cidrs) == 0)
}

func (g *ExclusionGuard) CheckHostOrIP(candidate string) *ExclusionViolation {
	if g.Empty() {
		return nil
	}
	c := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(candidate)), ".")
	if c == "" {
		return nil
	}
	if strings.HasPrefix(c, "[") && strings.HasSuffix(c, "]") {
		c = c[1 : len(c)-1]
	}
	if addr, err := netip.ParseAddr(c); err == nil {
		unmapped := addr.Unmap()
		if g.ips[unmapped.String()] {
			return &ExclusionViolation{Matched: unmapped.String(), Rule: "excluded_ip:" + unmapped.String()}
		}
		for _, pfx := range g.cidrs {
			if pfx.Contains(unmapped) {
				return &ExclusionViolation{Matched: unmapped.String(), Rule: "excluded_cidr:" + pfx.String()}
			}
		}
		return nil
	}
	for _, dom := range g.domains {
		if c == dom || strings.HasSuffix(c, "."+dom) {
			return &ExclusionViolation{Matched: c, Rule: "excluded_domain:" + dom}
		}
	}
	return nil
}

func decodeSimplePercent(s string) string {
	for i := 0; i < 2; i++ {
		if !strings.Contains(s, "%") {
			break
		}
		if u, err := url.QueryUnescape(s); err == nil && u != s {
			s = u
		} else {
			break
		}
	}
	return s
}

func (g *ExclusionGuard) CheckText(text string) *ExclusionViolation {
	if g.Empty() || strings.TrimSpace(text) == "" {
		return nil
	}
	decoded := decodeSimplePercent(text)
	for _, raw := range guardURLRe.FindAllString(decoded, 64) {
		if u, err := url.Parse(strings.TrimRight(raw, `.,;:!)'"`)); err == nil && u.Hostname() != "" {
			if v := g.CheckHostOrIP(u.Hostname()); v != nil {
				return v
			}
		}
	}
	for _, ip := range guardIPRe.FindAllString(decoded, 64) {
		if v := g.CheckHostOrIP(ip); v != nil {
			return v
		}
	}
	for _, m := range guardHostRe.FindAllStringSubmatch(decoded, 64) {
		if len(m) >= 2 {
			if v := g.CheckHostOrIP(m[1]); v != nil {
				return v
			}
		}
	}
	return nil
}

func (g *ExclusionGuard) CheckValue(val any) *ExclusionViolation {
	if g.Empty() || val == nil {
		return nil
	}
	raw, err := json.Marshal(val)
	if err != nil {
		return g.CheckText(fmt.Sprint(val))
	}
	return g.CheckText(string(raw))
}
