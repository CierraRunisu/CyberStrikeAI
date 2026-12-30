package flywheel

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"cyberstrike-ai/internal/database"
	"cyberstrike-ai/internal/promptguard"
)

// RedactionScope defines project-specific sensitive identifiers that must be deterministically stripped
// before any candidate leaves a project boundary or gets exported to training/evaluation datasets.
type RedactionScope struct {
	ProjectName   string
	ScopeTargets  []string
	AssetHosts    []string
	SystemLabels  []string
	Credentials   []string
	ExtraLiterals []string
}

// RedactionReport documents what deterministic redaction replaced and whether zero-residual verification passed.
type RedactionReport struct {
	Passed             bool              `json:"passed"`
	ReplacedTargets    int               `json:"replaced_targets"`
	ReplacedSecrets    int               `json:"replaced_secrets"`
	ReplacedIPsDomains int               `json:"replaced_ips_domains"`
	TotalReplacements  int               `json:"total_replacements"`
	NeutralizedMarkers int               `json:"neutralized_markers,omitempty"`
	Warnings           []string          `json:"warnings,omitempty"`
	SampleReplacements map[string]string `json:"sample_replacements,omitempty"`
}

var (
	reAuthHeader    = regexp.MustCompile(`(?im)\b(Authorization|Proxy-Authorization|X-Api-Key|X-Auth-Token|X-Access-Token)\s*:\s*([^\r\n]+)`)
	reCookieHeader  = regexp.MustCompile(`(?im)\b(Cookie|Set-Cookie)\s*:\s*([^\r\n]+)`)
	reJWT           = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)
	reCloudKeys     = regexp.MustCompile(`\b(AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|LTAI[A-Za-z0-9]{12,24}|sk-[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{20,}|glpat-[A-Za-z0-9_-]{16,}|xox[baprs]-[A-Za-z0-9-]{16,})\b`)
	rePEMBlock      = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	reSecretKV      = regexp.MustCompile(`(?i)\b(password|passwd|pwd|secret|token|auth_token|id_token|api_key|apikey|access_token|refresh_token|client_secret|private_key|session_id|jsessionid|phpsessid)\b(\s*[:=]\s*["']?)([^\s"'&;,}\]\r\n]{3,})`)
	reBearerInline  = regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._~+/-]{12,}=*`)
	reBenchmarkFlag = regexp.MustCompile(`(?i)(?:(?:flag|ctf|xben|csai_canary|dasctf|hgame|vnctf|rctf|sctf|picoctf|htb)\{[^}\r\n]{4,160}\}|\{[a-z0-9_-]{2,26}_[0-9a-f]{24}\})`)
	reIPv4          = regexp.MustCompile(`\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b`)
	reEmail         = regexp.MustCompile(`\b[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b`)
	reURLHost       = regexp.MustCompile(`(?i)\bhttps?://([A-Za-z0-9.-]+)(:\d+)?`)
	reDomainToken   = regexp.MustCompile(`\b([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+)\b`)
)

// Public specification/reference domains and common code/file extensions that are NOT target hostnames.
var safePublicDomainSuffixes = []string{
	"example.com", "example.org", "example.net", "localhost", "invalid",
	"owasp.org", "mitre.org", "nist.gov", "cve.org", "cwe.mitre.org",
	"github.com", "githubusercontent.com", "agentskills.io", "w3.org",
	"ietf.org", "mozilla.org", "apache.org", "SpringFramework",
}

var nonDomainFileExtensions = map[string]bool{
	"php": true, "jsp": true, "jspx": true, "asp": true, "aspx": true, "do": true, "action": true,
	"html": true, "htm": true, "js": true, "mjs": true, "cjs": true, "ts": true, "jsx": true, "tsx": true,
	"css": true, "json": true, "yaml": true, "yml": true, "xml": true, "sql": true, "db": true,
	"sqlite": true, "txt": true, "md": true, "log": true, "conf": true, "ini": true, "env": true,
	"py": true, "go": true, "java": true, "rb": true, "rs": true, "sh": true, "bat": true, "ps1": true,
	"jar": true, "war": true, "zip": true, "tar": true, "gz": true, "tgz": true, "png": true, "jpg": true,
	"jpeg": true, "gif": true, "svg": true, "pdf": true, "doc": true, "docx": true, "xls": true, "xlsx": true,
	"bak": true, "old": true, "swp": true, "tmp": true, "exe": true, "dll": true, "so": true, "dylib": true,
}

var recognizedTLDs = map[string]bool{
	"com": true, "cn": true, "net": true, "org": true, "io": true, "gov": true, "edu": true, "mil": true,
	"co": true, "ai": true, "app": true, "dev": true, "cloud": true, "tech": true, "info": true, "biz": true,
	"me": true, "tv": true, "cc": true, "xyz": true, "top": true, "site": true, "online": true, "club": true,
	"uk": true, "de": true, "jp": true, "kr": true, "ru": true, "fr": true, "au": true, "ca": true, "sg": true,
	"hk": true, "tw": true, "in": true, "br": true, "local": true, "internal": true, "corp": true, "lan": true,
}

// LoadProjectRedactionScope gathers all sensitive target hosts, scope rules, labels, and credentials for a project.
func LoadProjectRedactionScope(db *database.DB, projectID string, extraTargets ...string) RedactionScope {
	scope := RedactionScope{}
	for _, t := range extraTargets {
		addHostOrLiteral(&scope.ScopeTargets, t)
	}
	if db == nil || strings.TrimSpace(projectID) == "" {
		return scope
	}
	projectID = strings.TrimSpace(projectID)
	var name, scopeJSON string
	if err := db.QueryRow(`SELECT COALESCE(name,''), COALESCE(scope_json,'') FROM projects WHERE id = ?`, projectID).Scan(&name, &scopeJSON); err == nil {
		if len(strings.TrimSpace(name)) >= 3 {
			scope.ProjectName = strings.TrimSpace(name)
		}
		if strings.TrimSpace(scopeJSON) != "" {
			var parsed struct {
				Targets []string `json:"targets"`
				Exclude []string `json:"exclude"`
			}
			if json.Unmarshal([]byte(scopeJSON), &parsed) == nil {
				for _, item := range append(parsed.Targets, parsed.Exclude...) {
					addHostOrLiteral(&scope.ScopeTargets, item)
				}
			}
		}
	}

	if rows, err := db.Query(`SELECT host, ip, domain, business_system, responsible_person FROM assets WHERE project_id = ? LIMIT 1000`, projectID); err == nil {
		defer rows.Close()
		for rows.Next() {
			var host, ip, domain, sys, person string
			if rows.Scan(&host, &ip, &domain, &sys, &person) == nil {
				addHostOrLiteral(&scope.AssetHosts, host)
				addHostOrLiteral(&scope.AssetHosts, ip)
				addHostOrLiteral(&scope.AssetHosts, domain)
				if len(strings.TrimSpace(sys)) >= 3 {
					scope.SystemLabels = append(scope.SystemLabels, strings.TrimSpace(sys))
				}
				if len(strings.TrimSpace(person)) >= 2 {
					scope.SystemLabels = append(scope.SystemLabels, strings.TrimSpace(person))
				}
			}
		}
	}

	if rows, err := db.Query(`SELECT target, targets_json FROM vulnerabilities WHERE project_id = ? LIMIT 500`, projectID); err == nil {
		defer rows.Close()
		for rows.Next() {
			var tgt, tgtsJSON string
			if rows.Scan(&tgt, &tgtsJSON) == nil {
				addHostOrLiteral(&scope.ScopeTargets, tgt)
				var arr []string
				if json.Unmarshal([]byte(tgtsJSON), &arr) == nil {
					for _, item := range arr {
						addHostOrLiteral(&scope.ScopeTargets, item)
					}
				}
			}
		}
	}
	return scope
}

func addHostOrLiteral(dst *[]string, raw string) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return
	}
	*dst = append(*dst, raw)
	if strings.Contains(raw, "://") {
		if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
			*dst = append(*dst, u.Hostname())
			if u.Host != u.Hostname() {
				*dst = append(*dst, u.Host)
			}
		}
	}
	// Strip wildcard prefix *.corp.com -> corp.com
	trimmed := strings.TrimPrefix(raw, "*.")
	trimmed = strings.TrimSuffix(trimmed, "/")
	if idx := strings.IndexByte(trimmed, '/'); idx > 0 {
		hostPart := trimmed[:idx]
		if strings.Contains(hostPart, ".") && !isCIDRMaskOnly(trimmed) {
			*dst = append(*dst, hostPart)
		}
	}
	if trimmed != raw && trimmed != "" {
		*dst = append(*dst, trimmed)
	}
}

func isCIDRMaskOnly(s string) bool {
	return strings.Count(s, ".") == 3 && strings.Contains(s, "/")
}

func maskPreview(s string) string {
	s = strings.TrimSpace(s)
	n := utf8.RuneCountInString(s)
	if n <= 4 {
		return "***"
	}
	r := []rune(s)
	return string(r[:2]) + "***" + string(r[len(r)-2:])
}

func isSafePublicDomain(d string) bool {
	dl := strings.ToLower(strings.TrimSpace(d))
	if dl == "" {
		return true
	}
	for _, suf := range safePublicDomainSuffixes {
		sl := strings.ToLower(suf)
		if dl == sl || strings.HasSuffix(dl, "."+sl) {
			return true
		}
	}
	return false
}

func isDocOrLoopbackIP(ip string) bool {
	return ip == "127.0.0.1" || ip == "0.0.0.0" || ip == "255.255.255.255" ||
		strings.HasPrefix(ip, "198.51.100.") || strings.HasPrefix(ip, "192.0.2.") || strings.HasPrefix(ip, "203.0.113.")
}

func looksLikeRealHostname(token string) bool {
	dl := strings.ToLower(strings.TrimSpace(token))
	if isSafePublicDomain(dl) {
		return false
	}
	if reIPv4.MatchString(dl) {
		return false
	}
	parts := strings.Split(dl, ".")
	if len(parts) < 2 {
		return false
	}
	last := parts[len(parts)-1]
	if nonDomainFileExtensions[last] {
		return false
	}
	// Reject version numbers like v1.10.0 or 2.4.51
	allDigits := true
	for _, p := range parts {
		for _, ch := range p {
			if (ch < '0' || ch > '9') && ch != 'v' {
				allDigits = false
				break
			}
		}
	}
	if allDigits {
		return false
	}
	// Reject common code property chains like req.headers.authorization, os.path.join, window.location.href
	commonCodeRoots := map[string]bool{
		"req": true, "res": true, "resp": true, "ctx": true, "err": true, "window": true, "document": true,
		"console": true, "process": true, "math": true, "json": true, "object": true, "string": true,
		"http": true, "javax": true, "java": true, "org": true, "com": false, "net": false, "os": true, "sys": true,
	}
	if commonCodeRoots[parts[0]] && !recognizedTLDs[last] {
		return false
	}
	return recognizedTLDs[last]
}

// SanitizeArtifact executes deterministic multi-layer target/credential stripping, prompt-guard neutralization,
// and zero-residual verification.
func SanitizeArtifact(raw string, scope RedactionScope) (string, RedactionReport) {
	report := RedactionReport{
		Passed:             true,
		SampleReplacements: map[string]string{},
	}
	if strings.TrimSpace(raw) == "" {
		return "", report
	}

	out := raw
	recordSample := func(orig, repl string) {
		if len(report.SampleReplacements) < 12 && orig != repl && strings.TrimSpace(orig) != "" {
			report.SampleReplacements[maskPreview(orig)] = repl
		}
	}

	// Layer 1: Prompt-injection marker neutralization (CSAI_DATA stem + bracket variants).
	if strings.Contains(strings.ToUpper(out), "CSAI_DATA") {
		report.NeutralizedMarkers++
		report.Warnings = append(report.Warnings, "已中和潜在的 CSAI_DATA 数据包络标记")
		out = promptguard.Neutralize(out)
		out = regexp.MustCompile(`(?i)csai_data`).ReplaceAllString(out, "csai-data-marker-removed")
	}

	// Layer 2: Explicit credential dictionary stripping.
	secrets := dedupeSortedLongestFirst(scope.Credentials)
	for _, sec := range secrets {
		if len(sec) < 4 {
			continue
		}
		if cnt := strings.Count(out, sec); cnt > 0 {
			report.ReplacedSecrets += cnt
			recordSample(sec, "<REDACTED_SECRET>")
			out = strings.ReplaceAll(out, sec, "<REDACTED_SECRET>")
		}
	}

	// Layer 3: Regex-based secret, auth header, cookie, JWT, PEM, and cloud AK/SK scrubbing.
	out = rePEMBlock.ReplaceAllStringFunc(out, func(m string) string {
		report.ReplacedSecrets++
		recordSample("PRIVATE_KEY_BLOCK", "<REDACTED_PRIVATE_KEY>")
		return "<REDACTED_PRIVATE_KEY>"
	})
	out = reAuthHeader.ReplaceAllStringFunc(out, func(m string) string {
		sub := reAuthHeader.FindStringSubmatch(m)
		if len(sub) >= 3 && !strings.Contains(sub[2], "<REDACTED") {
			report.ReplacedSecrets++
			recordSample(sub[2], "<REDACTED_AUTH>")
			return sub[1] + ": <REDACTED_AUTH>"
		}
		return m
	})
	out = reCookieHeader.ReplaceAllStringFunc(out, func(m string) string {
		sub := reCookieHeader.FindStringSubmatch(m)
		if len(sub) >= 3 && !strings.Contains(sub[2], "<REDACTED") {
			report.ReplacedSecrets++
			recordSample(sub[2], "<REDACTED_COOKIE>")
			return sub[1] + ": <REDACTED_COOKIE>"
		}
		return m
	})
	out = reJWT.ReplaceAllStringFunc(out, func(m string) string {
		report.ReplacedSecrets++
		recordSample(m, "<REDACTED_JWT>")
		return "<REDACTED_JWT>"
	})
	out = reCloudKeys.ReplaceAllStringFunc(out, func(m string) string {
		report.ReplacedSecrets++
		recordSample(m, "<REDACTED_API_KEY>")
		return "<REDACTED_API_KEY>"
	})
	out = reBearerInline.ReplaceAllStringFunc(out, func(m string) string {
		if strings.Contains(m, "<REDACTED") {
			return m
		}
		report.ReplacedSecrets++
		recordSample(m, "Bearer <REDACTED_TOKEN>")
		return "Bearer <REDACTED_TOKEN>"
	})
	out = reBenchmarkFlag.ReplaceAllStringFunc(out, func(m string) string {
		report.ReplacedSecrets++
		recordSample(m, "<REDACTED_BENCH_FLAG>")
		return "<REDACTED_BENCH_FLAG>"
	})
	out = reSecretKV.ReplaceAllStringFunc(out, func(m string) string {
		sub := reSecretKV.FindStringSubmatch(m)
		if len(sub) >= 4 && !strings.HasPrefix(sub[3], "<REDACTED") && !strings.EqualFold(sub[3], "true") && !strings.EqualFold(sub[3], "false") {
			report.ReplacedSecrets++
			recordSample(sub[3], "<REDACTED_SECRET>")
			return sub[1] + sub[2] + "<REDACTED_SECRET>"
		}
		return m
	})

	// Layer 4: Project target/asset/label dictionary stripping (longest-first to catch subdomains & full URLs before root domains).
	var targetTokens []string
	targetTokens = append(targetTokens, scope.ScopeTargets...)
	targetTokens = append(targetTokens, scope.AssetHosts...)
	targetTokens = append(targetTokens, scope.ExtraLiterals...)
	sortedTargets := dedupeSortedLongestFirst(targetTokens)

	hostAliases := map[string]string{}
	nextHostIdx := 1
	aliasForHost := func(token string) string {
		key := strings.ToLower(strings.TrimSpace(token))
		if existing, ok := hostAliases[key]; ok {
			return existing
		}
		var repl string
		switch {
		case strings.HasPrefix(key, "http://"):
			repl = fmt.Sprintf("http://target-%d.example.com", nextHostIdx)
		case strings.HasPrefix(key, "https://"):
			repl = fmt.Sprintf("https://target-%d.example.com", nextHostIdx)
		case reIPv4.MatchString(key):
			repl = fmt.Sprintf("198.51.100.%d", (nextHostIdx%250)+1)
		default:
			if nextHostIdx == 1 {
				repl = "target.example.com"
			} else {
				repl = fmt.Sprintf("target-%d.example.com", nextHostIdx)
			}
		}
		nextHostIdx++
		hostAliases[key] = repl
		return repl
	}

	for _, tok := range sortedTargets {
		if len(tok) < 4 || isSafePublicDomain(tok) || isDocOrLoopbackIP(tok) {
			continue
		}
		reLiteral := regexp.MustCompile(`(?i)` + regexp.QuoteMeta(tok))
		if matches := reLiteral.FindAllStringIndex(out, -1); len(matches) > 0 {
			repl := aliasForHost(tok)
			report.ReplacedTargets += len(matches)
			recordSample(tok, repl)
			out = reLiteral.ReplaceAllString(out, repl)
		}
	}

	var labels []string
	if len(scope.ProjectName) >= 3 && !isGenericSecurityTerm(scope.ProjectName) {
		labels = append(labels, scope.ProjectName)
	}
	for _, l := range scope.SystemLabels {
		if len(l) >= 2 && !isGenericSecurityTerm(l) {
			labels = append(labels, l)
		}
	}
	for _, label := range dedupeSortedLongestFirst(labels) {
		reLabel := regexp.MustCompile(`(?i)` + regexp.QuoteMeta(label))
		if matches := reLabel.FindAllStringIndex(out, -1); len(matches) > 0 {
			report.ReplacedTargets += len(matches)
			recordSample(label, "<TARGET_SYSTEM>")
			out = reLabel.ReplaceAllString(out, "<TARGET_SYSTEM>")
		}
	}

	// Layer 5: Generic IPv4, email, URL hostname, and bare FQDN normalization.
	ipMap := map[string]string{}
	nextIP := 10
	out = reIPv4.ReplaceAllStringFunc(out, func(ip string) string {
		if isDocOrLoopbackIP(ip) {
			return ip
		}
		repl, ok := ipMap[ip]
		if !ok {
			repl = fmt.Sprintf("198.51.100.%d", (nextIP%240)+10)
			nextIP++
			ipMap[ip] = repl
		}
		report.ReplacedIPsDomains++
		recordSample(ip, repl)
		return repl
	})

	out = reEmail.ReplaceAllStringFunc(out, func(em string) string {
		if strings.HasSuffix(strings.ToLower(em), "@example.com") {
			return em
		}
		report.ReplacedIPsDomains++
		recordSample(em, "user@example.com")
		return "user@example.com"
	})

	out = reURLHost.ReplaceAllStringFunc(out, func(u string) string {
		sub := reURLHost.FindStringSubmatch(u)
		if len(sub) < 2 {
			return u
		}
		host := sub[1]
		if isSafePublicDomain(host) || isDocOrLoopbackIP(host) {
			return u
		}
		scheme := "https://"
		if strings.HasPrefix(strings.ToLower(u), "http://") {
			scheme = "http://"
		}
		replHost := aliasForHost(host)
		if strings.Contains(replHost, "://") {
			// Ensure we only insert hostname portion
			if parsed, err := url.Parse(replHost); err == nil && parsed.Hostname() != "" {
				replHost = parsed.Hostname()
			}
		}
		report.ReplacedIPsDomains++
		recordSample(host, replHost)
		return scheme + replHost + sub[2]
	})

	out = reDomainToken.ReplaceAllStringFunc(out, func(tok string) string {
		if !looksLikeRealHostname(tok) {
			return tok
		}
		repl := aliasForHost(tok)
		if strings.Contains(repl, "://") {
			if parsed, err := url.Parse(repl); err == nil && parsed.Hostname() != "" {
				repl = parsed.Hostname()
			}
		}
		report.ReplacedIPsDomains++
		recordSample(tok, repl)
		return repl
	})

	report.TotalReplacements = report.ReplacedTargets + report.ReplacedSecrets + report.ReplacedIPsDomains + report.NeutralizedMarkers

	// Layer 6: Zero-Residual Verification Gate against project-specific scope & secrets.
	lowerOut := strings.ToLower(out)
	for _, sec := range secrets {
		if len(sec) >= 4 && strings.Contains(lowerOut, strings.ToLower(sec)) {
			report.Passed = false
			report.Warnings = append(report.Warnings, "检测到疑似未脱敏凭据残留: "+maskPreview(sec))
		}
	}
	for _, tok := range sortedTargets {
		clean := strings.ToLower(strings.TrimSpace(tok))
		if len(clean) >= 4 && !isSafePublicDomain(clean) && !isDocOrLoopbackIP(clean) && strings.Contains(lowerOut, clean) {
			report.Passed = false
			report.Warnings = append(report.Warnings, "检测到项目目标标识残留: "+maskPreview(tok))
		}
	}

	return out, report
}

func isGenericSecurityTerm(s string) bool {
	low := strings.ToLower(strings.TrimSpace(s))
	switch low {
	case "web", "api", "app", "admin", "test", "default", "prod", "production", "staging", "demo",
		"sql", "xss", "ssrf", "rce", "idor", "pentest", "assessment", "默认项目", "测试项目":
		return true
	}
	return false
}

func dedupeSortedLongestFirst(items []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, raw := range items {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		key := strings.ToLower(s)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool {
		if len(out[i]) != len(out[j]) {
			return len(out[i]) > len(out[j])
		}
		return out[i] < out[j]
	})
	return out
}

// MintEphemeralCanaryFlag generates a deterministic per-run HMAC-SHA256 canary flag
// so benchmark harnesses can prevent memorized flag leakage while SanitizeArtifact scrubs it from flywheel artifacts.
func MintEphemeralCanaryFlag(runNonce, challengeID string) string {
	nonce := strings.TrimSpace(runNonce)
	if nonce == "" {
		nonce = "default-nonce"
	}
	slug := regexp.MustCompile(`[^a-zA-Z0-9_-]+`).ReplaceAllString(strings.ToLower(strings.TrimSpace(challengeID)), "-")
	slug = strings.Trim(slug, "-")
	if slug == "" {
		slug = "bench"
	}
	if len(slug) > 24 {
		slug = slug[:24]
	}
	mac := hmac.New(sha256.New, []byte(nonce))
	mac.Write([]byte("csai-canary:" + strings.TrimSpace(challengeID)))
	digest := hex.EncodeToString(mac.Sum(nil))[:24]
	return fmt.Sprintf("CSAI_CANARY{%s_%s}", slug, digest)
}

// VerifyEphemeralCanaryFlag checks whether text contains the exact HMAC canary flag for (runNonce, challengeID).
func VerifyEphemeralCanaryFlag(text, runNonce, challengeID string) bool {
	if strings.TrimSpace(text) == "" || strings.TrimSpace(runNonce) == "" {
		return false
	}
	expected := MintEphemeralCanaryFlag(runNonce, challengeID)
	return strings.Contains(text, expected)
}
