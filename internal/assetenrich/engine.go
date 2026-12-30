// Package assetenrich provides an engine-side, zero-token asynchronous worker pool
// that resolves DNS (A/AAAA) and optionally performs RoE-gated, rate-limited HTTP probes
// to populate missing IP, HTTP title, and Server fingerprint attributes on newly ingested assets.
package assetenrich

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"html"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"cyberstrike-ai/internal/database"
	"cyberstrike-ai/internal/project"
)

const (
	defaultWorkers  = 3
	defaultCooldown = 5 * time.Minute
	defaultQueueCap = 1024
	httpReadLimit   = 64 * 1024
)

var htmlTitleRe = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

type Options struct {
	DB                   *database.DB
	Governor             *project.NoiseGovernor
	Enabled              func() bool
	HTTPProbeEnabled     func() bool
	AllowPrivateHTTP     func() bool
	LookupNetIP          func(ctx context.Context, host string) ([]netip.Addr, error)
	Now                  func() time.Time
	Workers              int
	Cooldown             time.Duration
	allowLoopbackForTest bool
}

type Stats struct {
	Enabled          bool  `json:"enabled"`
	HTTPProbeEnabled bool  `json:"http_probe_enabled"`
	Queued           int64 `json:"queued"`
	EnrichedDNS      int64 `json:"enriched_dns"`
	EnrichedHTTP     int64 `json:"enriched_http"`
	SkippedScope     int64 `json:"skipped_scope"`
	QueueDepth       int   `json:"queue_depth"`
}

type Engine struct {
	opts     Options
	jobs     chan string
	cooldown sync.Map // assetID -> time.Time
	wg       sync.WaitGroup
	closeOne sync.Once
	closed   atomic.Bool

	queued       atomic.Int64
	enrichedDNS  atomic.Int64
	enrichedHTTP atomic.Int64
	skippedScope atomic.Int64
}

var defaultEngine atomic.Pointer[Engine]

func Default() *Engine     { return defaultEngine.Load() }
func SetDefault(e *Engine) { defaultEngine.Store(e) }

func New(opts Options) *Engine {
	if opts.Workers <= 0 {
		opts.Workers = defaultWorkers
	}
	if opts.Cooldown <= 0 {
		opts.Cooldown = defaultCooldown
	}
	if opts.LookupNetIP == nil {
		opts.LookupNetIP = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}
	}
	if opts.Now == nil {
		opts.Now = func() time.Time { return time.Now().UTC() }
	}
	e := &Engine{
		opts: opts,
		jobs: make(chan string, defaultQueueCap),
	}
	for i := 0; i < opts.Workers; i++ {
		e.wg.Add(1)
		go e.worker()
	}
	return e
}

func (e *Engine) Close() {
	if e == nil {
		return
	}
	e.closeOne.Do(func() {
		e.closed.Store(true)
		close(e.jobs)
		e.wg.Wait()
	})
}

func (e *Engine) isEnabled() bool {
	return e != nil && !e.closed.Load() && e.opts.Enabled != nil && e.opts.Enabled()
}

func (e *Engine) isHTTPProbeEnabled() bool {
	return e.isEnabled() && e.opts.HTTPProbeEnabled != nil && e.opts.HTTPProbeEnabled()
}

func (e *Engine) Stats() Stats {
	if e == nil {
		return Stats{}
	}
	return Stats{
		Enabled:          e.opts.Enabled != nil && e.opts.Enabled(),
		HTTPProbeEnabled: e.opts.HTTPProbeEnabled != nil && e.opts.HTTPProbeEnabled(),
		Queued:           e.queued.Load(),
		EnrichedDNS:      e.enrichedDNS.Load(),
		EnrichedHTTP:     e.enrichedHTTP.Load(),
		SkippedScope:     e.skippedScope.Load(),
		QueueDepth:       len(e.jobs),
	}
}

// Enqueue schedules newly ingested asset IDs for zero-token async enrichment.
func (e *Engine) Enqueue(assetIDs []string) {
	if !e.isEnabled() || len(assetIDs) == 0 {
		return
	}
	now := e.opts.Now()
	for _, rawID := range assetIDs {
		id := strings.TrimSpace(rawID)
		if id == "" {
			continue
		}
		if prev, ok := e.cooldown.Load(id); ok {
			if last, valid := prev.(time.Time); valid && now.Sub(last) < e.opts.Cooldown {
				continue
			}
		}
		e.cooldown.Store(id, now)
		select {
		case e.jobs <- id:
			e.queued.Add(1)
		default:
			// Queue full: drop silently rather than blocking the caller's DB commit.
		}
	}
}

func (e *Engine) worker() {
	defer e.wg.Done()
	for id := range e.jobs {
		if !e.isEnabled() || e.opts.DB == nil {
			continue
		}
		e.processAsset(id)
	}
}

func (e *Engine) processAsset(id string) {
	asset, err := e.opts.DB.GetAssetForEnrichment(id)
	if err != nil || asset == nil {
		return
	}
	needDNS := strings.TrimSpace(asset.IP) == ""
	needHTTP := e.isHTTPProbeEnabled() && (strings.TrimSpace(asset.Title) == "" || strings.TrimSpace(asset.Server) == "")
	if !needDNS && !needHTTP {
		return
	}

	host, port, proto := extractHostPortProto(asset)
	if host == "" {
		return
	}

	// Safety Gate 1: Global Prohibited Sensitive Targets Red Line
	if project.ProhibitedTargetsRedlineEnabled() {
		if _, blocked := project.MatchProhibitedSensitiveHost(host); blocked {
			e.skippedScope.Add(1)
			return
		}
	}

	// Safety Gate 2: Project Archive & TargetScopeGuard
	var proj *database.Project
	var guard *project.TargetScopeGuard
	explicitPrivateAllowed := false
	if asset.ProjectID != "" {
		p, pErr := e.opts.DB.GetProject(asset.ProjectID)
		if pErr != nil || p == nil || p.Status == database.ProjectStatusArchived {
			e.skippedScope.Add(1)
			return
		}
		proj = p
		guard = project.BuildTargetScopeGuardFromProject(proj)
		if guard.CheckValueWithMode(host, project.ScopeCheckFull) != nil {
			e.skippedScope.Add(1)
			return
		}
		parsed := project.ParseProjectScope(proj.ScopeJSON)
		if len(parsed.Targets) > 0 {
			rawTargets, _ := json.Marshal(parsed.Targets)
			allowOnly := project.BuildTargetScopeGuardFromScopeJSON(`{"targets":` + string(rawTargets) + `,"strict_targets":true}`)
			if allowOnly.CheckValueWithMode(host, project.ScopeCheckFull) == nil {
				explicitPrivateAllowed = true
			}
		}
	}

	// Step A: Zero-Token DNS Resolution
	resolvedIP := strings.TrimSpace(asset.IP)
	var pinnedAddr netip.Addr
	if ipLit, pErr := netip.ParseAddr(host); pErr == nil {
		pinnedAddr = ipLit.Unmap()
		if resolvedIP == "" {
			resolvedIP = pinnedAddr.String()
		}
	} else if ipExisting, pErr := netip.ParseAddr(resolvedIP); pErr == nil {
		pinnedAddr = ipExisting.Unmap()
	} else {
		dnsCtx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		addrs, dErr := e.opts.LookupNetIP(dnsCtx, host)
		cancel()
		if dErr == nil {
			for _, candidate := range addrs {
				addr := candidate.Unmap()
				if !e.isSafeTargetIP(addr, proj, guard, explicitPrivateAllowed) {
					continue
				}
				pinnedAddr = addr
				if resolvedIP == "" {
					resolvedIP = addr.String()
				}
				break
			}
		}
	}

	if pinnedAddr.IsValid() && !e.isSafeTargetIP(pinnedAddr, proj, guard, explicitPrivateAllowed) {
		e.skippedScope.Add(1)
		return
	}

	newIP := ""
	if needDNS && resolvedIP != "" {
		newIP = resolvedIP
	}

	// Step B: Optional RoE-Gated Lightweight HTTP Probe
	newTitle, newServer, newProto := "", "", ""
	if needHTTP && pinnedAddr.IsValid() && isWebCandidate(port, proto) {
		// Safety Gate 3: Active RoE Time-Window check before any network probe!
		if proj == nil || project.EvaluateProjectTimeWindow(proj, e.opts.Now()) == nil {
			title, server, detectedProto, ok := e.probeHTTP(host, port, proto, pinnedAddr, proj)
			if ok {
				newTitle = title
				newServer = server
				if strings.TrimSpace(asset.Protocol) == "" {
					newProto = detectedProto
				}
			}
		}
	}

	if newIP == "" && newTitle == "" && newServer == "" && newProto == "" {
		return
	}
	updated, err := e.opts.DB.PatchEnrichedAssetFields(asset.ID, newIP, newTitle, newServer, newProto)
	if err == nil && updated {
		if newIP != "" {
			e.enrichedDNS.Add(1)
		}
		if newTitle != "" || newServer != "" {
			e.enrichedHTTP.Add(1)
		}
	}
}

func (e *Engine) isSafeTargetIP(addr netip.Addr, proj *database.Project, guard *project.TargetScopeGuard, explicitPrivate bool) bool {
	if !addr.IsValid() {
		return false
	}
	if addr.IsLoopback() && e.opts.allowLoopbackForTest {
		return true
	}
	if addr.IsLoopback() || addr.IsUnspecified() || addr.IsMulticast() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() {
		return false
	}
	s := strings.ToLower(addr.String())
	if s == "100.100.100.200" || s == "fd00:ec2::254" {
		return false
	}
	allowPriv := e.opts.AllowPrivateHTTP != nil && e.opts.AllowPrivateHTTP()
	if addr.IsPrivate() && !allowPriv && !explicitPrivate {
		return false
	}
	if guard != nil && guard.CheckValueWithMode(addr.String(), project.ScopeCheckExcludeOnly) != nil {
		return false
	}
	return true
}

func (e *Engine) probeHTTP(host string, port int, proto string, pinnedAddr netip.Addr, proj *database.Project) (title, server, scheme string, ok bool) {
	var schemes []string
	switch strings.ToLower(proto) {
	case "https":
		schemes = []string{"https"}
	case "http":
		schemes = []string{"http"}
	default:
		if port == 443 || port == 8443 {
			schemes = []string{"https", "http"}
		} else {
			schemes = []string{"http", "https"}
		}
	}

	noiseProfile := ""
	if proj != nil {
		noiseProfile = project.ProjectNoiseProfile(proj.ScopeJSON)
	}

	for _, sc := range schemes {
		effPort := port
		if effPort <= 0 {
			if sc == "https" {
				effPort = 443
			} else {
				effPort = 80
			}
		}

		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		release := func() {}
		if e.opts.Governor != nil {
			rel, _, gErr := e.opts.Governor.Acquire(ctx, host, noiseProfile)
			if gErr != nil {
				cancel()
				return "", "", "", false
			}
			release = rel
		}

		pinnedTarget := net.JoinHostPort(pinnedAddr.String(), strconv.Itoa(effPort))
		tr := &http.Transport{
			DisableKeepAlives: true,
			TLSClientConfig: &tls.Config{
				MinVersion:         tls.VersionTLS10,
				ServerName:         sniForHost(host),
				InsecureSkipVerify: true, //nolint:gosec // asset fingerprint probe against authorized target IP
			},
			DialContext: func(dCtx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(dCtx, network, pinnedTarget)
			},
		}
		client := &http.Client{
			Transport:     tr,
			Timeout:       7 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}

		authority := host
		if (sc == "http" && effPort != 80) || (sc == "https" && effPort != 443) {
			authority = net.JoinHostPort(host, strconv.Itoa(effPort))
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, sc+"://"+authority+"/", nil)
		if err != nil {
			release()
			cancel()
			continue
		}
		req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; CyberStrikeAI-AssetEnrich/1.9)")
		req.Header.Set("Accept", "text/html,application/xhtml+xml,*/*;q=0.8")

		resp, err := client.Do(req)
		if err != nil {
			release()
			tr.CloseIdleConnections()
			cancel()
			continue
		}
		if e.opts.Governor != nil {
			e.opts.Governor.ObserveResponse(host, resp.StatusCode, resp.Header.Get("Retry-After"))
		}
		rawBody, _ := io.ReadAll(io.LimitReader(resp.Body, httpReadLimit))
		_ = resp.Body.Close()
		release()
		tr.CloseIdleConnections()
		cancel()

		srv := strings.TrimSpace(resp.Header.Get("Server"))
		if srv == "" {
			srv = strings.TrimSpace(resp.Header.Get("X-Powered-By"))
		}
		ttl := extractHTMLTitle(rawBody)
		return ttl, srv, sc, true
	}
	return "", "", "", false
}

func sniForHost(host string) string {
	if net.ParseIP(host) != nil {
		return ""
	}
	return host
}

func extractHTMLTitle(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	m := htmlTitleRe.FindSubmatch(raw)
	if m == nil {
		return ""
	}
	unescaped := html.UnescapeString(string(m[1]))
	return strings.Join(strings.Fields(unescaped), " ")
}

func extractHostPortProto(a *database.Asset) (host string, port int, proto string) {
	proto = strings.ToLower(strings.TrimSpace(a.Protocol))
	port = a.Port
	rawHost := strings.TrimSpace(a.Host)
	if strings.Contains(rawHost, "://") {
		if u, err := url.Parse(rawHost); err == nil && u.Hostname() != "" {
			host = strings.ToLower(u.Hostname())
			if proto == "" {
				proto = strings.ToLower(u.Scheme)
			}
			if port == 0 && u.Port() != "" {
				port, _ = strconv.Atoi(u.Port())
			}
			return host, port, proto
		}
	}
	if rawHost != "" {
		if h, pStr, err := net.SplitHostPort(rawHost); err == nil {
			host = strings.ToLower(strings.Trim(h, "[]"))
			if port == 0 {
				port, _ = strconv.Atoi(pStr)
			}
			return host, port, proto
		}
		host = strings.ToLower(strings.Trim(rawHost, "[]"))
		return host, port, proto
	}
	if d := strings.ToLower(strings.TrimSpace(a.Domain)); d != "" {
		return d, port, proto
	}
	return strings.ToLower(strings.TrimSpace(a.IP)), port, proto
}

var nonHTTPDefaultPorts = map[int]bool{
	21: true, 22: true, 23: true, 25: true, 53: true, 69: true, 110: true, 111: true,
	135: true, 137: true, 138: true, 139: true, 143: true, 161: true, 389: true, 445: true,
	465: true, 514: true, 587: true, 636: true, 873: true, 993: true, 995: true, 1080: true,
	1433: true, 1521: true, 2049: true, 2181: true, 3306: true, 3389: true, 5432: true,
	5672: true, 5900: true, 6379: true, 9042: true, 9092: true, 11211: true, 27017: true,
}

func isWebCandidate(port int, proto string) bool {
	switch strings.ToLower(strings.TrimSpace(proto)) {
	case "http", "https":
		return true
	case "":
		return port >= 0 && port <= 65535 && !nonHTTPDefaultPorts[port]
	default:
		return false
	}
}
