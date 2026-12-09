package security

import (
	"context"
	"encoding/json"
	"os/exec"
	"strings"

	"cyberstrike-ai/internal/config"
)

type proxyOverrideKey struct{}

// WithDynamicProxyOverride attaches a per-task/conversation HTTP proxy resolver
// ("inherit"/"" | "direct" | "fixed" | "pool") without mutating global Executor config.
func WithDynamicProxyOverride(ctx context.Context, fn func() (string, *config.ProxyConfig)) context.Context {
	if fn == nil {
		return ctx
	}
	return context.WithValue(ctx, proxyOverrideKey{}, fn)
}

func serializeProxyPolicy(policy config.ProxyConfig) string {
	if policy.Mode == "" || policy.Mode == "manual" {
		return ""
	}
	if policy.Mode == "fixed" {
		policy.Pool, policy.Source = "", ""
	} else {
		policy.URL = ""
	}
	raw, _ := json.Marshal(policy)
	return string(raw)
}

func (e *Executor) SetProxyConfig(cfg config.ProxyConfig) {
	e.proxyMu.Lock()
	defer e.proxyMu.Unlock()
	e.proxyConfig = cfg
}

func (e *Executor) proxySnapshot(tool string) string {
	if tool != "http-framework-test" {
		return ""
	}
	e.proxyMu.RLock()
	defer e.proxyMu.RUnlock()
	return serializeProxyPolicy(e.proxyConfig)
}

// ResolveHTTPProxyPolicy shares global and live per-task routing with all
// first-party HTTP clients without changing model or process-wide routing.
func ResolveHTTPProxyPolicy(ctx context.Context, base config.ProxyConfig) config.ProxyConfig {
	if ctx != nil {
		if fn, ok := ctx.Value(proxyOverrideKey{}).(func() (string, *config.ProxyConfig)); ok && fn != nil {
			mode, cfg := fn()
			switch strings.ToLower(strings.TrimSpace(mode)) {
			case "direct":
				return config.ProxyConfig{Mode: "manual"}
			case "fixed", "pool":
				if cfg != nil {
					copy := *cfg
					copy.Mode = strings.ToLower(strings.TrimSpace(mode))
					return copy
				}
			}
		}
	}
	return base
}
func (e *Executor) proxySnapshotForContext(ctx context.Context, tool string) string {
	if tool != "http-framework-test" {
		return ""
	}
	e.proxyMu.RLock()
	base := e.proxyConfig
	e.proxyMu.RUnlock()
	return serializeProxyPolicy(ResolveHTTPProxyPolicy(ctx, base))
}

func applyHTTPProxySnapshot(cmd *exec.Cmd, snapshot string) {
	// Never mutate os.Environ or HTTP_PROXY: models and other tools are isolated.
	env := cmd.Environ()
	filtered := make([]string, 0, len(env)+1)
	for _, entry := range env {
		if !strings.HasPrefix(entry, "CSAI_HTTP_PROXY_CONFIG=") {
			filtered = append(filtered, entry)
		}
	}
	if snapshot != "" {
		filtered = append(filtered, "CSAI_HTTP_PROXY_CONFIG="+snapshot)
	}
	cmd.Env = filtered
}
