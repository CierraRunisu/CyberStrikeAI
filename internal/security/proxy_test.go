package security

import (
	"context"
	"cyberstrike-ai/internal/config"
	"go.uber.org/zap"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestProxySnapshotIsolation(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://existing:8080")
	e := NewExecutor(&config.SecurityConfig{}, nil, zap.NewNop())
	e.SetProxyConfig(config.ProxyConfig{Mode: "fixed", URL: "http://private:secret@localhost:8081"})
	snapshot := e.proxySnapshot("http-framework-test")
	if snapshot == "" || e.proxySnapshot("nmap") != "" || e.proxySnapshot("exec") != "" {
		t.Fatal("wrong routing scope")
	}
	e.SetProxyConfig(config.ProxyConfig{Mode: "fixed", URL: "http://new:8082"})
	cmd := exec.Command("unused")
	applyHTTPProxySnapshot(cmd, snapshot)
	if !strings.Contains(strings.Join(cmd.Env, "\n"), "private:secret") || strings.Contains(strings.Join(cmd.Args, " "), "secret") {
		t.Fatal("snapshot lost or leaked to argv")
	}
	if os.Getenv("HTTP_PROXY") != "http://existing:8080" {
		t.Fatal("global proxy changed")
	}
	other := exec.Command("unused")
	applyHTTPProxySnapshot(other, e.proxySnapshot("nmap"))
	if strings.Contains(strings.Join(other.Env, "\n"), "CSAI_HTTP_PROXY_CONFIG=") {
		t.Fatal("policy leaked to other tool")
	}
}

func TestDynamicProxyOverrideDirectAndTaskPool(t *testing.T) {
	e := NewExecutor(&config.SecurityConfig{}, nil, zap.NewNop())
	e.SetProxyConfig(config.ProxyConfig{Mode: "fixed", URL: "http://global:8080"})

	// 1. Direct override suppresses global proxy.
	directCtx := WithDynamicProxyOverride(t.Context(), func() (string, *config.ProxyConfig) {
		return "direct", nil
	})
	if snap := e.proxySnapshotForContext(directCtx, "http-framework-test"); snap != "" {
		t.Fatalf("expected empty snapshot for direct override, got: %s", snap)
	}

	// 2. Task-specific fixed/pool override replaces global proxy without mutating Executor.
	taskCtx := WithDynamicProxyOverride(t.Context(), func() (string, *config.ProxyConfig) {
		return "fixed", &config.ProxyConfig{URL: "socks5://task-node:1080"}
	})
	snap := e.proxySnapshotForContext(taskCtx, "http-framework-test")
	if !strings.Contains(snap, "socks5://task-node:1080") || strings.Contains(snap, "global:8080") {
		t.Fatalf("unexpected task proxy snapshot: %s", snap)
	}
	if !strings.Contains(e.proxySnapshot("http-framework-test"), "global:8080") {
		t.Fatal("global proxy was mutated")
	}
}

func TestSharedHTTPProxyPolicyHonorsTaskOverride(t *testing.T) {
	base := config.ProxyConfig{Mode: "fixed", URL: "http://127.0.0.1:8001"}
	ctx := WithDynamicProxyOverride(context.Background(), func() (string, *config.ProxyConfig) {
		return "fixed", &config.ProxyConfig{URL: "http://127.0.0.1:8002"}
	})
	if got := ResolveHTTPProxyPolicy(ctx, base); got.Mode != "fixed" || got.URL != "http://127.0.0.1:8002" {
		t.Fatal(got)
	}
	ctx = WithDynamicProxyOverride(context.Background(), func() (string, *config.ProxyConfig) { return "direct", nil })
	if got := ResolveHTTPProxyPolicy(ctx, base); got.Mode != "manual" || got.URL != "" {
		t.Fatal(got)
	}
}
