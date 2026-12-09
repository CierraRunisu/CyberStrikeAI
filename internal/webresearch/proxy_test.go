package webresearch

import (
	"context"
	"cyberstrike-ai/internal/config"
	"testing"
)

func TestProxyPoolNeverFallsBackOrRetries(t *testing.T) {
	router := &proxyRouter{}
	policy := config.ProxyConfig{Mode: "pool", Pool: "http://127.0.0.1:8001\nhttp://127.0.0.1:8002", Cooldown: 60}
	first, report, e := router.selectRoute(context.Background(), policy)
	if e != nil || first != "http://127.0.0.1:8001" {
		t.Fatal(first, e)
	}
	report(false)
	second, report, e := router.selectRoute(context.Background(), policy)
	if e != nil || second != "http://127.0.0.1:8002" {
		t.Fatal(second, e)
	}
	report(false)
	if selected, _, e := router.selectRoute(context.Background(), policy); e == nil || selected != "" {
		t.Fatal("exhausted pool did not fail closed")
	}
	if direct, _, e := router.selectRoute(context.Background(), config.ProxyConfig{Mode: "manual"}); e != nil || direct != "" {
		t.Fatal(direct, e)
	}
}
func TestRoundRobinSelectsOneNodePerCall(t *testing.T) {
	router := &proxyRouter{}
	policy := config.ProxyConfig{Mode: "pool", Pool: "127.0.0.1:8001\n127.0.0.1:8002", Strategy: "round_robin"}
	a, ok, e := router.selectRoute(context.Background(), policy)
	if e != nil {
		t.Fatal(e)
	}
	ok(true)
	b, _, e := router.selectRoute(context.Background(), policy)
	if e != nil || a == b {
		t.Fatal(a, b, e)
	}
}

func TestPoolMinimumSwitchIntervalAppliesAfterFailure(t *testing.T) {
	router := &proxyRouter{}
	policy := config.ProxyConfig{Mode: "pool", Pool: "127.0.0.1:8001\n127.0.0.1:8002", Cooldown: 60, MinSwitchInterval: 60}
	_, report, e := router.selectRoute(context.Background(), policy)
	if e != nil {
		t.Fatal(e)
	}
	report(false)
	if _, _, e = router.selectRoute(context.Background(), policy); e == nil {
		t.Fatal("switched before minimum interval")
	}
}
