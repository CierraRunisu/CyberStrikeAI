package toolguard

import "testing"

func TestNestedJSONAndShellObfuscationAreBlocked(t *testing.T) {
	mgr, err := NewManager(DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}

	// 1. Double-encoded JSON string inside tool argument
	m := mgr.Check("custom_tool", map[string]interface{}{
		"payload": `{"nested":{"target":"https://portal.gov.cn/login"}}`,
	})
	if m == nil || m.RuleID != "government-domains" {
		t.Fatalf("expected nested JSON gov target to be blocked, got %+v", m)
	}

	// 2. Shell empty-quote token splitting & line continuation
	m2 := mgr.Check("execute", map[string]interface{}{
		"command": "curl https://portal.g''ov.cn/api \\\n -X POST",
	})
	if m2 == nil || m2.RuleID != "government-domains" {
		t.Fatalf("expected shell empty-quote obfuscated gov target to be blocked, got %+v", m2)
	}

	// 3. Hex escape obfuscation
	m3 := mgr.Check("execute", map[string]interface{}{
		"command": `curl https://portal.\x67\x6f\x76.cn/`,
	})
	if m3 == nil || m3.RuleID != "government-domains" {
		t.Fatalf("expected hex-escaped gov target to be blocked, got %+v", m3)
	}
}
