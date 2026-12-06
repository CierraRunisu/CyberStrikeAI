package authctx

import (
	"context"
	"testing"
)

func TestNewPrincipalCopiesAndFiltersPermissions(t *testing.T) {
	perms := map[string]bool{
		"agent:run":   true,
		"asset:write": false,
		"task:read":   true,
	}
	scopes := map[string]string{
		"agent:run":   " project:alpha ",
		"asset:write": "project:secret", // disallowed permission scope must be dropped
		"unlisted":    "global",
	}

	p := NewPrincipalWithScopes("  u-1  ", "  alice  ", "  own  ", perms, scopes)

	// Mutating caller maps after construction must not affect Principal.
	perms["asset:write"] = true
	delete(perms, "agent:run")
	scopes["agent:run"] = "tampered"

	if p.UserID != "u-1" || p.Username != "alice" || p.Scope != "own" {
		t.Fatalf("unexpected trimmed identity: %+v", p)
	}
	if !p.HasPermission("agent:run") || !p.HasPermission("  task:read ") {
		t.Fatalf("expected allowed permissions to match, got %+v", p.Permissions)
	}
	if p.HasPermission("asset:write") {
		t.Fatal("disallowed permission leaked into Principal")
	}
	if got := p.ScopeFor(" agent:run "); got != "project:alpha" {
		t.Fatalf("ScopeFor(agent:run) = %q, want project:alpha", got)
	}
	if got := p.ScopeFor("task:read"); got != "own" {
		t.Fatalf("ScopeFor(task:read) fallback = %q, want own", got)
	}
	if got := p.ScopeFor("asset:write"); got != "own" {
		t.Fatalf("disallowed permission scope leaked: %q", got)
	}
}

func TestPrincipalContextPropagationAndBlankUserGuard(t *testing.T) {
	if _, ok := PrincipalFromContext(nil); ok {
		t.Fatal("expected nil context to have no principal")
	}
	if _, ok := PrincipalFromContext(context.Background()); ok {
		t.Fatal("expected empty context to have no principal")
	}

	// Blank UserID must not attach an unauthenticated principal.
	blankCtx := WithPrincipal(nil, NewPrincipal("   ", "anon", "own", map[string]bool{"agent:run": true}))
	if _, ok := PrincipalFromContext(blankCtx); ok {
		t.Fatal("blank UserID principal must not be stored in context")
	}

	valid := NewPrincipal("service-1", "mcp-worker", "all", map[string]bool{"mcp:call": true})
	ctx := WithPrincipal(nil, valid)
	got, ok := PrincipalFromContext(ctx)
	if !ok || got.UserID != "service-1" || !got.HasPermission("mcp:call") {
		t.Fatalf("PrincipalFromContext = %+v, %v", got, ok)
	}
}
