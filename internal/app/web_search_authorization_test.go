package app

import (
	"context"
	"cyberstrike-ai/internal/authctx"
	"cyberstrike-ai/internal/database"
	"cyberstrike-ai/internal/mcp/builtin"
	"testing"
)

func TestWebSearchRequiresAgentExecute(t *testing.T) {
	authorize := mcpToolAuthorizer(nil)
	for _, allowed := range []bool{false, true} {
		permissions := map[string]bool{}
		if allowed {
			permissions["agent:execute"] = true
		}
		ctx := authctx.WithPrincipal(context.Background(), authctx.NewPrincipal("fixture", "fixture", database.RBACScopeOwn, permissions))
		if err := authorize(ctx, builtin.ToolWebSearch, nil); (err == nil) != allowed {
			t.Fatalf("allowed=%v err=%v", allowed, err)
		}
	}
}
