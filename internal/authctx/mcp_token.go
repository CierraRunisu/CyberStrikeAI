package authctx

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// MCPTokenClaims carries additional fine-grained restrictions when a request is
// authenticated via a scoped external /mcp token (`csai_mcp_*`).
type MCPTokenClaims struct {
	TokenID           string
	TokenName         string
	AllowedProjectIDs map[string]bool // empty = unrestricted within principal's RBAC scope
	MaxTasks          int             // 0 = unlimited
	ConsumeTaskQuota  func() error    // atomically increments tasks_created <= max_tasks
}

type mcpTokenClaimsKey struct{}

func WithMCPTokenClaims(ctx context.Context, claims MCPTokenClaims) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if strings.TrimSpace(claims.TokenID) == "" {
		return ctx
	}
	return context.WithValue(ctx, mcpTokenClaimsKey{}, claims)
}

func MCPTokenClaimsFromContext(ctx context.Context) (MCPTokenClaims, bool) {
	if ctx == nil {
		return MCPTokenClaims{}, false
	}
	c, ok := ctx.Value(mcpTokenClaimsKey{}).(MCPTokenClaims)
	return c, ok && strings.TrimSpace(c.TokenID) != ""
}

// CheckMCPTokenProjectAllowed enforces the token's allowed_project_ids whitelist (if configured).
// When a token is project-scoped, calls omitting project_id or targeting another project are rejected.
func CheckMCPTokenProjectAllowed(ctx context.Context, projectID string) error {
	claims, ok := MCPTokenClaimsFromContext(ctx)
	if !ok || len(claims.AllowedProjectIDs) == 0 {
		return nil
	}
	pid := strings.TrimSpace(projectID)
	if pid == "" {
		return errors.New("当前 MCP 访问令牌已限定项目范围，调用时必须指定授权的 project_id")
	}
	if !claims.AllowedProjectIDs[pid] {
		return fmt.Errorf("当前 MCP 访问令牌无权操作项目 %s", pid)
	}
	return nil
}

// ConsumeMCPTokenTaskQuota enforces max_tasks when creating a deep assessment or batch task via external /mcp.
func ConsumeMCPTokenTaskQuota(ctx context.Context) error {
	claims, ok := MCPTokenClaimsFromContext(ctx)
	if !ok || claims.MaxTasks <= 0 || claims.ConsumeTaskQuota == nil {
		return nil
	}
	return claims.ConsumeTaskQuota()
}
