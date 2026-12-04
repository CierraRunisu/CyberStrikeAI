package app

import (
	"context"
	"path/filepath"
	"testing"

	"cyberstrike-ai/internal/authctx"
	"cyberstrike-ai/internal/database"
	"cyberstrike-ai/internal/mcp/builtin"
	"go.uber.org/zap"
)

func TestDeepAssessmentMCPAuthorizationFailClosed(t *testing.T) {
	db, err := database.NewDB(filepath.Join(t.TempDir(), "mcp-auth.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })

	if _, err := db.Exec(`INSERT INTO rbac_users(id,username,password_hash,enabled,created_at,updated_at) VALUES
		('owner','owner','x',1,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP),
		('outsider','outsider','x',1,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP);
		INSERT INTO deep_assessments(id,owner_user_id,project_id,name,status,payload,updated_at)
		VALUES('da-1','owner','','Test DA','paused','{}',CURRENT_TIMESTAMP);
		INSERT INTO rbac_resource_assignments(id,user_id,resource_type,resource_id,created_at)
		VALUES('ra-1','owner','deep_assessment','da-1',CURRENT_TIMESTAMP);`); err != nil {
		t.Fatal(err)
	}

	authorizer := mcpToolAuthorizer(db)

	// 1. Missing principal is rejected (fail-closed).
	if err := authorizer(context.Background(), builtin.ToolDeepAssessmentReview, map[string]interface{}{"assessment_id": "da-1"}); err == nil {
		t.Fatal("expected unauthenticated review to fail")
	}

	// 2. Outsider with assigned scope cannot read owner's assessment.
	outsider := authctx.NewPrincipalWithScopes("outsider", "outsider", database.RBACScopeAssigned,
		map[string]bool{"assessments:read": true, "assessments:write": true}, nil)
	if err := authorizer(authctx.WithPrincipal(context.Background(), outsider), builtin.ToolDeepAssessmentReview, map[string]interface{}{"assessment_id": "da-1"}); err == nil {
		t.Fatal("expected outsider review to be rejected")
	}

	// 3. Owner with assessments:read succeeds on review, but steer(reopen) without agent:execute is rejected.
	ownerNoExec := authctx.NewPrincipalWithScopes("owner", "owner", database.RBACScopeAssigned,
		map[string]bool{"assessments:read": true, "assessments:write": true}, nil)
	if err := authorizer(authctx.WithPrincipal(context.Background(), ownerNoExec), builtin.ToolDeepAssessmentReview, map[string]interface{}{"assessment_id": "da-1"}); err != nil {
		t.Fatalf("expected owner review to pass, got: %v", err)
	}
	if err := authorizer(authctx.WithPrincipal(context.Background(), ownerNoExec), builtin.ToolDeepAssessmentSteer, map[string]interface{}{"assessment_id": "da-1", "action": "reopen"}); err == nil {
		t.Fatal("expected steer reopen without agent:execute to fail")
	}

	// 4. Owner with agent:execute passes steer(reopen) and pause.
	ownerExec := authctx.NewPrincipalWithScopes("owner", "owner", database.RBACScopeAssigned,
		map[string]bool{"assessments:read": true, "assessments:write": true, "agent:execute": true}, nil)
	if err := authorizer(authctx.WithPrincipal(context.Background(), ownerExec), builtin.ToolDeepAssessmentSteer, map[string]interface{}{"assessment_id": "da-1", "action": "reopen"}); err != nil {
		t.Fatalf("expected owner steer reopen with agent:execute to pass, got: %v", err)
	}
}
