package app

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"cyberstrike-ai/internal/authctx"
	"cyberstrike-ai/internal/database"
	"cyberstrike-ai/internal/knowledge"
	"cyberstrike-ai/internal/mcp"
	"cyberstrike-ai/internal/mcp/builtin"
	"go.uber.org/zap"
)

func TestProjectKnowledgeMCPAuthorizationAndBinding(t *testing.T) {
	dir := t.TempDir()
	db, err := database.NewDB(filepath.Join(dir, "app.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	kbDB, err := database.NewKnowledgeDB(filepath.Join(dir, "kb.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer kbDB.Close()

	mgr := knowledge.NewManager(kbDB.DB, filepath.Join(dir, "docs"), zap.NewNop())
	docA, err := mgr.CreateItem("ProjectA Docs", "Contract A", "Scope A details")
	if err != nil {
		t.Fatal(err)
	}
	docB, err := mgr.CreateItem("ProjectB Docs", "Contract B", "Secret B details")
	if err != nil {
		t.Fatal(err)
	}
	globalDoc, err := mgr.CreateItem("General", "WSTG Checklist", "Global checklist")
	if err != nil {
		t.Fatal(err)
	}

	projA, err := db.CreateProject(&database.Project{Name: "Alpha Project"})
	if err != nil {
		t.Fatal(err)
	}
	projB, err := db.CreateProject(&database.Project{Name: "Beta Project"})
	if err != nil {
		t.Fatal(err)
	}
	_ = db.SetResourceOwner("project", projA.ID, "alice")
	_ = db.SetResourceOwner("project", projB.ID, "bob")

	if _, err := db.ReplaceProjectKnowledge(projA.ID, database.ProjectKnowledge{
		Categories: []string{"ProjectA Docs"}, PinnedItemIDs: []string{docA.ID},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ReplaceProjectKnowledge(projB.ID, database.ProjectKnowledge{
		Categories: []string{"ProjectB Docs"}, PinnedItemIDs: []string{docB.ID},
	}); err != nil {
		t.Fatal(err)
	}

	boundConv, err := db.CreateConversation("alpha-chat", database.ConversationCreateMeta{ProjectID: projA.ID})
	if err != nil {
		t.Fatal(err)
	}
	_ = db.SetResourceOwner("conversation", boundConv.ID, "alice")
	unboundConv, err := db.CreateConversation("unbound-chat", database.ConversationCreateMeta{})
	if err != nil {
		t.Fatal(err)
	}
	_ = db.SetResourceOwner("conversation", unboundConv.ID, "alice")

	server := mcp.NewServer(zap.NewNop())
	server.SetToolAuthorizer(mcpToolAuthorizer(db))
	knowledge.RegisterKnowledgeTool(server, nil, mgr, zap.NewNop(), knowledge.WithProjectLinkResolver(newProjectKnowledgeLinkResolver(db)))

	alice := authctx.NewPrincipal("alice", "alice", database.RBACScopeOwn, map[string]bool{
		"project:read":   true,
		"knowledge:read": true,
	})
	boundCtx := authctx.WithPrincipal(mcp.WithMCPConversationID(context.Background(), boundConv.ID), alice)
	unboundCtx := authctx.WithPrincipal(mcp.WithMCPConversationID(context.Background(), unboundConv.ID), alice)

	// 1. Bound conversation lists Alpha Project's linked knowledge automatically and can read full docA.
	res, _, err := server.CallTool(boundCtx, builtin.ToolListKnowledgeItems, map[string]any{})
	if err != nil || res.IsError || !strings.Contains(res.Content[0].Text, docA.ID) || strings.Contains(res.Content[0].Text, docB.ID) {
		t.Fatalf("bound list_knowledge_items failed: err=%v res=%+v", err, res)
	}
	readRes, _, err := server.CallTool(boundCtx, builtin.ToolGetKnowledgeItem, map[string]any{"id": docA.ID})
	if err != nil || readRes.IsError || !strings.Contains(readRes.Content[0].Text, "Scope A details") {
		t.Fatalf("get_knowledge_item failed: err=%v res=%+v", err, readRes)
	}

	// 2. Bound conversation rejects cross-project override to Beta Project.
	if crossRes, _, err := server.CallTool(boundCtx, builtin.ToolListKnowledgeItems, map[string]any{"project_id": projB.ID}); err == nil && (crossRes == nil || !crossRes.IsError) {
		t.Fatal("expected cross-project override from bound conversation to be rejected")
	}

	// 3. Unbound conversation can query accessible Alpha Project by exact name, but is denied Beta Project.
	byName, _, err := server.CallTool(unboundCtx, builtin.ToolListKnowledgeItems, map[string]any{"project_id": "Alpha Project"})
	if err != nil || byName.IsError || !strings.Contains(byName.Content[0].Text, docA.ID) {
		t.Fatalf("unbound project name lookup failed: err=%v res=%+v", err, byName)
	}
	if unauthRes, _, err := server.CallTool(unboundCtx, builtin.ToolListKnowledgeItems, map[string]any{"project_id": projB.ID}); err == nil && (unauthRes == nil || !unauthRes.IsError) {
		t.Fatal("expected unauthorized project_id lookup to be rejected")
	}

	// 4. User with knowledge:read ONLY (no project:read) can still browse global KB, but is denied project_only=true.
	kbOnlyUser := authctx.NewPrincipal("kbreader", "kbreader", database.RBACScopeOwn, map[string]bool{
		"knowledge:read": true,
	})
	kbOnlyBoundCtx := authctx.WithPrincipal(mcp.WithMCPConversationID(context.Background(), boundConv.ID), kbOnlyUser)
	globalFallback, _, err := server.CallTool(kbOnlyBoundCtx, builtin.ToolListKnowledgeItems, map[string]any{})
	if err != nil || globalFallback.IsError || !strings.Contains(globalFallback.Content[0].Text, globalDoc.ID) ||
		strings.Contains(globalFallback.Content[0].Text, "Alpha Project") {
		t.Fatalf("expected kb-only user to fall back to global listing without leaking project links: err=%v res=%+v", err, globalFallback)
	}
	if projOnlyRes, _, err := server.CallTool(kbOnlyBoundCtx, builtin.ToolListKnowledgeItems, map[string]any{"project_only": true}); err == nil && (projOnlyRes == nil || !projOnlyRes.IsError) {
		t.Fatal("expected project_only=true without project:read to be denied")
	}

	// 5. User without knowledge:read is denied all knowledge tools.
	noKBUser := authctx.NewPrincipal("nokb", "nokb", database.RBACScopeAll, map[string]bool{"project:read": true})
	noKBCtx := authctx.WithPrincipal(mcp.WithMCPConversationID(context.Background(), boundConv.ID), noKBUser)
	for _, tool := range []string{builtin.ToolListKnowledgeItems, builtin.ToolGetKnowledgeItem} {
		if deniedRes, _, err := server.CallTool(noKBCtx, tool, map[string]any{"id": docA.ID}); err == nil && (deniedRes == nil || !deniedRes.IsError) {
			t.Fatalf("expected %s to fail without knowledge:read", tool)
		}
	}
}
