package knowledge

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"cyberstrike-ai/internal/config"
	"cyberstrike-ai/internal/mcp"
	"cyberstrike-ai/internal/mcp/builtin"
	"go.uber.org/zap"
)

func TestProjectAwareKnowledgeTools_EnumerateReadAndScopedSearch(t *testing.T) {
	m := fileManager(t)
	contact, err := m.CreateItem("I.T. Crowd", "Contacts", "Report PoC: Moss & Roy")
	if err != nil {
		t.Fatal(err)
	}
	longBody := "HEADER-" + strings.Repeat("段", 500) + "-TAIL"
	apiDoc, err := m.CreateItem("I.T. Crowd", "Acme API Design", longBody)
	if err != nil {
		t.Fatal(err)
	}
	extraPin, err := m.CreateItem("Architecture", "SSO Flow", "OIDC token exchange details")
	if err != nil {
		t.Fatal(err)
	}
	globalDoc, err := m.CreateItem("SQL注入", "MySQL Union", "order by column count")
	if err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"data":[{"index":0,"embedding":[1,0]}]}`))
	}))
	defer srv.Close()
	embedder, err := NewEmbedder(t.Context(), &config.KnowledgeConfig{
		Embedding: config.EmbeddingConfig{Model: "fixture", BaseURL: srv.URL + "/v1", APIKey: "fixture"},
	}, nil, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	retriever := NewRetriever(m.db, embedder, &RetrievalConfig{TopK: 5, SimilarityThreshold: 0.4}, zap.NewNop())
	for id, vec := range map[string]string{
		apiDoc.ID:    "[0.85,0.52]",
		extraPin.ID:  "[0.80,0.60]",
		globalDoc.ID: "[1.0,0.0]",
	} {
		if _, err := m.db.Exec(`INSERT INTO knowledge_embeddings
			(id,item_id,chunk_index,chunk_text,embedding,embedding_model,embedding_dim,created_at)
			VALUES(?,?,0,'indexed chunk',?,'fixture',2,datetime('now'))`, id+"-c0", id, vec); err != nil {
			t.Fatal(err)
		}
	}

	boundLinks := &ProjectKnowledgeLinks{
		ProjectID:           "proj-it",
		ProjectName:         "I.T. Crowd Assessment",
		BoundToConversation: true,
		Categories:          []string{"I.T. Crowd"},
		PinnedItemIDs:       []string{extraPin.ID, contact.ID},
	}

	server := mcp.NewServer(zap.NewNop())
	RegisterKnowledgeTool(server, retriever, m, zap.NewNop(), WithProjectLinkResolver(func(_ context.Context, explicit string, _ bool) (*ProjectKnowledgeLinks, error) {
		if explicit == "empty-proj" {
			return &ProjectKnowledgeLinks{ProjectID: "empty-proj", ProjectName: "Empty"}, nil
		}
		return boundLinks, nil
	}))

	callText := func(tool string, args map[string]any) string {
		t.Helper()
		res, _, err := server.CallTool(context.Background(), tool, args)
		if err != nil {
			t.Fatalf("%s error: %v", tool, err)
		}
		if res == nil || res.IsError || len(res.Content) == 0 {
			t.Fatalf("%s unexpected error result: %+v", tool, res)
		}
		return res.Content[0].Text
	}

	// 1. list_knowledge_risk_types marks project-linked categories while keeping global list intact.
	riskTypes := callText(builtin.ToolListKnowledgeRiskTypes, map[string]any{})
	if !strings.Contains(riskTypes, "I.T. Crowd [当前项目已关联]") || !strings.Contains(riskTypes, "SQL注入\n") {
		t.Fatalf("unexpected risk types output:\n%s", riskTypes)
	}

	// 2. Default list_knowledge_items() inside a linked project prioritizes pinned + linked folder docs without global noise.
	projectCatalog := callText(builtin.ToolListKnowledgeItems, map[string]any{})
	for _, want := range []string{contact.ID, apiDoc.ID, extraPin.ID, "项目「I.T. Crowd Assessment」已置顶文档"} {
		if !strings.Contains(projectCatalog, want) {
			t.Fatalf("expected %q in project catalog:\n%s", want, projectCatalog)
		}
	}
	if strings.Contains(projectCatalog, globalDoc.ID) || strings.Contains(projectCatalog, ".md") {
		t.Fatalf("global doc or server file path leaked into project catalog:\n%s", projectCatalog)
	}

	// 3. Normal global enumeration still works via project_only=false or explicit category/search.
	globalCatalog := callText(builtin.ToolListKnowledgeItems, map[string]any{"project_only": false})
	if !strings.Contains(globalCatalog, globalDoc.ID) || !strings.Contains(globalCatalog, apiDoc.ID) {
		t.Fatalf("expected global catalog to include all items:\n%s", globalCatalog)
	}
	byCategory := callText(builtin.ToolListKnowledgeItems, map[string]any{"category": "SQL注入"})
	if !strings.Contains(byCategory, globalDoc.ID) || strings.Contains(byCategory, contact.ID) {
		t.Fatalf("expected category filter to return SQL注入 items:\n%s", byCategory)
	}

	// 4. get_knowledge_item supports segmented rune reading with exact continuation offset.
	part1 := callText(builtin.ToolGetKnowledgeItem, map[string]any{"id": apiDoc.ID, "offset_runes": 0, "max_runes": 220})
	if !strings.Contains(part1, "字符范围: 0..220") || !strings.Contains(part1, "HEADER-") || !strings.Contains(part1, "offset_runes=220") {
		t.Fatalf("unexpected first window:\n%s", part1)
	}
	part2 := callText(builtin.ToolGetKnowledgeItem, map[string]any{"id": apiDoc.ID, "offset_runes": 220, "max_runes": 500})
	if !strings.Contains(part2, "-TAIL") || strings.Contains(part2, "文档尚未读完") {
		t.Fatalf("unexpected final window:\n%s", part2)
	}

	// 5. search_knowledge_base preserves global top hit by default, while project_only=true restricts to linked categories ∪ pinned IDs.
	globalSearch := callText(builtin.ToolSearchKnowledgeBase, map[string]any{"query": "guide"})
	if !strings.Contains(globalSearch, globalDoc.ID) {
		t.Fatalf("expected global search to include top-scoring global item:\n%s", globalSearch)
	}
	scopedSearch := callText(builtin.ToolSearchKnowledgeBase, map[string]any{"query": "guide", "project_only": true})
	if strings.Contains(scopedSearch, globalDoc.ID) || !strings.Contains(scopedSearch, apiDoc.ID) || !strings.Contains(scopedSearch, extraPin.ID) {
		t.Fatalf("expected project_only search to include linked category + pinned item and exclude unlinked global item:\n%s", scopedSearch)
	}
	emptyScoped := callText(builtin.ToolSearchKnowledgeBase, map[string]any{"query": "guide", "project_id": "empty-proj", "project_only": true})
	if !strings.Contains(emptyScoped, "尚未关联任何知识目录或置顶文档") {
		t.Fatalf("expected helpful empty-links notice, got:\n%s", emptyScoped)
	}
}
