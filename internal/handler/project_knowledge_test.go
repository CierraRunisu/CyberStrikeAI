package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"cyberstrike-ai/internal/authctx"
	"cyberstrike-ai/internal/config"
	"cyberstrike-ai/internal/database"
	"cyberstrike-ai/internal/deepassessment"
	"cyberstrike-ai/internal/knowledge"
	"cyberstrike-ai/internal/security"
	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

type projectKnowledgeFixture struct {
	router  *gin.Engine
	db      *database.DB
	lib     *database.DB
	handler *KnowledgeHandler
	config  *ConfigHandler
	session security.Session
	id      string
	path    string
}

func newProjectKnowledgeFixture(t *testing.T) *projectKnowledgeFixture {
	t.Helper()
	dir, log := t.TempDir(), zap.NewNop()
	db, err := database.NewDB(filepath.Join(dir, "projects.db"), log)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	lib, err := database.NewKnowledgeDB(filepath.Join(dir, "library.db"), log)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { lib.Close() })
	project, err := db.CreateProject(&database.Project{Name: "Documentation"})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SetResourceOwner("project", project.ID, "editor"); err != nil {
		t.Fatal(err)
	}
	manager := knowledge.NewManager(lib.DB, filepath.Join(dir, "docs"), log)
	kh := NewKnowledgeHandler(manager, nil, nil, db, log)
	f := &projectKnowledgeFixture{
		router: gin.New(), db: db, lib: lib, handler: kh,
		config: &ConfigHandler{config: &config.Config{Knowledge: config.KnowledgeConfig{Enabled: true}}},
		session: security.Session{UserID: "editor", Scope: database.RBACScopeOwn, Permissions: map[string]bool{
			"project:read": true, "project:write": true, "knowledge:read": true,
		}},
		id: project.ID, path: "/api/projects/" + project.ID + "/knowledge",
	}
	f.config.SetKnowledgeHandler(kh)
	group := f.router.Group("/api", func(c *gin.Context) {
		c.Set(security.ContextSessionKey, f.session)
	}, security.RBACMiddleware(db))
	RegisterProjectKnowledgeRoutes(group, f.config.ActiveKnowledgeHandler)
	group.POST("/knowledge/search", kh.Search)
	return f
}

func (f *projectKnowledgeFixture) request(t *testing.T, method, target, body string, status int) string {
	t.Helper()
	w := httptest.NewRecorder()
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	f.router.ServeHTTP(w, req)
	if w.Code != status {
		t.Fatalf("%s %s: got %d, want %d: %.200s", method, target, w.Code, status, w.Body.String())
	}
	if target == f.path && status == http.StatusOK && w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("project previews should not be cached")
	}
	return w.Body.String()
}

func (f *projectKnowledgeFixture) view(t *testing.T, body string) projectKnowledgeView {
	t.Helper()
	method := http.MethodGet
	if body != "" {
		method = http.MethodPut
	}
	var got projectKnowledgeView
	if err := json.Unmarshal([]byte(f.request(t, method, f.path, body, 200)), &got); err != nil {
		t.Fatal(err)
	}
	if !got.Enabled || got.ProjectReferences == nil || got.Categories == nil || got.PinnedItems == nil {
		t.Fatalf("unexpected project response: %+v", got)
	}
	return got
}

func (f *projectKnowledgeFixture) addItem(t *testing.T, category, title, content string) string {
	t.Helper()
	item, err := f.handler.manager.CreateItem(category, title, content)
	if err != nil {
		t.Fatal(err)
	}
	return item.ID
}

func TestProjectKnowledgeAPI(t *testing.T) {
	f := newProjectKnowledgeFixture(t)
	initial := f.view(t, "")
	if !initial.CanEdit || initial.Version != 0 || len(initial.Categories)+len(initial.PinnedItems) != 0 {
		t.Fatalf("initial: %+v", initial)
	}
	id := f.addItem(t, "Manuals", "Calendar", strings.Repeat("启", projectPreviewLimit+100))
	f.addItem(t, "Manuals", "Other", "unselected")
	first := `{"version":0,"categories":["Manuals","Manuals"],"pinned_item_ids":["` + id + `","` + id + `"]}`
	got := f.view(t, first)
	if got.Version != 1 || len(got.Categories) != 1 || got.Categories[0].Count != 2 ||
		len(got.PinnedItems) != 1 || got.PinnedItems[0].ID != id || !got.PinnedItems[0].Truncated ||
		got.PreviewRunes != projectPreviewLimit || got.PreviewLimit != projectPreviewLimit {
		t.Fatalf("unexpected response: %+v", got)
	}
	f.request(t, "PUT", f.path, first, 409)
	if _, err := f.handler.manager.UpdateItem(id, "Manuals", "Calendar v2", "New title"); err != nil {
		t.Fatal(err)
	}
	if pin := f.view(t, "").PinnedItems[0]; pin.Title != "Calendar v2" || pin.Preview != "New title" {
		t.Fatalf("stale pin: %+v", pin)
	}
	if err := f.handler.manager.DeleteItem(id); err != nil {
		t.Fatal(err)
	}
	if pin := f.view(t, "").PinnedItems[0]; !pin.Missing || pin.Preview != "" {
		t.Fatalf("deleted item: %+v", pin)
	}
	// A missing pin does not prevent independent edits or explicit removal.
	f.view(t, `{"version":1,"categories":[],"pinned_item_ids":["`+id+`"]}`)
	cleared := f.view(t, `{"version":2,"categories":[],"pinned_item_ids":[]}`)
	if cleared.Version != 3 || len(cleared.Categories)+len(cleared.PinnedItems) != 0 {
		t.Fatalf("clear: %+v", cleared)
	}
}

func TestProjectKnowledgeAPIValidatesCompleteUpdates(t *testing.T) {
	f := newProjectKnowledgeFixture(t)
	f.addItem(t, "Handbook", "Intro", "hello")
	f.view(t, `{"version":0,"categories":["Handbook"],"pinned_item_ids":[]}`)
	tooMany, _ := json.Marshal(database.ProjectKnowledge{
		Version: 1, Categories: strings.Split(strings.Repeat("Handbook,", maxProjectCategories)+"Handbook", ","), PinnedItemIDs: []string{},
	})
	for _, invalid := range []string{
		`{}`, `{"version":1,"categories":[]}`, `{"version":1,"categories":null,"pinned_item_ids":[]}`,
		`{"categories":[],"pinned_item_ids":[]}`, `{"version":-1,"categories":[],"pinned_item_ids":[]}`,
		`{"version":1,"categories":["Unknown"],"pinned_item_ids":[]}`,
		`{"version":1,"categories":[],"pinned_item_ids":["missing"]}`,
		`{"version":1,"categories":[],"pinned_item_ids":[]} {}`, string(tooMany),
	} {
		f.request(t, "PUT", f.path, invalid, 400)
	}
	if view := f.view(t, ""); view.Version != 1 || len(view.Categories) != 1 {
		t.Fatal("invalid request changed stored links")
	}
}

func TestProjectKnowledgeAPIAccessAndReload(t *testing.T) {
	f := newProjectKnowledgeFixture(t)
	const update = `{"version":0,"categories":[],"pinned_item_ids":[]}`
	for _, permission := range []string{"project:read", "knowledge:read"} {
		f.session.Permissions[permission] = false
		f.request(t, "GET", f.path, "", 403)
		f.request(t, "PUT", f.path, update, 403)
		f.session.Permissions[permission] = true
	}
	f.session.Permissions["project:write"] = false
	if f.view(t, "").CanEdit {
		t.Fatal("read-only user can edit")
	}
	f.request(t, "PUT", f.path, update, 403)
	f.session.Permissions["project:write"] = true
	f.session.UserID = "other"
	f.session.PermissionScopes = map[string]string{"project:read": database.RBACScopeOwn, "project:write": database.RBACScopeAll}
	f.request(t, "GET", f.path, "", 403)
	f.request(t, "PUT", f.path, update, 403)
	f.session.PermissionScopes = map[string]string{"project:read": database.RBACScopeAll, "project:write": database.RBACScopeOwn}
	if f.view(t, "").CanEdit {
		t.Fatal("global read widened own-only write")
	}
	f.request(t, "PUT", f.path, update, 403)
	f.session.UserID = "editor"
	f.request(t, "GET", "/api/projects/missing/knowledge", "", 404)
	f.config.config.Knowledge.Enabled = false
	if body := f.request(t, "GET", f.path, "", 200); body != `{"enabled":false}` {
		t.Fatalf("disabled: %s", body)
	}
	f.request(t, "PUT", f.path, update, 503)
	f.config.SetKnowledgeHandler(nil)
	f.config.config.Knowledge.Enabled = true
	f.request(t, "PUT", f.path, update, 503)
	f.config.SetKnowledgeHandler(f.handler)
	archived := database.ProjectStatusArchived
	if _, err := f.db.UpdateProject(f.id, database.ProjectUpdate{Status: &archived}); err != nil {
		t.Fatal(err)
	}
	if f.view(t, "").CanEdit {
		t.Fatal("archived project is editable")
	}
	f.request(t, "PUT", f.path, update, 409)
}

func TestProjectKnowledgeAPIPreservesGlobalSearch(t *testing.T) {
	f := newProjectKnowledgeFixture(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/embeddings" {
			t.Errorf("unexpected URL: %s", r.URL.Path)
		}
		_, _ = w.Write([]byte(`{"data":[{"index":0,"embedding":[1,0]}]}`))
	}))
	defer srv.Close()
	embedder, err := knowledge.NewEmbedder(t.Context(), &config.KnowledgeConfig{
		Embedding: config.EmbeddingConfig{Model: "fixture", BaseURL: srv.URL + "/v1", APIKey: "fixture"},
	}, nil, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	f.handler.retriever = knowledge.NewRetriever(f.lib.DB, embedder, &knowledge.RetrievalConfig{TopK: 5, SimilarityThreshold: .4}, zap.NewNop())
	pin := f.addItem(t, "Guides", "Local guide", "local")
	other := f.addItem(t, "General", "Global guide", "general")
	for id, vector := range map[string]string{pin: "[0.8,0.6]", other: "[1,0]"} {
		if _, err := f.lib.Exec(`INSERT INTO knowledge_embeddings (id,item_id,chunk_index,chunk_text,embedding,embedding_model,embedding_dim,created_at)
			VALUES(?,?,0,'Guide',?,'fixture',2,datetime('now'))`, id+"-chunk", id, vector); err != nil {
			t.Fatal(err)
		}
	}
	var baseline string
	check := func() {
		t.Helper()
		global := f.request(t, "POST", "/api/knowledge/search", `{"query":"guide"}`, 200)
		var resp struct {
			Results []struct{ Item struct{ ID string } } `json:"results"`
		}
		if err := json.Unmarshal([]byte(global), &resp); err != nil || len(resp.Results) != 2 ||
			resp.Results[0].Item.ID != other || resp.Results[1].Item.ID != pin {
			t.Fatalf("global results: %s (%v)", global, err)
		}
		filtered := f.request(t, "POST", "/api/knowledge/search", `{"query":"guide","riskType":"General"}`, 200)
		if err := json.Unmarshal([]byte(filtered), &resp); err != nil || len(resp.Results) != 1 || resp.Results[0].Item.ID != other {
			t.Fatalf("category results: %s (%v)", filtered, err)
		}
		if baseline == "" {
			baseline = global + filtered
		} else if global+filtered != baseline {
			t.Fatal("linking project references changed global or filtered search results")
		}
	}
	check()
	f.view(t, `{"version":0,"categories":["Guides"],"pinned_item_ids":["`+pin+`"]}`)
	check()
	f.view(t, `{"version":1,"categories":[],"pinned_item_ids":[]}`)
	check()
}

func TestProjectKnowledgePromptInjectionAcrossChatAndDeepAssessmentWithRBAC(t *testing.T) {
	f := newProjectKnowledgeFixture(t)
	if err := f.db.BootstrapRBAC("fixture-hash", security.PermissionCatalog); err != nil {
		t.Fatal(err)
	}
	admin, err := f.db.GetRBACUserByUsername("admin")
	if err != nil {
		t.Fatal(err)
	}
	proj, err := f.db.CreateProject(&database.Project{
		Name:      "I.T. Crowd Assessment",
		ScopeJSON: `{"targets":["api.itcrowd.test"]}`,
	})
	if err != nil {
		t.Fatal(err)
	}
	contactID := f.addItem(t, "I.T. Crowd", "Contacts", "Report PoC: Roy & Moss")
	designID := f.addItem(t, "I.T. Crowd", "Acme API", strings.Repeat("接口字段说明", 900))
	if _, err := f.db.ReplaceProjectKnowledge(proj.ID, database.ProjectKnowledge{
		Version:       0,
		Categories:    []string{"I.T. Crowd"},
		PinnedItemIDs: []string{contactID, designID},
	}); err != nil {
		t.Fatal(err)
	}
	conv, err := f.db.CreateConversation("it-crowd-chat", database.ConversationCreateMeta{ProjectID: proj.ID})
	if err != nil {
		t.Fatal(err)
	}

	// Works even when Project.Enabled (blackboard) is false, as long as Knowledge.Enabled is true.
	ah := &AgentHandler{
		db:     f.db,
		config: &config.Config{Project: config.ProjectConfig{Enabled: false}, Knowledge: config.KnowledgeConfig{Enabled: true}},
		logger: zap.NewNop(),
	}
	ah.SetKnowledgeManager(f.handler.manager)

	allowedPrincipal := authctx.NewPrincipal(admin.ID, admin.Username, database.RBACScopeAll, map[string]bool{
		"project:read":   true,
		"knowledge:read": true,
	})
	allowedCtx := authctx.WithPrincipal(context.Background(), allowedPrincipal)
	chatBlock := ah.agentSessionContextBlock(conv.ID, allowedCtx)

	scopeIdx := strings.Index(chatBlock, "## 项目测试范围（operator · project: I.T. Crowd Assessment")
	kbFrameIdx := strings.Index(chatBlock, "field=project_knowledge]]")
	if scopeIdx < 0 || kbFrameIdx < 0 || scopeIdx >= kbFrameIdx {
		t.Fatalf("expected project_knowledge inside CSAI_DATA after operator scope:\n%s", chatBlock)
	}
	for _, want := range []string{"Report PoC: Roy & Moss", "Acme API", "预览已截断", "- I.T. Crowd（2 篇文档）"} {
		if !strings.Contains(chatBlock, want) {
			t.Fatalf("missing %q in chat context:\n%s", want, chatBlock)
		}
	}

	// Caller without knowledge:read must NOT receive pinned KB content via prompt injection.
	noKBPrincipal := authctx.NewPrincipal(admin.ID, admin.Username, database.RBACScopeAll, map[string]bool{
		"project:read": true,
	})
	noKBBlock := ah.agentSessionContextBlock(conv.ID, authctx.WithPrincipal(context.Background(), noKBPrincipal))
	if strings.Contains(noKBBlock, "field=project_knowledge]]") || strings.Contains(noKBBlock, "Report PoC") {
		t.Fatalf("project_knowledge leaked without knowledge:read:\n%s", noKBBlock)
	}

	// Deep Assessment planner/reviewer context also receives project_knowledge inside CSAI_DATA when permitted.
	store := &deepassessment.Store{DB: f.db}
	ah.deepAssessments = &deepassessment.Engine{Store: store}
	rt := &deepAssessmentRuntime{h: ah}
	daTask := &deepassessment.Task{
		ID:          "da-issue-33",
		OwnerID:     admin.ID,
		ExecutorID:  admin.ID,
		ProjectID:   proj.ID,
		Name:        "I.T. Crowd Deep Assessment",
		Objective:   "Assess Acme API",
		Criteria:    "Verify auth and schema endpoints",
		Concurrency: 1,
		Status:      "draft",
	}
	if err := store.Create(daTask); err != nil {
		t.Fatal(err)
	}
	daPrompt, err := rt.context(daTask)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(daPrompt, "field=project_knowledge]]") || !strings.Contains(daPrompt, "Report PoC: Roy & Moss") {
		t.Fatalf("expected project_knowledge in deep assessment planner context:\n%s", daPrompt)
	}

	// Disabling Knowledge.Enabled suppresses injection across both chat and deep assessment.
	ah.config.Knowledge.Enabled = false
	if got := ah.agentSessionContextBlock(conv.ID, allowedCtx); strings.Contains(got, "field=project_knowledge]]") {
		t.Fatalf("disabled knowledge still injected into chat:\n%s", got)
	}
	if got, err := rt.context(daTask); err != nil || strings.Contains(got, "field=project_knowledge]]") {
		t.Fatalf("disabled knowledge still injected into deep assessment: err=%v\n%s", err, got)
	}
}
