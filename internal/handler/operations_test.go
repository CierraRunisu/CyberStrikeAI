package handler

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"cyberstrike-ai/internal/config"
	"cyberstrike-ai/internal/database"
	"cyberstrike-ai/internal/evidence"
	"cyberstrike-ai/internal/sandbox"
	"cyberstrike-ai/internal/security"
	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

func TestOperationEvidenceAccessAndDeletion(t *testing.T) {
	db, e := database.NewDB(filepath.Join(t.TempDir(), "fixture.db"), zap.NewNop())
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	cp := filepath.Join(t.TempDir(), "config.yaml")
	os.WriteFile(cp, []byte("custom: preserve\n"), 0600)
	cfg := &config.Config{Operations: config.OperationsConfig{RecordHTTP: true, RecordLLM: true}}
	h := NewConfigHandler(cp, cfg, nil, nil, nil, nil, nil, zap.NewNop())
	old, oldSandbox := evidence.Default(), sandbox.Default()
	defer func() { evidence.SetDefault(old); sandbox.SetDefault(oldSandbox) }()
	if e = h.InitOperations(db); e != nil {
		t.Fatal(e)
	}
	conv, e := db.CreateConversation("fixture", database.ConversationCreateMeta{})
	if e != nil {
		t.Fatal(e)
	}
	db.SetResourceOwner("conversation", conv.ID, "owner")
	id, e := h.operations.Store.Save(context.Background(), evidence.Record{Kind: "http", Identity: evidence.Identity{OwnerID: "owner", ConversationID: conv.ID}, URL: "https://example.com"}, evidence.Payload{Response: []byte("private evidence")})
	if e != nil {
		t.Fatal(e)
	}
	get := func(user, kind, scope string) int {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest("GET", "/api/evidence/"+id, nil)
		c.Params = gin.Params{{Key: "id", Value: id}}
		c.Set(security.ContextSessionKey, security.Session{UserID: user, Scope: scope, Permissions: map[string]bool{"monitor:read": true}})
		h.operations.Get(c)
		return w.Code
	}
	if get("owner", "http", database.RBACScopeOwn) != 200 || get("other", "http", database.RBACScopeOwn) != 404 {
		t.Fatal("evidence scope not enforced")
	}
	for i := 0; i < 5; i++ {
		if _, err := h.operations.Store.Save(context.Background(), evidence.Record{Kind: "http", Identity: evidence.Identity{OwnerID: "other"}}, evidence.Payload{}); err != nil {
			t.Fatal(err)
		}
	}
	listResponse := httptest.NewRecorder()
	listContext, _ := gin.CreateTestContext(listResponse)
	listContext.Request = httptest.NewRequest("GET", "/api/evidence?kind=http&limit=1", nil)
	listContext.Set(security.ContextSessionKey, security.Session{UserID: "owner", Scope: database.RBACScopeOwn, Permissions: map[string]bool{"monitor:read": true}})
	h.operations.List(listContext)
	var page struct {
		Items   []evidence.Record `json:"items"`
		HasMore bool              `json:"has_more"`
	}
	if err := json.Unmarshal(listResponse.Body.Bytes(), &page); err != nil || listResponse.Code != 200 || len(page.Items) != 1 || page.Items[0].ID != id || page.HasMore {
		t.Fatalf("unscoped pagination: %d %s", listResponse.Code, listResponse.Body.String())
	}
	llmID, e := h.operations.Store.Save(context.Background(), evidence.Record{Kind: "llm", Identity: evidence.Identity{OwnerID: "owner", ConversationID: conv.ID}}, evidence.Payload{Request: []byte("model context")})
	if e != nil {
		t.Fatal(e)
	}
	id = llmID
	if get("owner", "llm", database.RBACScopeAll) != 404 {
		t.Fatal("model payload accessible without config permission")
	}
	if _, e = db.Exec(`DELETE FROM conversations WHERE id=?`, conv.ID); e != nil {
		t.Fatal(e)
	}
	if _, e = h.operations.Store.Get(context.Background(), id, false); e == nil {
		t.Fatal("deleted conversation retained evidence")
	}
}
func TestOperationsConfigSaveKeepsUnrelatedYAML(t *testing.T) {
	db, e := database.NewDB(filepath.Join(t.TempDir(), "fixture.db"), zap.NewNop())
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	cp := filepath.Join(t.TempDir(), "config.yaml")
	os.WriteFile(cp, []byte("custom: preserve\n"), 0600)
	h := NewConfigHandler(cp, &config.Config{}, nil, nil, nil, nil, nil, zap.NewNop())
	old, oldSandbox := evidence.Default(), sandbox.Default()
	defer func() { evidence.SetDefault(old); sandbox.SetDefault(oldSandbox) }()
	if e = h.InitOperations(db); e != nil {
		t.Fatal(e)
	}
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest("PUT", "/api/config/operations", strings.NewReader(`{"fetch_enabled":true,"http_enabled":true}`))
	c.Request.Header.Set("Content-Type", "application/json")
	h.operations.UpdateConfig(c)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	raw, _ := os.ReadFile(cp)
	if !strings.Contains(string(raw), "custom: preserve") || !h.operations.Store.Config().FetchEnabled {
		t.Fatal("configuration not persisted")
	}
}
