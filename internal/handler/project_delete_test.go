package handler

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"cyberstrike-ai/internal/database"
	"cyberstrike-ai/internal/deepassessment"
	"cyberstrike-ai/internal/security"
	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

func TestDeleteProjectClearsPanelsAndQueueCache(t *testing.T) {
	log := zap.NewNop()
	db, err := database.NewDB(filepath.Join(t.TempDir(), "panels.db"), log)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	p, err := db.CreateProject(&database.Project{Name: "project-fixture"})
	if err != nil {
		t.Fatal(err)
	}
	chat, err := db.CreateConversation("chat-fixture", database.ConversationCreateMeta{ProjectID: p.ID})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.CreateVulnerability(&database.Vulnerability{ConversationID: chat.ID, Title: "finding-fixture", Severity: "low"}); err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`INSERT INTO deep_assessments(id,owner_user_id,project_id,name,status,payload,updated_at)
		VALUES ('assessment-fixture','user',?,'assessment-fixture','running','{"id":"assessment-fixture","name":"assessment-fixture","status":"running"}',CURRENT_TIMESTAMP)`, p.ID)
	if err != nil {
		t.Fatal(err)
	}
	agent := &AgentHandler{db: db, tasks: NewAgentTaskManager(), batchTaskManager: NewBatchTaskManager(log), deepAssessments: &deepassessment.Engine{Store: &deepassessment.Store{DB: db}}}
	defer agent.tasks.Shutdown()
	agent.batchTaskManager.SetDB(db)
	queue, err := agent.batchTaskManager.CreateBatchQueue("queue", "", "single", "manual", "", p.ID, nil, 1, []string{"fixture"})
	if err != nil {
		t.Fatal(err)
	}
	projects := NewProjectHandler(db, log)
	projects.SetDeletionRuntime(agent)
	router := gin.New()
	router.Use(func(c *gin.Context) {
		c.Set(security.ContextSessionKey, security.Session{UserID: "user", Scope: database.RBACScopeAll})
		c.Next()
	})
	router.DELETE("/projects/:id", projects.DeleteProject)
	router.GET("/projects", projects.ListProjects)
	router.GET("/conversations", NewConversationHandler(db, log).ListConversations)
	router.GET("/vulnerabilities", NewVulnerabilityHandler(db, log).ListVulnerabilities)
	router.GET("/deep-assessments", agent.ListDeepAssessments)
	request := func(method, path string, status int) string {
		t.Helper()
		w := httptest.NewRecorder()
		router.ServeHTTP(w, httptest.NewRequest(method, path, nil))
		if w.Code != status {
			t.Fatalf("%s %s: %d %s", method, path, w.Code, w.Body.String())
		}
		return w.Body.String()
	}
	request(http.MethodDelete, "/projects/"+p.ID, http.StatusConflict)
	panels := map[string]string{"/projects": "project-fixture", "/conversations": "chat-fixture", "/vulnerabilities": "finding-fixture", "/deep-assessments": "assessment-fixture"}
	for path, label := range panels {
		if body := request(http.MethodGet, path, http.StatusOK); !strings.Contains(body, label) {
			t.Fatalf("%s missing %s before deletion: %s", path, label, body)
		}
	}
	if _, err := db.Exec("UPDATE deep_assessments SET status='paused' WHERE id='assessment-fixture'"); err != nil {
		t.Fatal(err)
	}
	request(http.MethodDelete, "/projects/"+p.ID, http.StatusOK)
	for path, label := range panels {
		if body := request(http.MethodGet, path, http.StatusOK); strings.Contains(body, label) {
			t.Fatalf("%s still lists %s: %s", path, label, body)
		}
	}
	if _, exists := agent.batchTaskManager.GetBatchQueue(queue.ID); exists {
		t.Fatal("deleted queue still cached")
	}
	request(http.MethodDelete, "/projects/"+p.ID, http.StatusNotFound)
}

func TestDeleteProjectRBACAndDisabledC2Guards(t *testing.T) {
	log := zap.NewNop()
	db, err := database.NewDB(filepath.Join(t.TempDir(), "rbac-delete.db"), log)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	p, err := db.CreateProject(&database.Project{Name: "collab-project"})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SetResourceOwner("project", p.ID, "alice"); err != nil {
		t.Fatal(err)
	}
	chat, err := db.CreateConversation("bob-chat", database.ConversationCreateMeta{ProjectID: p.ID})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SetResourceOwner("conversation", chat.ID, "bob"); err != nil {
		t.Fatal(err)
	}
	// Simulate a listener row left with status='running' while the C2 subsystem is disabled.
	if err := db.CreateC2Listener(&database.C2Listener{
		ID: "l_stale", ProjectID: p.ID, Name: "stale", Type: "http_beacon",
		BindHost: "127.0.0.1", BindPort: 9090, Status: "running", OwnerUserID: "alice",
	}); err != nil {
		t.Fatal(err)
	}

	projects := NewProjectHandler(db, log)
	projects.SetDeletionC2(NewC2Handler(nil, log))

	callAs := func(sess security.Session) int {
		t.Helper()
		router := gin.New()
		router.Use(func(c *gin.Context) {
			c.Set(security.ContextSessionKey, sess)
			c.Next()
		})
		router.DELETE("/projects/:id", projects.DeleteProject)
		w := httptest.NewRecorder()
		router.ServeHTTP(w, httptest.NewRequest(http.MethodDelete, "/projects/"+p.ID, nil))
		return w.Code
	}

	fullOperatorPerms := map[string]bool{
		"project:delete": true, "chat:delete": true, "vulnerability:delete": true,
		"assessments:delete": true, "tasks:delete": true, "asset:delete": true,
		"webshell:delete": true, "c2:delete": true,
	}

	// Assigned collaborator (not project owner) cannot permanently wipe the project.
	if code := callAs(security.Session{UserID: "bob", Scope: database.RBACScopeAssigned, Permissions: fullOperatorPerms}); code != http.StatusForbidden {
		t.Fatalf("collaborator delete status = %d, want 403", code)
	}
	// Project owner with non-global scope cannot wipe another user's conversation inside the project.
	if code := callAs(security.Session{UserID: "alice", Scope: database.RBACScopeAssigned, Permissions: fullOperatorPerms}); code != http.StatusForbidden {
		t.Fatalf("owner wiping foreign chat status = %d, want 403", code)
	}
	// Reassign chat ownership to alice, but omit c2:delete while project has a C2 listener.
	if _, err := db.Exec(`UPDATE conversations SET owner_user_id='alice' WHERE id=?`, chat.ID); err != nil {
		t.Fatal(err)
	}
	if code := callAs(security.Session{
		UserID: "alice", Scope: database.RBACScopeAssigned,
		Permissions: map[string]bool{"project:delete": true, "chat:delete": true},
	}); code != http.StatusForbidden {
		t.Fatalf("missing c2:delete status = %d, want 403", code)
	}
	// With full ownership + child delete permissions, alice deletes her project even though C2 is disabled with stale status='running'.
	if code := callAs(security.Session{UserID: "alice", Scope: database.RBACScopeAssigned, Permissions: fullOperatorPerms}); code != http.StatusOK {
		t.Fatalf("owner delete status = %d, want 200", code)
	}
}
