package handler

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"cyberstrike-ai/internal/config"
	"cyberstrike-ai/internal/database"
	"cyberstrike-ai/internal/flywheel"
	"cyberstrike-ai/internal/knowledge"
	"cyberstrike-ai/internal/security"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

func TestFlywheelHandlerEndToEndAndRBAC(t *testing.T) {
	gin.SetMode(gin.TestMode)
	tmp := t.TempDir()

	db, err := database.NewDB(filepath.Join(tmp, "app.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.BootstrapRBAC("fixture-hash", security.PermissionCatalog); err != nil {
		t.Fatal(err)
	}

	kbDB, err := database.NewKnowledgeDB(filepath.Join(tmp, "kb.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = kbDB.Close() })

	kbDir := filepath.Join(tmp, "kb")
	skillsDir := filepath.Join(tmp, "skills")
	_ = os.MkdirAll(kbDir, 0o755)
	_ = os.MkdirAll(skillsDir, 0o755)

	kbMgr := knowledge.NewManager(kbDB.DB, kbDir, zap.NewNop())
	cfg := &config.Config{
		Project:   config.ProjectConfig{Enabled: true},
		SkillsDir: skillsDir,
		Knowledge: config.KnowledgeConfig{Enabled: true, BasePath: kbDir},
	}
	svc := flywheel.NewService(
		db,
		func() *config.Config { return cfg },
		kbMgr,
		nil,
		func() string { return skillsDir },
		nil,
		zap.NewNop(),
	)
	fh := NewFlywheelHandler(svc, db, nil, zap.NewNop())

	// Seed project, conversation, tool receipt, and confirmed vulnerability.
	proj, err := db.CreateProject(&database.Project{
		Name:      "PrivateCorp",
		ScopeJSON: `{"targets":["*.privatecorp.local"]}`,
	})
	if err != nil {
		t.Fatal(err)
	}
	conv, err := db.CreateConversation("Hunt", database.ConversationCreateMeta{ProjectID: proj.ID})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = db.Exec(`INSERT INTO tool_executions(id,tool_name,arguments,status,result,start_time,conversation_id)
		VALUES('e1','httpx','{"url":"https://admin.privatecorp.local"}','completed','HTTP/1.1 200 OK',CURRENT_TIMESTAMP,?)`, conv.ID)
	_, _ = db.Exec(`INSERT INTO messages(id,conversation_id,role,content,mcp_execution_ids,created_at)
		VALUES('m1',?,'user','Test https://admin.privatecorp.local','',CURRENT_TIMESTAMP),
		      ('m2',?,'assistant','Verified SQLi on https://admin.privatecorp.local','["e1"]',CURRENT_TIMESTAMP)`, conv.ID, conv.ID)

	vuln, err := db.CreateVulnerability(&database.Vulnerability{
		ProjectID:      proj.ID,
		ConversationID: conv.ID,
		Title:          "admin.privatecorp.local SQLi",
		Type:           "SQL Injection",
		Severity:       "high",
		Status:         "confirmed",
		Target:         "https://admin.privatecorp.local/login",
		ReproSteps:     "POST /login on admin.privatecorp.local",
	})
	if err != nil {
		t.Fatal(err)
	}

	makeRouter := func(session security.Session) *gin.Engine {
		r := gin.New()
		r.Use(func(c *gin.Context) {
			c.Set(security.ContextSessionKey, session)
			c.Next()
		})
		r.Use(security.RBACMiddleware(db))
		api := r.Group("/api/flywheel")
		{
			api.GET("/overview", fh.GetOverview)
			api.POST("/backfill", fh.Backfill)
			api.POST("/distill", fh.Distill)
			api.GET("/candidates", fh.ListCandidates)
			api.POST("/candidates/:id/publish", fh.PublishCandidate)
			api.POST("/revisions/:id/rollback", fh.RollbackRevision)
			api.POST("/datasets/export", fh.ExportDataset)
		}
		return r
	}

	adminSession := security.Session{
		UserID:      "admin",
		Scope:       database.RBACScopeAll,
		Permissions: map[string]bool{"flywheel:read": true, "flywheel:write": true, "knowledge:write": true, "skills:write": true},
	}
	unassignedOpSession := security.Session{
		UserID:      "op-other",
		Scope:       database.RBACScopeAssigned,
		Permissions: map[string]bool{"flywheel:read": true, "flywheel:write": true},
	}

	adminRouter := makeRouter(adminSession)
	opRouter := makeRouter(unassignedOpSession)

	// 1. Unassigned operator cannot distill PrivateCorp's vulnerability (403), and scoped backfill deposits 0 unauthorized items.
	wOpBackfill := httptest.NewRecorder()
	opRouter.ServeHTTP(wOpBackfill, httptest.NewRequest(http.MethodPost, "/api/flywheel/backfill", strings.NewReader(`{"use_llm":false}`)))
	if wOpBackfill.Code != http.StatusOK {
		t.Fatalf("expected 200 on scoped operator backfill, got %d: %s", wOpBackfill.Code, wOpBackfill.Body.String())
	}
	var opBfRes flywheel.BackfillResult
	_ = json.Unmarshal(wOpBackfill.Body.Bytes(), &opBfRes)
	if opBfRes.CandidatesCreated != 0 {
		t.Fatalf("expected 0 candidates created by unassigned operator backfill, got %+v", opBfRes)
	}

	bodyBytes, _ := json.Marshal(map[string]any{"vulnerability_id": vuln.ID})
	wDeny := httptest.NewRecorder()
	opRouter.ServeHTTP(wDeny, httptest.NewRequest(http.MethodPost, "/api/flywheel/distill", bytes.NewReader(bodyBytes)))
	if wDeny.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for unassigned operator distilling PrivateCorp finding, got %d: %s", wDeny.Code, wDeny.Body.String())
	}

	// 1b. Admin backfill deposits historical finding and tool outcome idempotently.
	wAdminBackfill := httptest.NewRecorder()
	adminRouter.ServeHTTP(wAdminBackfill, httptest.NewRequest(http.MethodPost, "/api/flywheel/backfill", strings.NewReader(`{"use_llm":false}`)))
	if wAdminBackfill.Code != http.StatusOK {
		t.Fatalf("expected 200 on admin backfill, got %d: %s", wAdminBackfill.Code, wAdminBackfill.Body.String())
	}
	var adminBfRes flywheel.BackfillResult
	_ = json.Unmarshal(wAdminBackfill.Body.Bytes(), &adminBfRes)
	if adminBfRes.CandidatesCreated != 1 || adminBfRes.ToolOutcomesBackfilled == 0 {
		t.Fatalf("expected 1 candidate and >0 tool outcomes from admin backfill, got %+v", adminBfRes)
	}

	// 2. Admin distills candidate -> 200 and zero sensitive hostname leakage.
	wDistill := httptest.NewRecorder()
	adminRouter.ServeHTTP(wDistill, httptest.NewRequest(http.MethodPost, "/api/flywheel/distill", bytes.NewReader(bodyBytes)))
	if wDistill.Code != http.StatusOK {
		t.Fatalf("expected 200 on admin distill, got %d: %s", wDistill.Code, wDistill.Body.String())
	}
	var distillResp struct {
		Candidate database.FlywheelCandidate `json:"candidate"`
	}
	if err := json.Unmarshal(wDistill.Body.Bytes(), &distillResp); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.ToLower(distillResp.Candidate.SanitizedContent), "privatecorp.local") {
		t.Fatalf("leaked privatecorp.local in candidate: %s", distillResp.Candidate.SanitizedContent)
	}

	// 3. Unassigned operator cannot publish globally (403 enforced by RBACMiddleware + capability check).
	wOpPub := httptest.NewRecorder()
	opRouter.ServeHTTP(wOpPub, httptest.NewRequest(http.MethodPost, "/api/flywheel/candidates/"+distillResp.Candidate.ID+"/publish", strings.NewReader(`{}`)))
	if wOpPub.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on assigned-scope publish, got %d", wOpPub.Code)
	}

	// 4. Admin publishes & exports SFT JSONL, then rolls back revision.
	wPub := httptest.NewRecorder()
	adminRouter.ServeHTTP(wPub, httptest.NewRequest(http.MethodPost, "/api/flywheel/candidates/"+distillResp.Candidate.ID+"/publish", strings.NewReader(`{"note":"LGTM"}`)))
	if wPub.Code != http.StatusOK {
		t.Fatalf("expected 200 on admin publish, got %d: %s", wPub.Code, wPub.Body.String())
	}
	var pubResp flywheel.PublishResult
	_ = json.Unmarshal(wPub.Body.Bytes(), &pubResp)

	wExport := httptest.NewRecorder()
	adminRouter.ServeHTTP(wExport, httptest.NewRequest(http.MethodPost, "/api/flywheel/datasets/export", strings.NewReader(`{"kind":"sft","format":"openai_jsonl"}`)))
	if wExport.Code != http.StatusOK || strings.Contains(strings.ToLower(wExport.Body.String()), "privatecorp.local") {
		t.Fatalf("SFT export failed or leaked target: code=%d body=%s", wExport.Code, wExport.Body.String())
	}

	wRoll := httptest.NewRecorder()
	adminRouter.ServeHTTP(wRoll, httptest.NewRequest(http.MethodPost, "/api/flywheel/revisions/"+pubResp.Revision.ID+"/rollback", strings.NewReader(`{}`)))
	if wRoll.Code != http.StatusOK {
		t.Fatalf("expected 200 on rollback, got %d: %s", wRoll.Code, wRoll.Body.String())
	}

	// 5. Verify project_context injects flywheel_tactical_routing inside CSAI_DATA envelope when routing stats exist.
	for i := 0; i < 5; i++ {
		svc.ObserveToolExecution("rt-"+string(rune('0'+i)), proj.ID, conv.ID, "", "nuclei", "completed", "200 OK", "", 220)
		_ = db.MarkExecutionProductive("rt-" + string(rune('0'+i)))
	}
	_, _ = db.Exec(`INSERT INTO assets(id,dedup_key,project_id,host,protocol,port,server,tags_json,first_seen_at,last_seen_at,created_at,updated_at)
		VALUES('as1','dk1',?,'admin.privatecorp.local','https',443,'nginx','[]',CURRENT_TIMESTAMP,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)`, proj.ID)
	for i := 0; i < 5; i++ {
		svc.ObserveToolExecution("ngx-"+string(rune('0'+i)), proj.ID, conv.ID, "", "nuclei", "completed", "200 OK", "", 220)
		_ = db.MarkExecutionProductive("ngx-" + string(rune('0'+i)))
	}
	ah := &AgentHandler{db: db, config: cfg, flywheel: svc, logger: zap.NewNop()}
	ctxBlock := ah.projectBlackboardBlock(conv.ID)
	if !strings.Contains(ctxBlock, "field=flywheel_tactical_routing]]") || !strings.Contains(ctxBlock, "nuclei") {
		t.Fatalf("expected CSAI_DATA-wrapped flywheel_tactical_routing in projectBlackboardBlock, got:\n%s", ctxBlock)
	}
}
