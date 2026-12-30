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

	"cyberstrike-ai/internal/authctx"
	"cyberstrike-ai/internal/config"
	"cyberstrike-ai/internal/database"
	"cyberstrike-ai/internal/project"
	"cyberstrike-ai/internal/security"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

func TestComplianceRedlineRequiresThreeLegalConfirmationsToDisable(t *testing.T) {
	gin.SetMode(gin.TestMode)
	t.Cleanup(func() { project.SetProhibitedTargetsRedlineEnabled(true) })

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte("custom_keep: true\nsecurity:\n  tool_description_mode: short\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{}
	h := NewConfigHandler(cfgPath, cfg, nil, nil, nil, nil, nil, zap.NewNop())

	r := gin.New()
	r.Use(func(c *gin.Context) {
		c.Set(security.ContextSessionKey, security.Session{
			UserID:      "u-admin",
			Username:    "admin",
			Scope:       database.RBACScopeAll,
			Permissions: map[string]bool{"config:read": true, "config:write": true},
		})
		c.Next()
	})
	r.GET("/redline", h.GetComplianceRedline)
	r.PUT("/redline", h.UpdateComplianceRedline)

	// Default ON
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/redline", nil))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"enabled":true`) {
		t.Fatalf("expected default enabled=true, got %d %s", w.Code, w.Body.String())
	}

	// Attempt disable with missing legal confirmations -> 400
	w = httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPut, "/redline", strings.NewReader(`{"enabled":false,"confirm_laws":true,"confirm_written_authorization":true,"confirm_operator_liability":false}`))
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest || !project.ProhibitedTargetsRedlineEnabled() {
		t.Fatalf("expected 400 when 3rd legal checkbox missing, got %d", w.Code)
	}

	// Disable with all 3 legal confirmations -> 200 & persisted without losing custom_keep
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPut, "/redline", strings.NewReader(`{"enabled":false,"confirm_laws":true,"confirm_written_authorization":true,"confirm_operator_liability":true}`))
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK || project.ProhibitedTargetsRedlineEnabled() {
		t.Fatalf("expected 200 and live redline disabled, got %d %s", w.Code, w.Body.String())
	}
	savedYAML, err := os.ReadFile(cfgPath)
	if err != nil || !strings.Contains(string(savedYAML), "custom_keep: true") || !strings.Contains(string(savedYAML), "prohibited_targets_enabled: false") {
		t.Fatalf("YAML AST save lost fields or failed: %s (err=%v)", string(savedYAML), err)
	}
}

func TestScopedExternalMCPTokenAuthCIDRQuotaProjectBoundaryAndAudit(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test.db")
	db, err := database.NewDB(dbPath, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.BootstrapRBAC("$2a$10$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234", security.PermissionCatalog); err != nil {
		t.Fatal(err)
	}
	admin, err := db.GetRBACUserByUsername("admin")
	if err != nil {
		t.Fatal(err)
	}

	tok, rawSecret, err := db.CreateExternalMCPToken(database.ExternalMCPTokenCreateInput{
		Name:              "CI Runner Token",
		OwnerUserID:       admin.ID,
		OwnerUsername:     admin.Username,
		Scopes:            []string{"assessments:read", "assessments:write"},
		AllowedProjectIDs: []string{"proj-alpha"},
		AllowedCIDRs:      []string{"10.10.0.0/16"},
		MaxTasks:          1,
	})
	if err != nil || !strings.HasPrefix(rawSecret, "csai_mcp_") {
		t.Fatalf("create token failed: %v (%s)", err, rawSecret)
	}

	// 1. Disallowed source IP -> 403 + denied audit row
	badReq := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"deep_assessment_list"}}`))
	badReq.RemoteAddr = "192.168.1.50:54321"
	badReq.Header.Set("Authorization", "Bearer "+rawSecret)
	_, code, _ := AuthenticateScopedMCPHTTPRequest(db, badReq, rawSecret)
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 from non-whitelisted IP, got %d", code)
	}

	// 2. Allowed source IP -> 200, narrow permissions, project boundary & quota=1 enforced
	okReq := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"deep_assessment_create"}}`))
	okReq.RemoteAddr = "10.10.4.9:54321"
	okReq.Header.Set("Authorization", "Bearer "+rawSecret)
	authedReq, code, msg := AuthenticateScopedMCPHTTPRequest(db, okReq, rawSecret)
	if code != http.StatusOK {
		t.Fatalf("expected 200 from allowed CIDR, got %d (%s)", code, msg)
	}
	p, ok := authctx.PrincipalFromContext(authedReq.Context())
	if !ok || !p.HasPermission("assessments:write") || p.HasPermission("c2:write") {
		t.Fatalf("unexpected scoped permissions on principal: %+v", p.Permissions)
	}
	if err := authctx.CheckMCPTokenProjectAllowed(authedReq.Context(), "proj-other"); err == nil {
		t.Fatal("expected proj-other to be blocked by token AllowedProjectIDs")
	}
	if err := authctx.CheckMCPTokenProjectAllowed(authedReq.Context(), "proj-alpha"); err != nil {
		t.Fatalf("expected proj-alpha to be allowed: %v", err)
	}
	if err := authctx.ConsumeMCPTokenTaskQuota(authedReq.Context()); err != nil {
		t.Fatalf("first task creation within MaxTasks=1 should succeed: %v", err)
	}
	if err := authctx.ConsumeMCPTokenTaskQuota(authedReq.Context()); err == nil {
		t.Fatal("second task creation exceeding MaxTasks=1 must fail")
	}

	// 3. Revocation immediately blocks token
	if err := db.RevokeExternalMCPToken(tok.ID, admin.ID, true); err != nil {
		t.Fatal(err)
	}
	revReq := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`))
	revReq.RemoteAddr = "10.10.4.9:54321"
	_, code, _ = AuthenticateScopedMCPHTTPRequest(db, revReq, rawSecret)
	if code != http.StatusUnauthorized {
		t.Fatalf("expected 401 after revocation, got %d", code)
	}

	// 4. Audit trail captured all 3 attempts
	audits, err := db.ListExternalMCPTokenAudit(admin.ID, true, tok.ID, 10, 0)
	if err != nil || len(audits) != 3 {
		b, _ := json.Marshal(audits)
		t.Fatalf("expected 3 audit rows, got %d (err=%v): %s", len(audits), err, string(b))
	}
}
