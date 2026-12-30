package handler

import (
	"archive/zip"
	"bytes"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"cyberstrike-ai/internal/config"
	"cyberstrike-ai/internal/database"
	"cyberstrike-ai/internal/deepassessment"
	"cyberstrike-ai/internal/security"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

func TestDeepAssessmentFilesPreviewSocketSkipAndUTF8ScreenshotsEvidenceZIP(t *testing.T) {
	gin.SetMode(gin.TestMode)
	tmpRoot := t.TempDir()
	db, err := database.NewDB(filepath.Join(tmpRoot, "files.db"), zap.NewNop())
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
	convObj, err := db.CreateConversation("Step S1 Session", database.ConversationCreateMeta{})
	if err != nil {
		t.Fatal(err)
	}
	convID := convObj.ID
	wsRoot := filepath.Join(tmpRoot, "workspace")
	stepDir := filepath.Join(wsRoot, "conversations", convID)
	if err := os.MkdirAll(filepath.Join(stepDir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stepDir, "poc_验证脚本.py"), []byte("print('ok')\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Minimal valid 1x1 PNG bytes for screenshot bundling test (#279)
	pngBytes := []byte{
		0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D,
		0x49, 0x48, 0x44, 0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
		0x08, 0x06, 0x00, 0x00, 0x00, 0x1F, 0x15, 0xC4, 0x89, 0x00, 0x00, 0x00,
		0x0A, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9C, 0x63, 0x00, 0x01, 0x00, 0x00,
		0x05, 0x00, 0x01, 0x0D, 0x0A, 0x2D, 0xB4, 0x00, 0x00, 0x00, 0x00, 0x49,
		0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
	}
	if err := os.WriteFile(filepath.Join(stepDir, "sub", "越权后台截图.png"), pngBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	// Create a Unix domain socket inside workspace to verify ZIP export skips special entries cleanly (#199)
	sockDir, err := os.MkdirTemp("/tmp", "csai-zipsock-")
	if err == nil {
		t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
		// Also try creating a short-named unix socket directly if path fits <= 100 chars
		shortSock := filepath.Join(stepDir, "s.sock")
		if len(shortSock) < 100 {
			if ln, sErr := net.Listen("unix", shortSock); sErr == nil {
				defer ln.Close()
			}
		}
	}

	cfg := &config.Config{}
	cfg.Agent.WorkspaceRootDir = wsRoot
	h := &AgentHandler{db: db, config: cfg, logger: zap.NewNop()}
	if err := h.InitDeepAssessments(func() (*config.Config, error) { return cfg, nil }); err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC()
	task := &deepassessment.Task{
		ID:          "assess-zip-1",
		OwnerID:     admin.ID,
		ExecutorID:  admin.ID,
		Name:        "核心支付网关越权深度测评报告与超长中文文件名截断边界验证测试任务名称",
		Objective:   "验证越权",
		Criteria:    "验证越权",
		Concurrency: 2,
		Status:      "completed",
		Summary:     "已完成核验",
		Steps: []deepassessment.Step{
			{ID: "s1", Title: "后台订单越权探测", Status: "completed", ConversationID: convID},
		},
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := h.deepAssessments.Store.Create(task); err != nil {
		t.Fatal(err)
	}

	r := gin.New()
	r.Use(func(c *gin.Context) {
		c.Set(security.ContextSessionKey, security.Session{
			UserID:      "u1",
			Username:    "admin",
			Scope:       database.RBACScopeAll,
			Permissions: map[string]bool{"assessments:read": true, "vulnerability:read": true, "monitor:read": true},
		})
		c.Next()
	})
	r.GET("/files/:id", h.DeepAssessmentFiles)
	r.GET("/download/:id", h.DownloadDeepAssessmentFile)
	r.GET("/evidence-zip/:id", h.ExportDeepAssessmentEvidenceZIP)

	// 1. Directory listing & text preview
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/files/assess-zip-1?scope=s1", nil))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "poc_验证脚本.py") {
		t.Fatalf("unexpected files list: %d %s", w.Code, w.Body.String())
	}

	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/files/assess-zip-1?scope=s1&path=poc_验证脚本.py&preview=1", nil))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "print('ok')") {
		t.Fatalf("unexpected file preview: %d %s", w.Code, w.Body.String())
	}

	// 2. Directory ZIP download skips sockets and keeps valid UTF-8 names
	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/download/assess-zip-1?scope=s1&format=zip", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("ZIP download failed: %d %s", w.Code, w.Body.String())
	}
	zr, err := zip.NewReader(bytes.NewReader(w.Body.Bytes()), int64(w.Body.Len()))
	if err != nil {
		t.Fatalf("invalid workspace zip: %v", err)
	}
	foundScript := false
	for _, zf := range zr.File {
		if !utf8.ValidString(zf.Name) || zf.NonUTF8 {
			t.Fatalf("ZIP entry lost UTF-8 validity: %q (NonUTF8=%v)", zf.Name, zf.NonUTF8)
		}
		if strings.HasSuffix(zf.Name, "poc_验证脚本.py") {
			foundScript = true
		}
	}
	if !foundScript {
		t.Fatal("poc_验证脚本.py missing from workspace ZIP")
	}

	// 3. Evidence ZIP automatically bundles task/step screenshots (#279) with valid UTF-8 names (#211)
	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/evidence-zip/assess-zip-1", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("evidence ZIP failed: %d %s", w.Code, w.Body.String())
	}
	ezr, err := zip.NewReader(bytes.NewReader(w.Body.Bytes()), int64(w.Body.Len()))
	if err != nil {
		t.Fatalf("invalid evidence zip: %v", err)
	}
	foundScreenshot := false
	for _, zf := range ezr.File {
		if !utf8.ValidString(zf.Name) || zf.NonUTF8 {
			t.Fatalf("evidence ZIP entry invalid UTF-8: %q", zf.Name)
		}
		if strings.HasPrefix(zf.Name, "screenshots/") && strings.HasSuffix(zf.Name, "越权后台截图.png") {
			foundScreenshot = true
		}
	}
	if !foundScreenshot {
		t.Fatal("expected step screenshot to be bundled in evidence ZIP")
	}
}
