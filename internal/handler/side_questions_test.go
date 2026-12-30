package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"cyberstrike-ai/internal/config"
	"cyberstrike-ai/internal/database"
	"cyberstrike-ai/internal/deepassessment"
	"cyberstrike-ai/internal/multiagent"
	"cyberstrike-ai/internal/security"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

func TestSideQuestionsNonIntrusiveSnapshotIdempotencyCancelClearAndAssessmentStep(t *testing.T) {
	gin.SetMode(gin.TestMode)
	tmpRoot := t.TempDir()
	db, err := database.NewDB(filepath.Join(tmpRoot, "sideq.db"), zap.NewNop())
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

	conv, err := db.CreateConversation("Main Security Run", database.ConversationCreateMeta{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.AddMessage(conv.ID, "user", "请扫描目标 10.0.0.8 的开放服务", nil); err != nil {
		t.Fatal(err)
	}
	// Simulate an in-flight assistant turn with settled tool receipts + a bare placeholder turn that should be stripped
	inProgressMsg, err := db.AddMessage(conv.ID, "assistant", "处理中...", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(
		`INSERT INTO process_details (id, message_id, conversation_id, event_type, message, data, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		"pd-1", inProgressMsg.ID, conv.ID, "tool_result", "nmap 发现 80/tcp (nginx 1.24) 与 8080/tcp (Jetty)", "{}", time.Now().UTC().Format(time.RFC3339),
	); err != nil {
		t.Fatal(err)
	}
	if _, err := db.AddMessage(conv.ID, "assistant", "处理中...", nil); err != nil {
		t.Fatal(err)
	}

	beforeConv, err := db.GetConversation(conv.ID)
	if err != nil {
		t.Fatal(err)
	}
	initialMsgCount := len(beforeConv.Messages)

	cfg := &config.Config{}
	cfg.OpenAI.APIKey = "test-key"
	cfg.OpenAI.BaseURL = "https://mock.invalid/v1"
	cfg.OpenAI.Model = "mock-mid-model"

	h := &AgentHandler{db: db, config: cfg, logger: zap.NewNop()}
	if err := h.InitDeepAssessments(func() (*config.Config, error) { return cfg, nil }); err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC()
	task := &deepassessment.Task{
		ID:          "assess-btw-1",
		OwnerID:     admin.ID,
		ExecutorID:  admin.ID,
		Name:        "商城内网测评",
		Objective:   "核查订单接口鉴权",
		Criteria:    "核查订单接口鉴权",
		Status:      "running",
		Concurrency: 2,
		Revision:    7,
		CreatedAt:   now,
		UpdatedAt:   now,
		Steps: []deepassessment.Step{
			{
				ID:              "S1",
				Title:           "探测订单查询接口",
				Status:          "running",
				ConversationID:  conv.ID,
				ExhaustedReason: "wall_clock_segment",
				Summary:         "已确认 /api/v1/orders 接受数字 ID",
			},
		},
	}
	if err := h.deepAssessments.Store.Create(task); err != nil {
		t.Fatal(err)
	}
	createdTask, err := h.deepAssessments.Store.Get(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	initialRevision := createdTask.Revision

	adminPerms := map[string]bool{
		"chat:read": true, "chat:execute": true,
		"assessments:read": true, "assessments:write": true,
	}

	r := gin.New()
	r.Use(func(c *gin.Context) {
		c.Set(security.ContextSessionKey, security.Session{
			UserID:      admin.ID,
			Username:    admin.Username,
			Scope:       database.RBACScopeAll,
			Permissions: adminPerms,
		})
		c.Next()
	})
	r.GET("/api/conversations/:id/side-questions", h.ListConversationSideQuestions)
	r.POST("/api/conversations/:id/side-questions", h.CreateConversationSideQuestion)
	r.DELETE("/api/conversations/:id/side-questions", h.ClearConversationSideQuestions)
	r.GET("/api/deep-assessments/:id/side-questions", h.ListAssessmentSideQuestions)
	r.POST("/api/deep-assessments/:id/side-questions", h.CreateAssessmentSideQuestion)
	r.GET("/api/deep-assessments/:id/steps/:stepId/side-questions", h.ListAssessmentStepSideQuestions)
	r.POST("/api/deep-assessments/:id/steps/:stepId/side-questions", h.CreateAssessmentStepSideQuestion)
	r.GET("/api/side-questions/:requestId/events", h.StreamSideQuestionEvents)
	r.POST("/api/side-questions/:requestId/cancel", h.CancelSideQuestion)

	origComplete := sideQuestionCompleteTextFunc
	t.Cleanup(func() { sideQuestionCompleteTextFunc = origComplete })

	var mu sync.Mutex
	var capturedMessages []string
	blockCh := make(chan struct{})

	sideQuestionCompleteTextFunc = func(ctx context.Context, _ config.AgentRuntimeConfig, _ config.OpenAIConfig, req multiagent.SingleShot) (string, error) {
		mu.Lock()
		capturedMessages = append(capturedMessages, req.Message)
		callIdx := len(capturedMessages)
		mu.Unlock()

		if callIdx == 1 {
			select {
			case <-blockCh:
				return "已发现 80 (nginx) 与 8080 (Jetty)，主任务仍在继续执行。", nil
			case <-ctx.Done():
				return "", ctx.Err()
			}
		}
		if strings.Contains(req.Message, "WAIT_CANCEL") || strings.Contains(req.Message, "WAIT_CLEAR") {
			<-ctx.Done()
			if strings.Contains(req.Message, "WAIT_CLEAR") {
				return "不应复活的旧回答", nil
			}
			return "", ctx.Err()
		}
		return "基于步骤快照：S1 曾触发 wall_clock_segment 分段续跑，发现 /api/v1/orders 接受数字 ID。", nil
	}

	doJSON := func(method, path string, body any) *httptest.ResponseRecorder {
		var raw []byte
		if body != nil {
			raw, _ = json.Marshal(body)
		}
		req := httptest.NewRequest(method, path, bytes.NewReader(raw))
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		return w
	}

	// 1. Submit first /btw question on active conversation
	w1 := doJSON(http.MethodPost, "/api/conversations/"+conv.ID+"/side-questions", map[string]any{
		"question":          "/btw 目前扫出了哪些端口？",
		"client_request_id": "req-1",
	})
	if w1.Code != http.StatusAccepted {
		t.Fatalf("expected 202 Accepted, got %d: %s", w1.Code, w1.Body.String())
	}
	var resp1 struct {
		Request database.SideQuestionRequest `json:"request"`
	}
	if err := json.Unmarshal(w1.Body.Bytes(), &resp1); err != nil {
		t.Fatal(err)
	}

	// 2. Idempotent replay with same client_request_id + question returns 200 OK
	wIdem := doJSON(http.MethodPost, "/api/conversations/"+conv.ID+"/side-questions", map[string]any{
		"question":          "目前扫出了哪些端口？",
		"client_request_id": "req-1",
	})
	if wIdem.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for idempotent client_request_id, got %d: %s", wIdem.Code, wIdem.Body.String())
	}

	// 3. Concurrent distinct /btw on same conversation returns 409 Conflict
	wBusy := doJSON(http.MethodPost, "/api/conversations/"+conv.ID+"/side-questions", map[string]any{
		"question":          "还有别的端口吗？",
		"client_request_id": "req-2",
	})
	if wBusy.Code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict while scope busy, got %d: %s", wBusy.Code, wBusy.Body.String())
	}

	// Release first /btw and read SSE snapshot stream to completion
	go func() {
		time.Sleep(30 * time.Millisecond)
		close(blockCh)
	}()
	wSSE := doJSON(http.MethodGet, "/api/side-questions/"+resp1.Request.ID+"/events", nil)
	if wSSE.Code != http.StatusOK {
		t.Fatalf("SSE returned %d", wSSE.Code)
	}
	if !strings.Contains(wSSE.Body.String(), "event: snapshot") || !strings.Contains(wSSE.Body.String(), "Jetty") {
		t.Fatalf("expected SSE cumulative snapshot with completed answer, got:\n%s", wSSE.Body.String())
	}

	// Verify boundary snapshot included settled tool receipt and excluded empty `"处理中..."` text
	mu.Lock()
	firstSnap := capturedMessages[0]
	mu.Unlock()
	if !strings.Contains(firstSnap, "Jetty") {
		t.Fatalf("expected settled tool receipt in snapshot, got: %s", firstSnap)
	}
	if strings.Contains(firstSnap, `"content":"处理中..."`) {
		t.Fatalf("placeholder streaming text should not appear as committed turn content: %s", firstSnap)
	}

	// 4. Test Cancel on a second in-flight question
	wCancelCreate := doJSON(http.MethodPost, "/api/conversations/"+conv.ID+"/side-questions", map[string]any{
		"question": "WAIT_CANCEL 测试主动取消",
	})
	if wCancelCreate.Code != http.StatusAccepted {
		t.Fatalf("create cancelable question failed: %d %s", wCancelCreate.Code, wCancelCreate.Body.String())
	}
	var respCancel struct {
		Request database.SideQuestionRequest `json:"request"`
	}
	_ = json.Unmarshal(wCancelCreate.Body.Bytes(), &respCancel)
	wDoCancel := doJSON(http.MethodPost, "/api/side-questions/"+respCancel.Request.ID+"/cancel", nil)
	if wDoCancel.Code != http.StatusOK {
		t.Fatalf("cancel failed: %d", wDoCancel.Code)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		item, _ := db.GetSideQuestionRequest(respCancel.Request.ID)
		if item != nil && item.Status == "cancelled" {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	cancelledItem, _ := db.GetSideQuestionRequest(respCancel.Request.ID)
	if cancelledItem == nil || cancelledItem.Status != "cancelled" {
		t.Fatalf("expected cancelled status, got %+v", cancelledItem)
	}

	// 5. Test Clear bumps clear_generation and prevents late completion resurrection
	wClearCreate := doJSON(http.MethodPost, "/api/conversations/"+conv.ID+"/side-questions", map[string]any{
		"question": "WAIT_CLEAR 测试清空防复活",
	})
	if wClearCreate.Code != http.StatusAccepted {
		t.Fatalf("create clearable question failed: %d", wClearCreate.Code)
	}
	wClear := doJSON(http.MethodDelete, "/api/conversations/"+conv.ID+"/side-questions", nil)
	if wClear.Code != http.StatusOK {
		t.Fatalf("clear failed: %d %s", wClear.Code, wClear.Body.String())
	}
	time.Sleep(40 * time.Millisecond)
	wListAfterClear := doJSON(http.MethodGet, "/api/conversations/"+conv.ID+"/side-questions", nil)
	if !strings.Contains(wListAfterClear.Body.String(), `"items":[]`) {
		t.Fatalf("expected empty items after clear (no resurrection), got: %s", wListAfterClear.Body.String())
	}

	// 6. Test Deep Assessment Step-level /btw snapshot
	wStep := doJSON(http.MethodPost, "/api/deep-assessments/"+task.ID+"/steps/S1/side-questions", map[string]any{
		"question": "S1 为什么暂停过？目前发现了什么？",
	})
	if wStep.Code != http.StatusAccepted {
		t.Fatalf("step side question failed: %d %s", wStep.Code, wStep.Body.String())
	}
	var respStep struct {
		Request database.SideQuestionRequest `json:"request"`
	}
	_ = json.Unmarshal(wStep.Body.Bytes(), &respStep)
	stepDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(stepDeadline) {
		it, _ := db.GetSideQuestionRequest(respStep.Request.ID)
		if it != nil && it.Status == "completed" {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	stepItem, _ := db.GetSideQuestionRequest(respStep.Request.ID)
	if stepItem == nil || stepItem.Status != "completed" || !strings.Contains(stepItem.Answer, "wall_clock_segment") {
		t.Fatalf("expected completed step side question answer, got %+v", stepItem)
	}

	// 7. Crucial non-intrusive invariant: parent conversation messages and assessment Revision are untouched!
	afterConv, err := db.GetConversation(conv.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(afterConv.Messages) != initialMsgCount {
		t.Fatalf("parent conversation mutated! before=%d after=%d", initialMsgCount, len(afterConv.Messages))
	}
	afterTask, err := h.deepAssessments.Store.Get(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if afterTask.Revision != initialRevision {
		t.Fatalf("deep assessment task revision mutated! expected %d, got %d", initialRevision, afterTask.Revision)
	}
}
