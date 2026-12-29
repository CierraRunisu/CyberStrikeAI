package handler

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"cyberstrike-ai/internal/database"
	"cyberstrike-ai/internal/mcp"
	"cyberstrike-ai/internal/security"
	"cyberstrike-ai/internal/termsession"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/gorilla/websocket"
	"go.uber.org/zap"
)

var termSessionWSUpgrader = websocket.Upgrader{
	CheckOrigin: func(r *http.Request) bool {
		return true
	},
}

type terminalSessionView struct {
	termsession.SessionSummary
	AssessmentID string `json:"assessment_id,omitempty"`
	StepID       string `json:"step_id,omitempty"`
}

// BindSessionHooks connects operator takeover handback events into the unified
// SQLite tool_executions ledger, deep_assessment_calls receipts, and shared project assets.
func (h *TerminalHandler) BindSessionHooks() {
	if h == nil {
		return
	}
	termsession.Default().SetHandbackHook(func(sum termsession.SessionSummary, operatorUserID string, cleanDelta string) string {
		if h.db == nil || strings.TrimSpace(cleanDelta) == "" {
			return ""
		}
		now := time.Now().UTC()
		execID := uuid.NewString()
		argsJSON, _ := json.Marshal(map[string]any{
			"action":      "operator_takeover_handback",
			"session_id":  sum.ID,
			"operator_id": operatorUserID,
			"cwd":         sum.CWD,
		})
		endTime := now
		execRecord := &mcp.ToolExecution{
			ID:             execID,
			ToolName:       "terminal_session",
			Arguments:      map[string]any{"action": "operator_takeover_handback", "session_id": sum.ID, "operator_id": operatorUserID},
			Status:         "completed",
			Result:         &mcp.ToolResult{Content: []mcp.Content{{Type: "text", Text: cleanDelta}}},
			StartTime:      now,
			EndTime:        &endTime,
			Duration:       0,
			OwnerUserID:    operatorUserID,
			ConversationID: sum.ConversationID,
		}
		if err := h.db.SaveToolExecution(execRecord); err != nil && h.logger != nil {
			h.logger.Warn("保存人工接管终端回执失败", zap.Error(err))
		}

		receiptID := execID
		// If this conversation belongs to an active/existing Deep Assessment step, also bind a formal deep_assessment_calls receipt!
		var taskID, stepID, projID string
		if err := h.db.QueryRow(`
			SELECT s.task_id, s.step_id, COALESCE(d.project_id, '')
			FROM deep_assessment_sessions s
			JOIN deep_assessments d ON d.id = s.task_id
			WHERE s.conversation_id = ?
			ORDER BY s.rowid DESC LIMIT 1`, sum.ConversationID).Scan(&taskID, &stepID, &projID); err == nil && taskID != "" {
			callID := "takeover:" + execID
			_, err = h.db.Exec(`
				INSERT OR REPLACE INTO deep_assessment_calls(id,task_id,step_id,provider_id,session_entry_id,tool,arguments,status,execution_id,result,updated_at)
				VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
				callID, taskID, stepID, callID, "", "terminal_session", string(argsJSON), "completed", execID, cleanDelta, now)
			if err == nil {
				receiptID = callID
			}
		}

		// Sync any in-scope hosts/services discovered during operator terminal takeover into the shared project asset table!
		targetProj := strings.TrimSpace(sum.ProjectID)
		if targetProj == "" {
			targetProj = projID
		}
		if targetProj == "" && sum.ConversationID != "" {
			targetProj, _ = h.db.GetConversationProjectID(sum.ConversationID)
		}
		if targetProj != "" {
			_, _ = h.db.SyncProjectPrecipitatedAssets(targetProj, operatorUserID, true)
		}
		return receiptID
	})
}

func (h *TerminalHandler) canReadConversation(c *gin.Context, convID string) bool {
	if strings.TrimSpace(convID) == "" {
		return false
	}
	if h.db == nil {
		return true
	}
	session, ok := security.CurrentSession(c)
	if !ok {
		return false
	}
	scope := session.ScopeFor("chat:read")
	if scope == database.RBACScopeAll {
		return true
	}
	return h.db.UserCanAccessResource(session.UserID, scope, "conversation", convID)
}

func (h *TerminalHandler) enrichViews(items []termsession.SessionSummary) []terminalSessionView {
	out := make([]terminalSessionView, 0, len(items))
	for _, item := range items {
		v := terminalSessionView{SessionSummary: item}
		if h.db != nil && item.ConversationID != "" {
			_ = h.db.QueryRow(`SELECT task_id, step_id FROM deep_assessment_sessions WHERE conversation_id = ? ORDER BY rowid DESC LIMIT 1`, item.ConversationID).
				Scan(&v.AssessmentID, &v.StepID)
		}
		out = append(out, v)
	}
	return out
}

// ListTerminalSessions GET /api/terminal-sessions?conversation_id=... | ?assessment_id=...
func (h *TerminalHandler) ListTerminalSessions(c *gin.Context) {
	convID := strings.TrimSpace(c.Query("conversation_id"))
	assessmentID := strings.TrimSpace(c.Query("assessment_id"))

	var convIDs []string
	if convID != "" {
		if !h.canReadConversation(c, convID) {
			c.JSON(http.StatusForbidden, gin.H{"error": "无权访问该会话的终端列表"})
			return
		}
		convIDs = append(convIDs, convID)
	} else if assessmentID != "" && h.db != nil {
		session, ok := security.CurrentSession(c)
		if !ok || !security.SessionHasPermission(c, "assessments:read") {
			c.JSON(http.StatusForbidden, gin.H{"error": "无权查看该测评的终端列表"})
			return
		}
		scope := session.ScopeFor("assessments:read")
		if scope != database.RBACScopeAll && !h.db.UserCanAccessResource(session.UserID, scope, "deep_assessment", assessmentID) {
			c.JSON(http.StatusForbidden, gin.H{"error": "无权查看该测评的终端列表"})
			return
		}
		rows, err := h.db.Query(`SELECT DISTINCT conversation_id FROM deep_assessment_sessions WHERE task_id = ?`, assessmentID)
		if err == nil {
			for rows.Next() {
				var cid string
				if rows.Scan(&cid) == nil && strings.TrimSpace(cid) != "" {
					convIDs = append(convIDs, strings.TrimSpace(cid))
				}
			}
			rows.Close()
		}
		if len(convIDs) == 0 {
			c.JSON(http.StatusOK, gin.H{"sessions": []terminalSessionView{}})
			return
		}
	} else {
		// Global list: filter to conversations readable by current user
		all := termsession.Default().List()
		filtered := make([]termsession.SessionSummary, 0, len(all))
		for _, item := range all {
			if h.canReadConversation(c, item.ConversationID) {
				filtered = append(filtered, item)
			}
		}
		c.JSON(http.StatusOK, gin.H{"sessions": h.enrichViews(filtered)})
		return
	}

	items := termsession.Default().List(convIDs...)
	c.JSON(http.StatusOK, gin.H{"sessions": h.enrichViews(items)})
}

// GetTerminalSession GET /api/terminal-sessions/:id
func (h *TerminalHandler) GetTerminalSession(c *gin.Context) {
	sum, err := termsession.Default().GetSummary(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	if !h.canReadConversation(c, sum.ConversationID) {
		c.JSON(http.StatusForbidden, gin.H{"error": "无权访问该持久终端"})
		return
	}
	views := h.enrichViews([]termsession.SessionSummary{sum})
	c.JSON(http.StatusOK, gin.H{"session": views[0]})
}

// TakeoverTerminalSession POST /api/terminal-sessions/:id/takeover
func (h *TerminalHandler) TakeoverTerminalSession(c *gin.Context) {
	session, ok := security.CurrentSession(c)
	if !ok || !security.SessionHasPermission(c, "terminal:execute") {
		c.JSON(http.StatusForbidden, gin.H{"error": "需要 terminal:execute 权限才能接管交互终端"})
		return
	}
	var req struct {
		Enable bool `json:"enable"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	id := strings.TrimSpace(c.Param("id"))
	cur, err := termsession.Default().GetSummary(id)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	if !h.canReadConversation(c, cur.ConversationID) {
		c.JSON(http.StatusForbidden, gin.H{"error": "无权操作该会话的持久终端"})
		return
	}

	updated, cleanDelta, receiptID, err := termsession.Default().SetTakeover(id, session.UserID, req.Enable)
	if err != nil {
		c.JSON(http.StatusConflict, gin.H{"error": err.Error(), "session": updated})
		return
	}
	if h.audit != nil {
		actionName := "terminal_session_handback"
		desc := "交还 Agent 持久交互终端并同步回执"
		if req.Enable {
			actionName = "terminal_session_takeover"
			desc = "人工锁定并接管 Agent 持久交互终端"
		}
		h.audit.RecordOK(c, "terminal", actionName, desc, "terminal_session", id, map[string]any{
			"conversation_id": cur.ConversationID,
			"receipt_id":      receiptID,
		})
	}
	views := h.enrichViews([]termsession.SessionSummary{updated})
	c.JSON(http.StatusOK, gin.H{
		"session":             views[0],
		"handback_delta":      cleanDelta,
		"handback_receipt_id": receiptID,
	})
}

// CloseTerminalSession DELETE /api/terminal-sessions/:id
func (h *TerminalHandler) CloseTerminalSession(c *gin.Context) {
	if !security.SessionHasPermission(c, "terminal:execute") {
		c.JSON(http.StatusForbidden, gin.H{"error": "需要 terminal:execute 权限才能关闭终端会话"})
		return
	}
	id := strings.TrimSpace(c.Param("id"))
	cur, err := termsession.Default().GetSummary(id)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	if !h.canReadConversation(c, cur.ConversationID) {
		c.JSON(http.StatusForbidden, gin.H{"error": "无权操作该会话的持久终端"})
		return
	}
	res, err := termsession.Default().CloseSession(id)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if h.audit != nil {
		h.audit.RecordOK(c, "terminal", "terminal_session_close", "关闭 Agent 持久交互终端", "terminal_session", id, nil)
	}
	c.JSON(http.StatusOK, gin.H{"session": res.Session})
}

// WatchTerminalSessionWS GET /api/terminal-sessions/:id/ws
// Streams live ANSI PTY output for read-only observation, and forwards interactive
// keystrokes when the current user holds the active operator takeover lock.
func (h *TerminalHandler) WatchTerminalSessionWS(c *gin.Context) {
	session, ok := security.CurrentSession(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "请先登录"})
		return
	}
	id := strings.TrimSpace(c.Param("id"))
	cur, err := termsession.Default().GetSummary(id)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	if !h.canReadConversation(c, cur.ConversationID) {
		c.JSON(http.StatusForbidden, gin.H{"error": "无权旁观此持久终端"})
		return
	}
	canTakeover := security.SessionHasPermission(c, "terminal:execute")

	conn, err := termSessionWSUpgrader.Upgrade(c.Writer, c.Request, nil)
	if err != nil {
		return
	}
	defer conn.Close()

	replay, initialSum, liveCh, unsub, err := termsession.Default().Subscribe(id)
	if err != nil {
		return
	}
	defer unsub()

	// Send initial session state JSON frame + historical ANSI buffer binary frame.
	if initJSON, mErr := json.Marshal(map[string]any{
		"type":            "session_state",
		"session":         h.enrichViews([]termsession.SessionSummary{initialSum})[0],
		"viewer_user_id":  session.UserID,
		"can_takeover":    canTakeover,
	}); mErr == nil {
		_ = conn.WriteMessage(websocket.TextMessage, initJSON)
	}
	if len(replay) > 0 {
		_ = conn.WriteMessage(websocket.BinaryMessage, replay)
	}

	writeDone := make(chan struct{})
	go func() {
		defer close(writeDone)
		pingTicker := time.NewTicker(25 * time.Second)
		defer pingTicker.Stop()
		for {
			select {
			case frame, open := <-liveCh:
				if !open {
					return
				}
				msgType := websocket.TextMessage
				if frame.IsBinary {
					msgType = websocket.BinaryMessage
				}
				if err := conn.WriteMessage(msgType, frame.Data); err != nil {
					return
				}
			case <-pingTicker.C:
				if err := conn.WriteMessage(websocket.PingMessage, nil); err != nil {
					return
				}
			}
		}
	}()

	conn.SetReadLimit(64 * 1024)
	_ = conn.SetReadDeadline(time.Now().Add(terminalTimeout))
	conn.SetPongHandler(func(string) error {
		_ = conn.SetReadDeadline(time.Now().Add(terminalTimeout))
		return nil
	})

	for {
		msgType, data, rErr := conn.ReadMessage()
		if rErr != nil {
			break
		}
		if len(data) == 0 || (msgType != websocket.TextMessage && msgType != websocket.BinaryMessage) {
			continue
		}
		if msgType == websocket.TextMessage && data[0] == '{' {
			var ctrl struct {
				Type   string `json:"type"`
				Cols   uint16 `json:"cols"`
				Rows   uint16 `json:"rows"`
				Enable *bool  `json:"enable,omitempty"`
			}
			if json.Unmarshal(data, &ctrl) == nil && ctrl.Type != "" {
				switch ctrl.Type {
				case "resize":
					if ctrl.Cols > 0 && ctrl.Rows > 0 {
						_ = termsession.Default().Resize(id, session.UserID, ctrl.Cols, ctrl.Rows)
					}
					continue
				case "ping":
					_ = conn.WriteMessage(websocket.TextMessage, []byte(`{"type":"pong"}`))
					continue
				}
			}
		}
		if !canTakeover {
			continue
		}
		_ = termsession.Default().WriteOperatorInput(id, session.UserID, data)
	}
	unsub()
	<-writeDone
}
