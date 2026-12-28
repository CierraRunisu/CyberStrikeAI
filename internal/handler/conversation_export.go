package handler

import (
	"bufio"
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"iter"
	"mime"
	"net/http"
	"os"
	"strings"
	"time"

	"cyberstrike-ai/internal/database"
	"cyberstrike-ai/internal/security"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

// processEventIcons maps a process_details event_type to a readable label used
// in the Markdown export. Unknown types fall back to the raw event type.
var processEventIcons = map[string]string{
	"user":                "🧑 User",
	"assistant":           "🤖 Assistant",
	"system":              "⚙️ System",
	"reasoning_chain":     "🧠 reasoning",
	"thinking":            "💭 thinking",
	"planning":            "📋 planning",
	"tool_calls_detected": "🧰 tool_calls_detected",
	"tool_call":           "🔧 tool_call",
	"tool_result":         "📤 tool_result",
	"progress":            "⏳ progress",
	"error":               "❌ error",
	"iteration":           "🔁 iteration",
	"finalization_check":  "✅ finalization",
	"agent_usage_summary": "📊 usage",
	"context_checkpoint":  "📌 checkpoint",
	"cancelled":           "🚫 cancelled",
}

// ExportConversation serves the persisted conversation as Markdown or JSON.
// Generate an attachment before sending headers so a database or disk failure
// cannot look like a successful download. The read transaction ends before the
// client starts downloading and memory does not grow with the event count.
func (h *ConversationHandler) ExportConversation(c *gin.Context) {
	id := strings.TrimSpace(c.Param("id"))
	if id == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "conversation id required"})
		return
	}
	session, ok := security.CurrentSession(c)
	if !ok || !h.db.UserCanAccessResource(session.UserID, session.Scope, "conversation", id) {
		c.JSON(http.StatusForbidden, gin.H{"error": "无权访问该对话"})
		return
	}
	format := strings.ToLower(strings.TrimSpace(c.DefaultQuery("format", "md")))
	if format != "md" && format != "json" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "format must be md or json"})
		return
	}

	file, err := os.CreateTemp("", "conversation-export-*")
	if err != nil {
		h.exportError(c, err)
		return
	}
	// Unlink while open where possible. Windows needs Close before Remove.
	if err := os.Remove(file.Name()); err != nil {
		defer os.Remove(file.Name())
	}
	defer file.Close()
	buf := bufio.NewWriterSize(file, 64*1024)
	var writer database.ConversationExportWriter = &markdownExport{Writer: buf}
	contentType := "text/markdown; charset=utf-8"
	if format == "json" {
		writer = &jsonExport{Writer: buf}
		contentType = "application/json; charset=utf-8"
	}
	if err := h.db.ExportConversation(c.Request.Context(), id, writer); err != nil {
		h.exportError(c, err)
		return
	}
	size, err := file.Seek(0, io.SeekCurrent)
	if err != nil {
		h.exportError(c, err)
		return
	}
	name := fmt.Sprintf("cyberstrike_%.8s_%s.%s", id, time.Now().Format("20060102-150405"), format)
	c.Header("Cache-Control", "private, no-store")
	c.Header("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": name}))
	c.DataFromReader(http.StatusOK, size, contentType, io.NewSectionReader(file, 0, size), nil)
}

func (h *ConversationHandler) exportError(c *gin.Context, err error) {
	if errors.Is(err, sql.ErrNoRows) {
		c.JSON(http.StatusNotFound, gin.H{"error": "对话不存在"})
		return
	}
	h.logger.Error("导出对话失败", zap.Error(err))
	c.JSON(http.StatusInternalServerError, gin.H{"error": "对话导出失败"})
}

// bufio.Writer retains the first write error until Flush. Check it before
// returning the attachment, including for empty conversations.
type markdownExport struct {
	*bufio.Writer
	number int
}

func (w *markdownExport) BeginConversation(c *database.Conversation, count int) error {
	fmt.Fprintf(w, "# %s\n\n- Conversation ID: `%s`\n", c.Title, c.ID)
	if c.ProjectID != "" {
		fmt.Fprintf(w, "- Project: %s\n", c.ProjectID)
	}
	if c.RoleName != "" {
		fmt.Fprintf(w, "- Role: %s\n", c.RoleName)
	}
	if c.AgentMode != "" {
		fmt.Fprintf(w, "- Agent mode: %s\n", c.AgentMode)
	}
	if c.Retest != nil && c.Retest.VulnerabilityID != "" {
		fmt.Fprintf(w, "- Retest Vulnerability: `%s` (source conversation: `%s`)\n", c.Retest.VulnerabilityID, c.Retest.SourceConversationID)
	}
	fmt.Fprintf(w, "- Created At: %s\n- Updated At: %s\n- Message Count: %d\n",
		c.CreatedAt.Format(time.RFC3339Nano), c.UpdatedAt.Format(time.RFC3339Nano), count)
	if count == 0 {
		w.WriteString("\n_No messages in this conversation._\n")
	}
	return nil
}

func eventLabel(name string) string {
	if label, ok := processEventIcons[name]; ok {
		return label
	}
	return name
}

func (w *markdownExport) WriteMessage(m database.Message, details iter.Seq2[database.ProcessDetail, error]) error {
	w.number++
	fmt.Fprintf(w, "\n---\n\n## %d. %s · `%s`\n\n", w.number, eventLabel(m.Role), m.CreatedAt.Format(time.RFC3339Nano))
	if m.Role != "assistant" {
		fmt.Fprintf(w, "%s\n\n", m.Content)
	}
	for d, err := range details {
		if err != nil {
			return err
		}
		fmt.Fprintf(w, "**%s** · `%s` · `%s`\n\n", eventLabel(d.EventType), d.CreatedAt.Format(time.RFC3339Nano), d.ID)
		if d.Message != "" {
			fmt.Fprintf(w, "%s\n\n", d.Message)
		}
		if d.Data != "" && d.Data != "null" {
			var pretty bytes.Buffer
			if json.Indent(&pretty, []byte(d.Data), "", "  ") == nil {
				fmt.Fprintf(w, "```json\n%s\n```\n\n", pretty.Bytes())
			} else {
				// Older records may contain plain text instead of JSON.
				fmt.Fprintf(w, "    %s\n\n", strings.ReplaceAll(d.Data, "\n", "\n    "))
			}
		}
	}
	if m.ReasoningContent != "" {
		fmt.Fprintf(w, "> **Reasoning**\n>\n> %s\n\n", strings.ReplaceAll(m.ReasoningContent, "\n", "\n> "))
	}
	// The assistant row is allocated before generation. Its final text belongs
	// after the events for that turn, not at the placeholder creation time.
	if m.Role == "assistant" {
		fmt.Fprintf(w, "### Response · `%s`\n\n%s\n\n", m.UpdatedAt.Format(time.RFC3339Nano), m.Content)
	}
	if len(m.MCPExecutionIDs) > 0 {
		fmt.Fprintf(w, "- MCP Execution IDs: %s\n", strings.Join(m.MCPExecutionIDs, ", "))
	}
	return w.Flush()
}

func (w *markdownExport) EndConversation() error { return w.Flush() }

type jsonExport struct {
	*bufio.Writer
	hasMessages bool
}

// Conversation.Messages and Message.ProcessDetails are empty (omitempty) on
// the snapshot rows. Append each array incrementally to the existing wire type.
func (w *jsonExport) beginArray(parent any, key string) error {
	obj, err := json.Marshal(parent)
	if err != nil {
		return err
	}
	if len(obj) < 2 || obj[len(obj)-1] != '}' {
		return errors.New("invalid export object")
	}
	w.Write(obj[:len(obj)-1])
	_, err = fmt.Fprintf(w, ",%q:[", key)
	return err
}

func (w *jsonExport) BeginConversation(c *database.Conversation, _ int) error {
	return w.beginArray(c, "messages")
}

func (w *jsonExport) WriteMessage(m database.Message, details iter.Seq2[database.ProcessDetail, error]) error {
	if w.hasMessages {
		w.WriteByte(',')
	}
	w.hasMessages = true
	if err := w.beginArray(m, "processDetails"); err != nil {
		return err
	}
	first := true
	encoder := json.NewEncoder(w)
	for d, err := range details {
		if err != nil {
			return err
		}
		if !first {
			w.WriteByte(',')
		}
		first = false
		var data any
		if d.Data != "" {
			if raw := json.RawMessage(d.Data); json.Valid(raw) {
				data = raw
			} else {
				data = d.Data
			}
		}
		// Keep raw JSON numbers intact, including integer IDs larger than 2^53.
		if err := encoder.Encode(struct {
			database.ProcessDetail
			Data any `json:"data"`
		}{d, data}); err != nil {
			return err
		}
	}
	_, err := w.WriteString("]}")
	return err
}

func (w *jsonExport) EndConversation() error {
	w.WriteString("]}\n")
	return w.Flush()
}
