package handler

import (
	"encoding/json"
	"fmt"
	"net/http"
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

// ExportConversation streams the WHOLE conversation (every message plus every
// process_details step: reasoning_chain / planning / thinking / tool_call /
// tool_result / ...) as a downloadable file. It is the one-click "export the
// entire process" route.
//
// GET /api/conversations/:id/export
//
//	?format=md   (default) → human-readable Markdown, time-ordered
//	?format=json          → the full conversation object, verbatim
func (h *ConversationHandler) ExportConversation(c *gin.Context) {
	id := strings.TrimSpace(c.Param("id"))
	if id == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "conversation id required"})
		return
	}

	// Same access control as the other per-conversation read routes.
	session, ok := security.CurrentSession(c)
	if !ok || !h.db.UserCanAccessResource(session.UserID, session.Scope, "conversation", id) {
		c.JSON(http.StatusForbidden, gin.H{"error": "无权访问该对话"})
		return
	}

	conv, err := h.db.GetConversation(id)
	if err != nil {
		h.logger.Error("导出对话失败", zap.Error(err))
		c.JSON(http.StatusNotFound, gin.H{"error": "对话不存在"})
		return
	}

	short := conv.ID
	if len(short) > 8 {
		short = short[:8]
	}
	stamp := time.Now().Format("20060102-150405")

	format := strings.ToLower(strings.TrimSpace(c.DefaultQuery("format", "md")))
	if format == "json" {
		fname := fmt.Sprintf("cyberstrike_%s_%s.json", short, stamp)
		c.Header("Content-Disposition", "attachment; filename=\""+fname+"\"")
		c.JSON(http.StatusOK, conv)
		return
	}

	md := buildConversationMarkdown(conv)
	fname := fmt.Sprintf("cyberstrike_%s_%s.md", short, stamp)
	c.Header("Content-Disposition", "attachment; filename=\""+fname+"\"")
	c.Data(http.StatusOK, "text/markdown; charset=utf-8", []byte(md))
}

// buildConversationMarkdown renders a conversation (messages + attached
// process details) into a single time-ordered Markdown document.
func buildConversationMarkdown(conv *database.Conversation) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# CyberStrikeAI — %s\n\n", strings.TrimSpace(conv.Title))
	fmt.Fprintf(&b, "- id: %s\n", conv.ID)
	if conv.ProjectID != "" {
		fmt.Fprintf(&b, "- project: %s\n", conv.ProjectID)
	}
	if conv.RoleName != "" {
		fmt.Fprintf(&b, "- role: %s\n", conv.RoleName)
	}
	if conv.AgentMode != "" {
		fmt.Fprintf(&b, "- agentMode: %s\n", conv.AgentMode)
	}
	fmt.Fprintf(&b, "- created: %s\n", conv.CreatedAt.Format(time.RFC3339))
	fmt.Fprintf(&b, "- exported: %s\n", time.Now().Format(time.RFC3339))

	for _, m := range conv.Messages {
		role := m.Role
		if ic, ok := processEventIcons[m.Role]; ok {
			role = ic
		}
		fmt.Fprintf(&b, "\n\n### %s · `%s`\n\n", role, m.CreatedAt.Format(time.RFC3339))

		if s := strings.TrimSpace(m.Content); s != "" {
			b.WriteString(s)
			b.WriteString("\n\n")
		}
		if s := strings.TrimSpace(m.ReasoningContent); s != "" {
			b.WriteString("> **reasoning_content:**\n>\n")
			for _, ln := range strings.Split(s, "\n") {
				b.WriteString("> ")
				b.WriteString(ln)
				b.WriteString("\n")
			}
			b.WriteString("\n")
		}

		for _, pd := range m.ProcessDetails {
			et := pdString(pd["eventType"])
			label := et
			if ic, ok := processEventIcons[et]; ok {
				label = ic
			}
			fmt.Fprintf(&b, "**%s** · `%s`\n\n", label, pdString(pd["createdAt"]))

			if msg := strings.TrimSpace(pdString(pd["message"])); msg != "" {
				b.WriteString(msg)
				b.WriteString("\n\n")
			}
			if data, ok := pd["data"]; ok && data != nil {
				if js, err := json.MarshalIndent(data, "", " "); err == nil {
					s := strings.TrimSpace(string(js))
					if s != "" && s != "null" {
						b.WriteString("```json\n")
						b.WriteString(s)
						b.WriteString("\n```\n\n")
					}
				}
			}
		}
	}
	return b.String()
}

// pdString coerces a process-detail map value (string, time.Time, number,
// object, or nil) to a display string without panicking.
func pdString(v interface{}) string {
	switch s := v.(type) {
	case nil:
		return ""
	case string:
		return s
	case time.Time:
		return s.Format(time.RFC3339)
	default:
		b, err := json.Marshal(v)
		if err != nil {
			return fmt.Sprintf("%v", v)
		}
		return string(b)
	}
}
