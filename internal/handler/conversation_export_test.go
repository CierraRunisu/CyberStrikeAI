package handler

import (
	"encoding/json"
	"mime"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"cyberstrike-ai/internal/database"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

func TestExportConversation(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db, user := setupConversationRBACTest(t)
	conv, err := db.CreateConversation("Meeting notes", database.ConversationCreateMeta{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.AddMessage(conv.ID, "user", "Summarize the meeting", nil); err != nil {
		t.Fatal(err)
	}
	reply, err := db.AddMessage(conv.ID, "assistant", "处理中...", nil)
	if err != nil {
		t.Fatal(err)
	}

	// The first two events differ only by ID. A nullable legacy row between
	// them and the last event must not discard the rest of the conversation.
	_, err = db.Exec(`
		INSERT INTO process_details (id, message_id, conversation_id, event_type, message, data, created_at)
		VALUES
			('step-b', ?, ?, 'progress', 'Reading notes', '{"index":9007199254740993}', ?),
			('step-a', ?, ?, 'progress', 'Reading notes', '{"index":9007199254740993}', ?),
			('step-c', ?, ?, 'progress', NULL, NULL, ?),
			('step-d', ?, ?, 'progress', 'Finished review', '{}', ?)`,
		reply.ID, conv.ID, reply.CreatedAt, reply.ID, conv.ID, reply.CreatedAt,
		reply.ID, conv.ID, reply.CreatedAt, reply.ID, conv.ID, reply.CreatedAt)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.UpdateAssistantMessageFinalize(reply.ID, "Meeting summary", nil, "Reviewed agenda"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(
		`INSERT INTO vulnerability_retests (conversation_id, source_conversation_id, vulnerability_id, source_project_id, pending_prompt) VALUES (?, 'src-conv-1', 'vuln-42', 'proj-1', '')`,
		conv.ID,
	); err != nil {
		t.Fatal(err)
	}

	handler := NewConversationHandler(db, zap.NewNop())
	request := func(query string) *httptest.ResponseRecorder {
		path := "/api/conversations/" + conv.ID + "/export" + query
		return performConversationRequest(user, http.MethodGet, path, nil, func(c *gin.Context) {
			c.Params = gin.Params{{Key: "id", Value: conv.ID}}
			handler.ExportConversation(c)
		})
	}
	t.Run("unassigned", func(t *testing.T) {
		w := request("?format=json")
		if w.Code != http.StatusForbidden || w.Header().Get("Content-Disposition") != "" {
			t.Fatalf("expected 403 without attachment, got %d: %s", w.Code, w.Body)
		}
	})
	if err := db.AssignResourceToUser(user.ID, "conversation", conv.ID); err != nil {
		t.Fatal(err)
	}
	t.Run("unknown format", func(t *testing.T) {
		w := request("?format=csv")
		if w.Code != http.StatusBadRequest || w.Header().Get("Content-Disposition") != "" {
			t.Fatalf("expected 400 without attachment, got %d: %s", w.Code, w.Body)
		}
	})

	download := func(t *testing.T, query, contentType, extension string) *httptest.ResponseRecorder {
		t.Helper()
		w := request(query)
		if w.Code != http.StatusOK {
			t.Fatalf("status = %d: %s", w.Code, w.Body)
		}
		if got, _, err := mime.ParseMediaType(w.Header().Get("Content-Type")); err != nil || got != contentType {
			t.Fatalf("Content-Type = %q, want %s", w.Header().Get("Content-Type"), contentType)
		}
		disposition, params, err := mime.ParseMediaType(w.Header().Get("Content-Disposition"))
		if err != nil || disposition != "attachment" || !strings.HasSuffix(params["filename"], extension) {
			t.Fatalf("expected %s attachment, got %q", extension, w.Header().Get("Content-Disposition"))
		}
		return w
	}

	for _, query := range []string{"", "?format=md"} {
		t.Run("markdown"+query, func(t *testing.T) {
			md := download(t, query, "text/markdown", ".md").Body.String()
			if strings.Count(md, "Reading notes") != 2 || !strings.Contains(md, "Reviewed agenda") {
				t.Fatalf("missing progress or reasoning: %s", md)
			}
			if !strings.Contains(md, "- Retest Vulnerability: `vuln-42` (source conversation: `src-conv-1`)") {
				t.Fatalf("missing retest metadata in markdown header: %s", md)
			}
			prompt, first := strings.Index(md, "Summarize the meeting"), strings.Index(md, "Reading notes")
			last, answer := strings.Index(md, "Finished review"), strings.Index(md, "Meeting summary")
			if !(0 <= prompt && prompt < first && first < last && last < answer) {
				t.Fatalf("expected prompt, process details, then final response: %s", md)
			}
		})
	}
	t.Run("json", func(t *testing.T) {
		w := download(t, "?format=json", "application/json", ".json")
		var got database.Conversation
		decoder := json.NewDecoder(w.Body)
		decoder.UseNumber()
		if err := decoder.Decode(&got); err != nil {
			t.Fatal(err)
		}
		if got.ID != conv.ID || len(got.Messages) != 2 || got.Messages[0].Content != "Summarize the meeting" {
			t.Fatalf("unexpected conversation: %+v", got)
		}
		if got.Retest == nil || got.Retest.VulnerabilityID != "vuln-42" || got.Retest.SourceConversationID != "src-conv-1" {
			t.Fatalf("missing or mismatched retest snapshot: %+v", got.Retest)
		}
		m := got.Messages[1]
		if m.ID != reply.ID || m.Content != "Meeting summary" || m.ReasoningContent != "Reviewed agenda" {
			t.Fatalf("unexpected assistant message: %+v", m)
		}
		want := []string{"step-b", "step-a", "step-c", "step-d"}
		if len(m.ProcessDetails) != len(want) {
			t.Fatalf("expected %d details, got %#v", len(want), m.ProcessDetails)
		}
		for i, id := range want {
			if detail := m.ProcessDetails[i]; detail["id"] != id || detail["messageId"] != reply.ID {
				t.Fatalf("detail %d, want %q on %q, got %#v", i, id, reply.ID, detail)
			}
		}
		data, ok := m.ProcessDetails[0]["data"].(map[string]any)
		if !ok || data["index"] != json.Number("9007199254740993") {
			t.Fatalf("event number lost precision: %#v", m.ProcessDetails[0]["data"])
		}
	})
}

func TestConversationExportEmptyAndReadFailure(t *testing.T) {
	db, user := setupConversationRBACTest(t)
	conv, err := db.CreateConversation("Empty", database.ConversationCreateMeta{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AssignResourceToUser(user.ID, "conversation", conv.ID); err != nil {
		t.Fatal(err)
	}
	h := NewConversationHandler(db, zap.NewNop())
	request := func(format string) *httptest.ResponseRecorder {
		return performConversationRequest(user, http.MethodGet, "/api/conversations/"+conv.ID+"/export?format="+format, nil, func(c *gin.Context) {
			c.Params = gin.Params{{Key: "id", Value: conv.ID}}
			h.ExportConversation(c)
		})
	}
	w := request("json")
	if w.Code != 200 || !json.Valid(w.Body.Bytes()) || !strings.Contains(w.Body.String(), `"messages":[]`) {
		t.Fatalf("invalid empty JSON export: %d %s", w.Code, w.Body)
	}
	if w := request("md"); w.Code != 200 || !strings.Contains(w.Body.String(), "Message Count: 0") {
		t.Fatalf("invalid empty Markdown export: %d %s", w.Code, w.Body)
	}
	if _, err := db.AddMessage(conv.ID, "user", strings.Repeat("body", 20000), nil); err != nil {
		t.Fatal(err)
	}
	msg, err := db.AddMessage(conv.ID, "assistant", "final", nil)
	if err != nil {
		t.Fatal(err)
	}
	// Force a late error after the first message has exceeded the write buffer.
	if _, err := db.Exec("UPDATE messages SET mcp_execution_ids = ? WHERE id = ?", "[", msg.ID); err != nil {
		t.Fatal(err)
	}
	for _, format := range []string{"md", "json"} {
		w := request(format)
		if w.Code != 500 || w.Header().Get("Content-Disposition") != "" || !json.Valid(w.Body.Bytes()) || strings.Contains(w.Body.String(), "body") {
			t.Fatalf("partial %s response: status %d, length %d", format, w.Code, w.Body.Len())
		}
	}
}
