package handler

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"cyberstrike-ai/internal/database"
	"go.uber.org/zap"
)

func TestChatUploadEditsAndRenamePreserveOtherFiles(t *testing.T) {
	db, user := setupConversationRBACTest(t)
	t.Chdir(t.TempDir())
	conv, err := db.CreateConversation("notes", database.ConversationCreateMeta{})
	if err != nil {
		t.Fatal(err)
	}
	rel := "notes/report.txt"
	dir := filepath.Join(chatUploadsRootDirName, "notes")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]string{"report.txt": "original", "other.txt": "existing"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.UpsertChatUploadArtifact(rel, conv.ID, user.ID); err != nil {
		t.Fatal(err)
	}
	h := NewChatUploadsHandler(zap.NewNop(), db)
	got := performAssignedHandler(user, "GET", "/api/chat-uploads/content?path="+rel, nil, h.GetContent)
	var response struct{ Content, Revision string }
	if err := json.Unmarshal(got.Body.Bytes(), &response); err != nil || response.Content != "original" || response.Revision == "" {
		t.Fatalf("load %d %s", got.Code, got.Body)
	}
	put := func(value string) int {
		return performAssignedHandler(user, "PUT", "/api/chat-uploads/content", map[string]string{
			"path": rel, "content": value, "revision": response.Revision,
		}, h.PutContent).Code
	}
	if code := put("updated"); code != http.StatusOK {
		t.Fatalf("save status %d", code)
	}
	if code := put("stale draft"); code != http.StatusConflict {
		t.Fatalf("stale edit status %d", code)
	}
	rename := func(name string) int {
		return performAssignedHandler(user, "PUT", "/api/chat-uploads/rename", map[string]any{
			"path": rel, "newName": name, "noReplace": true,
		}, h.Rename).Code
	}
	if code := rename("other.txt"); code != http.StatusConflict {
		t.Fatalf("collision status %d", code)
	}
	if code := rename("new.txt"); code != http.StatusOK {
		t.Fatalf("rename status %d", code)
	}
	for name, want := range map[string]string{"new.txt": "updated", "other.txt": "existing"} {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || string(data) != want {
			t.Fatalf("%s = %q (%v)", name, data, err)
		}
	}
	if _, _, ok := db.GetChatUploadArtifact("notes/new.txt"); !ok {
		t.Fatal("missing renamed artifact")
	}
}
