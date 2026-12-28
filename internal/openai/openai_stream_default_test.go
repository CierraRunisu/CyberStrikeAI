package openai

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"cyberstrike-ai/internal/config"
)

func TestChatCompletionDefaultsStreamFalse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Stream *bool `json:"stream"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if req.Stream == nil || *req.Stream {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = w.Write([]byte("data: [DONE]\n\n"))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"ok","model":"resolved","choices":[{"message":{"role":"assistant","content":"pong"}}]}`))
	}))
	defer srv.Close()

	client := NewClient(&config.OpenAIConfig{
		BaseURL: srv.URL,
		APIKey:  "fixture-key",
		Model:   "requested",
	}, srv.Client(), nil)

	var out struct {
		ID    string `json:"id"`
		Model string `json:"model"`
	}
	err := client.ChatCompletion(context.Background(), map[string]any{
		"model":    "requested",
		"messages": []map[string]string{{"role": "user", "content": "ping"}},
	}, &out)
	if err != nil {
		t.Fatalf("ChatCompletion against default-streaming gateway failed: %v", err)
	}
	if out.ID != "ok" || out.Model != "resolved" {
		t.Fatalf("unexpected response: %+v", out)
	}
}
