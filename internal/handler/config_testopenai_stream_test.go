package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"cyberstrike-ai/internal/config"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

// Simulate a gateway that streams unless the request explicitly opts out.
func defaultStreamingGateway(reply string) *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/chat/completions", func(w http.ResponseWriter, r *http.Request) {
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
		_, _ = w.Write([]byte(reply))
	})
	return httptest.NewServer(mux)
}

func TestConnectionProbeRequestsNonStreamingResponse(t *testing.T) {
	srv := defaultStreamingGateway(`{"id":"completion","model":"resolved-model","choices":[{"message":{"role":"assistant","content":"Hi"}}]}`)
	defer srv.Close()

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	body := `{"base_url":"` + srv.URL + `/v1","api_key":"fixture","model":"requested-model"}`
	c.Request = httptest.NewRequest(http.MethodPost, "/api/config/test-openai", strings.NewReader(body))
	h := &ConfigHandler{config: &config.Config{}, logger: zap.NewNop()}
	h.TestOpenAI(c)

	var result struct {
		Success bool
		Model   string
	}
	if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if !result.Success || result.Model != "resolved-model" {
		t.Fatalf("probe against default-streaming gateway failed: %s", w.Body.String())
	}
}

// The direct (non-Pi) vision probe must also ask for a single JSON body.
func TestVisionImageProbeRequestsNonStreamingResponse(t *testing.T) {
	srv := defaultStreamingGateway(`{"model":"resolved-vision","choices":[{"message":{"content":"NO_IMAGE"}}]}`)
	defer srv.Close()

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, "/api/config/test-vision", nil)
	h := &ConfigHandler{config: &config.Config{}, logger: zap.NewNop()}
	// A missing worker path forces the direct OpenAI-compatible request path.
	runtime := config.AgentRuntimeConfig{WorkerPath: filepath.Join(t.TempDir(), "missing-worker.js")}
	model := config.OpenAIConfig{BaseURL: srv.URL + "/v1", APIKey: "fixture", Model: "vision-model"}
	h.runVisionImageProbe(c, runtime, model, "")

	// A NO_IMAGE answer fails the image check, but only a parsed JSON reply
	// can report the resolved model instead of the requested one.
	var result struct {
		Success bool
		Model   string
	}
	if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result.Success || result.Model != "resolved-vision" {
		t.Fatalf("expected parsed vision response, got %s", w.Body.String())
	}
}
