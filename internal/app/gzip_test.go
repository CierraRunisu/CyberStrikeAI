package app

import (
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestGzipMiddlewareCompressesJSONAndSkipsSSE(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(gzipMiddleware())

	payload := strings.Repeat(`{"toolName":"nmap","result":"open port 80/tcp http"}`, 200)
	r.GET("/api/conversations/1", func(c *gin.Context) {
		c.Data(http.StatusOK, "application/json; charset=utf-8", []byte(payload))
	})
	r.POST("/api/agent/stream", func(c *gin.Context) {
		c.Header("Content-Type", "text/event-stream; charset=utf-8")
		c.Writer.WriteHeader(http.StatusOK)
		_, _ = c.Writer.Write([]byte("data: {\"type\":\"done\"}\n\n"))
		c.Writer.Flush()
	})
	r.GET("/api/empty", func(c *gin.Context) {
		c.Status(http.StatusNoContent)
	})

	// 1. JSON with Accept-Encoding: gzip should be compressed and round-trip cleanly.
	req := httptest.NewRequest(http.MethodGet, "/api/conversations/1", nil)
	req.Header.Set("Accept-Encoding", "gzip, deflate")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	if got := w.Header().Get("Content-Encoding"); got != "gzip" {
		t.Fatalf("Content-Encoding = %q, want gzip", got)
	}
	if !strings.Contains(w.Header().Get("Vary"), "Accept-Encoding") {
		t.Fatalf("Vary = %q, want Accept-Encoding", w.Header().Get("Vary"))
	}
	if w.Body.Len() >= len(payload)/4 {
		t.Fatalf("compressed len = %d, expected much smaller than %d", w.Body.Len(), len(payload))
	}
	gr, err := gzip.NewReader(w.Body)
	if err != nil {
		t.Fatalf("gzip.NewReader: %v", err)
	}
	decoded, err := io.ReadAll(gr)
	_ = gr.Close()
	if err != nil {
		t.Fatalf("read gzip body: %v", err)
	}
	if string(decoded) != payload {
		t.Fatalf("decoded payload mismatch: len=%d want=%d", len(decoded), len(payload))
	}

	// 2. SSE stream endpoint must NOT be gzipped.
	sseReq := httptest.NewRequest(http.MethodPost, "/api/agent/stream", nil)
	sseReq.Header.Set("Accept-Encoding", "gzip")
	sseW := httptest.NewRecorder()
	r.ServeHTTP(sseW, sseReq)
	if got := sseW.Header().Get("Content-Encoding"); got != "" {
		t.Fatalf("SSE Content-Encoding = %q, want empty", got)
	}
	if !strings.Contains(sseW.Body.String(), `"done"`) {
		t.Fatalf("unexpected SSE body: %q", sseW.Body.String())
	}

	// 3. 204 No Content must NOT set Content-Encoding.
	emptyReq := httptest.NewRequest(http.MethodGet, "/api/empty", nil)
	emptyReq.Header.Set("Accept-Encoding", "gzip")
	emptyW := httptest.NewRecorder()
	r.ServeHTTP(emptyW, emptyReq)
	if emptyW.Code != http.StatusNoContent {
		t.Fatalf("204 status = %d", emptyW.Code)
	}
	if got := emptyW.Header().Get("Content-Encoding"); got != "" {
		t.Fatalf("204 Content-Encoding = %q, want empty", got)
	}
}

func TestGzipMiddlewareStreamsDataFromReaderAndSkipsBinaryData(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(gzipMiddleware())

	markdown := strings.Repeat("# Conversation Export\n\n- step: reading process details\n", 120)
	r.GET("/api/conversations/:id/export", func(c *gin.Context) {
		reader := strings.NewReader(markdown)
		c.DataFromReader(http.StatusOK, int64(len(markdown)), "text/markdown; charset=utf-8", reader, nil)
	})
	binaryZip := []byte("PK\x03\x04" + strings.Repeat("A", 512))
	r.GET("/api/archive.zip", func(c *gin.Context) {
		c.Data(http.StatusOK, "application/zip", binaryZip)
	})

	srv := httptest.NewServer(r)
	defer srv.Close()

	// Real net/http Transport negotiates Accept-Encoding: gzip automatically
	// and validates Content-Length framing over TCP, matching browser fetch().
	resp, err := srv.Client().Get(srv.URL + "/api/conversations/1/export")
	if err != nil {
		t.Fatalf("GET export: %v", err)
	}
	got, readErr := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if readErr != nil {
		t.Fatalf("read export body over HTTP (Content-Length mismatch): %v", readErr)
	}
	if string(got) != markdown {
		t.Fatalf("export body mismatch: got %d bytes, want %d", len(got), len(markdown))
	}

	// Binary application/zip served via c.Data must NOT be gzipped.
	rawClient := &http.Client{Transport: &http.Transport{DisableCompression: true}}
	zipReq, err := http.NewRequest(http.MethodGet, srv.URL+"/api/archive.zip", nil)
	if err != nil {
		t.Fatal(err)
	}
	zipReq.Header.Set("Accept-Encoding", "gzip")
	zipResp, err := rawClient.Do(zipReq)
	if err != nil {
		t.Fatalf("GET archive.zip: %v", err)
	}
	zipBody, zipErr := io.ReadAll(zipResp.Body)
	_ = zipResp.Body.Close()
	if zipErr != nil {
		t.Fatalf("read archive.zip: %v", zipErr)
	}
	if got := zipResp.Header.Get("Content-Encoding"); got != "" {
		t.Fatalf("archive.zip Content-Encoding = %q, want empty", got)
	}
	if string(zipBody) != string(binaryZip) {
		t.Fatalf("archive.zip body mismatch: got %d bytes, want %d", len(zipBody), len(binaryZip))
	}
}

func TestStaticCacheControlMiddleware(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	g := r.Group("/static", staticCacheControlMiddleware())
	g.GET("/*filepath", func(c *gin.Context) {
		c.String(http.StatusOK, "ok")
	})

	cases := []struct {
		path string
		want string
	}{
		{"/static/app/assets/chat-abc123.js", "public, max-age=31536000, immutable"},
		{"/static/i18n/zh-CN.json", "public, max-age=3600"},
		{"/static/app/index.html", "no-cache"},
		{"/static/logo.png", ""},
	}
	for _, tc := range cases {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, tc.path, nil))
		if got := w.Header().Get("Cache-Control"); got != tc.want {
			t.Fatalf("%s Cache-Control = %q, want %q", tc.path, got, tc.want)
		}
	}
}
