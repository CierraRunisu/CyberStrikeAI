package sandbox

import (
	"bytes"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDockerProxyEnforcesTokenAndMinimalContainerPolicy(t *testing.T) {
	// Use a short /tmp path because macOS AF_UNIX sun_path is capped at 104 bytes.
	sockDir, err := os.MkdirTemp("/tmp", "csaidp-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "d.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	upstreamMux := http.NewServeMux()
	upstreamMux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(DockerProxyTokenHeader) != "" {
			t.Errorf("proxy leaked auth token upstream")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"Id":"0123456789abcdef"}`))
	})
	srv := &http.Server{Handler: upstreamMux}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	allowedRoot := t.TempDir()
	token := strings.Repeat("t", 32)
	h, err := NewDockerProxyHandler(DockerProxyOptions{
		Token:              token,
		UpstreamUnixSocket: sockPath,
		AllowedHostRoot:    allowedRoot,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Missing token -> 401
	req := httptest.NewRequest(http.MethodGet, "/v1.44/_ping", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rec.Code)
	}

	// 2. Valid token + allowed _ping -> 200
	req = httptest.NewRequest(http.MethodGet, "/v1.44/_ping", nil)
	req.Header.Set(DockerProxyTokenHeader, token)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on _ping, got %d (%s)", rec.Code, rec.Body.String())
	}

	// 3. Privileged / root / docker.sock escape container -> 403
	badBody := `{"User":"0:0","Labels":{"csai.managed":"task"},"HostConfig":{"Privileged":true,"ReadonlyRootfs":true,"SecurityOpt":["no-new-privileges"]}}`
	req = httptest.NewRequest(http.MethodPost, "/v1.44/containers/create?name=csai-task-0123456789ab", bytes.NewBufferString(badBody))
	req.Header.Set(DockerProxyTokenHeader, token)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for root/privileged container, got %d", rec.Code)
	}

	// 4. Mount escaping allowedRoot -> 403
	escapeBody := `{"User":"1000:1000","Labels":{"csai.managed":"task"},"HostConfig":{"ReadonlyRootfs":true,"SecurityOpt":["no-new-privileges"],"Mounts":[{"Type":"bind","Source":"/etc","Target":"/workspace"}]}}`
	req = httptest.NewRequest(http.MethodPost, "/v1.44/containers/create?name=csai-task-0123456789ab", bytes.NewBufferString(escapeBody))
	req.Header.Set(DockerProxyTokenHeader, token)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for bind mount outside workspace, got %d", rec.Code)
	}

	// 5. Properly confined non-root read-only container -> 200
	goodMount := filepath.Join(allowedRoot, "conversations", "c1")
	goodBody := `{"User":"1000:1000","Labels":{"csai.managed":"task"},"HostConfig":{"ReadonlyRootfs":true,"SecurityOpt":["no-new-privileges"],"Mounts":[{"Type":"bind","Source":"` + goodMount + `","Target":"/workspace"},{"Type":"tmpfs","Target":"/tmp"}]}}`
	req = httptest.NewRequest(http.MethodPost, "/v1.44/containers/create?name=csai-task-0123456789ab", bytes.NewBufferString(goodBody))
	req.Header.Set(DockerProxyTokenHeader, token)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid sandbox container create, got %d: %s", rec.Code, rec.Body.String())
	}
}
