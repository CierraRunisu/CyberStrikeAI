package egressgw

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"testing"

	"cyberstrike-ai/internal/config"
	"cyberstrike-ai/internal/evidence"
	_ "github.com/mattn/go-sqlite3"
)

func TestHTTPSMITMCapturesDecryptedPayloadsPreservesOrigDstAndAttribution(t *testing.T) {
	// Upstream HTTPS server on non-standard port preserving raw request-target
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Seen-URI", r.RequestURI)
		body, _ := io.ReadAll(r.Body)
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"echo":"` + string(body) + `","uri":"` + r.RequestURI + `"}`))
	}))
	defer upstream.Close()

	upURL, _ := url.Parse(upstream.URL)
	_, upPort, _ := net.SplitHostPort(upURL.Host)

	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)

	store, err := evidence.New(db, []byte(strings.Repeat("e", 32)), config.OperationsConfig{
		RecordHTTP: true,
		Sandbox:    config.SandboxConfig{EgressMITMEnabled: true},
	})
	if err != nil {
		t.Fatal(err)
	}

	caDir := t.TempDir()
	gw := New(Options{
		ListenAddr:           "127.0.0.1:0",
		Evidence:             store,
		AllowPrivateHTTP:     func() bool { return true },
		MITMEnabled:          func() bool { return true },
		MITMCADir:            caDir,
		allowLoopbackForTest: true,
		LookupNetIP: func(_ context.Context, host string) ([]netip.Addr, error) {
			if host == "vuln.internal.test" {
				return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
			}
			return nil, os.ErrNotExist
		},
	})
	defer gw.Close()

	httpProxy, _, _, err := gw.IssueScopeProxy("scope-mitm-1", "user-1", "conv-mitm-1", "proj-1", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	attributedProxy := FormatAttributedProxyURL(httpProxy, "assess-42", "step-7", "exec-99")
	proxyURL, err := url.Parse(attributedProxy)
	if err != nil {
		t.Fatal(err)
	}

	// Verify MITMCertPath bundle exists and validates our dynamically signed leaf certs
	bundleBytes, err := os.ReadFile(gw.MITMCertPath())
	if err != nil || len(bundleBytes) == 0 {
		t.Fatalf("failed reading MITM CA bundle: %v", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(bundleBytes) {
		t.Fatal("failed parsing MITM CA bundle PEM")
	}

	client := &http.Client{
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{RootCAs: pool},
		},
	}

	targetURL := "https://vuln.internal.test:" + upPort + "/api/v1/../../admin?id=1%27"
	req, err := http.NewRequest(http.MethodPost, targetURL, strings.NewReader("username=admin"))
	if err != nil {
		t.Fatal(err)
	}
	req.URL.Opaque = "/api/v1/../../admin"
	req.URL.RawQuery = "id=1%27"
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Authorization", "Bearer secret-jwt-value")

	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("HTTPS request via MITM proxy failed: %v", err)
	}
	respBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusCreated || !strings.Contains(string(respBody), `/api/v1/../../admin?id=1%27`) {
		t.Fatalf("unexpected MITM response: status=%d body=%s", resp.StatusCode, string(respBody))
	}

	stats := gw.Stats()
	if stats.CapturedMITM != 1 || !stats.MITMEnabled {
		t.Fatalf("expected CapturedMITM=1, got %+v", stats)
	}

	// Verify decrypted record in encrypted evidence store with attribution & redacted Authorization!
	items, err := store.ListFiltered(context.Background(), evidence.ListFilter{
		Kind:           "http",
		ConversationID: "conv-mitm-1",
		Query:          "assess-42",
	}, 10, 0)
	if err != nil || len(items) != 1 {
		t.Fatalf("expected 1 attributed MITM evidence record, got %d (err=%v)", len(items), err)
	}
	full, err := store.Get(context.Background(), items[0].ID, true)
	if err != nil {
		t.Fatal(err)
	}
	if full.Source != "sandbox_egress_mitm" || full.ExecutionID != "exec-99" {
		t.Fatalf("unexpected source/execution attribution: %+v", full)
	}
	if full.Provenance == nil || full.Provenance.CaptureMode != evidence.CaptureModeSandboxMITM || !strings.Contains(full.Provenance.Note, "orig_dst=127.0.0.1:"+upPort) || !strings.Contains(full.Provenance.Note, "step_id=step-7") {
		t.Fatalf("missing orig_dst or step attribution in provenance: %+v", full.Provenance)
	}
	if string(full.Payload.Request) != "username=admin" || !strings.Contains(string(full.Payload.Response), "username=admin") {
		t.Fatalf("decrypted payloads mismatch: req=%q resp=%q", string(full.Payload.Request), string(full.Payload.Response))
	}
	if full.Payload.RequestHeaders.Get("Authorization") != "[REDACTED]" {
		t.Fatalf("expected Authorization header redacted in MITM store, got %q", full.Payload.RequestHeaders.Get("Authorization"))
	}
}
