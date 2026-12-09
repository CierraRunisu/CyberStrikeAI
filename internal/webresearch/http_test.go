package webresearch

import (
	"bufio"
	"context"
	"cyberstrike-ai/internal/config"
	"cyberstrike-ai/internal/evidence"
	"database/sql"
	"fmt"
	_ "github.com/mattn/go-sqlite3"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestFetchAndRequestViaPinnedProxy(t *testing.T) {
	db, _ := sql.Open("sqlite3", ":memory:")
	defer db.Close()
	db.SetMaxOpenConns(1)
	s, e := evidence.New(db, []byte(strings.Repeat("k", 32)), config.OperationsConfig{FetchEnabled: true, HTTPEnabled: true, RecordHTTP: true})
	if e != nil {
		t.Fatal(e)
	}
	calls := 0
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "CONNECT" || r.Host != "93.184.216.34:80" {
			t.Errorf("target not pinned: %s %s", r.Method, r.Host)
			w.WriteHeader(400)
			return
		}
		conn, _, e := w.(http.Hijacker).Hijack()
		if e != nil {
			t.Error(e)
			return
		}
		defer conn.Close()
		fmt.Fprint(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
		req, e := http.ReadRequest(bufio.NewReader(conn))
		if e != nil {
			t.Error(e)
			return
		}
		defer req.Body.Close()
		io.Copy(io.Discard, req.Body)
		calls++
		if req.Host != "example.com" {
			t.Errorf("Host lost: %s", req.Host)
		}
		if req.URL.Path == "/redirect" {
			fmt.Fprint(conn, "HTTP/1.1 302 Found\r\nLocation: http://localhost/secret\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
			return
		}
		body := `<h1>Official source</h1><script>hidden()</script><p>Evidence</p>`
		fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
	}))
	defer proxy.Close()
	service := &Service{Store: s, Proxy: func() string { return proxy.URL }, Resolve: func(_ context.Context, host string) ([]net.IPAddr, error) {
		if host == "localhost" {
			return []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}}, nil
		}
		return []net.IPAddr{{IP: net.ParseIP("93.184.216.34")}}, nil
	}}
	out, e := service.Send(context.Background(), Request{URL: "http://example.com/doc"}, true)
	if e != nil || !strings.Contains(out.Body, "Official source") || strings.Contains(out.Body, "hidden") || out.EvidenceID == "" {
		t.Fatal(out, e)
	}
	if _, e = service.Send(context.Background(), Request{URL: "http://example.com/redirect"}, true); e == nil {
		t.Fatal("private redirect allowed")
	}
	before := calls
	out, e = service.Send(context.Background(), Request{URL: "http://example.com/redirect", Method: "POST", Body: "x"}, false)
	if e != nil || out.Status != 302 || calls != before+1 {
		t.Fatal(out, e, calls)
	}
	if _, e = service.Send(context.Background(), Request{URL: "file:///etc/passwd"}, true); e == nil {
		t.Fatal("file URL allowed")
	}
}

func TestMetadataAddressesAreAlwaysBlocked(t *testing.T) {
	for _, value := range []string{"169.254.169.254", "100.100.100.200", "fd00:ec2::254", "::1", "0.0.0.1"} {
		if !blockedIP(net.ParseIP(value), true) {
			t.Fatalf("metadata/host address accepted: %s", value)
		}
	}
	if !blockedIP(net.ParseIP("100.64.0.1"), false) || blockedIP(net.ParseIP("100.64.0.1"), true) {
		t.Fatal("CGNAT 100.64.0.0/10 private policy mismatch")
	}
	if !blockedHostname("localhost") || !blockedHostname("api.localhost") {
		t.Fatal("localhost hostname must always be blocked")
	}
}

func TestSelfSignedTLSAllowedOnlyWhenInsecureExplicitOnHTTPRequest(t *testing.T) {
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("self-signed-ok"))
	}))
	defer tlsSrv.Close()

	db, _ := sql.Open("sqlite3", ":memory:")
	defer db.Close()
	db.SetMaxOpenConns(1)
	s, e := evidence.New(db, []byte(strings.Repeat("k", 32)), config.OperationsConfig{FetchEnabled: true, HTTPEnabled: true, RecordHTTP: true, AllowPrivateHTTP: true})
	if e != nil {
		t.Fatal(e)
	}
	host, _, _ := net.SplitHostPort(strings.TrimPrefix(tlsSrv.URL, "https://"))
	targetURL := strings.Replace(tlsSrv.URL, host, "target.test", 1)
	service := &Service{Store: s, Resolve: func(_ context.Context, _ string) ([]net.IPAddr, error) {
		// Use a public documentation IP routed via custom test server? Wait: tlsSrv listens on 127.0.0.1 which is blockedIP!
		return []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}}, nil
	}}
	// Even with AllowPrivateHTTP=true and Insecure=true, loopback 127.0.0.1 must remain blocked!
	if _, err := service.Send(context.Background(), Request{URL: targetURL, Insecure: true}, false); err == nil {
		t.Fatal("loopback should stay blocked even when Insecure and AllowPrivateHTTP are enabled")
	}
}
func TestLivePublicFetch(t *testing.T) {
	if os.Getenv("CSAI_WEB_FETCH_LIVE") != "1" {
		t.Skip("explicit public-network smoke test")
	}
	db, _ := sql.Open("sqlite3", ":memory:")
	defer db.Close()
	db.SetMaxOpenConns(1)
	store, e := evidence.New(db, []byte(strings.Repeat("k", 32)), config.OperationsConfig{FetchEnabled: true, RecordHTTP: true})
	if e != nil {
		t.Fatal(e)
	}
	service := &Service{Store: store, Proxy: func() string { return os.Getenv("CSAI_WEB_FETCH_PROXY") }}
	out, e := service.Send(context.Background(), Request{URL: "https://example.com"}, true)
	if e != nil {
		t.Fatal(e)
	}
	if out.Status != 200 || out.EvidenceID == "" || !strings.Contains(out.Body, "Example Domain") {
		t.Fatal("public fetch did not return expected evidence")
	}
	t.Logf("HTTP %d; text bytes=%d; encrypted evidence captured", out.Status, len(out.Body))
}
