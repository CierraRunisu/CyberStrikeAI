package webresearch

import (
	"bufio"
	"context"
	"database/sql"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"cyberstrike-ai/internal/config"
	"cyberstrike-ai/internal/evidence"
	_ "github.com/mattn/go-sqlite3"
)

func TestHTTPRequestPreservesRawRequestTargetWithoutNormalization(t *testing.T) {
	db, _ := sql.Open("sqlite3", ":memory:")
	defer db.Close()
	db.SetMaxOpenConns(1)
	store, err := evidence.New(db, []byte(strings.Repeat("k", 32)), config.OperationsConfig{HTTPEnabled: true, RecordHTTP: true})
	if err != nil {
		t.Fatal(err)
	}

	var gotRequestLine string
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		_, _ = fmt.Fprint(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
		br := bufio.NewReader(conn)
		line, err := br.ReadString('\n')
		if err != nil {
			t.Error(err)
			return
		}
		gotRequestLine = strings.TrimSpace(line)
		// Drain headers
		for {
			hdr, hErr := br.ReadString('\n')
			if hErr != nil || hdr == "\r\n" {
				break
			}
		}
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
	}))
	defer proxy.Close()

	svc := &Service{
		Store: store,
		Proxy: func() string { return proxy.URL },
		Resolve: func(_ context.Context, _ string) ([]net.IPAddr, error) {
			return []net.IPAddr{{IP: net.ParseIP("93.184.216.34")}}, nil
		},
	}

	// 1. Implicit raw URL with ../ traversal and double/mixed encoding
	rawPayloadURL := "http://example.com/api/v1/../../etc/passwd?p=%2e%2e%2f&raw=a|b"
	resp, err := svc.Send(context.Background(), Request{URL: rawPayloadURL, Method: "GET"}, false)
	if err != nil {
		t.Fatal(err)
	}
	wantLine := "GET /api/v1/../../etc/passwd?p=%2e%2e%2f&raw=a|b HTTP/1.1"
	if gotRequestLine != wantLine {
		t.Fatalf("wire request line normalized!\n got: %q\nwant: %q", gotRequestLine, wantLine)
	}
	if resp.URL != rawPayloadURL {
		t.Fatalf("expected response URL to retain raw target %q, got %q", rawPayloadURL, resp.URL)
	}

	// 2. Explicit RawRequestTarget override
	_, err = svc.Send(context.Background(), Request{
		URL:              "http://example.com/ignored",
		RawRequestTarget: "/..%252f..%252fadmin/;bypass=1?foo=1&foo=2",
		Method:           "GET",
	}, false)
	if err != nil {
		t.Fatal(err)
	}
	wantExplicit := "GET /..%252f..%252fadmin/;bypass=1?foo=1&foo=2 HTTP/1.1"
	if gotRequestLine != wantExplicit {
		t.Fatalf("explicit raw_request_target altered!\n got: %q\nwant: %q", gotRequestLine, wantExplicit)
	}

	// 3. CRLF smuggling attempt in RawRequestTarget must be rejected
	if _, err := svc.Send(context.Background(), Request{
		URL:              "http://example.com/",
		RawRequestTarget: "/test HTTP/1.1\r\nX-Injected: 1",
	}, false); err == nil {
		t.Fatal("expected CRLF/whitespace in RawRequestTarget to be rejected")
	}
}
