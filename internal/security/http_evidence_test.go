package security

import (
	"context"
	"database/sql"
	"strings"
	"testing"
	"time"

	"cyberstrike-ai/internal/authctx"
	"cyberstrike-ai/internal/config"
	"cyberstrike-ai/internal/evidence"
	"cyberstrike-ai/internal/mcp"
	_ "github.com/mattn/go-sqlite3"
)

func TestRecordHTTPFrameworkEvidenceUnifiedCapture(t *testing.T) {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	_, _ = db.Exec(`CREATE TABLE vulnerabilities(id TEXT PRIMARY KEY);`)
	store, err := evidence.New(db, []byte(strings.Repeat("k", 32)), config.OperationsConfig{RecordHTTP: true})
	if err != nil {
		t.Fatal(err)
	}
	prev := evidence.Default()
	evidence.SetDefault(store)
	defer evidence.SetDefault(prev)

	ctx := authctx.WithPrincipal(context.Background(), authctx.Principal{UserID: "u-1"})
	ctx = mcp.WithMCPConversationID(ctx, "conv-1")
	ctx = mcp.WithMCPProjectID(ctx, "proj-1")
	ctx = mcp.WithMCPExecutionID(ctx, "exec-1")

	stdout := "\n===== Response #1 =====\nHTTP/1.1 200 OK\nContent-Type: application/json\nSet-Cookie: sid=secret123\n\n{\"ok\":true}\n\n----- Meta #1 -----\nHttp Code: 200\n"
	out := recordHTTPFrameworkEvidence(ctx, "http-framework-test", map[string]interface{}{
		"url":     "https://target.example.com/api/ping",
		"method":  "post",
		"headers": `{"Authorization":"Bearer my-secret","X-Test":"1"}`,
		"json":    `{"hello":"world"}`,
	}, stdout, time.Now().Add(-25*time.Millisecond))

	if !strings.Contains(out, "[HTTP Evidence ID: ") {
		t.Fatalf("expected evidence ID marker in output, got: %s", out)
	}
	rows, err := store.ListFiltered(context.Background(), evidence.ListFilter{Kind: "http", ExecutionID: "exec-1"}, 10, 0)
	if err != nil || len(rows) != 1 {
		t.Fatalf("expected 1 evidence row, got %d err=%v", len(rows), err)
	}
	rec, err := store.Get(context.Background(), rows[0].ID, true)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Source != "http-framework-test" || rec.Status != 200 || rec.Method != "POST" || rec.ProjectID != "proj-1" {
		t.Fatalf("unexpected metadata: %+v", rec)
	}
	if rec.Payload.RequestHeaders.Get("Authorization") != "[REDACTED]" || rec.Payload.ResponseHeaders.Get("Set-Cookie") != "[REDACTED]" {
		t.Fatalf("sensitive headers were not redacted: req=%v resp=%v", rec.Payload.RequestHeaders, rec.Payload.ResponseHeaders)
	}
	if string(rec.Payload.Response) != `{"ok":true}` {
		t.Fatalf("unexpected response body: %q", string(rec.Payload.Response))
	}
}
