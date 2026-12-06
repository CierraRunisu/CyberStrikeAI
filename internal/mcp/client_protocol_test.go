package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"testing"
	"time"

	"cyberstrike-ai/internal/config"

	"go.uber.org/zap"
)

func TestSessionProtocolVersion(t *testing.T) {
	cases := map[string]string{"": "2025-11-25", " 2026-07-28 ": "2026-07-28", "2024-11-05": "2024-11-05"}
	for in, want := range cases {
		got, err := sessionProtocolVersion(in)
		if err != nil || got != want {
			t.Fatalf("sessionProtocolVersion(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	if _, err := sessionProtocolVersion("2099-01-01"); err == nil {
		t.Fatal("expected unknown protocol version to be rejected")
	}
}

// TestLegacyMCPServerHelper is a stdio MCP server that predates server/discover:
// it answers initialize and tools/list, and never answers unknown requests.
func TestLegacyMCPServerHelper(t *testing.T) {
	if os.Getenv("CSAI_LEGACY_MCP_HELPER") != "1" {
		t.Skip("helper process only")
	}
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 1<<20), 1<<20)
	for scanner.Scan() {
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		if json.Unmarshal(scanner.Bytes(), &req) != nil || len(req.ID) == 0 {
			continue
		}
		var result string
		switch req.Method {
		case "initialize":
			result = `{"protocolVersion":"2025-11-25","capabilities":{"tools":{}},"serverInfo":{"name":"legacy","version":"0.1"}}`
		case "tools/list":
			result = `{"tools":[{"name":"ping","inputSchema":{"type":"object"}}]}`
		default:
			continue // Old servers stop answering requests they do not know.
		}
		fmt.Printf("{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":%s}\n", req.ID, result)
	}
	os.Exit(0)
}

func TestCreateSDKClientDefaultsToInitializeForLegacyServers(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	client, err := createSDKClient(ctx, config.ExternalMCPServerConfig{
		Command: os.Args[0],
		Args:    []string{"-test.run=^TestLegacyMCPServerHelper$"},
		Env:     map[string]string{"CSAI_LEGACY_MCP_HELPER": "1"},
		Timeout: 10,
	}, zap.NewNop())
	if err != nil {
		t.Fatalf("connect legacy server: %v", err)
	}
	defer client.Close()
	tools, err := client.ListTools(ctx)
	if err != nil || len(tools) != 1 || tools[0].Name != "ping" {
		t.Fatalf("ListTools = %+v, %v", tools, err)
	}
}
