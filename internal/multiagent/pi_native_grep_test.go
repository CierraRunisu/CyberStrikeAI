package multiagent

import (
	"context"
	"cyberstrike-ai/internal/agentruntime"
	"cyberstrike-ai/internal/security"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestNativePiGrepRunsInManagedBackend(t *testing.T) {
	if _, e := exec.LookPath("rg"); e != nil {
		t.Skip("native Pi grep requires ripgrep")
	}
	cfg := piTestConfig(t)
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "sample.txt"), []byte("alpha\nneedle\nomega\n"), 0600)
	run := &piRun{cfg: cfg}
	scope := security.NewProcessScope()
	defer scope.Close()
	ctx := security.WithProcessScope(context.Background(), scope)
	result, e := run.executeNativeGrep(ctx, agentruntime.ToolCall{Name: "grep", Arguments: map[string]any{"pattern": "needle"}}, dir, "")
	if e != nil || result.IsError || !strings.Contains(result.Content, "needle") || strings.Contains(result.Content, "alpha") {
		t.Fatalf("native grep: %+v %v", result, e)
	}
}
