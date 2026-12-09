package sandbox

import (
	"context"
	"cyberstrike-ai/internal/config"
	"cyberstrike-ai/internal/evidence"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSandboxArgumentsAndCleanup(t *testing.T) {
	cfg := evidence.Normalize(config.OperationsConfig{Sandbox: config.SandboxConfig{Enabled: true}}).Sandbox
	m := New(t.TempDir(), func() config.SandboxConfig { return cfg })
	var calls [][]string
	m.run = func(_ context.Context, args ...string) ([]byte, error) {
		calls = append(calls, args)
		return []byte("id"), nil
	}
	root, e := m.Workspace("owner", "conversation")
	if e != nil {
		t.Fatal(e)
	}
	i, e := m.Ensure(context.Background(), "scope", root)
	if e != nil {
		t.Fatal(e)
	}
	argv := strings.Join(calls[0], " ")
	for _, flag := range []string{"--cap-drop ALL", "--security-opt no-new-privileges", "--read-only", "--network none", "--pids-limit 128"} {
		if !strings.Contains(argv, flag) {
			t.Fatal(argv)
		}
	}
	if strings.Contains(argv, "docker.sock") {
		t.Fatal(argv)
	}
	m.Ensure(context.Background(), "scope", root)
	if len(calls) != 1 {
		t.Fatal("recreated running container")
	}
	if e = m.Stop("scope"); e != nil || len(m.List()) != 0 || calls[1][2] != i.Name {
		t.Fatal(e, calls)
	}
}

func TestSingleCommandCancelPreservesSessionContainer(t *testing.T) {
	cfg := evidence.Normalize(config.OperationsConfig{Sandbox: config.SandboxConfig{Enabled: true}}).Sandbox
	m := New(t.TempDir(), func() config.SandboxConfig { return cfg })
	var calls [][]string
	m.run = func(_ context.Context, args ...string) ([]byte, error) {
		calls = append(calls, args)
		return []byte("id"), nil
	}
	root, err := m.Workspace("owner", "conv-1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Ensure(context.Background(), "scope-1", root); err != nil {
		t.Fatal(err)
	}
	if err := m.terminateExec("csai-task-test", "tok-123"); err != nil {
		t.Fatal(err)
	}
	if len(m.List()) != 1 {
		t.Fatalf("expected container to remain active after command cancel, got %d", len(m.List()))
	}
	last := strings.Join(calls[len(calls)-1], " ")
	if strings.Contains(last, "rm --force") || !strings.Contains(last, "exec csai-task-test") {
		t.Fatalf("unexpected cancel command: %s", last)
	}
}
func TestConfineRejectsEscape(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	os.WriteFile(filepath.Join(outside, "secret"), []byte("private"), 0600)
	os.Symlink(outside, filepath.Join(root, "escape"))
	for _, path := range []string{"../secret", filepath.Join(root, "escape", "secret")} {
		if _, e := Confine(root, path, true); e == nil {
			t.Fatal("escape accepted")
		}
	}
}
