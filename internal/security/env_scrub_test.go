package security

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestScrubChildEnvRemovesInfraAndProviderSecrets(t *testing.T) {
	in := []string{
		"PATH=/usr/bin:/bin",
		"CYBERSTRIKE_SECRET_KEY=super-secret",
		"CYBERSTRIKE_DB_PASSWORD=db-pass",
		"OPENAI_API_KEY=sk-live-123",
		"ANTHROPIC_API_KEY=sk-ant-123",
		"DATABASE_URL=postgres://u:p@127.0.0.1/db",
		"GITHUB_TOKEN=ghp_123",
		"CUSTOM_TOOL_FLAG=enabled",
	}
	out := ScrubChildEnv(in)
	joined := strings.Join(out, "\n")
	for _, forbidden := range []string{"CYBERSTRIKE_SECRET_KEY", "CYBERSTRIKE_DB_PASSWORD", "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "DATABASE_URL", "GITHUB_TOKEN"} {
		if strings.Contains(joined, forbidden) {
			t.Fatalf("expected %s to be scrubbed, got:\n%s", forbidden, joined)
		}
	}
	if !strings.Contains(joined, "PATH=/usr/bin:/bin") || !strings.Contains(joined, "CUSTOM_TOOL_FLAG=enabled") {
		t.Fatalf("expected normal env vars preserved, got:\n%s", joined)
	}
}

func TestApplyIsolatedTempEnvCreatesScopedTmpDir(t *testing.T) {
	ws := t.TempDir()
	env := ApplyIsolatedTempEnv([]string{"TMPDIR=/tmp/global", "PATH=/bin"}, ws)
	want := filepath.Join(ws, ".tmp")
	st, err := os.Stat(want)
	if err != nil || !st.IsDir() {
		t.Fatalf("expected isolated .tmp dir at %s: %v", want, err)
	}
	for _, key := range []string{"TMPDIR=", "TEMP=", "TMP=", "CSAI_TMPDIR="} {
		if !strings.Contains(strings.Join(env, "\n"), key+want) {
			t.Fatalf("missing %s%s in %v", key, want, env)
		}
	}
}

func TestDetachedSetsidGrandchildIsReapedOnTerminate(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "grandchild.pid")
	// Spawn a child that spawns a detached grandchild in a new session via python/perl/sh or subshell setsid if available.
	// Using python3 os.setsid() works cleanly on both macOS and Linux.
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not installed")
	}
	py := `import os, time, sys
pid = os.fork()
if pid == 0:
    os.setsid()
    with open(sys.argv[1], "w") as f:
        f.write(str(os.getpid()))
    time.sleep(30)
else:
    time.sleep(30)
`
	cmd := exec.Command("python3", "-c", py, pidFile)
	ConfigureShellCmdForAgentExecute(cmd)
	sess, err := StartHostShellSessionContext(t.Context(), cmd)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Terminate()

	var grandPIDBytes []byte
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if b, err := os.ReadFile(pidFile); err == nil && len(strings.TrimSpace(string(b))) > 0 {
			grandPIDBytes = b
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if len(grandPIDBytes) == 0 {
		t.Fatal("detached grandchild did not write pid file")
	}

	sess.Terminate()
	_ = sess.Wait()

	// Verify detached grandchild is dead within 1s
	checkCmd := "kill -0 " + strings.TrimSpace(string(grandPIDBytes))
	dead := false
	for i := 0; i < 40; i++ {
		if exec.Command("/bin/sh", "-c", checkCmd).Run() != nil {
			dead = true
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !dead {
		_ = exec.Command("/bin/sh", "-c", "kill -9 "+strings.TrimSpace(string(grandPIDBytes))).Run()
		t.Fatalf("detached setsid grandchild %s survived Terminate()", strings.TrimSpace(string(grandPIDBytes)))
	}
}
