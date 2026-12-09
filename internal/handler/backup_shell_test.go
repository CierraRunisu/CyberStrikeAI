package handler

import (
	"os/exec"
	"testing"
)

func TestBackupRestoreInstructionsQuotePaths(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("shell quoting fixture requires sh")
	}
	for _, value := range []string{"folder with spaces", "a'b", "$(printf should-not-run)", "`printf should-not-run`"} {
		out, e := exec.Command("sh", "-c", "printf '%s' "+shellArg(value)).Output()
		if e != nil || string(out) != value {
			t.Fatalf("quoting failed: %q, %q, %v", value, out, e)
		}
	}
}
