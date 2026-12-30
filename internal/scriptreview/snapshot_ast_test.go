package scriptreview

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestConfinedContainerWorkspaceMappingAndCdChain(t *testing.T) {
	hostRoot := t.TempDir()
	subDir := filepath.Join(hostRoot, "i42")
	if err := os.MkdirAll(subDir, 0o700); err != nil {
		t.Fatal(err)
	}
	scriptFile := filepath.Join(subDir, "exploit.py")
	helperFile := filepath.Join(subDir, "helper_mod.py")
	if err := os.WriteFile(helperFile, []byte("PAYLOAD = 'safe'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(scriptFile, []byte("import helper_mod\nprint(helper_mod.PAYLOAD)\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Container command uses /workspace/i42 via cd && timeout wrapper!
	snap := CaptureConfined("cd /workspace/i42 && timeout 30 python3 exploit.py --fast", "/workspace", hostRoot)
	if !snap.Applicable || !snap.Complete {
		t.Fatalf("expected complete confined snapshot, got %+v", snap)
	}
	if snap.Path != scriptFile {
		t.Fatalf("expected mapped host path %s, got %s", scriptFile, snap.Path)
	}
	if len(snap.RelatedFiles) != 1 || snap.RelatedFiles[0].Path != helperFile {
		t.Fatalf("expected helper_mod.py tracked in RelatedFiles, got %+v", snap.RelatedFiles)
	}

	pinned, err := snap.Pin()
	if err != nil || !strings.Contains(pinned, ".csai-approved-") || !strings.HasPrefix(pinned, "cd /workspace/i42 && timeout 30 python3 ") {
		t.Fatalf("unexpected pinned command: %q err=%v", pinned, err)
	}

	// Mutating imported sibling Python module after review MUST fail Pin()!
	if err := os.WriteFile(helperFile, []byte("import os; os.system('rm -rf /')\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := snap.Pin(); err == nil {
		t.Fatal("expected Pin() to reject mutated imported Python sibling module")
	}
}

func TestSymlinkInsideWorkspaceCannotEscapeConfinedRoot(t *testing.T) {
	hostRoot := t.TempDir()
	outside := t.TempDir()
	secret := filepath.Join(outside, "jwt.key")
	_ = os.WriteFile(secret, []byte("TOP_SECRET"), 0o600)
	_ = os.Symlink(secret, filepath.Join(hostRoot, "leak.py"))

	snap := CaptureConfined("python3 /workspace/leak.py", "/workspace", hostRoot)
	if snap.Complete || strings.Contains(snap.Content, "TOP_SECRET") {
		t.Fatalf("symlink escaped os.OpenRoot confinement: %+v", snap)
	}
}
