package scriptreview

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSnapshotPinsReviewedBytes(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "check.py")
	os.WriteFile(path, []byte("print('one')\n"), 0600)
	s := Capture("python 'check.py' --flag", dir)
	if !s.Complete || s.Size == 0 {
		t.Fatal(s)
	}
	command, e := s.Pin()
	if e != nil || !strings.Contains(command, ".csai-approved-") {
		t.Fatal(command, e)
	}
	os.WriteFile(path, []byte("print('two')\n"), 0600)
	if _, e = s.Pin(); e == nil {
		t.Fatal("changed script approved")
	}
}
func TestDynamicCommandsRequireHuman(t *testing.T) {
	for _, command := range []string{"python $(echo script.py)", "python -c 'print(1)'", "cat file; python run.py"} {
		s := Capture(command, t.TempDir())
		if !s.Applicable || s.Complete {
			t.Fatal(s)
		}
	}
}

func TestScriptWrappersDoNotHideEntryScript(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "check.py"), []byte("print(1)"), 0600)
	for _, command := range []string{"env FOO=bar python check.py", "command python check.py", "exec python check.py", "nohup python check.py"} {
		snapshot := Capture(command, dir)
		if !snapshot.Applicable || !snapshot.Complete || snapshot.Path == "" {
			t.Fatalf("wrapper bypass: %s %+v", command, snapshot)
		}
	}
	if snapshot := Capture("sudo python check.py", dir); !snapshot.Applicable || snapshot.Complete {
		t.Fatal("privileged wrapper must be reviewed manually")
	}
}
