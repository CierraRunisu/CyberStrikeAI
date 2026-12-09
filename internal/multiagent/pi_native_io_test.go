package multiagent

import (
	"context"
	"cyberstrike-ai/internal/agentruntime"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNativeReadStreamsBoundedChunksAndDetectsChanges(t *testing.T) {
	path := filepath.Join(t.TempDir(), "large.txt")
	os.WriteFile(path, []byte(strings.Repeat("line\n", 100000)), 0600)
	r := &piRun{}
	call := agentruntime.ToolCall{Name: "read_file", Arguments: map[string]any{"byte_offset": float64(0)}}
	result, e := r.nativeFileOperation(context.Background(), call, path, "", "read_chunk")
	if e != nil {
		t.Fatal(e)
	}
	data, e := base64.StdEncoding.DecodeString(result.StructuredContent["base64"].(string))
	if e != nil || len(data) != 64<<10 || result.StructuredContent["eof"] != false {
		t.Fatal(len(data), result, e)
	}
	call.Arguments["version"] = result.StructuredContent["version"]
	call.Arguments["byte_offset"] = float64(len(data))
	os.WriteFile(path, []byte("changed"), 0600)
	if _, e = r.nativeFileOperation(context.Background(), call, path, "", "read_chunk"); e == nil {
		t.Fatal("changed file accepted mid-read")
	}
}

func TestNativeStatTreatsGIF89aPolyglotAsTextAndAllowsReadOnlySkills(t *testing.T) {
	dir := t.TempDir()
	skillsDir := t.TempDir()
	poly := filepath.Join(dir, "poly.gif")
	os.WriteFile(poly, []byte("GIF89a; <?php echo 1; ?>"), 0600)
	skillFile := filepath.Join(skillsDir, "demo", "SKILL.md")
	os.MkdirAll(filepath.Dir(skillFile), 0700)
	os.WriteFile(skillFile, []byte("# Demo Skill\n"), 0600)

	r := &piRun{}
	res, err := r.nativeFileOperation(context.Background(), agentruntime.ToolCall{Name: "read_file"}, poly, "", "stat")
	if err != nil {
		t.Fatal(err)
	}
	if _, isImg := res.StructuredContent["mime_type"]; isImg {
		t.Fatalf("GIF89a polyglot must not be classified as image: %+v", res.StructuredContent)
	}

	rWithSkills := localToolsFixture(t)
	rWithSkills.cfg.SkillsDir = skillsDir
	confinedRoot, confinedPath, err := rWithSkills.confineSandboxToolPath(dir, skillFile, true)
	if err != nil || confinedRoot == "" || confinedPath == "" {
		t.Fatalf("expected read-only skill path to be allowed: root=%q path=%q err=%v", confinedRoot, confinedPath, err)
	}
	if _, _, err := rWithSkills.confineSandboxToolPath(dir, skillFile, false); err == nil {
		t.Fatal("write operation must not be allowed into SkillsDir")
	}
}
