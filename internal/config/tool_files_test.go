package config

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestLoadedToolSourcesArePrivate(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{
		"first-file.yaml": "name: sample\ncommand: first\nenabled: true\n",
		"second-file.yml": "name: sample\ncommand: second\n",
		"broken.yaml":     "name: [unclosed\n",
		"unnamed.yaml":    "command: nothing\n",
		"notes.txt":       "name: ignored\ncommand: fixture\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(dir, "sub.yaml"), 0o700); err != nil {
		t.Fatal(err)
	}
	got, err := MergeToolsFromDir(dir, []ToolConfig{{Name: "inline", Command: "fixture"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got[0].SourceFile != filepath.Join(dir, "first-file.yaml") ||
		got[1].SourceFile != filepath.Join(dir, "second-file.yml") || got[2].SourceFile != "" ||
		!got[0].SourceEnabled || got[1].SourceEnabled {
		t.Fatalf("unexpected loaded sources: %+v", got)
	}
	for _, marshal := range []func(any) ([]byte, error){json.Marshal, yaml.Marshal} {
		data, err := marshal(got)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(data, []byte(dir)) || bytes.Contains(bytes.ToLower(data), []byte("sourceenabled")) {
			t.Fatalf("runtime metadata leaked: %s", data)
		}
	}
}
