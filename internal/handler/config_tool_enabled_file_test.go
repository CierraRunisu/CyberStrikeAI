package handler

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"cyberstrike-ai/internal/config"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

func TestSaveConfigWritesEnabledToToolFileByDeclaredName(t *testing.T) {
	dir := t.TempDir()
	toolsDir := filepath.Join(dir, "tools")
	if err := os.Mkdir(toolsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	write := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(toolsDir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	const invalid = "name: sample_config\nenabled: true\n" // missing required command
	const untouched = "name:    unchanged\ncommand: fixture\n# no explicit enabled field\n"
	write("a-invalid.yaml", invalid)
	write("b-first.yaml", "name: sample_config\ncommand: first\nenabled: true\n")
	write("c-second.yml", "name: sample_config\ncommand: second\nenabled: false\n")
	write("unchanged.yaml", untouched)
	cfgPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte("security:\n  tools_dir: tools\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	load := func() *config.Config {
		t.Helper()
		cfg, err := config.Load(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		if len(cfg.Security.Tools) != 3 {
			t.Fatalf("expected 3 valid entries, got %+v", cfg.Security.Tools)
		}
		return cfg
	}
	cfg := load()
	h := &ConfigHandler{configPath: cfgPath, config: cfg, logger: zap.NewNop()}
	// An unchanged save must leave both the invalid file and every
	// valid entry untouched, even if the settings editor posts the full list.
	if err := h.saveConfig(); err != nil {
		t.Fatal(err)
	}
	if saved := load().Security.Tools; !saved[0].Enabled || saved[1].Enabled {
		t.Fatalf("unrelated save changed duplicate entries: %+v", saved)
	}
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPut, "/api/config", strings.NewReader(`{"tools":[
		{"name":"sample_config","enabled":true},
		{"name":"sample_config","enabled":false},
		{"name":"unchanged","enabled":false}
	]}`))
	h.UpdateConfig(c)
	if w.Code != http.StatusOK {
		t.Fatalf("settings response: %d %s", w.Code, w.Body.String())
	}
	if saved := load().Security.Tools; !saved[0].Enabled || saved[1].Enabled {
		t.Fatalf("round-trip collapsed duplicate settings: %+v", saved)
	}
	// Keep both valid entries independent, even if the in-memory order changes.
	tools := cfg.Security.Tools
	tools[0], tools[1] = tools[1], tools[0]
	for _, firstEnabled := range []bool{false, true} {
		tools[0].Enabled = !firstEnabled
		tools[1].Enabled = firstEnabled
		if err := h.saveConfig(); err != nil {
			t.Fatal(err)
		}
		reloaded := load().Security.Tools
		if reloaded[0].Enabled != firstEnabled || reloaded[1].Enabled != !firstEnabled {
			t.Fatalf("wrong settings after reload: %+v", reloaded)
		}
	}
	for name, want := range map[string]string{"a-invalid.yaml": invalid, "unchanged.yaml": untouched} {
		got, err := os.ReadFile(filepath.Join(toolsDir, name))
		if err != nil || string(got) != want {
			t.Fatalf("unexpected rewrite of %s: %q (%v)", name, got, err)
		}
	}
	if _, err := os.Stat(filepath.Join(toolsDir, "sample_config.yaml")); !os.IsNotExist(err) {
		t.Fatal("saveConfig must not create a second file under the declared name")
	}
}

func TestSaveToolEnabledSkipsReplacedDefinition(t *testing.T) {
	path := filepath.Join(t.TempDir(), "example.yml")
	if err := os.WriteFile(path, []byte("name: example\ncommand: original\nenabled: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tool, err := config.LoadToolFromFile(path)
	if err != nil {
		t.Fatal(err)
	}
	tool.Enabled = false
	const replacement = "name: example\ncommand: replacement\nenabled: true\n"
	if err := os.WriteFile(path, []byte(replacement), 0o600); err != nil {
		t.Fatal(err)
	}
	configFileMu.Lock()
	defer configFileMu.Unlock()
	if err := saveToolEnabled(tool); err != errSettingsConflict {
		t.Fatalf("expected definition conflict, got %v", err)
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != replacement {
		t.Fatalf("replacement modified: %q (%v)", got, err)
	}
}

func TestUpdateConfigRollsBackToolEnabledWhenSaveFails(t *testing.T) {
	dir := t.TempDir()
	toolsDir := filepath.Join(dir, "tools")
	if err := os.Mkdir(toolsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	toolPath := filepath.Join(toolsDir, "query-execution-result.yaml")
	const originalTool = "name: query_execution_result\ncommand: fixture\nenabled: true\n"
	if err := os.WriteFile(toolPath, []byte(originalTool), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte("security:\n  tools_dir: tools\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	// Point configPath at a missing directory so saving config.yaml fails before tool write-back.
	brokenCfgPath := filepath.Join(dir, "missing", "config.yaml")
	h := &ConfigHandler{configPath: brokenCfgPath, config: cfg, logger: zap.NewNop()}

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPut, "/api/config", strings.NewReader(`{"tools":[{"name":"query_execution_result","enabled":false}]}`))
	h.UpdateConfig(c)
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 when config save fails, got %d: %s", w.Code, w.Body.String())
	}
	if len(cfg.Security.Tools) != 1 || !cfg.Security.Tools[0].Enabled || !cfg.Security.Tools[0].SourceEnabled {
		t.Fatalf("failed UpdateConfig leaked mutated tool state in memory: %+v", cfg.Security.Tools)
	}

	// Restore valid configPath and perform an unrelated save: the earlier failed
	// toggle must NOT be written out to query-execution-result.yaml.
	h.configPath = cfgPath
	if err := h.saveConfig(); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(toolPath); err != nil || string(got) != originalTool {
		t.Fatalf("tool file rewritten after rolled-back save: %q (%v)", got, err)
	}
}
