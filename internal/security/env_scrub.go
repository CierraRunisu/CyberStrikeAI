package security

import (
	"os"
	"path/filepath"
	"strings"
)

// sensitiveInfraEnvExact lists host/control-plane environment variables that
// must never be inherited by untrusted tool subprocesses, stdio MCP servers,
// or interactive shell sessions unless explicitly configured by an operator.
var sensitiveInfraEnvExact = map[string]struct{}{
	"CYBERSTRIKE_SECRET_KEY":         {},
	"CYBERSTRIKE_JWT_SECRET":         {},
	"CYBERSTRIKE_AUTH_PASSWORD":      {},
	"CYBERSTRIKE_BACKUP_PASSPHRASE":  {},
	"CYBERSTRIKE_DOCKER_PROXY_TOKEN": {},
	"CYBERSTRIKE_EGRESS_TOKEN":       {},
	"CYBERSTRIKE_INTERNAL_TOKEN":     {},
	"DATABASE_URL":                   {},
	"POSTGRES_PASSWORD":              {},
	"PGPASSWORD":                     {},
	"OPENAI_API_KEY":                 {},
	"ANTHROPIC_API_KEY":              {},
	"DEEPSEEK_API_KEY":               {},
	"GEMINI_API_KEY":                 {},
	"GOOGLE_API_KEY":                 {},
	"OPENROUTER_API_KEY":             {},
	"DASHSCOPE_API_KEY":              {},
	"ARK_API_KEY":                    {},
	"SILICONFLOW_API_KEY":            {},
	"AWS_SECRET_ACCESS_KEY":          {},
	"AWS_SESSION_TOKEN":              {},
	"GITHUB_TOKEN":                   {},
	"GH_TOKEN":                       {},
	"ARTEX_PG_DSN":                   {},
	"ARTEX_DOCKER_PROXY_TOKEN":       {},
	"ARTEX_GATEWAY_TOKEN":            {},
}

var sensitiveInfraEnvPrefixes = []string{
	"CYBERSTRIKE_DB_",
	"CYBERSTRIKE_SECRET_",
	"CSAI_INTERNAL_",
}

// IsSensitiveInfraEnvKey reports whether key is an infrastructure or model-provider
// secret that must be stripped before spawning tool subprocesses.
func IsSensitiveInfraEnvKey(key string) bool {
	upper := strings.ToUpper(strings.TrimSpace(key))
	if upper == "" {
		return false
	}
	if _, ok := sensitiveInfraEnvExact[upper]; ok {
		return true
	}
	for _, prefix := range sensitiveInfraEnvPrefixes {
		if strings.HasPrefix(upper, prefix) {
			return true
		}
	}
	return false
}

// ScrubChildEnv returns a copy of env with control-plane and provider credentials removed.
func ScrubChildEnv(env []string) []string {
	if len(env) == 0 {
		return nil
	}
	out := make([]string, 0, len(env))
	for _, entry := range env {
		key, _, ok := strings.Cut(entry, "=")
		if ok && IsSensitiveInfraEnvKey(key) {
			continue
		}
		out = append(out, entry)
	}
	return out
}

// ApplyIsolatedTempEnv creates <workspaceRoot>/.tmp (0700) and rewrites TMPDIR/TEMP/TMP
// in env so local tool executions in one session/task cannot read another task's temp files.
func ApplyIsolatedTempEnv(env []string, workspaceRoot string) []string {
	root := strings.TrimSpace(workspaceRoot)
	if root == "" {
		return env
	}
	tmpDir := filepath.Join(root, ".tmp")
	if err := os.MkdirAll(tmpDir, 0o700); err != nil {
		return env
	}
	filtered := make([]string, 0, len(env)+4)
	for _, entry := range env {
		k, _, ok := strings.Cut(entry, "=")
		if ok {
			switch strings.ToUpper(k) {
			case "TMPDIR", "TEMP", "TMP", "CSAI_TMPDIR":
				continue
			}
		}
		filtered = append(filtered, entry)
	}
	return append(filtered,
		"TMPDIR="+tmpDir,
		"TEMP="+tmpDir,
		"TMP="+tmpDir,
		"CSAI_TMPDIR="+tmpDir,
	)
}
