package multiagent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"cyberstrike-ai/internal/sandbox"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"image"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"cyberstrike-ai/internal/agentruntime"
)

var nativeFileMutationMu sync.Mutex

// confineSandboxToolPath enforces the conversation sandbox workspace for all
// mutations, while allowing read-only inspection of the configured skills root
// so progressive skill loading continues to work when sandbox mode is enabled.
func (r *piRun) confineSandboxToolPath(workspaceRoot, rawPath string, readOnly bool) (string, string, error) {
	confined, err := sandbox.Confine(workspaceRoot, rawPath, false)
	if err == nil {
		return workspaceRoot, confined, nil
	}
	if readOnly && r != nil && r.cfg != nil {
		if skillsDir := strings.TrimSpace(r.cfg.SkillsDir); skillsDir != "" && filepath.IsAbs(rawPath) {
			if absSkills, absErr := filepath.Abs(skillsDir); absErr == nil {
				if realSkills, realErr := filepath.EvalSymlinks(absSkills); realErr == nil {
					absSkills = realSkills
				}
				candidate := rawPath
				if realCandidate, realErr := filepath.EvalSymlinks(rawPath); realErr == nil {
					candidate = realCandidate
				}
				if skillPath, skillErr := sandbox.Confine(absSkills, candidate, true); skillErr == nil {
					return absSkills, skillPath, nil
				}
			}
		}
	}
	return "", "", err
}

// Only the substrate lives here; Pi owns native tool behavior. The operation
// still traverses the same host authorization, HITL and execution receipt path.
func (r *piRun) nativeFileOperation(ctx context.Context, call agentruntime.ToolCall, path, confinedRoot, op string) (agentruntime.ToolResult, error) {
	result := agentruntime.ToolResult{StructuredContent: map[string]any{}}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	valid := map[string]map[string]bool{"read_file": {"read": true, "read_chunk": true, "stat": true}, "write_file": {"write": true}, "edit_file": {"read": true, "write": true}, "ls": {"stat": true, "list": true}, "glob": {"stat": true, "glob": true}}
	if !valid[call.Name][op] {
		return result, fmt.Errorf("unsupported native operation")
	}
	if path == "" {
		return result, fmt.Errorf("path required")
	}
	openFile := os.Open
	statFile := os.Stat
	readFile := os.ReadFile
	writeFile := os.WriteFile
	mkdirAll := os.MkdirAll
	readDir := os.ReadDir
	walkDir := filepath.WalkDir
	if confinedRoot != "" {
		confined, e := os.OpenRoot(confinedRoot)
		if e != nil {
			return result, e
		}
		defer confined.Close()
		rel, e := filepath.Rel(confinedRoot, path)
		if e != nil {
			return result, e
		}
		path = rel
		openFile = confined.Open
		statFile = confined.Stat
		readFile = confined.ReadFile
		writeFile = func(path string, data []byte, mode os.FileMode) error {
			f, e := confined.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode)
			if e != nil {
				return e
			}
			defer f.Close()
			if _, e = f.Write(data); e != nil {
				return e
			}
			if os.Getuid() == 0 {
				return f.Chown(65532, 65532)
			}
			return nil
		}
		mkdirAll = func(path string, mode os.FileMode) error {
			if e := confined.MkdirAll(path, mode); e != nil {
				return e
			}
			if os.Getuid() != 0 {
				return nil
			}
			for p := path; p != "." && p != ""; p = filepath.Dir(p) {
				f, e := confined.Open(p)
				if e != nil {
					return e
				}
				e = f.Chown(65532, 65532)
				f.Close()
				if e != nil {
					return e
				}
			}
			return nil
		}
		readDir = func(p string) ([]os.DirEntry, error) { return fs.ReadDir(confined.FS(), p) }
		walkDir = func(root string, fn fs.WalkDirFunc) error { return fs.WalkDir(confined.FS(), root, fn) }
	}

	switch op {
	case "stat":
		st, e := statFile(path)
		if os.IsNotExist(e) {
			result.StructuredContent["exists"] = false
			break
		}
		if e != nil {
			return result, e
		}
		result.StructuredContent["exists"] = true
		result.StructuredContent["is_directory"] = st.IsDir()
		if st.Mode().IsRegular() {
			f, e := openFile(path)
			if e != nil {
				return result, e
			}
			buf := make([]byte, 512)
			n, _ := f.Read(buf)
			mime := http.DetectContentType(buf[:n])
			if strings.HasPrefix(mime, "image/") && st.Size() <= 10<<20 {
				if _, seekErr := f.Seek(0, io.SeekStart); seekErr == nil {
					if _, _, decErr := image.Decode(io.LimitReader(f, 10<<20+1)); decErr == nil {
						result.StructuredContent["mime_type"] = mime
					} else if bytes.IndexByte(buf[:n], 0) >= 0 {
						result.StructuredContent["mime_type"] = mime
					}
				}
			}
			f.Close()
		}
	case "read_chunk":
		offset, _ := call.Arguments["byte_offset"].(float64)
		if offset < 0 || offset > 1<<53 {
			return result, fmt.Errorf("invalid native read offset")
		}
		f, e := openFile(path)
		if e != nil {
			return result, e
		}
		defer f.Close()
		st, e := f.Stat()
		if e != nil || !st.Mode().IsRegular() {
			return result, fmt.Errorf("only regular files may be read")
		}
		version := fmt.Sprintf("%d:%d", st.ModTime().UnixNano(), st.Size())
		previous, _ := call.Arguments["version"].(string)
		if previous != "" && previous != version {
			return result, fmt.Errorf("file changed during native read; retry reading")
		}
		if _, e = f.Seek(int64(offset), io.SeekStart); e != nil {
			return result, e
		}
		data, e := io.ReadAll(io.LimitReader(f, 64<<10))
		if e != nil {
			return result, e
		}
		result.StructuredContent = map[string]any{"base64": base64.StdEncoding.EncodeToString(data), "version": version, "eof": int64(offset)+int64(len(data)) >= st.Size()}
	case "read":
		f, e := openFile(path)
		if e != nil {
			return result, e
		}
		defer f.Close()
		st, e := f.Stat()
		if e != nil || !st.Mode().IsRegular() {
			return result, fmt.Errorf("only regular files may be read")
		}
		limit := 4 << 20
		if call.Name == "read_file" {
			limit = 10 << 20
		}
		data, e := io.ReadAll(io.LimitReader(f, int64(limit)+1))
		if e != nil {
			return result, e
		}
		if len(data) > limit {
			return result, fmt.Errorf("native file operation exceeds %d MiB", limit>>20)
		}
		result.StructuredContent["base64"] = base64.StdEncoding.EncodeToString(data)
	case "write":
		nativeFileMutationMu.Lock()
		defer nativeFileMutationMu.Unlock()
		content, valid := call.Arguments["content"].(string)
		if !valid {
			return result, fmt.Errorf("content must be a string")
		}
		if len(content) > 4<<20 {
			return result, fmt.Errorf("file content exceeds 4 MiB")
		}
		if call.Name == "edit_file" {
			expected, _ := call.Arguments["_expected_sha256"].(string)
			data, e := readFile(path)
			if e != nil {
				return result, e
			}
			sum := sha256.Sum256(data)
			if expected == "" || expected != hex.EncodeToString(sum[:]) {
				return result, fmt.Errorf("file changed after native edit read; read again before editing")
			}
		}
		if e := mkdirAll(filepath.Dir(path), 0700); e != nil {
			return result, e
		}
		if e := writeFile(path, []byte(content), 0600); e != nil {
			return result, e
		}
		result.Content = "File written"
	case "list":
		entries, e := readDir(path)
		if e != nil {
			return result, e
		}
		names := []string{}
		for _, entry := range entries {
			names = append(names, entry.Name())
			if len(names) > 10000 {
				return result, fmt.Errorf("directory has too many entries; narrow scope")
			}
		}
		result.StructuredContent["names"] = names
	case "glob":
		limit := 1001
		if n, ok := call.Arguments["limit"].(float64); ok {
			if n < 1 || n > 1001 {
				return result, fmt.Errorf("native find limit exceeds 1000 results")
			}
			limit = int(n)
		}
		pattern, _ := call.Arguments["pattern"].(string)
		paths := []string{}
		e := walkDir(path, func(p string, d os.DirEntry, e error) error {
			if e != nil {
				return nil
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if d.IsDir() {
				if d.Name() == ".git" || d.Name() == "node_modules" {
					return filepath.SkipDir
				}
				return nil
			}
			rel, _ := filepath.Rel(path, p)
			if piGlobMatchPath(pattern, filepath.ToSlash(rel)) {
				paths = append(paths, rel)
			}
			if len(paths) >= limit {
				return filepath.SkipAll
			}
			return nil
		})
		if e != nil {
			return result, e
		}
		result.StructuredContent["paths"] = paths
	}
	if result.Content == "" {
		result.Content = "Native file operation completed"
	}
	return result, nil
}
