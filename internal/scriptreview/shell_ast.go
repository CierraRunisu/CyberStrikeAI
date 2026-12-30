package scriptreview

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"
)

// RelatedScript records a local sibling/package Python module imported by the
// reviewed entry script so both HITL reviewers and Pin() integrity checks cover
// multi-file payloads inside the workspace.
type RelatedScript struct {
	Path    string `json:"path"`
	SHA256  string `json:"sha256"`
	Size    int    `json:"size"`
	Content string `json:"content"`
}

type astClause struct {
	tokens []word
	offset int
	raw    string
}

// splitSafeCdChain splits a shell command of the form `cd <static_dir> && <script_cmd>`
// (allowing multiple leading `cd` clauses chained by `&&`) without allowing arbitrary
// side-effecting compound commands (`cat file; python run.py` still requires human review).
func splitSafeCdChain(command string) (cdDirs []string, tail string, tailOffset int, err error) {
	cur := 0
	n := len(command)
	for cur < n {
		// Find top-level unquoted `&&` or reject other compound operators.
		quote := byte(0)
		escape := false
		andIdx := -1
		for i := cur; i < n; i++ {
			c := command[i]
			if escape {
				escape = false
				continue
			}
			if c == '\\' && quote != '\'' {
				escape = true
				continue
			}
			if quote != 0 {
				if c == quote {
					quote = 0
				} else if quote == '"' && (c == '$' || c == '`') {
					return nil, "", 0, errors.New("动态 Shell 展开不能静态审查")
				}
				continue
			}
			if c == '\'' || c == '"' {
				quote = c
				continue
			}
			if c == '&' && i+1 < n && command[i+1] == '&' {
				andIdx = i
				break
			}
			if strings.ContainsRune(";&|<>\n\r$`()", rune(c)) {
				return nil, "", 0, errors.New("复合或动态 Shell 命令需要人工检查")
			}
		}
		if quote != 0 || escape {
			return nil, "", 0, errors.New("不完整的 Shell 引号")
		}
		if andIdx < 0 {
			return cdDirs, command[cur:], cur, nil
		}
		clause := command[cur:andIdx]
		toks, wErr := words(clause)
		if wErr != nil || len(toks) == 0 || toks[0].text != "cd" {
			return nil, "", 0, errors.New("复合或动态 Shell 命令需要人工检查")
		}
		dirArg := ""
		if len(toks) == 2 && !strings.HasPrefix(toks[1].text, "-") {
			dirArg = toks[1].text
		} else if len(toks) == 3 && toks[1].text == "--" {
			dirArg = toks[2].text
		} else {
			return nil, "", 0, errors.New("复合 cd 参数需要人工检查")
		}
		if dirArg == "" || dirArg == "-" || strings.HasPrefix(dirArg, "~") {
			return nil, "", 0, errors.New("动态目录切换需要人工检查")
		}
		cdDirs = append(cdDirs, dirArg)
		cur = andIdx + 2
	}
	return nil, "", 0, errors.New("复合或动态 Shell 命令需要人工检查")
}

// mapContainerWorkspacePath translates container logical paths (such as `/workspace`
// or `/workspace/sub/exp.py`) into the confined host workspace root so sandboxed
// script reviews read through os.OpenRoot(hostRoot) without failing on `/workspace`.
func mapContainerWorkspacePath(rawPath, hostRoot, containerRoot string) string {
	if hostRoot == "" || rawPath == "" {
		return rawPath
	}
	cRoot := strings.TrimSpace(containerRoot)
	if cRoot == "" {
		cRoot = "/workspace"
	}
	cRoot = path.Clean(cRoot)
	if cRoot == "/" || !strings.HasPrefix(cRoot, "/") {
		return rawPath
	}
	cleaned := path.Clean(filepath.ToSlash(rawPath))
	if cleaned == cRoot {
		return hostRoot
	}
	if strings.HasPrefix(cleaned, cRoot+"/") {
		rel := strings.TrimPrefix(cleaned, cRoot+"/")
		return filepath.Join(hostRoot, filepath.FromSlash(rel))
	}
	return rawPath
}

var (
	pyImportLineRe = regexp.MustCompile(`^\s*import\s+([A-Za-z_][A-Za-z0-9_.,\s]*)`)
	pyFromImportRe = regexp.MustCompile(`^\s*from\s+(\.*[A-Za-z0-9_.]*)\s+import\s+([A-Za-z_*][A-Za-z0-9_.,\s*]*)`)
)

// collectPythonRelatedScripts statically discovers local Python sibling/package files
// imported by scriptPath inside the same directory or confined workspace root.
// Total collected bytes are bounded by remainingBudget.
func collectPythonRelatedScripts(scriptPath, entryContent, root string, confined *os.Root, remainingBudget int) ([]RelatedScript, error) {
	ext := strings.ToLower(filepath.Ext(scriptPath))
	if ext != ".py" && !strings.HasPrefix(entryContent, "#!/usr/bin/env python") && !strings.HasPrefix(entryContent, "#!/usr/bin/python") {
		return nil, nil
	}
	baseDir := filepath.Dir(scriptPath)
	candidates := parsePythonLocalCandidates(baseDir, entryContent)
	if len(candidates) == 0 {
		return nil, nil
	}

	readConfined := func(absCandidate string) ([]byte, bool, error) {
		var f *os.File
		var err error
		if root != "" && confined != nil {
			rel, rErr := filepath.Rel(root, absCandidate)
			if rErr != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				// An existing symlink or lexical escape outside root cannot be ignored silently if present in root.
				return nil, false, nil
			}
			f, err = confined.Open(rel)
		} else {
			// Only follow local files under baseDir or root to avoid sweeping system stdlib.
			relBase, rErr := filepath.Rel(baseDir, absCandidate)
			if rErr != nil || relBase == ".." || strings.HasPrefix(relBase, ".."+string(filepath.Separator)) {
				return nil, false, nil
			}
			f, err = os.Open(absCandidate)
		}
		if err != nil {
			if os.IsNotExist(err) {
				return nil, false, nil
			}
			return nil, false, err
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil || !info.Mode().IsRegular() {
			return nil, false, nil
		}
		if info.Size() > int64(remainingBudget) {
			return nil, true, errors.New("关联本地 Python 模块总大小超过静态审查预算")
		}
		data, err := io.ReadAll(io.LimitReader(f, int64(remainingBudget)+1))
		if err != nil {
			return nil, true, err
		}
		if len(data) > remainingBudget || !utf8.Valid(data) || strings.IndexByte(string(data), 0) >= 0 {
			return nil, true, errors.New("关联本地 Python 模块包含二进制或超限内容")
		}
		return data, true, nil
	}

	var out []RelatedScript
	seen := map[string]bool{filepath.Clean(scriptPath): true}
	queue := append([]string(nil), candidates...)
	for len(queue) > 0 && len(out) < 16 {
		cand := filepath.Clean(queue[0])
		queue = queue[1:]
		if seen[cand] {
			continue
		}
		seen[cand] = true
		data, found, err := readConfined(cand)
		if err != nil {
			return nil, err
		}
		if !found {
			continue
		}
		remainingBudget -= len(data)
		sum := sha256.Sum256(data)
		content := string(data)
		out = append(out, RelatedScript{
			Path:    cand,
			SHA256:  hex.EncodeToString(sum[:]),
			Size:    len(data),
			Content: content,
		})
		// Follow transitive local imports up to 16 files.
		more := parsePythonLocalCandidates(filepath.Dir(cand), content)
		queue = append(queue, more...)
	}
	return out, nil
}

func parsePythonLocalCandidates(baseDir, src string) []string {
	var modules []string
	for _, rawLine := range strings.Split(src, "\n") {
		line := rawLine
		if hashIdx := strings.IndexByte(line, '#'); hashIdx >= 0 {
			line = line[:hashIdx]
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if m := pyImportLineRe.FindStringSubmatch(trimmed); m != nil {
			for _, part := range strings.Split(m[1], ",") {
				seg := strings.Fields(strings.TrimSpace(part))
				if len(seg) > 0 && seg[0] != "" {
					modules = append(modules, seg[0])
				}
			}
			continue
		}
		if m := pyFromImportRe.FindStringSubmatch(trimmed); m != nil {
			mod := strings.TrimSpace(m[1])
			names := strings.Split(m[2], ",")
			if mod != "" && mod != "." && mod != ".." {
				modules = append(modules, mod)
			}
			for _, rawName := range names {
				seg := strings.Fields(strings.TrimSpace(rawName))
				if len(seg) == 0 || seg[0] == "*" {
					continue
				}
				if mod == "." {
					modules = append(modules, "."+seg[0])
				} else if mod != "" {
					modules = append(modules, mod+"."+seg[0])
				}
			}
		}
	}

	var paths []string
	seen := map[string]bool{}
	add := func(p string) {
		p = filepath.Clean(p)
		if !seen[p] {
			seen[p] = true
			paths = append(paths, p)
		}
	}
	for _, mod := range modules {
		dots := 0
		for dots < len(mod) && mod[dots] == '.' {
			dots++
		}
		rest := mod[dots:]
		targetDir := baseDir
		if dots > 1 {
			for i := 1; i < dots; i++ {
				targetDir = filepath.Dir(targetDir)
			}
		}
		if rest == "" {
			add(filepath.Join(targetDir, "__init__.py"))
			continue
		}
		relPath := filepath.FromSlash(strings.ReplaceAll(rest, ".", "/"))
		add(filepath.Join(targetDir, relPath+".py"))
		add(filepath.Join(targetDir, relPath, "__init__.py"))
	}
	return paths
}
