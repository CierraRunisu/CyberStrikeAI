// Package scriptreview captures only statically identifiable script inputs.
// It never evaluates shell syntax while discovering files.
package scriptreview

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"github.com/google/uuid"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

type Snapshot struct {
	root          string
	containerRoot string
	Applicable    bool            `json:"applicable"`
	Complete      bool            `json:"complete"`
	Problem       string          `json:"problem,omitempty"`
	Path          string          `json:"path,omitempty"`
	SHA256        string          `json:"sha256,omitempty"`
	Size          int             `json:"size"`
	Content       string          `json:"content,omitempty"`
	InlineCode    string          `json:"inline_code,omitempty"`
	RelatedFiles  []RelatedScript `json:"related_files,omitempty"`
	command       string
	start, end    int
}
type word struct {
	text       string
	start, end int
}

var interpreter = regexp.MustCompile(`^(python[0-9.]*|bash|sh|zsh|node|nodejs|ruby|perl|php)$`)

func words(command string) ([]word, error) {
	out := []word{}
	var b strings.Builder
	start := -1
	quote := byte(0)
	escape := false
	for i := 0; i < len(command); i++ {
		c := command[i]
		if start < 0 && c != ' ' && c != '\t' {
			start = i
		}
		if escape {
			b.WriteByte(c)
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
			} else {
				if quote == '"' && (c == '$' || c == '`') {
					return nil, errors.New("动态 Shell 展开不能静态审查")
				}
				b.WriteByte(c)
			}
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			continue
		}
		if strings.ContainsRune(";&|<>\n\r$`()", rune(c)) {
			return nil, errors.New("复合或动态 Shell 命令需要人工检查")
		}
		if c == ' ' || c == '\t' {
			if start >= 0 {
				out = append(out, word{b.String(), start, i})
				b.Reset()
				start = -1
			}
			continue
		}
		b.WriteByte(c)
	}
	if quote != 0 || escape {
		return nil, errors.New("不完整的 Shell 引号")
	}
	if start >= 0 {
		out = append(out, word{b.String(), start, len(command)})
	}
	return out, nil
}
func Capture(command, cwd string) Snapshot {
	return capture(command, cwd, "", "")
}
func CaptureConfined(command, cwd, root string) Snapshot {
	return capture(command, cwd, root, "/workspace")
}
func CaptureConfinedWithContainer(command, cwd, root, containerRoot string) Snapshot {
	return capture(command, cwd, root, containerRoot)
}
func capture(command, cwd, root, containerRoot string) Snapshot {
	s := Snapshot{command: command, Complete: true, root: root, containerRoot: containerRoot}
	cdDirs, tailCmd, tailOffset, chainErr := splitSafeCdChain(command)
	if chainErr != nil {
		s.Applicable = true
		s.Complete = false
		s.Problem = chainErr.Error()
		return s
	}
	effectiveCwd := mapContainerWorkspacePath(cwd, root, containerRoot)
	for _, d := range cdDirs {
		mapped := mapContainerWorkspacePath(d, root, containerRoot)
		if filepath.IsAbs(mapped) {
			effectiveCwd = mapped
		} else {
			effectiveCwd = filepath.Join(effectiveCwd, mapped)
		}
	}
	tokens, e := words(tailCmd)
	if e != nil {
		s.Applicable = true
		s.Complete = false
		s.Problem = e.Error()
		return s
	}
	if len(tokens) == 0 {
		return s
	}
	for i := range tokens {
		tokens[i].start += tailOffset
		tokens[i].end += tailOffset
	}
	idx := 0
	for idx < len(tokens) && strings.Contains(tokens[idx].text, "=") {
		idx++
	}
	if idx >= len(tokens) {
		return s
	}
	for idx < len(tokens) {
		wrapper := filepath.Base(tokens[idx].text)
		if wrapper == "sudo" || wrapper == "doas" {
			s.Applicable = true
			s.Complete = false
			s.Problem = "提权包装命令需要人工审查脚本与执行环境"
			return s
		}
		if wrapper == "timeout" {
			idx++
			for idx < len(tokens) && strings.HasPrefix(tokens[idx].text, "-") {
				if (tokens[idx].text == "-k" || tokens[idx].text == "-s") && idx+1 < len(tokens) {
					idx += 2
					continue
				}
				idx++
			}
			if idx >= len(tokens) {
				s.Applicable = true
				s.Complete = false
				s.Problem = "无法完整静态解析 timeout 包装参数"
				return s
			}
			idx++ // duration token
			continue
		}
		if wrapper == "nice" {
			idx++
			if idx < len(tokens) && tokens[idx].text == "-n" && idx+1 < len(tokens) {
				idx += 2
			}
			continue
		}
		if wrapper != "env" && wrapper != "command" && wrapper != "exec" && wrapper != "nohup" {
			break
		}
		idx++
		for idx < len(tokens) && (strings.Contains(tokens[idx].text, "=") || tokens[idx].text == "--" || tokens[idx].text == "-i") {
			idx++
		}
		if idx >= len(tokens) || strings.HasPrefix(tokens[idx].text, "-") {
			s.Applicable = true
			s.Complete = false
			s.Problem = "无法完整静态解析命令包装参数"
			return s
		}
	}
	if idx >= len(tokens) {
		return s
	}
	name := filepath.Base(tokens[idx].text)
	script := tokens[idx]
	if interpreter.MatchString(name) || name == "source" || name == "." {
		s.Applicable = true
		idx++
		for idx < len(tokens) && strings.HasPrefix(tokens[idx].text, "-") {
			if (tokens[idx].text == "-c" || tokens[idx].text == "-e") && idx+1 < len(tokens) {
				s.InlineCode = tokens[idx+1].text
				s.Complete = false
				s.Problem = "内联代码或模块执行需人工检查完整命令"
				return s
			}
			if tokens[idx].text == "-c" || tokens[idx].text == "-m" || tokens[idx].text == "-" || tokens[idx].text == "-e" {
				s.Complete = false
				s.Problem = "内联代码或模块执行需人工检查完整命令"
				return s
			}
			idx++
		}
		if idx >= len(tokens) {
			s.Complete = false
			s.Problem = "脚本路径缺失"
			return s
		}
		script = tokens[idx]
	} else if !strings.Contains(script.text, "/") {
		return s
	} else {
		s.Applicable = true
	}
	path := mapContainerWorkspacePath(script.text, root, containerRoot)
	if !filepath.IsAbs(path) {
		path = filepath.Join(effectiveCwd, path)
	}
	path, e = filepath.Abs(path)
	if e != nil {
		s.Complete = false
		s.Problem = "脚本路径无效"
		return s
	}
	var f *os.File
	var confined *os.Root
	if root != "" {
		var err error
		confined, err = os.OpenRoot(root)
		if err != nil {
			s.Complete = false
			s.Problem = "无法打开沙箱工作区"
			return s
		}
		defer confined.Close()
		relative, err := filepath.Rel(root, path)
		if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
			s.Complete = false
			s.Problem = "脚本路径超出沙箱工作区"
			return s
		}
		f, e = confined.Open(relative)
	} else {
		f, e = os.Open(path)
	}
	if e != nil {
		s.Complete = false
		s.Problem = "无法读取脚本"
		return s
	}
	defer f.Close()
	info, e := f.Stat()
	if e != nil || !info.Mode().IsRegular() || info.Size() > 256<<10 {
		s.Complete = false
		s.Problem = "脚本不是普通文件或超过 256 KiB"
		return s
	}
	data, e := io.ReadAll(io.LimitReader(f, (256<<10)+1))
	if e != nil {
		s.Complete = false
		s.Problem = "脚本读取失败"
		return s
	}
	if len(data) > 256<<10 || !utf8.Valid(data) || strings.IndexByte(string(data), 0) >= 0 {
		s.Complete = false
		s.Problem = "二进制文件不能作为脚本审查"
		return s
	}
	related, relErr := collectPythonRelatedScripts(path, string(data), root, confined, (256<<10)-len(data))
	if relErr != nil {
		s.Complete = false
		s.Problem = relErr.Error()
		return s
	}
	sum := sha256.Sum256(data)
	s.Path = path
	s.Content = string(data)
	s.Size = len(data)
	for _, rf := range related {
		s.Size += rf.Size
	}
	s.RelatedFiles = related
	s.SHA256 = hex.EncodeToString(sum[:])
	s.start = script.start
	s.end = script.end
	return s
}

// Pin copies reviewed bytes next to the original script, preserving sibling
// import resolution. Execution uses the copy even if the original later changes.
func (s Snapshot) Pin() (string, error) {
	if !s.Applicable || !s.Complete || s.Path == "" {
		return s.command, nil
	}
	var confined *os.Root
	var e error
	read := os.ReadFile
	if s.root != "" {
		confined, e = os.OpenRoot(s.root)
		if e != nil {
			return "", e
		}
		defer confined.Close()
		read = func(path string) ([]byte, error) {
			rel, e := filepath.Rel(s.root, path)
			if e != nil {
				return nil, e
			}
			return confined.ReadFile(rel)
		}
	}
	data, e := read(s.Path)
	if e != nil {
		return "", e
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != s.SHA256 {
		return "", errors.New("脚本在审批期间已改变，请重新发起审批")
	}
	for _, rf := range s.RelatedFiles {
		rfData, rfErr := read(rf.Path)
		if rfErr != nil {
			return "", errors.New("关联脚本模块无法读取，请重新发起审批")
		}
		rfSum := sha256.Sum256(rfData)
		if hex.EncodeToString(rfSum[:]) != rf.SHA256 {
			return "", errors.New("关联 Python 模块在审批期间已改变，请重新发起审批")
		}
	}
	dir := filepath.Dir(s.Path)
	prunePinnedScripts(dir, s.root, confined)
	path := filepath.Join(dir, ".csai-approved-"+uuid.NewString()+filepath.Ext(s.Path))
	var file *os.File
	if confined != nil {
		rel, _ := filepath.Rel(s.root, path)
		file, e = confined.OpenFile(rel, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0500)
	} else {
		file, e = os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0500)
	}
	if e != nil {
		return "", e
	}
	if _, e = file.WriteString(s.Content); e != nil {
		file.Close()
		return "", e
	}
	if confined != nil && os.Getuid() == 0 {
		if e = file.Chown(65532, 65532); e != nil {
			file.Close()
			return "", e
		}
	}
	if e = file.Close(); e != nil {
		return "", e
	}
	quoted := "'" + strings.ReplaceAll(path, "'", "'\\''") + "'"
	return s.command[:s.start] + quoted + s.command[s.end:], nil
}

func prunePinnedScripts(dir, root string, confined *os.Root) {
	cutoff := time.Now().Add(-1 * time.Hour)
	if confined != nil {
		relDir, err := filepath.Rel(root, dir)
		if err != nil {
			return
		}
		entries, err := fs.ReadDir(confined.FS(), relDir)
		if err != nil {
			return
		}
		for _, entry := range entries {
			if !strings.HasPrefix(entry.Name(), ".csai-approved-") {
				continue
			}
			if info, err := entry.Info(); err == nil && info.Mode().IsRegular() && info.ModTime().Before(cutoff) {
				_ = confined.Remove(filepath.Join(relDir, entry.Name()))
			}
		}
		return
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, entry := range entries {
		if !strings.HasPrefix(entry.Name(), ".csai-approved-") {
			continue
		}
		if info, err := entry.Info(); err == nil && info.Mode().IsRegular() && info.ModTime().Before(cutoff) {
			_ = os.Remove(filepath.Join(dir, entry.Name()))
		}
	}
}
