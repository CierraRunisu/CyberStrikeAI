package handler

import (
	"archive/zip"
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"cyberstrike-ai/internal/database"
	"cyberstrike-ai/internal/deepassessment"
	"cyberstrike-ai/internal/evidence"
	"cyberstrike-ai/internal/security"

	"github.com/gin-gonic/gin"
)

const (
	maxWorkspacePreviewTextBytes  = 128 * 1024
	maxWorkspacePreviewImageBytes = 5 * 1024 * 1024
	maxWorkspaceZipTotalBytes     = 128 * 1024 * 1024
	maxWorkspaceZipFiles          = 2000
	maxEvidenceScreenshotBytes    = 15 * 1024 * 1024
)

type workspaceScopeInfo struct {
	Scope           string `json:"scope"`
	Label           string `json:"label"`
	Kind            string `json:"kind"` // "project" | "step"
	StepID          string `json:"step_id,omitempty"`
	StepTitle       string `json:"step_title,omitempty"`
	StepStatus      string `json:"step_status,omitempty"`
	ExhaustedReason string `json:"exhausted_reason,omitempty"`
	ConversationID  string `json:"conversation_id,omitempty"`
	Exists          bool   `json:"exists"`
	hostDir         string
}

type workspaceFileEntry struct {
	Name        string `json:"name"`
	Path        string `json:"path"`
	IsDir       bool   `json:"is_dir"`
	Size        int64  `json:"size"`
	ModifiedAt  string `json:"modified_at"`
	PreviewKind string `json:"preview_kind,omitempty"` // "text" | "image" | ""
}

func (h *AgentHandler) validateSourceAssessmentAccess(userID, scope string, hasPerm bool, selfID, projectID string, sourceIDs []string) error {
	cleaned := deepassessment.NormalizeSourceAssessmentIDs(selfID, sourceIDs)
	if len(cleaned) == 0 {
		return nil
	}
	if !hasPerm {
		return errors.New("缺少 assessments:read 权限，无法关联源深度测评")
	}
	for _, srcID := range cleaned {
		if !h.db.UserCanAccessResource(userID, scope, "deep_assessment", srcID) {
			return fmt.Errorf("无权读取关联源深度测评: %s", srcID)
		}
		srcTask, err := h.deepAssessments.Store.Get(srcID)
		if err != nil || srcTask == nil {
			return fmt.Errorf("关联源深度测评不存在: %s", srcID)
		}
		if projectID != "" && srcTask.ProjectID != "" && srcTask.ProjectID != projectID {
			return fmt.Errorf("关联源深度测评 %s 属于其他项目，不能跨项目继承探索图", srcID)
		}
	}
	return nil
}

func (h *AgentHandler) workspaceBaseRoot() string {
	base := ""
	if h != nil && h.config != nil {
		base = strings.TrimSpace(h.config.Agent.WorkspaceRootDir)
	}
	if base == "" {
		base = "tmp/workspace"
	}
	abs, err := filepath.Abs(base)
	if err != nil {
		return base
	}
	return abs
}

func (h *AgentHandler) resolveAssessmentWorkspaceScopes(t *deepassessment.Task) []workspaceScopeInfo {
	base := h.workspaceBaseRoot()
	var scopes []workspaceScopeInfo

	if strings.TrimSpace(t.ProjectID) != "" {
		pDir := filepath.Join(base, "projects", strings.TrimSpace(t.ProjectID))
		_, err := os.Stat(pDir)
		scopes = append(scopes, workspaceScopeInfo{
			Scope:   "project",
			Label:   "项目共享工作区",
			Kind:    "project",
			Exists:  err == nil,
			hostDir: pDir,
		})
	}

	// Collect all conversations linked to steps (current & historical segments).
	seenConv := map[string]bool{}
	for _, step := range t.Steps {
		convIDs := make([]string, 0, len(step.Conversations)+1)
		if strings.TrimSpace(step.ConversationID) != "" {
			convIDs = append(convIDs, strings.TrimSpace(step.ConversationID))
		}
		for _, cid := range step.Conversations {
			cid = strings.TrimSpace(cid)
			if cid != "" {
				convIDs = append(convIDs, cid)
			}
		}
		primaryConv := ""
		for _, cid := range convIDs {
			if !seenConv[cid] {
				seenConv[cid] = true
				primaryConv = cid
				break
			}
		}
		if primaryConv == "" {
			continue
		}
		cDir := filepath.Join(base, "conversations", primaryConv)
		st, err := os.Stat(cDir)
		scopes = append(scopes, workspaceScopeInfo{
			Scope:           step.ID,
			Label:           fmt.Sprintf("[%s] %s", step.ID, deepassessment.Clip(step.Title, 60)),
			Kind:            "step",
			StepID:          step.ID,
			StepTitle:       step.Title,
			StepStatus:      step.Status,
			ExhaustedReason: step.ExhaustedReason,
			ConversationID:  primaryConv,
			Exists:          err == nil && st.IsDir(),
			hostDir:         cDir,
		})
	}
	return scopes
}

func cleanWorkspaceRelPath(raw string) (string, error) {
	trimmed := strings.TrimSpace(strings.ReplaceAll(raw, "\\", "/"))
	trimmed = strings.TrimPrefix(trimmed, "/")
	if trimmed == "" || trimmed == "." {
		return ".", nil
	}
	cleaned := path.Clean(trimmed)
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.Contains(cleaned, "\x00") {
		return "", errors.New("无效的工作区相对路径")
	}
	return filepath.FromSlash(cleaned), nil
}

func detectFilePreviewKind(name string, header []byte) (kind, mimeType string) {
	ext := strings.ToLower(filepath.Ext(name))
	switch ext {
	case ".png":
		return "image", "image/png"
	case ".jpg", ".jpeg":
		return "image", "image/jpeg"
	case ".gif":
		return "image", "image/gif"
	case ".webp":
		return "image", "image/webp"
	case ".svg":
		return "text", "image/svg+xml"
	}
	if len(header) > 0 {
		sniff := http.DetectContentType(header)
		if strings.HasPrefix(sniff, "image/png") || strings.HasPrefix(sniff, "image/jpeg") || strings.HasPrefix(sniff, "image/gif") || strings.HasPrefix(sniff, "image/webp") {
			return "image", sniff
		}
		if bytes.IndexByte(header, 0) < 0 && utf8.Valid(header) {
			return "text", "text/plain; charset=utf-8"
		}
		return "", sniff
	}
	return "text", "text/plain; charset=utf-8"
}

// DeepAssessmentFiles provides a read-only, os.OpenRoot-confined workspace file browser
// across a deep assessment's project workspace and individual intent step directories.
func (h *AgentHandler) DeepAssessmentFiles(c *gin.Context) {
	task, err := h.deepAssessments.Store.Get(c.Param("id"))
	if err != nil {
		deepAssessmentError(c, err)
		return
	}
	scopes := h.resolveAssessmentWorkspaceScopes(task)
	reqScope := strings.TrimSpace(c.Query("scope"))
	if reqScope == "" {
		for _, sc := range scopes {
			if sc.Exists {
				reqScope = sc.Scope
				break
			}
		}
		if reqScope == "" && len(scopes) > 0 {
			reqScope = scopes[0].Scope
		}
	}

	var active *workspaceScopeInfo
	for i := range scopes {
		if scopes[i].Scope == reqScope {
			active = &scopes[i]
			break
		}
	}
	if active == nil || !active.Exists {
		c.JSON(http.StatusOK, gin.H{
			"scopes":       scopes,
			"active_scope": reqScope,
			"path":         "",
			"entries":      []workspaceFileEntry{},
		})
		return
	}

	relPath, err := cleanWorkspaceRelPath(c.Query("path"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	root, err := os.OpenRoot(active.hostDir)
	if err != nil {
		c.JSON(http.StatusOK, gin.H{
			"scopes":       scopes,
			"active_scope": active.Scope,
			"path":         "",
			"entries":      []workspaceFileEntry{},
		})
		return
	}
	defer root.Close()

	info, err := root.Lstat(relPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			c.JSON(http.StatusNotFound, gin.H{"error": "文件或目录不存在"})
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": "无法访问目标路径"})
		return
	}
	if info.Mode()&os.ModeSymlink != 0 {
		c.JSON(http.StatusForbidden, gin.H{"error": "只读文件浏览禁止跟随符号链接"})
		return
	}

	if c.Query("preview") == "1" && !info.IsDir() {
		if !info.Mode().IsRegular() {
			c.JSON(http.StatusBadRequest, gin.H{"error": "仅支持预览普通文件"})
			return
		}
		f, err := root.Open(relPath)
		if err != nil {
			c.JSON(http.StatusNotFound, gin.H{"error": "无法读取文件"})
			return
		}
		defer f.Close()
		head := make([]byte, 512)
		n, _ := io.ReadFull(f, head)
		pKind, mime := detectFilePreviewKind(info.Name(), head[:n])
		_, _ = f.Seek(0, io.SeekStart)

		switch pKind {
		case "image":
			if info.Size() > maxWorkspacePreviewImageBytes {
				c.JSON(http.StatusOK, gin.H{
					"scopes":       scopes,
					"active_scope": active.Scope,
					"path":         filepath.ToSlash(relPath),
					"preview_kind": "too_large",
					"size":         info.Size(),
				})
				return
			}
			raw, err := io.ReadAll(io.LimitReader(f, maxWorkspacePreviewImageBytes+1))
			if err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"error": "读取图片失败"})
				return
			}
			c.JSON(http.StatusOK, gin.H{
				"scopes":       scopes,
				"active_scope": active.Scope,
				"path":         filepath.ToSlash(relPath),
				"name":         info.Name(),
				"size":         info.Size(),
				"modified_at":  info.ModTime().UTC().Format(time.RFC3339),
				"preview_kind": "image",
				"mime_type":    mime,
				"data_uri":     "data:" + mime + ";base64," + base64.StdEncoding.EncodeToString(raw),
			})
			return

		case "text":
			raw, err := io.ReadAll(io.LimitReader(f, maxWorkspacePreviewTextBytes+1))
			if err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"error": "读取文本失败"})
				return
			}
			truncated := len(raw) > maxWorkspacePreviewTextBytes
			if truncated {
				raw = truncateUTF8Bytes(raw, maxWorkspacePreviewTextBytes)
			}
			c.JSON(http.StatusOK, gin.H{
				"scopes":       scopes,
				"active_scope": active.Scope,
				"path":         filepath.ToSlash(relPath),
				"name":         info.Name(),
				"size":         info.Size(),
				"modified_at":  info.ModTime().UTC().Format(time.RFC3339),
				"preview_kind": "text",
				"truncated":    truncated,
				"content":      string(raw),
			})
			return

		default:
			c.JSON(http.StatusOK, gin.H{
				"scopes":       scopes,
				"active_scope": active.Scope,
				"path":         filepath.ToSlash(relPath),
				"name":         info.Name(),
				"size":         info.Size(),
				"modified_at":  info.ModTime().UTC().Format(time.RFC3339),
				"preview_kind": "binary",
				"mime_type":    mime,
			})
			return
		}
	}

	if !info.IsDir() {
		c.JSON(http.StatusBadRequest, gin.H{"error": "目标路径不是目录，如需预览请加 preview=1"})
		return
	}

	dirEntries, err := fs.ReadDir(root.FS(), relPath)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "读取目录失败"})
		return
	}
	entries := make([]workspaceFileEntry, 0, len(dirEntries))
	for _, de := range dirEntries {
		// Skip internal approved script copies and special non-regular/non-dir files (sockets/FIFOs/symlinks).
		if strings.HasPrefix(de.Name(), ".csai-approved-") {
			continue
		}
		typ := de.Type()
		if typ&os.ModeSymlink != 0 || (!de.IsDir() && !typ.IsRegular()) {
			continue
		}
		st, sErr := de.Info()
		if sErr != nil {
			continue
		}
		entryRel := de.Name()
		if relPath != "." {
			entryRel = filepath.Join(relPath, de.Name())
		}
		pKind := ""
		if !de.IsDir() {
			pKind, _ = detectFilePreviewKind(de.Name(), nil)
		}
		entries = append(entries, workspaceFileEntry{
			Name:        de.Name(),
			Path:        filepath.ToSlash(entryRel),
			IsDir:       de.IsDir(),
			Size:        st.Size(),
			ModifiedAt:  st.ModTime().UTC().Format(time.RFC3339),
			PreviewKind: pKind,
		})
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].IsDir != entries[j].IsDir {
			return entries[i].IsDir
		}
		return entries[i].Name < entries[j].Name
	})

	displayPath := ""
	if relPath != "." {
		displayPath = filepath.ToSlash(relPath)
	}
	c.JSON(http.StatusOK, gin.H{
		"scopes":       scopes,
		"active_scope": active.Scope,
		"path":         displayPath,
		"entries":      entries,
	})
}

// DownloadDeepAssessmentFile downloads a single confined workspace file or streams a directory as a UTF-8 safe ZIP archive.
func (h *AgentHandler) DownloadDeepAssessmentFile(c *gin.Context) {
	task, err := h.deepAssessments.Store.Get(c.Param("id"))
	if err != nil {
		deepAssessmentError(c, err)
		return
	}
	scopes := h.resolveAssessmentWorkspaceScopes(task)
	reqScope := strings.TrimSpace(c.Query("scope"))
	var active *workspaceScopeInfo
	for i := range scopes {
		if scopes[i].Scope == reqScope || (reqScope == "" && scopes[i].Exists) {
			active = &scopes[i]
			break
		}
	}
	if active == nil || !active.Exists {
		c.JSON(http.StatusNotFound, gin.H{"error": "工作区目录不存在"})
		return
	}
	relPath, err := cleanWorkspaceRelPath(c.Query("path"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	root, err := os.OpenRoot(active.hostDir)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "无法打开工作区"})
		return
	}
	defer root.Close()

	info, err := root.Lstat(relPath)
	if err != nil || info.Mode()&os.ModeSymlink != 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "文件不存在或属于受限符号链接"})
		return
	}

	wantZip := strings.EqualFold(c.Query("format"), "zip") || info.IsDir()
	if !wantZip {
		if !info.Mode().IsRegular() {
			c.JSON(http.StatusBadRequest, gin.H{"error": "不支持下载特殊非常规文件"})
			return
		}
		f, err := root.Open(relPath)
		if err != nil {
			c.JSON(http.StatusNotFound, gin.H{"error": "打开文件失败"})
			return
		}
		defer f.Close()
		setUTF8AttachmentHeader(c, sanitizeUTF8FileBase(info.Name(), 120))
		c.DataFromReader(http.StatusOK, info.Size(), "application/octet-stream", f, nil)
		return
	}

	zipBase := sanitizeUTF8FileBase(task.Name+"-"+active.Scope, 60)
	if relPath != "." {
		zipBase += "-" + sanitizeUTF8FileBase(filepath.Base(relPath), 40)
	}
	setUTF8AttachmentHeader(c, zipBase+".zip")
	c.Header("Content-Type", "application/zip")
	c.Status(http.StatusOK)

	zw := zip.NewWriter(c.Writer)
	defer zw.Close()

	var totalBytes int64
	fileCount := 0
	_ = fs.WalkDir(root.FS(), relPath, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if d.Name() == ".git" || d.Name() == "node_modules" || strings.HasPrefix(d.Name(), ".csai-approved-") {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		// Skip symlinks, Unix domain sockets, FIFOs, and device files cleanly without aborting ZIP export!
		typ := d.Type()
		if typ&os.ModeSymlink != 0 || d.IsDir() || !typ.IsRegular() {
			return nil
		}
		if fileCount >= maxWorkspaceZipFiles || totalBytes >= maxWorkspaceZipTotalBytes {
			return fs.SkipAll
		}
		st, err := d.Info()
		if err != nil || !st.Mode().IsRegular() || totalBytes+st.Size() > maxWorkspaceZipTotalBytes {
			return nil
		}
		entryName := p
		if relPath != "." {
			if sub, rErr := filepath.Rel(relPath, p); rErr == nil {
				entryName = filepath.Join(filepath.Base(relPath), sub)
			}
		}
		if err := writeConfinedFileToZip(zw, root, p, filepath.ToSlash(entryName), st); err == nil {
			fileCount++
			totalBytes += st.Size()
		}
		return nil
	})
}

// ExportDeepAssessmentEvidenceZIP exports a UTF-8 safe ZIP archive containing:
// 1) Markdown reports for all accessible linked findings + task summary,
// 2) Linked/captured HTTP & MITM request/response evidence records,
// 3) Task, step, and conversation screenshot images (.png/.jpg/.jpeg/.webp/.gif) so evidence screenshots are never lost.
func (h *AgentHandler) ExportDeepAssessmentEvidenceZIP(c *gin.Context) {
	task, err := h.deepAssessments.Store.Get(c.Param("id"))
	if err != nil {
		deepAssessmentError(c, err)
		return
	}
	session, _ := security.CurrentSession(c)

	var vulns []*database.Vulnerability
	if security.SessionHasPermission(c, "vulnerability:read") {
		archived := false
		list, vErr := h.db.ListVulnerabilities(200, 0, database.VulnerabilityListFilter{
			AssessmentID: task.ID,
			Archived:     &archived,
		})
		if vErr == nil {
			vScope := session.ScopeFor("vulnerability:read")
			for _, item := range list {
				if item != nil && h.db.UserCanAccessResource(session.UserID, vScope, "vulnerability", item.ID) {
					vulns = append(vulns, item)
				}
			}
		}
	}

	zipName := sanitizeUTF8FileBase(task.Name+"-evidence", 80) + ".zip"
	setUTF8AttachmentHeader(c, zipName)
	c.Header("Content-Type", "application/zip")
	c.Status(http.StatusOK)

	zw := zip.NewWriter(c.Writer)
	defer zw.Close()

	// 1. Task summary markdown
	var overview bytes.Buffer
	fmt.Fprintf(&overview, "# %s\n\n- ID: `%s`\n- Status: `%s`\n- Updated: `%s`\n\n## Objective\n\n%s\n\n## Summary\n\n%s\n",
		task.Name, task.ID, task.Status, task.UpdatedAt.UTC().Format(time.RFC3339), task.Objective, task.Summary)
	_ = writeBytesToZip(zw, "README.md", overview.Bytes(), task.UpdatedAt)

	// 2. Findings Markdown reports + collect referenced image paths & linked HTTP evidence
	evStore := evidence.Default()
	seenEvidence := map[string]bool{}
	for idx, v := range vulns {
		slug := sanitizeUTF8FileBase(fmt.Sprintf("%02d-%s-%s", idx+1, strings.ToUpper(v.Severity), v.Title), 90)
		md := renderVulnerabilityEvidenceMarkdown(v)
		_ = writeBytesToZip(zw, "findings/"+slug+".md", []byte(md), v.UpdatedAt)

		if evStore != nil {
			recs, lErr := evStore.ListFiltered(c.Request.Context(), evidence.ListFilter{
				Kind:            "http",
				VulnerabilityID: v.ID,
			}, 50, 0)
			if lErr == nil {
				for _, r := range recs {
					if seenEvidence[r.ID] {
						continue
					}
					seenEvidence[r.ID] = true
					if full, gErr := evStore.Get(c.Request.Context(), r.ID, true); gErr == nil {
						red := evidence.Redacted(full)
						_ = writeBytesToZip(zw, "http-evidence/"+red.ID+".txt", formatEvidenceTextDump(red), time.Now().UTC())
					}
				}
			}
		}
	}

	// Also include up to 30 direct HTTP/MITM records captured on the assessment itself
	if evStore != nil && security.SessionHasPermission(c, "monitor:read") {
		recs, lErr := evStore.ListFiltered(c.Request.Context(), evidence.ListFilter{
			Kind:         "http",
			AssessmentID: task.ID,
		}, 30, 0)
		if lErr == nil {
			for _, r := range recs {
				if seenEvidence[r.ID] {
					continue
				}
				seenEvidence[r.ID] = true
				if full, gErr := evStore.Get(c.Request.Context(), r.ID, true); gErr == nil {
					red := evidence.Redacted(full)
					_ = writeBytesToZip(zw, "http-evidence/"+red.ID+".txt", formatEvidenceTextDump(red), time.Now().UTC())
				}
			}
		}
	}

	// 3. Collect task & step screenshots across all workspace scopes and chat_uploads
	h.bundleTaskAndConversationScreenshots(zw, task, vulns)
}

func (h *AgentHandler) bundleTaskAndConversationScreenshots(zw *zip.Writer, task *deepassessment.Task, vulns []*database.Vulnerability) {
	seenZipNames := map[string]bool{}
	var screenshotTotal int64

	addDirImages := func(hostDir, prefix string) {
		if screenshotTotal >= maxWorkspaceZipTotalBytes {
			return
		}
		root, err := os.OpenRoot(hostDir)
		if err != nil {
			return
		}
		defer root.Close()
		_ = fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return nil
			}
			if d.IsDir() {
				if d.Name() == ".git" || d.Name() == "node_modules" {
					return fs.SkipDir
				}
				return nil
			}
			if d.Type()&os.ModeSymlink != 0 || !d.Type().IsRegular() || !isScreenshotImageFilename(d.Name()) {
				return nil
			}
			st, iErr := d.Info()
			if iErr != nil || st.Size() <= 0 || st.Size() > maxEvidenceScreenshotBytes || screenshotTotal+st.Size() > maxWorkspaceZipTotalBytes {
				return nil
			}
			zipPath := "screenshots/" + prefix + "/" + sanitizeUTF8ZipRelPath(filepath.ToSlash(p))
			if seenZipNames[zipPath] {
				return nil
			}
			if writeConfinedFileToZip(zw, root, p, zipPath, st) == nil {
				seenZipNames[zipPath] = true
				screenshotTotal += st.Size()
			}
			return nil
		})
	}

	for _, sc := range h.resolveAssessmentWorkspaceScopes(task) {
		if sc.Exists {
			addDirImages(sc.hostDir, sanitizeUTF8FileBase(sc.Scope, 40))
		}
	}

	// Check chat_uploads for conversations associated with findings or task steps
	convIDs := map[string]bool{}
	for _, v := range vulns {
		if strings.TrimSpace(v.ConversationID) != "" {
			convIDs[strings.TrimSpace(v.ConversationID)] = true
		}
	}
	for _, st := range task.Steps {
		if strings.TrimSpace(st.ConversationID) != "" {
			convIDs[strings.TrimSpace(st.ConversationID)] = true
		}
	}
	if len(convIDs) > 0 {
		uploadsBase, _ := filepath.Abs("chat_uploads")
		if dateDirs, err := os.ReadDir(uploadsBase); err == nil {
			for _, dd := range dateDirs {
				if !dd.IsDir() {
					continue
				}
				for cid := range convIDs {
					cand := filepath.Join(uploadsBase, dd.Name(), cid)
					if st, sErr := os.Stat(cand); sErr == nil && st.IsDir() {
						addDirImages(cand, "uploads-"+sanitizeUTF8FileBase(cid, 24))
					}
				}
			}
		}
	}
}

func isScreenshotImageFilename(name string) bool {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".png", ".jpg", ".jpeg", ".webp", ".gif":
		return true
	default:
		return false
	}
}

func renderVulnerabilityEvidenceMarkdown(v *database.Vulnerability) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# %s\n\n", v.Title)
	fmt.Fprintf(&b, "- **ID**: `%s`\n- **Severity**: `%s`\n- **Status**: `%s`\n", v.ID, v.Severity, v.Status)
	if v.Type != "" {
		fmt.Fprintf(&b, "- **Type**: `%s`\n", v.Type)
	}
	if v.Target != "" {
		fmt.Fprintf(&b, "- **Target**: `%s`\n", v.Target)
	}
	if v.Description != "" {
		fmt.Fprintf(&b, "\n## Description\n\n%s\n", v.Description)
	}
	if v.ReproSteps != "" {
		fmt.Fprintf(&b, "\n## Reproduction Steps\n\n%s\n", v.ReproSteps)
	}
	if v.Evidence != "" {
		fmt.Fprintf(&b, "\n## Evidence / PoC\n\n%s\n", v.Evidence)
	}
	if v.Impact != "" {
		fmt.Fprintf(&b, "\n## Impact\n\n%s\n", v.Impact)
	}
	if v.Recommendation != "" {
		fmt.Fprintf(&b, "\n## Recommendation\n\n%s\n", v.Recommendation)
	}
	return b.String()
}

func formatEvidenceTextDump(r evidence.Record) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "Evidence-ID: %s\nSource: %s\nCreated-At: %s\nURL: %s\nStatus: %d\n", r.ID, r.Source, r.CreatedAt, r.URL, r.Status)
	if r.Provenance != nil && r.Provenance.Note != "" {
		fmt.Fprintf(&b, "Provenance: %s (%s)\n", r.Provenance.CaptureMode, r.Provenance.Note)
	}
	b.WriteString("\n=== REQUEST ===\n")
	fmt.Fprintf(&b, "%s %s\n", r.Method, r.URL)
	if r.Payload != nil {
		for k, vs := range r.Payload.RequestHeaders {
			for _, v := range vs {
				fmt.Fprintf(&b, "%s: %s\n", k, v)
			}
		}
		b.WriteByte('\n')
		b.Write(r.Payload.Request)
		b.WriteString("\n\n=== RESPONSE ===\n")
		fmt.Fprintf(&b, "HTTP %d\n", r.Status)
		for k, vs := range r.Payload.ResponseHeaders {
			for _, v := range vs {
				fmt.Fprintf(&b, "%s: %s\n", k, v)
			}
		}
		b.WriteByte('\n')
		b.Write(r.Payload.Response)
	}
	return b.Bytes()
}

var unsafeFilenameCharsRe = regexp.MustCompile(`[<>:"/\\|?*\x00-\x1f]+`)

// sanitizeUTF8FileBase cleans dangerous filesystem characters and truncates strictly on
// valid UTF-8 rune boundaries so multi-byte Chinese/Russian/Arabic filenames never lose
// UTF-8 validity or corrupt ZIP UTF-8 flags (#211).
func sanitizeUTF8FileBase(raw string, maxRunes int) string {
	cleaned := unsafeFilenameCharsRe.ReplaceAllString(strings.TrimSpace(raw), "_")
	cleaned = strings.Trim(cleaned, "._ ")
	if cleaned == "" {
		return "artifact"
	}
	if !utf8.ValidString(cleaned) {
		cleaned = strings.ToValidUTF8(cleaned, "_")
	}
	rs := []rune(cleaned)
	if maxRunes > 0 && len(rs) > maxRunes {
		cleaned = strings.Trim(string(rs[:maxRunes]), "._ ")
	}
	if cleaned == "" {
		return "artifact"
	}
	return cleaned
}

func sanitizeUTF8ZipRelPath(slashPath string) string {
	parts := strings.Split(slashPath, "/")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p == "" || p == "." || p == ".." {
			continue
		}
		out = append(out, sanitizeUTF8FileBase(p, 100))
	}
	if len(out) == 0 {
		return "file"
	}
	return strings.Join(out, "/")
}

func truncateUTF8Bytes(b []byte, maxBytes int) []byte {
	if len(b) <= maxBytes {
		return b
	}
	b = b[:maxBytes]
	for len(b) > 0 && !utf8.Valid(b) {
		b = b[:len(b)-1]
	}
	return b
}

func setUTF8AttachmentHeader(c *gin.Context, filename string) {
	asciiFallback := "download"
	if ext := filepath.Ext(filename); ext != "" {
		asciiFallback += ext
	}
	encoded := url.PathEscape(filename)
	c.Header("Content-Disposition", fmt.Sprintf(`attachment; filename=%q; filename*=UTF-8''%s`, asciiFallback, encoded))
}

func writeConfinedFileToZip(zw *zip.Writer, root *os.Root, relOSPath, zipEntryPath string, st fs.FileInfo) error {
	f, err := root.Open(relOSPath)
	if err != nil {
		return err
	}
	defer f.Close()
	hdr, err := zip.FileInfoHeader(st)
	if err != nil {
		return err
	}
	hdr.Name = zipEntryPath
	hdr.Method = zip.Deflate
	hdr.NonUTF8 = false
	w, err := zw.CreateHeader(hdr)
	if err != nil {
		return err
	}
	_, err = io.Copy(w, io.LimitReader(f, st.Size()+1))
	return err
}

func writeBytesToZip(zw *zip.Writer, zipEntryPath string, data []byte, modTime time.Time) error {
	if modTime.IsZero() {
		modTime = time.Now().UTC()
	}
	hdr := &zip.FileHeader{
		Name:     zipEntryPath,
		Method:   zip.Deflate,
		Modified: modTime.UTC(),
		NonUTF8:  false,
	}
	w, err := zw.CreateHeader(hdr)
	if err != nil {
		return err
	}
	_, err = w.Write(data)
	return err
}

var _ = context.Background
var _ = sql.ErrNoRows
