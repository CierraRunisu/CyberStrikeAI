package handler

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"

	"cyberstrike-ai/internal/database"
	"cyberstrike-ai/internal/knowledge"
	"cyberstrike-ai/internal/security"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

const (
	maxProjectCategories = 32
	maxProjectPins       = 16
	projectPreviewLimit  = 4096
)

type projectKnowledgeView struct {
	*knowledge.ProjectReferences
	Enabled        bool  `json:"enabled"`
	CanEdit        bool  `json:"can_edit"`
	Version        int64 `json:"version"`
	PreviewLimit   int   `json:"preview_limit"`
	MaxCategories  int   `json:"max_categories"`
	MaxPinnedItems int   `json:"max_pinned_items"`
}

// RegisterProjectKnowledgeRoutes belongs under the protected /api group. The
// project middleware checks the request's project scope. PUT returns previews
// too, so it must also satisfy the (possibly narrower) project read scope.
func RegisterProjectKnowledgeRoutes(protected *gin.RouterGroup, current func() *KnowledgeHandler) {
	const path = "/projects/:id/knowledge"
	handle := func(c *gin.Context) {
		c.Header("Cache-Control", "no-store")
		h := current()
		if h == nil || h.manager == nil {
			if c.Request.Method == http.MethodGet {
				c.JSON(http.StatusOK, gin.H{"enabled": false})
			} else {
				c.JSON(http.StatusServiceUnavailable, gin.H{"error": "知识库未启用"})
			}
			return
		}
		h.projectKnowledge(c)
	}
	readKB := security.RequirePermission("knowledge:read")
	protected.GET(path, readKB, handle)
	protected.PUT(path, readKB, security.RequirePermission("project:read"), handle)
}

func (h *KnowledgeHandler) projectKnowledge(c *gin.Context) {
	id := c.Param("id")
	session, _ := security.CurrentSession(c)
	write := c.Request.Method == http.MethodPut
	if write && !h.db.UserCanAccessResource(session.UserID, session.ScopeFor("project:read"), "project", id) {
		c.JSON(http.StatusForbidden, gin.H{"error": "无权读取该项目"})
		return
	}
	current, err := h.db.GetProjectKnowledge(id)
	if err != nil {
		h.projectKnowledgeError(c, err)
		return
	}
	canEdit := !current.Archived && security.SessionHasPermission(c, "project:write") &&
		h.db.UserCanAccessResource(session.UserID, session.ScopeFor("project:write"), "project", id)
	next := *current
	if write {
		if current.Archived {
			h.projectKnowledgeError(c, database.ErrProjectKnowledgeArchived)
			return
		}
		if !canEdit {
			c.JSON(http.StatusForbidden, gin.H{"error": "无权修改该项目"})
			return
		}
		next, err = readProjectKnowledgeUpdate(c)
		if err != nil {
			h.projectKnowledgeError(c, err)
			return
		}
		if next.Version != current.Version {
			h.projectKnowledgeError(c, database.ErrProjectKnowledgeConflict)
			return
		}
	}
	// Resolve against the shared library before committing. A failed lookup
	// must not turn a temporary library outage into a destructive empty save.
	refs, err := h.manager.ProjectReferences(c.Request.Context(), next.Categories, next.PinnedItemIDs, projectPreviewLimit)
	if err != nil {
		h.projectKnowledgeError(c, err)
		return
	}
	if write {
		// Retain stale references until the user explicitly unlinks them.
		for _, category := range refs.Categories {
			if category.Missing && !slices.Contains(current.Categories, category.Category) {
				c.JSON(http.StatusBadRequest, gin.H{"error": "新增的知识目录不存在，请刷新后重试"})
				return
			}
		}
		for _, item := range refs.PinnedItems {
			if item.Missing && !slices.Contains(current.PinnedItemIDs, item.ID) {
				c.JSON(http.StatusBadRequest, gin.H{"error": "新增的置顶文档不存在，请刷新后重试"})
				return
			}
		}
		saved, err := h.db.ReplaceProjectKnowledge(id, next)
		if err != nil {
			h.projectKnowledgeError(c, err)
			return
		}
		next = *saved
		if h.audit != nil {
			h.audit.RecordOK(c, "project", "update_project_knowledge", "更新项目知识关联", "project", id,
				gin.H{"version": next.Version, "categories": len(next.Categories), "pins": len(next.PinnedItemIDs)})
		}
	}
	c.JSON(http.StatusOK, projectKnowledgeView{
		ProjectReferences: refs, Enabled: true, CanEdit: canEdit, Version: next.Version,
		PreviewLimit: projectPreviewLimit, MaxCategories: maxProjectCategories, MaxPinnedItems: maxProjectPins,
	})
}

func readProjectKnowledgeUpdate(c *gin.Context) (database.ProjectKnowledge, error) {
	// An empty list explicitly clears links. Missing or null lists must not.
	var body struct {
		Version       *int64   `json:"version"`
		Categories    []string `json:"categories"`
		PinnedItemIDs []string `json:"pinned_item_ids"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(c.Writer, c.Request.Body, 64<<10))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&body); err != nil || decoder.Decode(new(any)) != io.EOF ||
		body.Version == nil || body.Categories == nil || body.PinnedItemIDs == nil ||
		len(body.Categories) > maxProjectCategories || len(body.PinnedItemIDs) > maxProjectPins {
		return database.ProjectKnowledge{}, database.ErrInvalidProjectKnowledge
	}
	return database.ProjectKnowledge{
		Version: *body.Version, Categories: body.Categories, PinnedItemIDs: body.PinnedItemIDs,
	}.Normalized()
}

func (h *KnowledgeHandler) projectKnowledgeError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, database.ErrProjectNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": "项目不存在"})
	case errors.Is(err, database.ErrInvalidProjectKnowledge):
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
	case errors.Is(err, database.ErrProjectKnowledgeConflict), errors.Is(err, database.ErrProjectKnowledgeArchived):
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
	default:
		h.logger.Error("访问项目知识失败", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "访问项目知识失败"})
	}
}
