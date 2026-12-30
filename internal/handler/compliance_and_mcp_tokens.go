package handler

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"cyberstrike-ai/internal/audit"
	"cyberstrike-ai/internal/authctx"
	"cyberstrike-ai/internal/database"
	"cyberstrike-ai/internal/project"
	"cyberstrike-ai/internal/security"

	"github.com/gin-gonic/gin"
	"gopkg.in/yaml.v3"
)

type complianceRedlineUpdateRequest struct {
	Enabled                     bool `json:"enabled"`
	ConfirmLaws                 bool `json:"confirm_laws"`
	ConfirmWrittenAuthorization bool `json:"confirm_written_authorization"`
	ConfirmOperatorLiability    bool `json:"confirm_operator_liability"`
}

func (h *ConfigHandler) GetComplianceRedline(c *gin.Context) {
	h.mu.RLock()
	sec := h.config.Security
	h.mu.RUnlock()
	c.JSON(http.StatusOK, gin.H{
		"enabled":            sec.ProhibitedTargetsRedlineEffective(),
		"legal_confirmed_at": sec.ProhibitedTargetsLegalConfirmedAt,
		"confirmed_by":       sec.ProhibitedTargetsConfirmedBy,
	})
}

func (h *ConfigHandler) UpdateComplianceRedline(c *gin.Context) {
	var req complianceRedlineUpdateRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "无效的合规红线配置请求"})
		return
	}
	if !req.Enabled {
		if !req.ConfirmLaws || !req.ConfirmWrittenAuthorization || !req.ConfirmOperatorLiability {
			c.JSON(http.StatusBadRequest, gin.H{
				"error": "关闭敏感目标合规禁测红线前，必须完整勾选法律法规知悉、事前书面授权及操作者责任自担三项确认声明",
			})
			return
		}
	}

	sess, _ := security.CurrentSession(c)
	actor := strings.TrimSpace(sess.Username)
	if actor == "" {
		actor = strings.TrimSpace(sess.UserID)
	}
	confirmedAt := ""
	confirmedBy := ""
	if !req.Enabled {
		confirmedAt = time.Now().UTC().Format(time.RFC3339)
		confirmedBy = actor
	}

	h.mu.Lock()
	defer h.mu.Unlock()

	if h.configPath != "" {
		if err := h.saveComplianceRedlineYAML(req.Enabled, confirmedAt, confirmedBy); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "保存合规红线配置失败"})
			return
		}
	}

	enabledVal := req.Enabled
	h.config.Security.ProhibitedTargetsEnabled = &enabledVal
	h.config.Security.ProhibitedTargetsLegalConfirmedAt = confirmedAt
	h.config.Security.ProhibitedTargetsConfirmedBy = confirmedBy
	project.SetProhibitedTargetsRedlineEnabled(req.Enabled)

	if h.audit != nil {
		lvl := "info"
		msg := "已开启敏感目标合规禁测红线"
		if !req.Enabled {
			lvl = "warn"
			msg = "已在勾选法律合规声明后关闭敏感目标合规禁测红线"
		}
		h.audit.Record(c, audit.Entry{
			Level:    lvl,
			Category: "config",
			Action:   "compliance_redline",
			Result:   "success",
			Message:  msg,
			Detail: map[string]interface{}{
				"enabled":            req.Enabled,
				"legal_confirmed_at": confirmedAt,
				"confirmed_by":       confirmedBy,
			},
		})
	}

	c.JSON(http.StatusOK, gin.H{
		"enabled":            req.Enabled,
		"legal_confirmed_at": confirmedAt,
		"confirmed_by":       confirmedBy,
	})
}

func (h *ConfigHandler) saveComplianceRedlineYAML(enabled bool, confirmedAt, confirmedBy string) error {
	configFileMu.Lock()
	defer configFileMu.Unlock()

	root, err := loadYAMLDocument(h.configPath)
	if err != nil {
		return err
	}
	secMap := ensureMap(root.Content[0], "security")
	setYAMLScalarField(secMap, "prohibited_targets_enabled", "!!bool", strconv.FormatBool(enabled))
	setYAMLScalarField(secMap, "prohibited_targets_legal_confirmed_at", "!!str", confirmedAt)
	setYAMLScalarField(secMap, "prohibited_targets_confirmed_by", "!!str", confirmedBy)

	data, err := yaml.Marshal(root)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(h.configPath), ".compliance-redline-*.yaml")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err = tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), h.configPath)
}

func setYAMLScalarField(mapNode *yaml.Node, key, tag, val string) {
	if mapNode == nil || mapNode.Kind != yaml.MappingNode {
		return
	}
	for i := 0; i+1 < len(mapNode.Content); i += 2 {
		if mapNode.Content[i].Value == key {
			mapNode.Content[i+1].Kind = yaml.ScalarNode
			mapNode.Content[i+1].Tag = tag
			mapNode.Content[i+1].Value = val
			return
		}
	}
	mapNode.Content = append(mapNode.Content,
		&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key},
		&yaml.Node{Kind: yaml.ScalarNode, Tag: tag, Value: val},
	)
}

// MCPTokenHandler manages external scoped /mcp access tokens and their invocation audit trail.
type MCPTokenHandler struct {
	db    *database.DB
	audit *audit.Service
}

func NewMCPTokenHandler(db *database.DB, auditSvc *audit.Service) *MCPTokenHandler {
	return &MCPTokenHandler{db: db, audit: auditSvc}
}

func (h *MCPTokenHandler) ListTokens(c *gin.Context) {
	sess, ok := security.CurrentSession(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "未登录"})
		return
	}
	includeAll := sess.ScopeFor("mcp:read") == database.RBACScopeAll && sess.Permissions["rbac:read"]
	items, err := h.db.ListExternalMCPTokens(sess.UserID, includeAll)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "读取 MCP 访问令牌列表失败"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"tokens": items})
}

func (h *MCPTokenHandler) CreateToken(c *gin.Context) {
	sess, ok := security.CurrentSession(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "未登录"})
		return
	}
	if !sess.Permissions["mcp:execute"] {
		c.JSON(http.StatusForbidden, gin.H{"error": "当前账号缺少 mcp:execute 权限，无法签发外部 MCP 访问令牌"})
		return
	}
	var req struct {
		Name              string   `json:"name"`
		Scopes            []string `json:"scopes"`
		AllowedProjectIDs []string `json:"allowed_project_ids"`
		AllowedCIDRs      []string `json:"allowed_cidrs"`
		MaxTasks          int      `json:"max_tasks"`
		ExpiresInDays     int      `json:"expires_in_days"`
		ExpiresAt         string   `json:"expires_at"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "无效的令牌创建参数"})
		return
	}

	// Privilege escalation check: user can only delegate permissions they hold themselves!
	for _, sc := range req.Scopes {
		sc = strings.TrimSpace(sc)
		if sc == "" {
			continue
		}
		if _, known := security.PermissionCatalog[sc]; !known {
			c.JSON(http.StatusBadRequest, gin.H{"error": "未知的权限范围: " + sc})
			return
		}
		if !sess.Permissions[sc] {
			c.JSON(http.StatusForbidden, gin.H{"error": "不能授予超出当前账号自身拥有的权限: " + sc})
			return
		}
	}
	for _, pid := range req.AllowedProjectIDs {
		pid = strings.TrimSpace(pid)
		if pid == "" {
			continue
		}
		if !sess.Permissions["project:read"] || !h.db.UserCanAccessResource(sess.UserID, sess.ScopeFor("project:read"), "project", pid) {
			c.JSON(http.StatusForbidden, gin.H{"error": "无权绑定项目: " + pid})
			return
		}
	}

	var expPtr *time.Time
	if strings.TrimSpace(req.ExpiresAt) != "" {
		parsed, err := time.Parse(time.RFC3339, strings.TrimSpace(req.ExpiresAt))
		if err != nil || !parsed.After(time.Now()) {
			c.JSON(http.StatusBadRequest, gin.H{"error": "expires_at 必须为未来的 RFC3339 时间"})
			return
		}
		expPtr = &parsed
	} else if req.ExpiresInDays > 0 {
		if req.ExpiresInDays > 3650 {
			c.JSON(http.StatusBadRequest, gin.H{"error": "有效期不能超过 3650 天"})
			return
		}
		exp := time.Now().UTC().AddDate(0, 0, req.ExpiresInDays)
		expPtr = &exp
	}

	tok, rawSecret, err := h.db.CreateExternalMCPToken(database.ExternalMCPTokenCreateInput{
		Name:              req.Name,
		OwnerUserID:       sess.UserID,
		OwnerUsername:     sess.Username,
		Scopes:            req.Scopes,
		AllowedProjectIDs: req.AllowedProjectIDs,
		AllowedCIDRs:      req.AllowedCIDRs,
		MaxTasks:          req.MaxTasks,
		ExpiresAt:         expPtr,
	})
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if h.audit != nil {
		h.audit.Record(c, audit.Entry{
			Category: "mcp", Action: "create_external_token", Result: "success",
			ResourceType: "mcp_token", ResourceID: tok.ID,
			Message: "创建外部受控 MCP 访问令牌: " + tok.Name,
			Detail:  map[string]interface{}{"scopes": tok.Scopes, "allowed_project_ids": tok.AllowedProjectIDs, "allowed_cidrs": tok.AllowedCIDRs, "max_tasks": tok.MaxTasks},
		})
	}
	c.JSON(http.StatusCreated, gin.H{
		"token":     tok,
		"raw_token": rawSecret,
	})
}

func (h *MCPTokenHandler) RevokeToken(c *gin.Context) {
	sess, ok := security.CurrentSession(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "未登录"})
		return
	}
	id := strings.TrimSpace(c.Param("id"))
	allowAny := sess.ScopeFor("mcp:write") == database.RBACScopeAll && sess.Permissions["rbac:write"]
	if err := h.db.RevokeExternalMCPToken(id, sess.UserID, allowAny); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusNotFound, gin.H{"error": "令牌不存在或无权操作"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "吊销令牌失败"})
		return
	}
	if h.audit != nil {
		h.audit.Record(c, audit.Entry{Category: "mcp", Action: "revoke_external_token", Result: "success", ResourceType: "mcp_token", ResourceID: id, Message: "吊销外部 MCP 访问令牌"})
	}
	c.JSON(http.StatusOK, gin.H{"revoked": true})
}

func (h *MCPTokenHandler) DeleteToken(c *gin.Context) {
	sess, ok := security.CurrentSession(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "未登录"})
		return
	}
	id := strings.TrimSpace(c.Param("id"))
	allowAny := sess.ScopeFor("mcp:write") == database.RBACScopeAll && sess.Permissions["rbac:write"]
	if err := h.db.DeleteExternalMCPToken(id, sess.UserID, allowAny); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusNotFound, gin.H{"error": "令牌不存在或无权操作"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "删除令牌失败"})
		return
	}
	if h.audit != nil {
		h.audit.Record(c, audit.Entry{Category: "mcp", Action: "delete_external_token", Result: "success", ResourceType: "mcp_token", ResourceID: id, Message: "删除外部 MCP 访问令牌"})
	}
	c.JSON(http.StatusOK, gin.H{"deleted": true})
}

func (h *MCPTokenHandler) ListAudit(c *gin.Context) {
	sess, ok := security.CurrentSession(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "未登录"})
		return
	}
	includeAll := sess.ScopeFor("mcp:read") == database.RBACScopeAll && sess.Permissions["rbac:read"]
	tokenID := strings.TrimSpace(c.Query("token_id"))
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "50"))
	offset, _ := strconv.Atoi(c.DefaultQuery("offset", "0"))
	items, err := h.db.ListExternalMCPTokenAudit(sess.UserID, includeAll, tokenID, limit, offset)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "读取 MCP 令牌审计记录失败"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": items})
}

// ExtractScopedExternalMCPToken returns a raw `csai_mcp_*` token from Authorization Bearer
// or X-MCP-Token header if present. It never reads browser cookies.
func ExtractScopedExternalMCPToken(r *http.Request) string {
	if r == nil {
		return ""
	}
	if auth := strings.TrimSpace(r.Header.Get("Authorization")); len(auth) > 7 && strings.EqualFold(auth[:7], "Bearer ") {
		cand := strings.TrimSpace(auth[7:])
		if strings.HasPrefix(cand, database.ExternalMCPTokenPrefix) {
			return cand
		}
	}
	if hdr := strings.TrimSpace(r.Header.Get("X-MCP-Token")); strings.HasPrefix(hdr, database.ExternalMCPTokenPrefix) {
		return hdr
	}
	return ""
}

func extractHTTPClientIP(r *http.Request) string {
	if r == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err != nil {
		host = strings.TrimSpace(r.RemoteAddr)
	}
	// Only trust X-Forwarded-For / X-Real-IP when immediate peer is loopback/private reverse proxy.
	parsedPeer := net.ParseIP(strings.Trim(host, "[]"))
	if parsedPeer != nil && (parsedPeer.IsLoopback() || parsedPeer.IsPrivate()) {
		if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
			first, _, _ := strings.Cut(xff, ",")
			if cand := strings.TrimSpace(first); net.ParseIP(cand) != nil {
				return cand
			}
		}
		if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); net.ParseIP(xri) != nil {
			return xri
		}
	}
	return host
}

func peekJSONRPCMethodAndTool(r *http.Request) (rpcMethod, toolName string) {
	if r == nil || r.Body == nil || r.Method != http.MethodPost {
		return r.Method, ""
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 512*1024))
	if err != nil {
		r.Body = io.NopCloser(bytes.NewReader(raw))
		return "", ""
	}
	r.Body = io.NopCloser(io.MultiReader(bytes.NewReader(raw), r.Body))
	var env struct {
		Method string `json:"method"`
		Params struct {
			Name string `json:"name"`
		} `json:"params"`
	}
	if json.Unmarshal(raw, &env) == nil {
		return strings.TrimSpace(env.Method), strings.TrimSpace(env.Params.Name)
	}
	return "", ""
}

// AuthenticateScopedMCPHTTPRequest validates a `csai_mcp_*` request, records an audit row,
// and returns an enriched *http.Request carrying Principal + MCPTokenClaims.
func AuthenticateScopedMCPHTTPRequest(db *database.DB, r *http.Request, rawToken string) (*http.Request, int, string) {
	if db == nil {
		return nil, http.StatusServiceUnavailable, "database unavailable"
	}
	clientIP := extractHTTPClientIP(r)
	rpcMethod, toolName := peekJSONRPCMethodAndTool(r)
	authed, reasonCode, err := db.AuthenticateExternalMCPToken(rawToken, clientIP)
	if err != nil {
		entry := database.ExternalMCPTokenAuditEntry{
			ClientIP:   clientIP,
			RPCMethod:  rpcMethod,
			ToolName:   toolName,
			Allowed:    false,
			DenyReason: reasonCode + ": " + err.Error(),
		}
		if authed != nil {
			entry.TokenID = authed.Token.ID
			entry.TokenName = authed.Token.Name
			entry.OwnerUserID = authed.Token.OwnerUserID
		}
		db.RecordExternalMCPTokenAudit(entry)
		status := http.StatusUnauthorized
		if reasonCode == "ip_not_allowed" || reasonCode == "missing_mcp_execute" {
			status = http.StatusForbidden
		}
		return nil, status, err.Error()
	}

	db.RecordExternalMCPTokenAudit(database.ExternalMCPTokenAuditEntry{
		TokenID:     authed.Token.ID,
		TokenName:   authed.Token.Name,
		OwnerUserID: authed.Token.OwnerUserID,
		ClientIP:    clientIP,
		RPCMethod:   rpcMethod,
		ToolName:    toolName,
		Allowed:     true,
	})

	allowedProj := make(map[string]bool, len(authed.Token.AllowedProjectIDs))
	for _, pid := range authed.Token.AllowedProjectIDs {
		allowedProj[pid] = true
	}
	tokID := authed.Token.ID
	claims := authctx.MCPTokenClaims{
		TokenID:           tokID,
		TokenName:         authed.Token.Name,
		AllowedProjectIDs: allowedProj,
		MaxTasks:          authed.Token.MaxTasks,
		ConsumeTaskQuota: func() error {
			return db.ConsumeExternalMCPTokenTaskQuota(tokID)
		},
	}
	principal := authctx.NewPrincipalWithScopes(
		authed.Token.OwnerUserID,
		authed.Token.OwnerUsername,
		authed.Scope,
		authed.EffectivePerms,
		authed.PermissionScopes,
	)
	ctx := authctx.WithPrincipal(r.Context(), principal)
	ctx = authctx.WithMCPTokenClaims(ctx, claims)
	return r.WithContext(ctx), http.StatusOK, ""
}
