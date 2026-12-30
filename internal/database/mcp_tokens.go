package database

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/google/uuid"
)

const ExternalMCPTokenPrefix = "csai_mcp_"

type ExternalMCPToken struct {
	ID                string     `json:"id"`
	Name              string     `json:"name"`
	TokenPrefix       string     `json:"token_prefix"`
	OwnerUserID       string     `json:"owner_user_id"`
	OwnerUsername     string     `json:"owner_username"`
	Scopes            []string   `json:"scopes"`
	AllowedProjectIDs []string   `json:"allowed_project_ids"`
	AllowedCIDRs      []string   `json:"allowed_cidrs"`
	MaxTasks          int        `json:"max_tasks"`
	TasksCreated      int        `json:"tasks_created"`
	CallCount         int        `json:"call_count"`
	LastUsedAt        *time.Time `json:"last_used_at,omitempty"`
	LastUsedIP        string     `json:"last_used_ip,omitempty"`
	ExpiresAt         *time.Time `json:"expires_at,omitempty"`
	RevokedAt         *time.Time `json:"revoked_at,omitempty"`
	CreatedAt         time.Time  `json:"created_at"`
}

type ExternalMCPTokenCreateInput struct {
	Name              string
	OwnerUserID       string
	OwnerUsername     string
	Scopes            []string
	AllowedProjectIDs []string
	AllowedCIDRs      []string
	MaxTasks          int
	ExpiresAt         *time.Time
}

type ExternalMCPTokenAuditEntry struct {
	ID          string    `json:"id"`
	TokenID     string    `json:"token_id"`
	TokenName   string    `json:"token_name"`
	OwnerUserID string    `json:"owner_user_id"`
	ClientIP    string    `json:"client_ip"`
	RPCMethod   string    `json:"rpc_method"`
	ToolName    string    `json:"tool_name"`
	Allowed     bool      `json:"allowed"`
	DenyReason  string    `json:"deny_reason,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
}

type AuthenticatedExternalMCPToken struct {
	Token            ExternalMCPToken
	EffectivePerms   map[string]bool
	PermissionScopes map[string]string
	Scope            string
}

// ValidateAndNormalizeCIDRs validates IP literals or CIDR prefixes (IPv4/IPv6).
func ValidateAndNormalizeCIDRs(raw []string) ([]string, error) {
	out := make([]string, 0, len(raw))
	seen := make(map[string]bool, len(raw))
	for _, item := range raw {
		s := strings.TrimSpace(item)
		if s == "" {
			continue
		}
		var canonical string
		if strings.Contains(s, "/") {
			pfx, err := netip.ParsePrefix(s)
			if err != nil {
				return nil, fmt.Errorf("无效的 CIDR 网段 %q", s)
			}
			canonical = pfx.Masked().String()
		} else {
			addr, err := netip.ParseAddr(s)
			if err != nil {
				return nil, fmt.Errorf("无效的 IP 地址 %q", s)
			}
			addr = addr.Unmap()
			bits := 128
			if addr.Is4() {
				bits = 32
			}
			canonical = netip.PrefixFrom(addr, bits).String()
		}
		if !seen[canonical] {
			seen[canonical] = true
			out = append(out, canonical)
		}
	}
	return out, nil
}

func clientIPMatchesCIDRs(clientIP string, cidrs []string) bool {
	if len(cidrs) == 0 {
		return true
	}
	host := strings.TrimSpace(clientIP)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	for _, raw := range cidrs {
		pfx, pErr := netip.ParsePrefix(raw)
		if pErr == nil && pfx.Contains(addr) {
			return true
		}
	}
	return false
}

func hashExternalMCPToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func (db *DB) CreateExternalMCPToken(in ExternalMCPTokenCreateInput) (*ExternalMCPToken, string, error) {
	name := strings.TrimSpace(in.Name)
	if name == "" || len(name) > 120 {
		return nil, "", errors.New("令牌名称须为 1–120 个字符")
	}
	if strings.TrimSpace(in.OwnerUserID) == "" {
		return nil, "", errors.New("缺少令牌所属用户")
	}
	if in.MaxTasks < 0 || in.MaxTasks > 100000 {
		return nil, "", errors.New("任务配额上限无效")
	}
	cidrs, err := ValidateAndNormalizeCIDRs(in.AllowedCIDRs)
	if err != nil {
		return nil, "", err
	}
	scopes := make([]string, 0, len(in.Scopes)+1)
	seenScope := map[string]bool{"mcp:execute": true}
	scopes = append(scopes, "mcp:execute")
	for _, sc := range in.Scopes {
		sc = strings.TrimSpace(sc)
		if sc != "" && !seenScope[sc] {
			seenScope[sc] = true
			scopes = append(scopes, sc)
		}
	}
	projIDs := make([]string, 0, len(in.AllowedProjectIDs))
	seenProj := map[string]bool{}
	for _, pid := range in.AllowedProjectIDs {
		pid = strings.TrimSpace(pid)
		if pid != "" && !seenProj[pid] {
			seenProj[pid] = true
			projIDs = append(projIDs, pid)
		}
	}

	var randBytes [24]byte
	if _, err := rand.Read(randBytes[:]); err != nil {
		return nil, "", err
	}
	rawToken := ExternalMCPTokenPrefix + hex.EncodeToString(randBytes[:])
	tokenPrefix := rawToken[:17]
	tokenHash := hashExternalMCPToken(rawToken)

	id := uuid.NewString()
	now := time.Now().UTC()
	scopesJSON, _ := json.Marshal(scopes)
	projsJSON, _ := json.Marshal(projIDs)
	cidrsJSON, _ := json.Marshal(cidrs)

	var expVal any
	if in.ExpiresAt != nil && !in.ExpiresAt.IsZero() {
		u := in.ExpiresAt.UTC()
		expVal = u.Format(time.RFC3339)
		in.ExpiresAt = &u
	}

	_, err = db.Exec(`
		INSERT INTO external_mcp_tokens (
			id, name, token_prefix, token_sha256, owner_user_id, owner_username,
			scopes_json, allowed_project_ids_json, allowed_cidrs_json, max_tasks, expires_at, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, id, name, tokenPrefix, tokenHash, in.OwnerUserID, strings.TrimSpace(in.OwnerUsername),
		string(scopesJSON), string(projsJSON), string(cidrsJSON), in.MaxTasks, expVal, now.Format(time.RFC3339))
	if err != nil {
		return nil, "", err
	}
	return &ExternalMCPToken{
		ID:                id,
		Name:              name,
		TokenPrefix:       tokenPrefix,
		OwnerUserID:       in.OwnerUserID,
		OwnerUsername:     strings.TrimSpace(in.OwnerUsername),
		Scopes:            scopes,
		AllowedProjectIDs: projIDs,
		AllowedCIDRs:      cidrs,
		MaxTasks:          in.MaxTasks,
		ExpiresAt:         in.ExpiresAt,
		CreatedAt:         now,
	}, rawToken, nil
}

func scanExternalMCPToken(row interface{ Scan(...any) error }) (*ExternalMCPToken, error) {
	var t ExternalMCPToken
	var scopesRaw, projsRaw, cidrsRaw, createdRaw string
	var lastUsedRaw, expRaw, revRaw sql.NullString
	err := row.Scan(
		&t.ID, &t.Name, &t.TokenPrefix, &t.OwnerUserID, &t.OwnerUsername,
		&scopesRaw, &projsRaw, &cidrsRaw, &t.MaxTasks, &t.TasksCreated, &t.CallCount,
		&lastUsedRaw, &t.LastUsedIP, &expRaw, &revRaw, &createdRaw,
	)
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(scopesRaw), &t.Scopes)
	_ = json.Unmarshal([]byte(projsRaw), &t.AllowedProjectIDs)
	_ = json.Unmarshal([]byte(cidrsRaw), &t.AllowedCIDRs)
	if t.Scopes == nil {
		t.Scopes = []string{}
	}
	if t.AllowedProjectIDs == nil {
		t.AllowedProjectIDs = []string{}
	}
	if t.AllowedCIDRs == nil {
		t.AllowedCIDRs = []string{}
	}
	t.CreatedAt = parseDBTime(createdRaw)
	if lastUsedRaw.Valid && strings.TrimSpace(lastUsedRaw.String) != "" {
		tm := parseDBTime(lastUsedRaw.String)
		t.LastUsedAt = &tm
	}
	if expRaw.Valid && strings.TrimSpace(expRaw.String) != "" {
		tm := parseDBTime(expRaw.String)
		t.ExpiresAt = &tm
	}
	if revRaw.Valid && strings.TrimSpace(revRaw.String) != "" {
		tm := parseDBTime(revRaw.String)
		t.RevokedAt = &tm
	}
	return &t, nil
}

const externalMCPTokenSelectCols = `id, name, token_prefix, owner_user_id, owner_username, scopes_json, allowed_project_ids_json, allowed_cidrs_json, max_tasks, tasks_created, call_count, last_used_at, last_used_ip, expires_at, revoked_at, created_at`

func (db *DB) ListExternalMCPTokens(ownerUserID string, includeAll bool) ([]ExternalMCPToken, error) {
	query := `SELECT ` + externalMCPTokenSelectCols + ` FROM external_mcp_tokens`
	var args []any
	if !includeAll {
		query += ` WHERE owner_user_id = ?`
		args = append(args, ownerUserID)
	}
	query += ` ORDER BY created_at DESC`
	rows, err := db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ExternalMCPToken{}
	for rows.Next() {
		item, err := scanExternalMCPToken(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *item)
	}
	return out, rows.Err()
}

func (db *DB) RevokeExternalMCPToken(id, ownerUserID string, allowAny bool) error {
	now := time.Now().UTC().Format(time.RFC3339)
	var res sql.Result
	var err error
	if allowAny {
		res, err = db.Exec(`UPDATE external_mcp_tokens SET revoked_at = COALESCE(revoked_at, ?) WHERE id = ?`, now, id)
	} else {
		res, err = db.Exec(`UPDATE external_mcp_tokens SET revoked_at = COALESCE(revoked_at, ?) WHERE id = ? AND owner_user_id = ?`, now, id, ownerUserID)
	}
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

func (db *DB) DeleteExternalMCPToken(id, ownerUserID string, allowAny bool) error {
	var res sql.Result
	var err error
	if allowAny {
		res, err = db.Exec(`DELETE FROM external_mcp_tokens WHERE id = ?`, id)
	} else {
		res, err = db.Exec(`DELETE FROM external_mcp_tokens WHERE id = ? AND owner_user_id = ?`, id, ownerUserID)
	}
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// AuthenticateExternalMCPToken validates a raw `csai_mcp_*` token, checks revocation,
// expiration, source CIDR allowlist, and live owner RBAC permissions.
func (db *DB) AuthenticateExternalMCPToken(rawToken, clientIP string) (*AuthenticatedExternalMCPToken, string, error) {
	rawToken = strings.TrimSpace(rawToken)
	if !strings.HasPrefix(rawToken, ExternalMCPTokenPrefix) || len(rawToken) < len(ExternalMCPTokenPrefix)+16 {
		return nil, "invalid_token_format", errors.New("无效的外部 MCP 访问令牌")
	}
	hash := hashExternalMCPToken(rawToken)
	tok, err := scanExternalMCPToken(db.QueryRow(`SELECT `+externalMCPTokenSelectCols+` FROM external_mcp_tokens WHERE token_sha256 = ?`, hash))
	if err != nil {
		return nil, "token_not_found", errors.New("外部 MCP 访问令牌不存在")
	}
	now := time.Now().UTC()
	if tok.RevokedAt != nil {
		return &AuthenticatedExternalMCPToken{Token: *tok}, "token_revoked", errors.New("外部 MCP 访问令牌已被吊销")
	}
	if tok.ExpiresAt != nil && !now.Before(*tok.ExpiresAt) {
		return &AuthenticatedExternalMCPToken{Token: *tok}, "token_expired", errors.New("外部 MCP 访问令牌已过期")
	}
	if !clientIPMatchesCIDRs(clientIP, tok.AllowedCIDRs) {
		return &AuthenticatedExternalMCPToken{Token: *tok}, "ip_not_allowed", fmt.Errorf("来源 IP %s 不在令牌白名单网段内", clientIP)
	}

	access, err := db.ResolveRBACAccess(tok.OwnerUserID)
	if err != nil || access == nil || !access.User.Enabled {
		return &AuthenticatedExternalMCPToken{Token: *tok}, "owner_disabled", errors.New("令牌所属账号不存在或已停用")
	}

	// Intersect token's declared scopes with owner's live permissions to prevent stale privilege escalation.
	effective := make(map[string]bool, len(tok.Scopes))
	permScopes := make(map[string]string, len(tok.Scopes))
	for _, sc := range tok.Scopes {
		if access.Permissions[sc] {
			effective[sc] = true
			if ps := access.PermissionScopes[sc]; ps != "" {
				permScopes[sc] = ps
			}
		}
	}
	if !effective["mcp:execute"] {
		return &AuthenticatedExternalMCPToken{Token: *tok}, "missing_mcp_execute", errors.New("令牌缺少有效 mcp:execute 权限")
	}

	_, _ = db.Exec(`UPDATE external_mcp_tokens SET call_count = call_count + 1, last_used_at = ?, last_used_ip = ? WHERE id = ?`,
		now.Format(time.RFC3339), strings.TrimSpace(clientIP), tok.ID)

	tok.OwnerUsername = access.User.Username
	return &AuthenticatedExternalMCPToken{
		Token:            *tok,
		EffectivePerms:   effective,
		PermissionScopes: permScopes,
		Scope:            access.Scope,
	}, "", nil
}

// ConsumeExternalMCPTokenTaskQuota atomically increments tasks_created while keeping tasks_created <= max_tasks.
func (db *DB) ConsumeExternalMCPTokenTaskQuota(tokenID string) error {
	res, err := db.Exec(`
		UPDATE external_mcp_tokens
		SET tasks_created = tasks_created + 1
		WHERE id = ? AND revoked_at IS NULL AND (max_tasks <= 0 OR tasks_created < max_tasks)
	`, tokenID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return errors.New("已达到该外部 MCP 访问令牌的任务创建配额上限")
	}
	return nil
}

func (db *DB) RecordExternalMCPTokenAudit(entry ExternalMCPTokenAuditEntry) {
	if db == nil {
		return
	}
	if entry.ID == "" {
		entry.ID = uuid.NewString()
	}
	if entry.CreatedAt.IsZero() {
		entry.CreatedAt = time.Now().UTC()
	}
	allowedInt := 0
	if entry.Allowed {
		allowedInt = 1
	}
	_, _ = db.Exec(`
		INSERT INTO external_mcp_token_audit (
			id, token_id, token_name, owner_user_id, client_ip, rpc_method, tool_name, allowed, deny_reason, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, entry.ID, entry.TokenID, entry.TokenName, entry.OwnerUserID, entry.ClientIP,
		entry.RPCMethod, entry.ToolName, allowedInt, entry.DenyReason, entry.CreatedAt.Format(time.RFC3339))
}

func (db *DB) ListExternalMCPTokenAudit(ownerUserID string, includeAll bool, tokenID string, limit, offset int) ([]ExternalMCPTokenAuditEntry, error) {
	if limit <= 0 || limit > 100 {
		limit = 50
	}
	if offset < 0 {
		offset = 0
	}
	var conds []string
	var args []any
	if !includeAll {
		conds = append(conds, "owner_user_id = ?")
		args = append(args, ownerUserID)
	}
	if strings.TrimSpace(tokenID) != "" {
		conds = append(conds, "token_id = ?")
		args = append(args, strings.TrimSpace(tokenID))
	}
	query := `SELECT id, token_id, token_name, owner_user_id, client_ip, rpc_method, tool_name, allowed, deny_reason, created_at FROM external_mcp_token_audit`
	if len(conds) > 0 {
		query += ` WHERE ` + strings.Join(conds, " AND ")
	}
	query += ` ORDER BY created_at DESC LIMIT ? OFFSET ?`
	args = append(args, limit, offset)

	rows, err := db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ExternalMCPTokenAuditEntry{}
	for rows.Next() {
		var e ExternalMCPTokenAuditEntry
		var allowedInt int
		var createdRaw string
		if err := rows.Scan(&e.ID, &e.TokenID, &e.TokenName, &e.OwnerUserID, &e.ClientIP, &e.RPCMethod, &e.ToolName, &allowedInt, &e.DenyReason, &createdRaw); err != nil {
			return nil, err
		}
		e.Allowed = allowedInt != 0
		e.CreatedAt = parseDBTime(createdRaw)
		out = append(out, e)
	}
	return out, rows.Err()
}
