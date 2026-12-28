package knowledge

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"
)

var ErrKnowledgeItemNotFound = errors.New("知识项不存在")

// KnowledgeItemWindow represents a bounded Unicode character slice of one document.
type KnowledgeItemWindow struct {
	ID            string `json:"id"`
	Category      string `json:"category"`
	Title         string `json:"title"`
	UpdatedAt     string `json:"updated_at"`
	TotalRunes    int    `json:"total_runes"`
	OffsetRunes   int    `json:"offset_runes"`
	ReturnedRunes int    `json:"returned_runes"`
	Content       string `json:"content"`
	HasMore       bool   `json:"has_more"`
}

// CatalogQuery controls paginated enumeration over shared or project-scoped knowledge items.
type CatalogQuery struct {
	Category          string
	Search            string
	AllowedCategories []string
	AllowedItemIDs    []string
	RestrictToAllowed bool
	Limit             int
	Offset            int
}

// CatalogItem summarizes one knowledge item without exposing server file paths.
type CatalogItem struct {
	ID         string `json:"id"`
	Category   string `json:"category"`
	Title      string `json:"title"`
	UpdatedAt  string `json:"updated_at"`
	TotalRunes int    `json:"total_runes"`
}

// CatalogPage holds one page of enumerated knowledge items and the total match count.
type CatalogPage struct {
	Items []CatalogItem `json:"items"`
	Total int           `json:"total"`
}

// ReadItemWindow reads at most maxRunes Unicode characters starting at offsetRunes
// directly in SQLite so reading a slice of a large document never buffers the full text.
func (m *Manager) ReadItemWindow(ctx context.Context, id string, offsetRunes, maxRunes int) (*KnowledgeItemWindow, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, ErrKnowledgeItemNotFound
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if offsetRunes < 0 {
		offsetRunes = 0
	}
	if maxRunes <= 0 {
		maxRunes = 8000
	}
	if maxRunes > 32000 {
		maxRunes = 32000
	}

	var out KnowledgeItemWindow
	var rawUpdated string
	err := m.db.QueryRowContext(ctx, `
		SELECT id, COALESCE(category, ''), COALESCE(title, ''), COALESCE(updated_at, ''),
			COALESCE(length(content), 0),
			CASE
				WHEN ? < COALESCE(length(content), 0) AND ? > 0
				THEN COALESCE(substr(content, ? + 1, ?), '')
				ELSE ''
			END
		FROM knowledge_base_items
		WHERE id = ?`,
		offsetRunes, maxRunes, offsetRunes, maxRunes, id,
	).Scan(&out.ID, &out.Category, &out.Title, &rawUpdated, &out.TotalRunes, &out.Content)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrKnowledgeItemNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("读取知识项失败: %w", err)
	}
	out.UpdatedAt = formatTime(parseKnowledgeTime(rawUpdated))
	out.OffsetRunes = min(offsetRunes, out.TotalRunes)
	out.ReturnedRunes = utf8.RuneCountInString(out.Content)
	out.HasMore = out.OffsetRunes+out.ReturnedRunes < out.TotalRunes
	return &out, nil
}

// QueryCatalog lists knowledge items matching optional category, keyword, and project scope filters.
func (m *Manager) QueryCatalog(ctx context.Context, q CatalogQuery) (*CatalogPage, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	limit := q.Limit
	if limit <= 0 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}
	offset := max(0, q.Offset)

	if q.RestrictToAllowed && len(q.AllowedCategories) == 0 && len(q.AllowedItemIDs) == 0 {
		return &CatalogPage{Items: []CatalogItem{}, Total: 0}, nil
	}

	var where []string
	var whereArgs []any

	if q.Category != "" {
		where = append(where, "category = ?")
		whereArgs = append(whereArgs, q.Category)
	}
	if kw := strings.TrimSpace(q.Search); kw != "" {
		pattern := "%" + escapeSQLiteLike(kw) + "%"
		where = append(where, `(LOWER(title) LIKE LOWER(?) ESCAPE '\' OR LOWER(category) LIKE LOWER(?) ESCAPE '\' OR LOWER(COALESCE(content, '')) LIKE LOWER(?) ESCAPE '\')`)
		whereArgs = append(whereArgs, pattern, pattern, pattern)
	}
	if q.RestrictToAllowed || len(q.AllowedCategories) > 0 || len(q.AllowedItemIDs) > 0 {
		switch {
		case len(q.AllowedCategories) > 0 && len(q.AllowedItemIDs) > 0:
			catsJSON, err := json.Marshal(q.AllowedCategories)
			if err != nil {
				return nil, err
			}
			idsJSON, err := json.Marshal(q.AllowedItemIDs)
			if err != nil {
				return nil, err
			}
			where = append(where, `(category IN (SELECT value FROM json_each(?)) OR id IN (SELECT value FROM json_each(?)))`)
			whereArgs = append(whereArgs, string(catsJSON), string(idsJSON))
		case len(q.AllowedCategories) > 0:
			catsJSON, err := json.Marshal(q.AllowedCategories)
			if err != nil {
				return nil, err
			}
			where = append(where, `category IN (SELECT value FROM json_each(?))`)
			whereArgs = append(whereArgs, string(catsJSON))
		case len(q.AllowedItemIDs) > 0:
			idsJSON, err := json.Marshal(q.AllowedItemIDs)
			if err != nil {
				return nil, err
			}
			where = append(where, `id IN (SELECT value FROM json_each(?))`)
			whereArgs = append(whereArgs, string(idsJSON))
		}
	}

	whereSQL := ""
	if len(where) > 0 {
		whereSQL = " WHERE " + strings.Join(where, " AND ")
	}

	query := `SELECT id, COALESCE(category, ''), COALESCE(title, ''), COALESCE(updated_at, ''), COALESCE(length(content), 0), COUNT(*) OVER()
		FROM knowledge_base_items` + whereSQL + ` ORDER BY category, title LIMIT ? OFFSET ?`
	args := append(append([]any(nil), whereArgs...), limit, offset)

	rows, err := m.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("查询知识目录失败: %w", err)
	}
	defer rows.Close()

	items := make([]CatalogItem, 0, limit)
	total := 0
	for rows.Next() {
		var item CatalogItem
		var rawUpdated string
		if err := rows.Scan(&item.ID, &item.Category, &item.Title, &rawUpdated, &item.TotalRunes, &total); err != nil {
			return nil, fmt.Errorf("读取知识目录项失败: %w", err)
		}
		item.UpdatedAt = formatTime(parseKnowledgeTime(rawUpdated))
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("读取知识目录失败: %w", err)
	}
	if len(items) == 0 && offset > 0 {
		if err := m.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM knowledge_base_items"+whereSQL, whereArgs...).Scan(&total); err != nil {
			return nil, fmt.Errorf("统计知识目录总数失败: %w", err)
		}
	}
	return &CatalogPage{Items: items, Total: total}, nil
}
