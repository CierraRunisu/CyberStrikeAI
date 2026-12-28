package knowledge

import (
	"context"
	"encoding/json"
	"fmt"
	"unicode/utf8"
)

// ProjectReferences is a read-only view of shared documents for the project page.
// No document paths or copies of full category contents are returned.
type ProjectReferences struct {
	Categories   []ProjectCategoryReference `json:"categories"`
	PinnedItems  []ProjectItemReference     `json:"pinned_items"`
	PreviewRunes int                        `json:"preview_runes"`
}

type ProjectCategoryReference struct {
	Category string `json:"category"`
	Count    int    `json:"count"`
	Missing  bool   `json:"missing"`
}

type ProjectItemReference struct {
	ID         string `json:"id"`
	Category   string `json:"category"`
	Title      string `json:"title"`
	UpdatedAt  string `json:"updated_at"`
	TotalRunes int    `json:"total_runes"`
	Preview    string `json:"preview"`
	Truncated  bool   `json:"truncated"`
	Missing    bool   `json:"missing"`
}

// ProjectReferences resolves exact category names and item IDs in selection
// order, including stale references. maxRunes is shared by all pinned previews.
func (m *Manager) ProjectReferences(ctx context.Context, categories, itemIDs []string, maxRunes int) (*ProjectReferences, error) {
	result := &ProjectReferences{
		Categories:  make([]ProjectCategoryReference, 0, len(categories)),
		PinnedItems: make([]ProjectItemReference, 0, len(itemIDs)),
	}
	if len(categories) > 0 {
		counts, err := m.projectCategoryCounts(ctx, categories)
		if err != nil {
			return nil, fmt.Errorf("读取关联知识分类失败: %w", err)
		}
		for _, name := range categories {
			count, ok := counts[name]
			result.Categories = append(result.Categories, ProjectCategoryReference{
				Category: name, Count: count, Missing: !ok,
			})
		}
	}
	if len(itemIDs) == 0 {
		return result, nil
	}

	// Calculate the remaining budget using only lengths, then read the allowed
	// prefix by ID. The window never sorts or buffers all the document bodies.
	ids, err := json.Marshal(itemIDs)
	if err != nil {
		return nil, err
	}
	rows, err := m.db.QueryContext(ctx, `
		WITH sizes AS (
			SELECT ref.key AS pos, ref.value AS id, COALESCE(length(i.content), 0) AS total
			FROM json_each(?) AS ref LEFT JOIN knowledge_base_items AS i ON i.id = ref.value
		), budgets AS (
			SELECT pos, id, total, ? - COALESCE(SUM(total) OVER (
				ORDER BY pos ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING
			), 0) AS remaining
			FROM sizes
		)
		SELECT b.id, i.id IS NULL, COALESCE(i.category, ''), COALESCE(i.title, ''),
			COALESCE(i.updated_at, ''), b.total,
			CASE WHEN b.remaining > 0 THEN COALESCE(substr(i.content, 1, b.remaining), '') ELSE '' END
		FROM budgets AS b LEFT JOIN knowledge_base_items AS i ON i.id = b.id
		ORDER BY b.pos`, string(ids), max(0, maxRunes))
	if err != nil {
		return nil, fmt.Errorf("查询置顶知识项失败: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var item ProjectItemReference
		var updatedAt string
		if err := rows.Scan(&item.ID, &item.Missing, &item.Category, &item.Title, &updatedAt, &item.TotalRunes, &item.Preview); err != nil {
			return nil, fmt.Errorf("读取置顶知识项失败: %w", err)
		}
		item.UpdatedAt = formatTime(parseKnowledgeTime(updatedAt))
		used := utf8.RuneCountInString(item.Preview)
		item.Truncated = used < item.TotalRunes
		result.PreviewRunes += used
		result.PinnedItems = append(result.PinnedItems, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("读取置顶知识项失败: %w", err)
	}
	return result, nil
}

func (m *Manager) projectCategoryCounts(ctx context.Context, categories []string) (map[string]int, error) {
	names, err := json.Marshal(categories)
	if err != nil {
		return nil, err
	}
	rows, err := m.db.QueryContext(ctx, `
		SELECT category, COUNT(*) FROM knowledge_base_items
		WHERE category IN (SELECT value FROM json_each(?)) GROUP BY category`, string(names))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	counts := make(map[string]int, len(categories))
	for rows.Next() {
		var name string
		var count int
		if err := rows.Scan(&name, &count); err != nil {
			return nil, err
		}
		counts[name] = count
	}
	return counts, rows.Err()
}
