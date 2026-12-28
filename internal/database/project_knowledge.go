package database

import (
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"unicode/utf8"
)

var (
	ErrProjectKnowledgeConflict = errors.New("项目知识已变更，请刷新后重试")
	ErrProjectKnowledgeArchived = errors.New("已归档的项目不能修改知识关联")
	ErrInvalidProjectKnowledge  = errors.New("项目知识关联无效")
)

// ProjectKnowledge stores ordered references only. The documents may live in a
// separate database and retain their own access rules and lifecycle.
type ProjectKnowledge struct {
	Version       int64    `json:"version"`
	Categories    []string `json:"categories"`
	PinnedItemIDs []string `json:"pinned_item_ids"`
	Archived      bool     `json:"-"`
}

func (db *DB) GetProjectKnowledge(projectID string) (*ProjectKnowledge, error) {
	var result ProjectKnowledge
	var categories, pins string
	err := db.QueryRow(`SELECT COALESCE(k.version, 0), COALESCE(k.categories_json, '[]'),
		COALESCE(k.pinned_item_ids_json, '[]'), p.status=?
		FROM projects p LEFT JOIN project_knowledge k ON k.project_id=p.id WHERE p.id=?`,
		ProjectStatusArchived, projectID).Scan(&result.Version, &categories, &pins, &result.Archived)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrProjectNotFound
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(categories), &result.Categories); err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(pins), &result.PinnedItemIDs); err != nil {
		return nil, err
	}
	return &result, nil
}

func uniqueKnowledgeRefs(values []string) ([]string, error) {
	refs := make([]string, 0, len(values))
	seen := make(map[string]bool, len(values))
	for _, value := range values {
		// Preserve exact category names, including any leading or trailing space.
		if strings.TrimSpace(value) == "" || strings.ContainsRune(value, 0) || !utf8.ValidString(value) {
			return nil, ErrInvalidProjectKnowledge
		}
		if !seen[value] {
			seen[value] = true
			refs = append(refs, value)
		}
	}
	return refs, nil
}

// Normalized returns a copy with duplicate references removed in first-seen order.
func (next ProjectKnowledge) Normalized() (ProjectKnowledge, error) {
	if next.Version < 0 {
		return ProjectKnowledge{}, ErrInvalidProjectKnowledge
	}
	var err error
	if next.Categories, err = uniqueKnowledgeRefs(next.Categories); err != nil {
		return ProjectKnowledge{}, err
	}
	if next.PinnedItemIDs, err = uniqueKnowledgeRefs(next.PinnedItemIDs); err != nil {
		return ProjectKnowledge{}, err
	}
	return next, nil
}

// ReplaceProjectKnowledge expects the version returned by GetProjectKnowledge.
// Even clearing both lists keeps a version so stale editors cannot restore links.
func (db *DB) ReplaceProjectKnowledge(projectID string, next ProjectKnowledge) (*ProjectKnowledge, error) {
	next, err := next.Normalized()
	if err != nil {
		return nil, err
	}
	categories, err := json.Marshal(next.Categories)
	if err != nil {
		return nil, err
	}
	pins, err := json.Marshal(next.PinnedItemIDs)
	if err != nil {
		return nil, err
	}

	// sqliteOpenDSN uses BEGIN IMMEDIATE, keeping both checks and the upsert
	// under the same writer lock, including the first write to a project.
	tx, err := db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var status string
	var version int64
	err = tx.QueryRow(`SELECT p.status, COALESCE(k.version, 0)
		FROM projects p LEFT JOIN project_knowledge k ON k.project_id=p.id WHERE p.id=?`,
		projectID).Scan(&status, &version)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrProjectNotFound
	}
	if err != nil {
		return nil, err
	}
	if status == ProjectStatusArchived {
		return nil, ErrProjectKnowledgeArchived
	}
	if version != next.Version {
		return nil, ErrProjectKnowledgeConflict
	}
	next.Archived = false
	next.Version++
	_, err = tx.Exec(`INSERT INTO project_knowledge(project_id, version, categories_json, pinned_item_ids_json)
		VALUES (?, ?, ?, ?) ON CONFLICT(project_id) DO UPDATE SET
		version=excluded.version, categories_json=excluded.categories_json, pinned_item_ids_json=excluded.pinned_item_ids_json`,
		projectID, next.Version, string(categories), string(pins))
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &next, nil
}
