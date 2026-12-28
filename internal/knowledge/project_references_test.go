package knowledge

import (
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"cyberstrike-ai/internal/database"
	"go.uber.org/zap"
)

func TestProjectReferencesOrderedBudget(t *testing.T) {
	m := fileManager(t)
	const stamp = "2026-01-02T03:04:05Z"
	for _, item := range []struct {
		id, category string
		content      any
	}{
		{"b", "Team 100%_", "开场🌏"},
		{"a", "未分类", "资料📝" + strings.Repeat("余", 100_000)},
		{"c", "Team 100%_", "extra"},
		{"d", "team 100%_", "different case"},
		{"e", "Team 100xy", "different category"},
		{"f", "empty", nil},
	} {
		_, err := m.db.Exec(`INSERT INTO knowledge_base_items
			(id, category, title, file_path, content, created_at, updated_at)
			VALUES (?, ?, '文档', '/shared/doc.md', ?, ?, ?)`, item.id, item.category, item.content, stamp, stamp)
		if err != nil {
			t.Fatal(err)
		}
	}
	categories := []string{"未分类", "missing", "Team 100%_"}
	ids := []string{"b", "missing", "f", "a", "c"}
	got, err := m.ProjectReferences(context.Background(), categories, ids, 6)
	if err != nil {
		t.Fatal(err)
	}
	want := &ProjectReferences{
		Categories: []ProjectCategoryReference{
			{Category: "未分类", Count: 1},
			{Category: "missing", Missing: true},
			{Category: "Team 100%_", Count: 2},
		},
		PinnedItems: []ProjectItemReference{
			{ID: "b", Category: "Team 100%_", Title: "文档", UpdatedAt: stamp, TotalRunes: 3, Preview: "开场🌏"},
			{ID: "missing", Missing: true},
			{ID: "f", Category: "empty", Title: "文档", UpdatedAt: stamp},
			{ID: "a", Category: "未分类", Title: "文档", UpdatedAt: stamp, TotalRunes: 100003, Preview: "资料📝", Truncated: true},
			{ID: "c", Category: "Team 100%_", Title: "文档", UpdatedAt: stamp, TotalRunes: 5, Truncated: true},
		},
		PreviewRunes: 6,
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("references = %+v, want %+v", got, want)
	}
}

func TestProjectReferencesSharedDB(t *testing.T) {
	dir := t.TempDir()
	db, err := database.NewDB(filepath.Join(dir, "shared.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := database.EnsureKnowledgeSchema(db.DB); err != nil {
		t.Fatal(err)
	}
	m := NewManager(db.DB, filepath.Join(dir, "docs"), zap.NewNop())
	item := newFileItem(t, m, "draft")
	ctx := context.Background()
	load := func(limit int) *ProjectReferences {
		t.Helper()
		view, err := m.ProjectReferences(ctx, []string{"notes"}, []string{item.ID}, limit)
		if err != nil {
			t.Fatal(err)
		}
		return view
	}
	for _, limit := range []int{0, -1} {
		view := load(limit)
		pin := view.PinnedItems[0]
		if pin.Preview != "" || view.PreviewRunes != 0 || !pin.Truncated || pin.UpdatedAt == "" || pin.Missing {
			t.Fatalf("limit %d returned %+v", limit, view)
		}
	}
	if _, err := m.UpdateItem(item.ID, "published", "guide", "new"); err != nil {
		t.Fatal(err)
	}
	view := load(3)
	pin := view.PinnedItems[0]
	if !view.Categories[0].Missing || pin.Title != "guide" || pin.Category != "published" || pin.Preview != "new" || pin.Truncated {
		t.Fatalf("stale references after update: %+v", view)
	}
	if err := m.DeleteItem(item.ID); err != nil {
		t.Fatal(err)
	}
	if view := load(3); !view.PinnedItems[0].Missing || view.PreviewRunes != 0 {
		t.Fatalf("deleted document: %+v", view)
	}
}

func TestProjectReferencesEmptyAndCanceled(t *testing.T) {
	m := fileManager(t)
	got, err := m.ProjectReferences(context.Background(), nil, nil, 10)
	if err != nil || got.Categories == nil || got.PinnedItems == nil {
		t.Fatalf("empty references = %+v, err = %v", got, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, categories := range [][]string{nil, {"test"}} {
		if _, err := m.ProjectReferences(ctx, categories, []string{"test"}, 10); !errors.Is(err, context.Canceled) {
			t.Fatalf("query error = %v, want context.Canceled", err)
		}
	}
}
