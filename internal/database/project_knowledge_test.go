package database

import (
	"errors"
	"path/filepath"
	"reflect"
	"testing"
)

func TestProjectKnowledgeLegacyAndOrder(t *testing.T) {
	db := rawSchemaDB(t)
	schemaExec(t, db, `CREATE TABLE projects (
		id TEXT PRIMARY KEY, name TEXT NOT NULL, created_at DATETIME NOT NULL, updated_at DATETIME NOT NULL
	);
	INSERT INTO projects VALUES('p','Project',CURRENT_TIMESTAMP,CURRENT_TIMESTAMP);`)
	if err := db.reconcileSchema(applicationSchema); err != nil {
		t.Fatal(err)
	}
	empty := &ProjectKnowledge{Categories: []string{}, PinnedItemIDs: []string{}}
	if got, err := db.GetProjectKnowledge("p"); err != nil || !reflect.DeepEqual(got, empty) {
		t.Fatalf("initial links: %+v, %v", got, err)
	}
	first, err := db.ReplaceProjectKnowledge("p", ProjectKnowledge{
		Categories:    []string{"资料库", " I.T. Crowd ", "资料库"},
		PinnedItemIDs: []string{"z", "a", "z"},
	})
	want := &ProjectKnowledge{Version: 1, Categories: []string{"资料库", " I.T. Crowd "}, PinnedItemIDs: []string{"z", "a"}}
	if err != nil || !reflect.DeepEqual(first, want) {
		t.Fatalf("write: %+v, %v", first, err)
	}
	if err := db.reconcileSchema(applicationSchema); err != nil {
		t.Fatal(err)
	}
	if got, err := db.GetProjectKnowledge("p"); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("after reconciliation: %+v, %v", got, err)
	}
	if _, err = db.ReplaceProjectKnowledge("p", ProjectKnowledge{Version: 1}); err != nil {
		t.Fatal(err)
	}
	empty.Version = 2
	if _, err = db.ReplaceProjectKnowledge("p", *first); !errors.Is(err, ErrProjectKnowledgeConflict) {
		t.Fatalf("stale edit after clearing: %v", err)
	}
	if got, err := db.GetProjectKnowledge("p"); err != nil || !reflect.DeepEqual(got, empty) {
		t.Fatalf("cleared links: %+v, %v", got, err)
	}
}

func TestProjectKnowledgeConcurrentEditors(t *testing.T) {
	db := newRBACTestDB(t)
	p, err := db.CreateProject(&Project{Name: "Project"})
	if err != nil {
		t.Fatal(err)
	}
	for version := int64(0); version < 2; version++ {
		ready := make(chan struct{})
		results := make(chan error, 2)
		for _, id := range []string{"a", "b"} {
			go func() {
				<-ready
				_, err := db.ReplaceProjectKnowledge(p.ID, ProjectKnowledge{Version: version, PinnedItemIDs: []string{id}})
				results <- err
			}()
		}
		close(ready)
		a, b := <-results, <-results
		if !(a == nil && errors.Is(b, ErrProjectKnowledgeConflict) || b == nil && errors.Is(a, ErrProjectKnowledgeConflict)) {
			t.Fatalf("expected one success and one conflict, got %v, %v", a, b)
		}
	}
}

func TestProjectKnowledgeLifecycle(t *testing.T) {
	db := newRBACTestDB(t)
	if err := EnsureKnowledgeSchema(db.DB); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	db.SetAgentConversationDirs("", "", filepath.Join(root, "reduction"), filepath.Join(root, "workspace"))
	schemaExec(t, db, `INSERT INTO projects(id,name,created_at,updated_at) VALUES
		('a','A',CURRENT_TIMESTAMP,CURRENT_TIMESTAMP), ('b','B',CURRENT_TIMESTAMP,CURRENT_TIMESTAMP);
		INSERT INTO knowledge_base_items(id,category,title,file_path,created_at,updated_at)
		VALUES('doc','Shared','Guide','Shared/Guide.md',CURRENT_TIMESTAMP,CURRENT_TIMESTAMP);`)
	links := ProjectKnowledge{Categories: []string{"Shared"}, PinnedItemIDs: []string{"doc"}}
	for _, id := range []string{"a", "b"} {
		if _, err := db.ReplaceProjectKnowledge(id, links); err != nil {
			t.Fatal(err)
		}
	}
	for _, invalid := range []ProjectKnowledge{
		{Version: -1}, {Version: 1, Categories: []string{" "}}, {Version: 1, PinnedItemIDs: []string{"bad\x00id"}},
	} {
		if _, err := db.ReplaceProjectKnowledge("b", invalid); !errors.Is(err, ErrInvalidProjectKnowledge) {
			t.Fatalf("invalid link accepted: %v", err)
		}
	}
	schemaExec(t, db, `UPDATE projects SET status='archived' WHERE id='b'`)
	if _, err := db.ReplaceProjectKnowledge("b", ProjectKnowledge{Version: 1}); !errors.Is(err, ErrProjectKnowledgeArchived) {
		t.Fatalf("archived project write: %v", err)
	}
	if err := db.DeleteProject("a"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.GetProjectKnowledge("a"); !errors.Is(err, ErrProjectNotFound) {
		t.Fatalf("missing project read: %v", err)
	}
	if _, err := db.ReplaceProjectKnowledge("a", links); !errors.Is(err, ErrProjectNotFound) {
		t.Fatalf("missing project write: %v", err)
	}
	links.Version = 1
	links.Archived = true
	if got, err := db.GetProjectKnowledge("b"); err != nil || !reflect.DeepEqual(got, &links) {
		t.Fatalf("other links: %+v, %v", got, err)
	}
	var removed, shared int
	if err := db.QueryRow(`SELECT (SELECT COUNT(*) FROM project_knowledge WHERE project_id='a'),
		(SELECT COUNT(*) FROM knowledge_base_items WHERE id='doc')`).Scan(&removed, &shared); err != nil || removed != 0 || shared != 1 {
		t.Fatalf("orphan links=%d, shared docs=%d, err=%v", removed, shared, err)
	}
}
