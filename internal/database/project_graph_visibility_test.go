package database

import "testing"

func TestProjectGraphFindingTitleStatusAndAccess(t *testing.T) {
	db := newRBACTestDB(t)
	if err := db.BootstrapRBAC("hash", map[string]string{"vulnerability:read": "read findings"}); err != nil {
		t.Fatal(err)
	}
	user, err := db.CreateRBACUser("reader", "Reader", "hash", true, []string{RBACSystemRoleViewer})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"visible", "private"} {
		if _, err := db.CreateVulnerability(&Vulnerability{ID: id, Title: "review " + id, Status: "open"}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec("INSERT INTO rbac_resource_assignments(id,user_id,resource_type,resource_id,created_at) VALUES('assignment',?,'vulnerability','visible',CURRENT_TIMESTAMP)", user.ID); err != nil {
		t.Fatal(err)
	}
	for _, canRead := range []bool{true, false} {
		g := ProjectFactGraph{Nodes: []ProjectFactGraphNode{{ID: "fact"}, {ID: "vuln:visible", Confidence: "confirmed"}, {ID: "vuln:private"}, {ID: "vuln:missing"}},
			Edges: []ProjectFactGraphEdge{{Source: "fact", Target: "vuln:visible", Confidence: "confirmed"}, {Source: "fact", Target: "vuln:private"}}}
		if err := db.ResolveGraphVulnerabilities(&g, RBACListAccess{UserID: user.ID, Scope: RBACScopeAssigned}, canRead); err != nil {
			t.Fatal(err)
		}
		if canRead {
			if len(g.Nodes) != 2 || len(g.Edges) != 1 || g.Nodes[1].Summary != "review visible" || g.Nodes[1].VulnerabilityStatus != "open" || g.Nodes[1].Confidence != "" || g.Edges[0].Confidence != "confirmed" {
				t.Fatal(g)
			}
		} else if len(g.Nodes) != 1 || len(g.Edges) != 0 {
			t.Fatal("vulnerability IDs leaked", g)
		}
	}
}
