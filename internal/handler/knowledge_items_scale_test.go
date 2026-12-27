package handler

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"cyberstrike-ai/internal/database"
	"cyberstrike-ai/internal/knowledge"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

func setupKnowledgeTestRouter(t *testing.T) (*gin.Engine, *database.DB, *knowledge.Manager, string) {
	t.Helper()
	gin.SetMode(gin.TestMode)

	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "knowledge.db")
	kbDir := filepath.Join(tmpDir, "knowledge_base")

	kdb, err := database.NewKnowledgeDB(dbPath, zap.NewNop())
	if err != nil {
		t.Fatalf("NewKnowledgeDB: %v", err)
	}
	t.Cleanup(func() { _ = kdb.Close() })

	mgr := knowledge.NewManager(kdb.DB, kbDir, zap.NewNop())
	h := NewKnowledgeHandler(mgr, nil, nil, kdb, zap.NewNop())

	r := gin.New()
	r.GET("/api/knowledge/items", h.GetItems)
	r.GET("/api/knowledge/items/:id", h.GetItem)
	r.GET("/api/knowledge/categories", h.GetCategories)
	r.GET("/api/knowledge/stats", h.GetStats)
	r.GET("/api/knowledge/index-status", h.GetIndexStatus)
	return r, kdb, mgr, kbDir
}

type knowledgeItemsResponse struct {
	Items      []knowledge.KnowledgeItemSummary `json:"items"`
	Categories []knowledge.CategoryWithItems    `json:"categories"`
	Total      int                              `json:"total"`
	Limit      int                              `json:"limit"`
	Offset     int                              `json:"offset"`
	Search     string                           `json:"search"`
	IsSearch   bool                             `json:"is_search"`
}

func getKnowledgeJSON(t *testing.T, r http.Handler, target string, out any) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, target, nil)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("GET %s status=%d body=%s", target, w.Code, w.Body.String())
	}
	if err := json.Unmarshal(w.Body.Bytes(), out); err != nil {
		t.Fatalf("GET %s unmarshal: %v body=%s", target, err, w.Body.String())
	}
}

// TestKnowledgeHandlerLargeDatasetPagination verifies Issue #31:
// with 160,000+ knowledge entries across 20 categories, default GUI requests
// (/api/knowledge/items with limit/offset, category filter, and keyword search)
// return item-paginated records instead of legacy category-grouped payloads.
func TestKnowledgeHandlerLargeDatasetPagination(t *testing.T) {
	r, kdb, mgr, _ := setupKnowledgeTestRouter(t)

	const (
		numCategories   = 20
		itemsPerCat     = 8000
		totalSeededRows = numCategories * itemsPerCat // 160,000 entries (>150k reported in issue #31)
	)

	categories := make([]string, numCategories)
	for c := 0; c < numCategories; c++ {
		if c == 11 {
			categories[c] = "12-templates"
		} else {
			categories[c] = fmt.Sprintf("%02d-category", c+1)
		}
	}

	nowStr := time.Now().UTC().Format(time.RFC3339)
	sampleBody := strings.Repeat("Product guide and investigation reference block. ", 24) // ~1.2 KB per row

	tx, err := kdb.DB.Begin()
	if err != nil {
		t.Fatalf("Begin seed tx: %v", err)
	}
	stmt, err := tx.Prepare(`INSERT INTO knowledge_base_items (id, category, title, file_path, content, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		_ = tx.Rollback()
		t.Fatalf("Prepare seed insert: %v", err)
	}

	needleCount := 0
	for c, cat := range categories {
		for i := 0; i < itemsPerCat; i++ {
			id := fmt.Sprintf("item-%02d-%05d", c, i)
			title := fmt.Sprintf("doc-%05d", i)
			body := sampleBody
			if i%2500 == 42 {
				title = fmt.Sprintf("needle-%05d-100%%_match", i)
				body = "Special forensics token ZXQ-991 for " + cat
				needleCount++
			}
			path := fmt.Sprintf("/kb/%s/%s.md", cat, title)
			if _, err := stmt.Exec(id, cat, title, path, body, nowStr, nowStr); err != nil {
				_ = stmt.Close()
				_ = tx.Rollback()
				t.Fatalf("Seed row %s: %v", id, err)
			}
		}
	}
	_ = stmt.Close()
	if err := tx.Commit(); err != nil {
		t.Fatalf("Commit seed tx: %v", err)
	}

	// Mark 159,900 items as indexed so pending_items = 100.
	embTx, err := kdb.DB.Begin()
	if err != nil {
		t.Fatalf("Begin embedding seed tx: %v", err)
	}
	if _, err := embTx.Exec(`
		INSERT INTO knowledge_embeddings (id, item_id, chunk_index, chunk_text, embedding, created_at)
		SELECT 'emb-' || id, id, 0, 'chunk', '[0.1,0.2]', created_at
		FROM knowledge_base_items
		LIMIT 159900
	`); err != nil {
		_ = embTx.Rollback()
		t.Fatalf("Seed embeddings: %v", err)
	}
	if err := embTx.Commit(); err != nil {
		t.Fatalf("Commit embedding seed tx: %v", err)
	}

	// Verify SQLite query planner uses the new composite index rather than a temp B-tree sort.
	assertUsesIndex(t, kdb.DB,
		`SELECT id, category, title, file_path, created_at, updated_at FROM knowledge_base_items WHERE category = '12-templates' ORDER BY category, title LIMIT 20 OFFSET 0`,
		"idx_knowledge_items_category_title",
	)
	assertUsesIndex(t, kdb.DB,
		`SELECT id FROM knowledge_base_items WHERE file_path = '/kb/12-templates/doc-00001.md'`,
		"idx_knowledge_items_file_path",
	)

	// 1. Unfiltered default GUI call: must return 20 items and total=160,000 (not categories/20).
	var page1 knowledgeItemsResponse
	start := time.Now()
	getKnowledgeJSON(t, r, "/api/knowledge/items?limit=20&offset=0", &page1)
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("unfiltered first page too slow on 160k rows: %v", elapsed)
	}
	if len(page1.Items) != 20 {
		t.Fatalf("expected 20 items on page 1, got %d (categories=%d)", len(page1.Items), len(page1.Categories))
	}
	if page1.Total != totalSeededRows {
		t.Fatalf("expected total=%d, got %d", totalSeededRows, page1.Total)
	}
	if page1.Items[0].Content != "" {
		t.Fatalf("summary list must omit full content, got %d bytes", len(page1.Items[0].Content))
	}

	// 2. Category filter ("12-templates" from Issue #31 screenshot): must return 20 items and total=8,000 (not total=1 with empty items).
	var catResp knowledgeItemsResponse
	getKnowledgeJSON(t, r, "/api/knowledge/items?category=12-templates&limit=20&offset=40", &catResp)
	if len(catResp.Items) != 20 {
		t.Fatalf("expected 20 items for category 12-templates, got %d", len(catResp.Items))
	}
	if catResp.Total != itemsPerCat {
		t.Fatalf("expected category total=%d, got %d", itemsPerCat, catResp.Total)
	}
	for _, it := range catResp.Items {
		if it.Category != "12-templates" {
			t.Fatalf("unexpected category in filtered response: %s", it.Category)
		}
	}

	// 3. Keyword search with literal '%' and '_' characters + pagination.
	var searchResp knowledgeItemsResponse
	getKnowledgeJSON(t, r, "/api/knowledge/items?search=100%25_match&limit=20&offset=0", &searchResp)
	if !searchResp.IsSearch {
		t.Fatalf("expected is_search=true")
	}
	if len(searchResp.Items) != 20 {
		t.Fatalf("expected 20 search items on page 1, got %d", len(searchResp.Items))
	}
	if searchResp.Total != needleCount {
		t.Fatalf("expected search total=%d, got %d", needleCount, searchResp.Total)
	}

	// Out-of-range search offset still reports accurate total so frontend pagination can clamp.
	var outOfRangeResp knowledgeItemsResponse
	getKnowledgeJSON(t, r, "/api/knowledge/items?search=ZXQ-991&category=12-templates&limit=20&offset=500", &outOfRangeResp)
	if len(outOfRangeResp.Items) != 0 {
		t.Fatalf("expected 0 items for out-of-range offset, got %d", len(outOfRangeResp.Items))
	}
	if outOfRangeResp.Total != 4 {
		t.Fatalf("expected total=4 in 12-templates for ZXQ-991, got %d", outOfRangeResp.Total)
	}

	// 4. Single item detail endpoint still returns full content for View/Edit drawers.
	var fullItem knowledge.KnowledgeItem
	getKnowledgeJSON(t, r, "/api/knowledge/items/"+catResp.Items[0].ID, &fullItem)
	if fullItem.Content == "" {
		t.Fatalf("expected full content from GET /api/knowledge/items/:id")
	}

	// 5. Index status reports accurate pending_items count.
	var idxStatus map[string]any
	getKnowledgeJSON(t, r, "/api/knowledge/index-status", &idxStatus)
	if got := int(idxStatus["total_items"].(float64)); got != totalSeededRows {
		t.Fatalf("expected total_items=%d, got %d", totalSeededRows, got)
	}
	if got := int(idxStatus["indexed_items"].(float64)); got != 159900 {
		t.Fatalf("expected indexed_items=159900, got %d", got)
	}
	if got := int(idxStatus["pending_items"].(float64)); got != 100 {
		t.Fatalf("expected pending_items=100, got %d", got)
	}

	// 6. Explicit legacy categoryPage=true remains backward compatible.
	var legacyResp knowledgeItemsResponse
	getKnowledgeJSON(t, r, "/api/knowledge/items?category=12-templates&categoryPage=true", &legacyResp)
	if len(legacyResp.Categories) != 1 || legacyResp.Categories[0].Category != "12-templates" || legacyResp.Categories[0].ItemCount != itemsPerCat {
		t.Fatalf("legacy categoryPage=true broken: %+v", legacyResp)
	}

	// 7. Verify batched ScanKnowledgeBase works across >1,000 on-disk files and no-ops cleanly on rescan.
	scanDir := filepath.Join(t.TempDir(), "scan_kb")
	scanMgr := knowledge.NewManager(kdb.DB, scanDir, zap.NewNop())
	const scanFiles = 1205
	for i := 0; i < scanFiles; i++ {
		catDir := filepath.Join(scanDir, fmt.Sprintf("scan-cat-%02d", i%5))
		if err := os.MkdirAll(catDir, 0755); err != nil {
			t.Fatalf("MkdirAll: %v", err)
		}
		fp := filepath.Join(catDir, fmt.Sprintf("note-%04d.md", i))
		if err := os.WriteFile(fp, []byte(fmt.Sprintf("# Note %d\nBody %d", i, i)), 0644); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
	}
	added, err := scanMgr.ScanKnowledgeBase()
	if err != nil {
		t.Fatalf("ScanKnowledgeBase initial: %v", err)
	}
	if len(added) != scanFiles {
		t.Fatalf("expected %d added items, got %d", scanFiles, len(added))
	}
	unchanged, err := scanMgr.ScanKnowledgeBase()
	if err != nil {
		t.Fatalf("ScanKnowledgeBase rescan: %v", err)
	}
	if len(unchanged) != 0 {
		t.Fatalf("expected 0 changed items on rescan, got %d", len(unchanged))
	}
	_ = mgr
}

func assertUsesIndex(t *testing.T, db *sql.DB, query, wantIndex string) {
	t.Helper()
	rows, err := db.Query("EXPLAIN QUERY PLAN " + query)
	if err != nil {
		t.Fatalf("EXPLAIN QUERY PLAN failed: %v", err)
	}
	defer rows.Close()

	var details []string
	for rows.Next() {
		var id, parent, notused int
		var detail string
		if err := rows.Scan(&id, &parent, &notused, &detail); err != nil {
			t.Fatalf("scan EXPLAIN QUERY PLAN: %v", err)
		}
		details = append(details, detail)
	}
	joined := strings.Join(details, " | ")
	if !strings.Contains(joined, wantIndex) {
		t.Fatalf("expected query plan to use %s, got: %s", wantIndex, joined)
	}
}
