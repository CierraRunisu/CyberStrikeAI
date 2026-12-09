package backup

import (
	"bufio"
	"database/sql"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

func relocatePath(path string, from, to map[string]string) string {
	if path == "" || !filepath.IsAbs(path) {
		return path
	}
	keys := []string{}
	for k := range from {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return len(from[keys[i]]) > len(from[keys[j]]) })
	for _, k := range keys {
		if from[k] == "" || to[k] == "" {
			continue
		}
		rel, e := filepath.Rel(from[k], path)
		if e == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return filepath.Join(to[k], rel)
		}
	}
	return ""
}
func tableExists(db *sql.DB, name string) bool {
	var count int
	return db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, name).Scan(&count) == nil && count > 0
}
func relocateDatabase(db *sql.DB, from, to map[string]string) error {
	if tableExists(db, "pi_session_roots") {
		if _, e := db.Exec(`DELETE FROM pi_session_roots`); e != nil {
			return e
		}
		if _, e := db.Exec(`INSERT INTO pi_session_roots(path) VALUES(?)`, to["sessions"]); e != nil {
			return e
		}
	}
	for _, table := range []string{"asm_screenshots", "knowledge_base_items"} {
		if !tableExists(db, table) {
			continue
		}
		rows, e := db.Query(`SELECT id,file_path FROM ` + table)
		if e != nil {
			return e
		}
		type item struct{ id, path string }
		items := []item{}
		for rows.Next() {
			var v item
			if e = rows.Scan(&v.id, &v.path); e != nil {
				rows.Close()
				return e
			}
			items = append(items, v)
		}
		rows.Close()
		if e = rows.Err(); e != nil {
			return e
		}
		for _, v := range items {
			mapped := relocatePath(v.path, from, to)
			if mapped != "" && mapped != v.path {
				if _, e = db.Exec(`UPDATE `+table+` SET file_path=? WHERE id=?`, mapped, v.id); e != nil {
					return e
				}
			}
		}
	}
	return nil
}

// Only session headers move. Historical messages and tool receipts remain
// byte-for-byte evidence, including the original machine's source paths.
func relocateSession(path string, from, to map[string]string) error {
	input, e := os.Open(path)
	if e != nil {
		return e
	}
	defer input.Close()
	reader := bufio.NewReaderSize(input, 1<<20)
	first, e := reader.ReadSlice('\n')
	if e != nil {
		return nil
	}
	var header map[string]any
	if json.Unmarshal(first, &header) != nil || header["type"] != "session" {
		return nil
	}
	for _, key := range []string{"cwd", "parentSession"} {
		if value, ok := header[key].(string); ok {
			mapped := relocatePath(value, from, to)
			if mapped != "" {
				header[key] = mapped
			}
		}
	}
	output, e := os.CreateTemp(filepath.Dir(path), ".relocate-")
	if e != nil {
		return e
	}
	defer os.Remove(output.Name())
	data, e := json.Marshal(header)
	if e == nil {
		_, e = output.Write(append(data, '\n'))
	}
	if e == nil {
		_, e = io.Copy(output, reader)
	}
	closeErr := output.Close()
	if e != nil {
		return e
	}
	if closeErr != nil {
		return closeErr
	}
	input.Close()
	return os.Rename(output.Name(), path)
}
