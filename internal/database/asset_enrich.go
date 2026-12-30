package database

import (
	"database/sql"
	"strings"
	"time"
)

// SetAssetUpsertHook registers a non-blocking callback invoked whenever assets are
// created or updated through any UpsertAssets* entrypoint.
func (db *DB) SetAssetUpsertHook(fn func(assetIDs []string)) {
	if db == nil {
		return
	}
	db.flywheelMu.Lock()
	db.assetUpsertHook = fn
	db.flywheelMu.Unlock()
}

func (db *DB) notifyAssetsUpserted(ids []string) {
	if db == nil || len(ids) == 0 {
		return
	}
	db.flywheelMu.RLock()
	hook := db.assetUpsertHook
	db.flywheelMu.RUnlock()
	if hook == nil {
		return
	}
	copied := append([]string(nil), ids...)
	hook(copied)
}

// GetAssetForEnrichment reads minimal asset fields needed by the background zero-token enrichment engine.
func (db *DB) GetAssetForEnrichment(id string) (*Asset, error) {
	var a Asset
	var projID sql.NullString
	err := db.QueryRow(`
		SELECT id, COALESCE(project_id,''), host, ip, port, domain, protocol, title, server, status
		FROM assets WHERE id = ?
	`, strings.TrimSpace(id)).Scan(
		&a.ID, &projID, &a.Host, &a.IP, &a.Port, &a.Domain, &a.Protocol, &a.Title, &a.Server, &a.Status,
	)
	if err != nil {
		return nil, err
	}
	a.ProjectID = strings.TrimSpace(projID.String)
	return &a, nil
}

// PatchEnrichedAssetFields fills ONLY currently blank (`”`) enrichment columns (`ip`, `title`, `server`, `protocol`)
// without touching dedup_key, user-populated fields, or re-triggering assetUpsertHook.
func (db *DB) PatchEnrichedAssetFields(id, resolvedIP, title, server, protocol string) (bool, error) {
	id = strings.TrimSpace(id)
	resolvedIP = strings.ToLower(strings.TrimSpace(resolvedIP))
	title = truncateRunesClean(strings.TrimSpace(title), 200)
	server = truncateRunesClean(strings.TrimSpace(server), 160)
	protocol = strings.ToLower(strings.TrimSpace(protocol))
	if id == "" || (resolvedIP == "" && title == "" && server == "" && protocol == "") {
		return false, nil
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	res, err := db.Exec(`
		UPDATE assets
		SET ip = CASE WHEN COALESCE(ip,'') = '' AND ? <> '' THEN ? ELSE ip END,
		    title = CASE WHEN COALESCE(title,'') = '' AND ? <> '' THEN ? ELSE title END,
		    server = CASE WHEN COALESCE(server,'') = '' AND ? <> '' THEN ? ELSE server END,
		    protocol = CASE WHEN COALESCE(protocol,'') = '' AND ? <> '' THEN ? ELSE protocol END,
		    updated_at = ?
		WHERE id = ?
		  AND (
		    (COALESCE(ip,'') = '' AND ? <> '') OR
		    (COALESCE(title,'') = '' AND ? <> '') OR
		    (COALESCE(server,'') = '' AND ? <> '') OR
		    (COALESCE(protocol,'') = '' AND ? <> '')
		  )
	`,
		resolvedIP, resolvedIP,
		title, title,
		server, server,
		protocol, protocol,
		now, id,
		resolvedIP, title, server, protocol,
	)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

func truncateRunesClean(s string, maxRunes int) string {
	rs := []rune(s)
	if maxRunes <= 0 || len(rs) <= maxRunes {
		return s
	}
	return string(rs[:maxRunes])
}
