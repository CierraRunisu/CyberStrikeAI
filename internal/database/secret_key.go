package database

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// SecretKey returns a 32-byte AES-256 key for encrypting assessment credentials at rest.
// Priority: CSAI_SECRET_KEY env var -> <db_dir>/secret.key (0600) -> process-ephemeral key for :memory: DBs.
func (db *DB) SecretKey() ([]byte, error) {
	if raw := strings.TrimSpace(os.Getenv("CSAI_SECRET_KEY")); raw != "" {
		return parseOrDeriveSecretKey(raw), nil
	}
	if db == nil {
		return nil, fmt.Errorf("database is nil")
	}
	db.secretKeyMu.Lock()
	defer db.secretKeyMu.Unlock()
	if len(db.ephemeralSecretKey) == 32 {
		out := make([]byte, 32)
		copy(out, db.ephemeralSecretKey)
		return out, nil
	}
	path := strings.TrimSpace(db.dbPath)
	if path == "" || path == ":memory:" || strings.HasPrefix(path, "file::memory:") || strings.Contains(path, "mode=memory") {
		key := make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return nil, err
		}
		db.ephemeralSecretKey = key
		out := make([]byte, 32)
		copy(out, key)
		return out, nil
	}
	keyPath := filepath.Join(filepath.Dir(path), "secret.key")
	if data, err := os.ReadFile(keyPath); err == nil {
		trimmed := strings.TrimSpace(string(data))
		var key []byte
		if len(data) == 32 {
			key = append([]byte(nil), data...)
		} else if trimmed != "" {
			key = parseOrDeriveSecretKey(trimmed)
		}
		if len(key) == 32 {
			db.ephemeralSecretKey = key
			out := make([]byte, 32)
			copy(out, key)
			return out, nil
		}
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	encoded := hex.EncodeToString(key) + "\n"
	tmpPath := keyPath + ".tmp"
	if err := os.MkdirAll(filepath.Dir(keyPath), 0o700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(tmpPath, []byte(encoded), 0o600); err != nil {
		return nil, err
	}
	if err := os.Rename(tmpPath, keyPath); err != nil {
		_ = os.Remove(tmpPath)
		return nil, err
	}
	db.ephemeralSecretKey = key
	out := make([]byte, 32)
	copy(out, key)
	return out, nil
}

func parseOrDeriveSecretKey(raw string) []byte {
	if len(raw) == 64 {
		if b, err := hex.DecodeString(raw); err == nil && len(b) == 32 {
			return b
		}
	}
	if b, err := base64.StdEncoding.DecodeString(raw); err == nil && len(b) == 32 {
		return b
	}
	sum := sha256.Sum256([]byte(raw))
	return sum[:]
}
