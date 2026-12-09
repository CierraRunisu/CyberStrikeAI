package app

import (
	"context"
	"cyberstrike-ai/internal/backup"
	"cyberstrike-ai/internal/config"
)

// RestoreBackup refuses to operate while a server owns the destination database.
func RestoreBackup(ctx context.Context, cfg *config.Config, configPath, archive string) error {
	path := cfg.Database.Path
	if path == "" {
		path = "data/conversations.db"
	}
	unlock, e := lockDatabaseInstance(path)
	if e != nil {
		return e
	}
	defer unlock()
	return backup.Restore(ctx, cfg, configPath, archive)
}
