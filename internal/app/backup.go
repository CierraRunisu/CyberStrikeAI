package app

import (
	"context"
	"cyberstrike-ai/internal/backup"
	"cyberstrike-ai/internal/config"
)

// RestoreBackupWithPassphrase restores an encrypted or legacy backup under the instance lock.
func RestoreBackupWithPassphrase(ctx context.Context, cfg *config.Config, configPath, archive, passphrase string) error {
	unlock, e := lockDatabaseInstance(applicationDatabasePath(cfg))
	if e != nil {
		return e
	}
	defer unlock()
	return backup.RestoreWithPassphrase(ctx, cfg, configPath, archive, passphrase)
}
