package backup

import (
	"cyberstrike-ai/internal/config"
	"gopkg.in/yaml.v3"
	"os"
)

func writeRestoredConfig(cfg *config.Config, path string) error {
	b, e := yaml.Marshal(cfg)
	if e != nil {
		return e
	}
	return os.WriteFile(path, b, 0600)
}
