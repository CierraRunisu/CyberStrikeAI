//go:build !darwin && !linux && !freebsd && !openbsd && !netbsd && !dragonfly && !windows

package app

import "os"

func tryLockInstanceFile(_ *os.File) error {
	return nil
}
