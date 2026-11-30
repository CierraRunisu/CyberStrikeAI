//go:build darwin || linux || freebsd || openbsd || netbsd || dragonfly

package app

import (
	"os"

	"golang.org/x/sys/unix"
)

func tryLockInstanceFile(f *os.File) error {
	return unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
}
