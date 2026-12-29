//go:build windows

package termsession

import (
	"errors"
	"os/exec"
	"syscall"
)

type ptyHandle struct{}

func startPlatformPTY(_ *exec.Cmd, _, _ uint16) (*ptyHandle, error) {
	return nil, errors.New("persistent PTY terminal sessions require a Unix/macOS/Linux host or Linux Docker container")
}

func (h *ptyHandle) Read(_ []byte) (int, error)    { return 0, errors.New("unsupported on windows") }
func (h *ptyHandle) Write(_ []byte) (int, error)   { return 0, errors.New("unsupported on windows") }
func (h *ptyHandle) Close() error                  { return nil }
func (h *ptyHandle) Resize(_, _ uint16) error      { return nil }
func killProcessTree(cmd *exec.Cmd, _ syscall.Signal) {
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
}
