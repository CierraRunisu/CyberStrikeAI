//go:build !windows

package termsession

import (
	"os"
	"os/exec"
	"syscall"

	"github.com/creack/pty"
)

type ptyHandle struct {
	file *os.File
}

func startPlatformPTY(cmd *exec.Cmd, cols, rows uint16) (*ptyHandle, error) {
	if cols == 0 {
		cols = 120
	}
	if rows == 0 {
		rows = 36
	}
	f, err := pty.StartWithSize(cmd, &pty.Winsize{Cols: cols, Rows: rows})
	if err != nil {
		return nil, err
	}
	return &ptyHandle{file: f}, nil
}

func (h *ptyHandle) Read(p []byte) (int, error)  { return h.file.Read(p) }
func (h *ptyHandle) Write(p []byte) (int, error) { return h.file.Write(p) }
func (h *ptyHandle) Close() error                { return h.file.Close() }
func (h *ptyHandle) Resize(cols, rows uint16) error {
	if h == nil || h.file == nil || cols == 0 || rows == 0 {
		return nil
	}
	return pty.Setsize(h.file, &pty.Winsize{Cols: cols, Rows: rows})
}

func killProcessTree(cmd *exec.Cmd, sig syscall.Signal) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	pid := cmd.Process.Pid
	if pid > 0 {
		_ = syscall.Kill(-pid, sig)
	}
	_ = cmd.Process.Signal(sig)
}
