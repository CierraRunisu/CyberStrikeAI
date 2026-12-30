//go:build !windows

package security

import (
	"os"
	"os/exec"
	"strings"
	"syscall"

	"cyberstrike-ai/internal/processguard"
	"github.com/google/uuid"
)

func ensureProcScopeToken(cmd *exec.Cmd) string {
	if cmd == nil {
		return ""
	}
	prefix := processguard.ProcScopeTokenEnv + "="
	for _, kv := range cmd.Env {
		if strings.HasPrefix(kv, prefix) {
			return strings.TrimPrefix(kv, prefix)
		}
	}
	if cmd.Env == nil {
		cmd.Env = ScrubChildEnv(os.Environ())
	}
	tok := uuid.NewString()
	cmd.Env = append(cmd.Env, prefix+tok)
	return tok
}

func cmdProcScopeToken(cmd *exec.Cmd) string {
	if cmd == nil {
		return ""
	}
	prefix := processguard.ProcScopeTokenEnv + "="
	for _, kv := range cmd.Env {
		if strings.HasPrefix(kv, prefix) {
			return strings.TrimPrefix(kv, prefix)
		}
	}
	return ""
}

// prepareShellCmdSession 让 shell 子进程在独立会话中运行，便于超时/取消时整组 SIGKILL（含脱离进程组的 setsid 子孙进程）。
func prepareShellCmdSession(cmd *exec.Cmd) error {
	if cmd == nil {
		return nil
	}
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Setsid = true
	ensureProcScopeToken(cmd)
	return nil
}

// terminateProcessGroup 对 rootPID 对应进程组及调用 setsid 脱离进程组的子孙进程发 SIGKILL；rootPID 为 0 时回退到 cmd.Process.Pid。
func terminateProcessGroup(rootPID int, cmd *exec.Cmd) {
	pid := rootPID
	if pid <= 0 && cmd != nil && cmd.Process != nil {
		pid = cmd.Process.Pid
	}
	tok := cmdProcScopeToken(cmd)
	if pid <= 0 && tok == "" {
		return
	}
	// Sweep descendants BEFORE killing -pid so the PPID chain is still intact before reparenting to PID 1.
	processguard.KillDetachedDescendants(pid, tok, syscall.SIGKILL)
	if pid > 0 {
		if err := syscall.Kill(-pid, syscall.SIGKILL); err != nil {
			if cmd != nil && cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
		}
	}
	processguard.KillDetachedDescendants(pid, tok, syscall.SIGKILL)
}

// terminateCmdTree 尽力终止 cmd 及其进程组（Unix 下 Setsid 后 PGID == 首进程 PID）。
func terminateCmdTree(cmd *exec.Cmd) {
	terminateProcessGroup(0, cmd)
}

// stopProcessGroup gives the whole job (including detached descendants) a grace period to release resources.
func stopProcessGroup(pid int, cmd *exec.Cmd) {
	if pid > 0 {
		_ = syscall.Kill(-pid, syscall.SIGTERM)
	}
	processguard.KillDetachedDescendants(pid, cmdProcScopeToken(cmd), syscall.SIGTERM)
}

func processGroupExists(pid int) bool {
	return processguard.ProcessGroupExists(pid)
}
