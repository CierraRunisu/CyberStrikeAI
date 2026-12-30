//go:build !windows

package processguard

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
)

// ProcScopeTokenEnv is injected into tool child processes so detached grandchildren
// that call setsid() (and even get reparented to PID 1) can still be identified and reaped.
const ProcScopeTokenEnv = "CSAI_PROC_SCOPE_TOKEN"

type procNode struct {
	pid  int
	ppid int
	pgid int
}

// KillDetachedDescendants sends sig to any live process that belongs to rootPID's
// descendant tree or carries CSAI_PROC_SCOPE_TOKEN=scopeToken, even if it detached
// from rootPID's process group via setsid(). Returns the number of extra PIDs signaled.
func KillDetachedDescendants(rootPID int, scopeToken string, sig syscall.Signal) int {
	pids := findDetachedDescendants(rootPID, scopeToken)
	self := os.Getpid()
	killed := 0
	for _, pid := range pids {
		if pid <= 1 || pid == self {
			continue
		}
		if err := syscall.Kill(pid, sig); err == nil {
			killed++
		}
	}
	return killed
}

// HasLiveDetachedDescendants reports whether any detached descendant of rootPID
// (or holder of scopeToken) is still alive outside zombie state.
func HasLiveDetachedDescendants(rootPID int, scopeToken string) bool {
	return len(findDetachedDescendants(rootPID, scopeToken)) > 0
}

func findDetachedDescendants(rootPID int, scopeToken string) []int {
	if rootPID <= 1 && strings.TrimSpace(scopeToken) == "" {
		return nil
	}
	if runtime.GOOS == "linux" {
		if self, err := os.Readlink("/proc/self"); err == nil && self == strconv.Itoa(os.Getpid()) {
			return findDetachedLinux("/proc", rootPID, scopeToken)
		}
	}
	return findDetachedPS(rootPID, scopeToken)
}

func findDetachedLinux(procRoot string, rootPID int, scopeToken string) []int {
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return nil
	}
	children := make(map[int][]int)
	matched := make(map[int]struct{})
	tokenNeedle := []byte(ProcScopeTokenEnv + "=" + scopeToken)
	hasToken := strings.TrimSpace(scopeToken) != ""

	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid <= 1 {
			continue
		}
		dir := filepath.Join(procRoot, entry.Name())
		data, err := os.ReadFile(filepath.Join(dir, "stat"))
		if err != nil {
			continue
		}
		stat := string(data)
		end := strings.LastIndexByte(stat, ')')
		if end < 0 {
			continue
		}
		fields := strings.Fields(stat[end+1:])
		if len(fields) < 3 {
			continue
		}
		state := fields[0]
		if state == "Z" {
			continue
		}
		ppid, err1 := strconv.Atoi(fields[1])
		pgid, err2 := strconv.Atoi(fields[2])
		if err1 == nil && ppid > 0 {
			children[ppid] = append(children[ppid], pid)
		}
		if err2 == nil && rootPID > 1 && pgid == rootPID {
			matched[pid] = struct{}{}
		}
		if hasToken {
			if envBytes, err := os.ReadFile(filepath.Join(dir, "environ")); err == nil {
				for _, kv := range bytes.Split(envBytes, []byte{0}) {
					if bytes.Equal(kv, tokenNeedle) {
						matched[pid] = struct{}{}
						break
					}
				}
			}
		}
	}

	if rootPID > 1 {
		queue := []int{rootPID}
		visited := map[int]bool{rootPID: true}
		for len(queue) > 0 {
			cur := queue[0]
			queue = queue[1:]
			for _, child := range children[cur] {
				if !visited[child] {
					visited[child] = true
					matched[child] = struct{}{}
					queue = append(queue, child)
				}
			}
		}
	}

	out := make([]int, 0, len(matched))
	for pid := range matched {
		out = append(out, pid)
	}
	return out
}

func findDetachedPS(rootPID int, scopeToken string) []int {
	if rootPID <= 1 && strings.TrimSpace(scopeToken) == "" {
		return nil
	}
	children := make(map[int][]int)
	matched := make(map[int]struct{})
	alive := make(map[int]bool)
	if out, err := exec.Command("ps", "-axo", "pid=,ppid=,pgid=,state=").Output(); err == nil {
		for _, line := range strings.Split(string(out), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 4 {
				continue
			}
			if strings.HasPrefix(fields[3], "Z") {
				continue
			}
			pid, err1 := strconv.Atoi(fields[0])
			ppid, err2 := strconv.Atoi(fields[1])
			pgid, err3 := strconv.Atoi(fields[2])
			if err1 != nil || pid <= 1 {
				continue
			}
			alive[pid] = true
			if err2 == nil && ppid > 0 {
				children[ppid] = append(children[ppid], pid)
			}
			if err3 == nil && rootPID > 1 && pgid == rootPID {
				matched[pid] = struct{}{}
			}
		}
	}
	if rootPID > 1 {
		queue := []int{rootPID}
		visited := map[int]bool{rootPID: true}
		for len(queue) > 0 {
			cur := queue[0]
			queue = queue[1:]
			for _, child := range children[cur] {
				if !visited[child] {
					visited[child] = true
					matched[child] = struct{}{}
					queue = append(queue, child)
				}
			}
		}
	}
	// Catch double-fork setsid daemons reparented to PID 1 on macOS/BSD via environment token.
	if tok := strings.TrimSpace(scopeToken); tok != "" {
		needle := ProcScopeTokenEnv + "=" + tok
		if out, err := exec.Command("ps", "eww", "-ax", "-o", "pid=,command=").Output(); err == nil {
			for _, line := range strings.Split(string(out), "\n") {
				if !strings.Contains(line, needle) {
					continue
				}
				fields := strings.Fields(line)
				if len(fields) == 0 {
					continue
				}
				if pid, err := strconv.Atoi(fields[0]); err == nil && pid > 1 && (len(alive) == 0 || alive[pid]) {
					matched[pid] = struct{}{}
				}
			}
		}
	}
	res := make([]int, 0, len(matched))
	for pid := range matched {
		res = append(res, pid)
	}
	return res
}
