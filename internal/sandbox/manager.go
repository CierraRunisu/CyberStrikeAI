// Package sandbox is an optional Docker operations backend. Pi continues to own
// tools and the agent loop; the host owns authorization and container lifecycle.
package sandbox

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"cyberstrike-ai/internal/config"
	"cyberstrike-ai/internal/evidence"
	"github.com/google/uuid"
)

const ManagedInternalNetwork = "csai-egress-net"

// EgressBinder issues and revokes per-sandbox controlled proxy credentials when Network == "egress_enforced".
type EgressBinder interface {
	IssueScopeProxy(scopeKey, ownerID, convID, projID, hostAddr string) (httpURL, socksURL string, port int, err error)
	RevokeScope(scopeKey string)
}

// EgressMITMCAPathProvider optionally returns a host PEM certificate file path to mount
// read-only inside the sandbox container when HTTPS MITM recording is enabled.
type EgressMITMCAPathProvider interface {
	MITMCertPath() string
}

type Instance struct {
	Name          string    `json:"name"`
	Scope         string    `json:"scope"`
	Root          string    `json:"root"`
	Image         string    `json:"image"`
	Network       string    `json:"network"`
	EgressManaged bool      `json:"egress_managed,omitempty"`
	CreatedAt     time.Time `json:"created_at"`
}
type Manager struct {
	instance  string
	mu        sync.Mutex
	root      string
	instances map[string]Instance
	config    func() config.SandboxConfig
	egress    EgressBinder
	run       func(context.Context, ...string) ([]byte, error)
}

var manager atomic.Pointer[Manager]

func Default() *Manager     { return manager.Load() }
func SetDefault(m *Manager) { manager.Store(m) }
func New(root string, cfg func() config.SandboxConfig, instanceID ...string) *Manager {
	abs, _ := filepath.Abs(root)
	_ = os.MkdirAll(abs, 0700)
	if real, e := filepath.EvalSymlinks(abs); e == nil {
		abs = real
	}
	key := abs
	if len(instanceID) > 0 {
		key += "\x00" + instanceID[0]
	}
	m := &Manager{instance: shortHash(key), root: abs, config: cfg, instances: map[string]Instance{}}
	m.run = m.dockerCLI
	return m
}

func (m *Manager) dockerEnv(cfg config.SandboxConfig) []string {
	env := append([]string(nil), os.Environ()...)
	apiVer := strings.TrimSpace(cfg.DockerAPIVersion)
	if apiVer == "" {
		apiVer = strings.TrimSpace(os.Getenv("CYBERSTRIKE_DOCKER_API_VERSION"))
	}
	if apiVer != "" {
		env = append(env, "DOCKER_API_VERSION="+apiVer)
	}
	if proxyURL := strings.TrimSpace(cfg.DockerProxyURL); proxyURL != "" {
		hostVal := proxyURL
		if strings.HasPrefix(hostVal, "http://") {
			hostVal = "tcp://" + strings.TrimPrefix(hostVal, "http://")
		} else if strings.HasPrefix(hostVal, "https://") {
			hostVal = "tcp://" + strings.TrimPrefix(hostVal, "https://")
		}
		env = append(env, "DOCKER_HOST="+hostVal)
	}
	return env
}

func (m *Manager) dockerCLI(ctx context.Context, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "docker", args...)
	if m != nil && m.config != nil {
		cmd.Env = m.dockerEnv(m.config())
	}
	return cmd.CombinedOutput()
}
func (m *Manager) SetEgressBinder(b EgressBinder) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.egress = b
	m.mu.Unlock()
}

func (m *Manager) ensureInternalNetworkLocked(ctx context.Context) (string, error) {
	out, err := m.run(ctx, "network", "inspect", "--format", "{{range .IPAM.Config}}{{.Gateway}}{{end}}", ManagedInternalNetwork)
	if err != nil {
		if createOut, cErr := m.run(ctx, "network", "create", "--internal", "--label", "csai.managed=egress-net", ManagedInternalNetwork); cErr != nil {
			return "", fmt.Errorf("创建隔离内部网络 %s 失败: %s", ManagedInternalNetwork, safeDockerError(createOut))
		}
		out, _ = m.run(ctx, "network", "inspect", "--format", "{{range .IPAM.Config}}{{.Gateway}}{{end}}", ManagedInternalNetwork)
	}
	gw := strings.TrimSpace(string(out))
	if runtime.GOOS == "darwin" || runtime.GOOS == "windows" || gw == "" {
		return "host.docker.internal", nil
	}
	return gw, nil
}

func (m *Manager) Enabled() bool { return m != nil && m.config().Enabled }
func shortHash(s string) string  { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:12]) }
func (m *Manager) Workspace(owner, conversation string) (string, error) {
	if owner == "" || conversation == "" {
		return "", errors.New("容器执行必须绑定已认证用户与会话")
	}
	if !regexp.MustCompile(`^[a-zA-Z0-9_-]{1,180}$`).MatchString(conversation) {
		return "", errors.New("会话工作区 ID 无效")
	}
	root := filepath.Join(m.root, "conversations", conversation)
	if e := os.MkdirAll(root, 0700); e != nil {
		return "", e
	}
	return root, nil
}
func (m *Manager) Ensure(ctx context.Context, scope, root string) (Instance, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if i, ok := m.instances[scope]; ok {
		return i, nil
	}
	cfg := m.config()
	if !cfg.Enabled {
		return Instance{}, errors.New("沙箱未启用")
	}
	if e := evidence.Validate(config.OperationsConfig{Sandbox: cfg}); e != nil {
		return Instance{}, e
	}
	root, e := filepath.Abs(root)
	if e != nil || !strings.HasPrefix(root, m.root+string(filepath.Separator)) || strings.ContainsAny(root, ",\n\r") {
		return Instance{}, errors.New("沙箱工作区无效")
	}
	// Refuse symlinked workspaces rather than mounting an unexpected host path.
	real, e := filepath.EvalSymlinks(root)
	if e != nil || real != root {
		return Instance{}, errors.New("沙箱工作区不能包含符号链接")
	}
	name := "csai-task-" + shortHash(scope)
	uid := os.Getuid()
	gid := os.Getgid()
	if uid == 0 {
		uid = 65532
		gid = 65532
		if e = os.Chown(root, uid, gid); e != nil {
			return Instance{}, e
		}
	}
	dockerNet := cfg.Network
	var extraRunArgs []string
	egressManaged := false
	if cfg.Network == "egress_enforced" {
		if m.egress == nil {
			return Instance{}, errors.New("沙箱已配置为 egress_enforced，但宿主受控出站网关未初始化")
		}
		gwHost, nErr := m.ensureInternalNetworkLocked(ctx)
		if nErr != nil {
			return Instance{}, nErr
		}
		ownerID, convID, _ := strings.Cut(scope, "\x00")
		httpProxy, socksProxy, _, pErr := m.egress.IssueScopeProxy(scope, ownerID, convID, "", gwHost)
		if pErr != nil {
			return Instance{}, pErr
		}
		dockerNet = ManagedInternalNetwork
		egressManaged = true
		if runtime.GOOS == "linux" {
			extraRunArgs = append(extraRunArgs, "--add-host", "host.docker.internal:host-gateway")
		}
		extraRunArgs = append(extraRunArgs,
			"--env", "HTTP_PROXY="+httpProxy,
			"--env", "HTTPS_PROXY="+httpProxy,
			"--env", "ALL_PROXY="+socksProxy,
			"--env", "http_proxy="+httpProxy,
			"--env", "https_proxy="+httpProxy,
			"--env", "all_proxy="+socksProxy,
			"--env", "NO_PROXY=127.0.0.1,localhost",
			"--env", "no_proxy=127.0.0.1,localhost",
		)
		if cfg.EgressMITMEnabled {
			if caProv, ok := m.egress.(EgressMITMCAPathProvider); ok {
				if caPath := strings.TrimSpace(caProv.MITMCertPath()); caPath != "" {
					const containerCAPath = "/tmp/.csai-egress-ca.pem"
					extraRunArgs = append(extraRunArgs,
						"--mount", "type=bind,source="+caPath+",target="+containerCAPath+",readonly",
						"--env", "SSL_CERT_FILE="+containerCAPath,
						"--env", "REQUESTS_CA_BUNDLE="+containerCAPath,
						"--env", "CURL_CA_BUNDLE="+containerCAPath,
						"--env", "NODE_EXTRA_CA_CERTS="+containerCAPath,
						"--env", "GIT_SSL_CAINFO="+containerCAPath,
					)
				}
			}
		}
	}

	args := []string{"run", "--detach", "--name", name, "--label", "csai.managed=task", "--label", "csai.instance=" + m.instance, "--label", "csai.scope=" + shortHash(scope), "--user", fmt.Sprintf("%d:%d", uid, gid), "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--read-only", "--memory", strconv.Itoa(cfg.MemoryMiB) + "m", "--memory-swap", strconv.Itoa(cfg.MemoryMiB) + "m", "--cpus", strconv.FormatFloat(cfg.CPUs, 'f', 2, 64), "--pids-limit", strconv.Itoa(cfg.PIDs), "--network", dockerNet}
	args = append(args, extraRunArgs...)
	args = append(args, "--mount", "type=bind,source="+root+",target="+root, "--mount", "type=bind,source="+root+",target=/workspace", "--tmpfs", "/tmp:rw,nosuid,nodev,size=268435456,mode=1777", "--workdir", root, "--env", "TMPDIR=/tmp", "--env", "TEMP=/tmp", "--env", "TMP=/tmp", "--env", "HOME=/tmp", "--entrypoint", "/bin/sh", cfg.Image, "-c", "while :; do sleep 3600; done")
	out, e := m.run(ctx, args...)
	if e != nil {
		if egressManaged && m.egress != nil {
			m.egress.RevokeScope(scope)
		}
		return Instance{}, fmt.Errorf("创建沙箱失败（请检查 Docker、镜像和网络配置）: %s", safeDockerError(out))
	}
	instance := Instance{Name: name, Scope: scope, Root: root, Image: cfg.Image, Network: cfg.Network, EgressManaged: egressManaged, CreatedAt: time.Now().UTC()}
	m.instances[scope] = instance
	return instance, nil
}
func safeDockerError(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 300 {
		s = s[:300]
	}
	return s
}
func (m *Manager) Prepare(ctx context.Context, cmd *exec.Cmd, scope, root string) error {
	if !m.Enabled() {
		return nil
	}
	instance, e := m.Ensure(ctx, scope, root)
	if e != nil {
		return e
	}
	cwd := cmd.Dir
	if cwd == "" {
		cwd = root
	}
	cwd, e = Confine(root, cwd, true)
	if e != nil {
		return e
	}
	original := append([]string{}, cmd.Args...)
	if len(original) == 0 {
		return errors.New("empty command")
	}
	// Use the executable name from the configured command rather than a host-only
	// resolved PATH. Every argument remains a separate Docker exec argv element.
	original[0] = filepath.Base(original[0])
	execToken := uuid.NewString()
	args := []string{"docker", "exec", "--workdir", cwd, "--env", "CSAI_EXEC_TOKEN=" + execToken, "--env", "TMPDIR=/tmp", "--env", "TEMP=/tmp", "--env", "TMP=/tmp"}
	env := m.dockerEnv(m.config())
	for _, entry := range cmd.Env {
		if strings.HasPrefix(entry, "CSAI_HTTP_PROXY_CONFIG=") {
			args = append(args, "--env", "CSAI_HTTP_PROXY_CONFIG")
			env = append(env, entry)
		}
	}
	args = append(args, instance.Name)
	args = append(args, original...)
	path, e := exec.LookPath("docker")
	if e != nil {
		return e
	}
	cmd.Path = path
	cmd.Args = args
	cmd.Dir = ""
	cmd.Env = env
	cmd.Cancel = func() error {
		err := m.terminateExec(instance.Name, execToken)
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		return err
	}
	return nil
}

// PrepareInteractive wraps cmd in an interactive `docker exec -i -t` inside the
// confined task sandbox container, preserving all container security & egress boundaries.
func (m *Manager) PrepareInteractive(ctx context.Context, cmd *exec.Cmd, scope, root string, extraEnv ...string) (bool, string, error) {
	if !m.Enabled() {
		return false, "", nil
	}
	instance, e := m.Ensure(ctx, scope, root)
	if e != nil {
		return false, "", e
	}
	cwd := cmd.Dir
	if cwd == "" {
		cwd = root
	}
	cwd, e = Confine(root, cwd, true)
	if e != nil {
		return false, "", e
	}
	original := append([]string{}, cmd.Args...)
	if len(original) == 0 {
		return false, "", errors.New("empty command")
	}
	original[0] = filepath.Base(original[0])
	execToken := uuid.NewString()
	args := []string{
		"docker", "exec", "-i", "-t",
		"--workdir", cwd,
		"--env", "TERM=xterm-256color",
		"--env", "COLUMNS=120",
		"--env", "LINES=36",
		"--env", "CSAI_EXEC_TOKEN=" + execToken,
		"--env", "TMPDIR=/tmp",
		"--env", "TEMP=/tmp",
		"--env", "TMP=/tmp",
	}
	env := m.dockerEnv(m.config())
	for _, entry := range cmd.Env {
		if strings.HasPrefix(entry, "CSAI_HTTP_PROXY_CONFIG=") ||
			strings.HasPrefix(entry, "HTTP_PROXY=") ||
			strings.HasPrefix(entry, "HTTPS_PROXY=") ||
			strings.HasPrefix(entry, "ALL_PROXY=") ||
			strings.HasPrefix(entry, "NO_PROXY=") {
			if k, _, ok := strings.Cut(entry, "="); ok {
				args = append(args, "--env", k)
				env = append(env, entry)
			}
		}
	}
	for _, kv := range extraEnv {
		if strings.TrimSpace(kv) != "" {
			args = append(args, "--env", kv)
		}
	}
	args = append(args, instance.Name)
	args = append(args, original...)
	path, e := exec.LookPath("docker")
	if e != nil {
		return false, "", e
	}
	cmd.Path = path
	cmd.Args = args
	cmd.Dir = ""
	cmd.Env = env
	cmd.Cancel = func() error {
		err := m.terminateExec(instance.Name, execToken)
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		return err
	}
	return true, instance.Name, nil
}

// terminateExec stops only the canceled docker-exec process tree inside the
// container, preserving the session container and /tmp for subsequent steps.
func (m *Manager) terminateExec(containerName, token string) error {
	if m == nil || containerName == "" || token == "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	script := `for p in /proc/[0-9]*; do [ -r "$p/environ" ] || continue; if tr '\0' '\n' < "$p/environ" 2>/dev/null | grep -qxF "CSAI_EXEC_TOKEN=$1"; then pid="${p#/proc/}"; [ "$pid" != "$$" ] && kill -KILL "$pid" 2>/dev/null || true; fi; done`
	_, err := m.run(ctx, "exec", containerName, "/bin/sh", "-c", script, "sh", token)
	return err
}

func (m *Manager) Invalidate(scope string) {
	if m == nil {
		return
	}
	m.mu.Lock()
	eg := m.egress
	delete(m.instances, scope)
	m.mu.Unlock()
	if eg != nil {
		eg.RevokeScope(scope)
	}
}
func (m *Manager) Stop(scope string) error {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	instance, ok := m.instances[scope]
	eg := m.egress
	m.mu.Unlock()
	if eg != nil {
		eg.RevokeScope(scope)
	}
	if !ok {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if _, e := m.run(ctx, "rm", "--force", instance.Name); e != nil {
		return errors.New("无法确认沙箱停止")
	}
	m.mu.Lock()
	delete(m.instances, scope)
	m.mu.Unlock()
	return nil
}
func (m *Manager) List() []Instance {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []Instance{}
	for _, v := range m.instances {
		out = append(out, v)
	}
	return out
}
func (m *Manager) Status(ctx context.Context) map[string]any {
	out := map[string]any{"enabled": m.Enabled(), "instances": m.List()}
	data, e := m.run(ctx, "version", "--format", "{{json .Server}}")
	out["available"] = e == nil
	if e == nil {
		var v any
		_ = json.Unmarshal(data, &v)
		out["server"] = v
	}
	return out
}
func Confine(root, path string, existing bool) (string, error) {
	if !filepath.IsAbs(path) {
		path = filepath.Join(root, path)
	}
	path = filepath.Clean(path)
	rel, e := filepath.Rel(root, path)
	if e != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", errors.New("路径超出沙箱工作区")
	}
	probe := path
	for {
		real, e := filepath.EvalSymlinks(probe)
		if e == nil {
			rr, e := filepath.Rel(root, real)
			if e != nil || rr == ".." || strings.HasPrefix(rr, ".."+string(filepath.Separator)) {
				return "", errors.New("符号链接超出沙箱工作区")
			}
			break
		}
		if existing || !os.IsNotExist(e) {
			return "", e
		}
		parent := filepath.Dir(probe)
		if parent == probe {
			return "", e
		}
		probe = parent
	}
	return path, nil
}

// Reconcile is called only after the application's exclusive database lock is
// held. It removes prior-process containers owned by this exact installation.
func (m *Manager) Reconcile(ctx context.Context) error {
	if !m.Enabled() {
		return nil
	}
	out, e := m.run(ctx, "ps", "--all", "--quiet", "--filter", "label=csai.managed=task", "--filter", "label=csai.instance="+m.instance)
	if e != nil {
		return errors.New("Docker 不可用，无法核对旧沙箱")
	}
	for _, id := range strings.Fields(string(out)) {
		if !regexp.MustCompile(`^[a-f0-9]{12,64}$`).MatchString(id) {
			return errors.New("Docker 返回无效容器标识")
		}
		if _, e = m.run(ctx, "rm", "--force", id); e != nil {
			return errors.New("无法清理旧沙箱")
		}
	}
	return nil
}
func (m *Manager) Close() error {
	if m == nil {
		return nil
	}
	for _, instance := range m.List() {
		if e := m.Stop(instance.Scope); e != nil {
			return e
		}
	}
	return nil
}
