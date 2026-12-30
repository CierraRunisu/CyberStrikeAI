package sandbox

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const (
	DockerProxyTokenHeader    = "X-CSAI-Docker-Token"
	DefaultDockerAPIVersion   = "1.44"
	dockerProxyMaxRequestBody = 1 << 20 // 1 MiB
)

var (
	versionedDockerPathRe = regexp.MustCompile(`^/v[0-9]+\.[0-9]+(/.*)$`)
	managedContainerIDRe  = regexp.MustCompile(`^(csai-task-[a-f0-9]{12,64}|[a-f0-9]{12,64})$`)
	execIDRe              = regexp.MustCompile(`^[a-f0-9]{12,64}$`)
)

// DockerProxyOptions configures the built-in minimal-privilege Docker Engine API proxy.
// When CyberStrikeAI runs inside a control-plane container, only a hardened sidecar running
// this proxy mounts /var/run/docker.sock; the control plane talks to it over an internal
// network using X-CSAI-Docker-Token and cannot create privileged/host-mounted escape containers.
type DockerProxyOptions struct {
	Token              string
	UpstreamUnixSocket string // defaults to /var/run/docker.sock
	AllowedHostRoot    string // confined workspace prefix allowed in Bind/Mounts
}

// NewDockerProxyHandler builds an HTTP handler enforcing constant-time shared-token auth
// and minimal container/exec/network lifecycle policy before forwarding to Docker Engine.
func NewDockerProxyHandler(opts DockerProxyOptions) (http.Handler, error) {
	token := strings.TrimSpace(opts.Token)
	if len(token) < 16 {
		return nil, errors.New("docker proxy requires a shared token of at least 16 bytes")
	}
	sock := strings.TrimSpace(opts.UpstreamUnixSocket)
	if sock == "" {
		sock = "/var/run/docker.sock"
	}
	allowedRoot := strings.TrimSpace(opts.AllowedHostRoot)
	if allowedRoot != "" {
		abs, err := filepath.Abs(allowedRoot)
		if err != nil {
			return nil, err
		}
		allowedRoot = filepath.Clean(abs)
	}

	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "unix", sock)
		},
	}
	rp := &httputil.ReverseProxy{
		Director: func(req *http.Request) {
			req.URL.Scheme = "http"
			req.URL.Host = "docker"
			req.Host = "docker"
			req.Header.Del(DockerProxyTokenHeader)
			req.Header.Del("Authorization")
		},
		Transport: transport,
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		provided := strings.TrimSpace(r.Header.Get(DockerProxyTokenHeader))
		if provided == "" {
			if auth := strings.TrimSpace(r.Header.Get("Authorization")); strings.HasPrefix(auth, "Bearer ") {
				provided = strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
			}
		}
		if subtle.ConstantTimeCompare([]byte(provided), []byte(token)) != 1 {
			http.Error(w, `{"message":"unauthorized docker proxy request"}`, http.StatusUnauthorized)
			return
		}

		cleanPath := r.URL.Path
		if m := versionedDockerPathRe.FindStringSubmatch(cleanPath); m != nil {
			cleanPath = m[1]
		}

		if err := authorizeAndRewriteDockerRequest(r, cleanPath, allowedRoot); err != nil {
			http.Error(w, fmt.Sprintf(`{"message":%q}`, err.Error()), http.StatusForbidden)
			return
		}
		rp.ServeHTTP(w, r)
	}), nil
}

func authorizeAndRewriteDockerRequest(r *http.Request, cleanPath, allowedRoot string) error {
	switch {
	case (r.Method == http.MethodGet || r.Method == http.MethodHead) && (cleanPath == "/_ping" || cleanPath == "/version"):
		return nil

	case r.Method == http.MethodGet && cleanPath == "/containers/json":
		return nil

	case r.Method == http.MethodGet && cleanPath == "/networks/"+ManagedInternalNetwork:
		return nil

	case r.Method == http.MethodPost && cleanPath == "/networks/create":
		body, err := readBoundedJSON(r)
		if err != nil {
			return err
		}
		name, _ := body["Name"].(string)
		internal, _ := body["Internal"].(bool)
		if name != ManagedInternalNetwork || !internal {
			return errors.New("only internal network " + ManagedInternalNetwork + " may be created")
		}
		return reserializeBody(r, body)

	case r.Method == http.MethodPost && cleanPath == "/containers/create":
		qName := strings.TrimSpace(r.URL.Query().Get("name"))
		if !strings.HasPrefix(qName, "csai-task-") || !managedContainerIDRe.MatchString(qName) {
			return errors.New("container name must match csai-task-<hash>")
		}
		body, err := readBoundedJSON(r)
		if err != nil {
			return err
		}
		if err := validateContainerCreatePayload(body, allowedRoot); err != nil {
			return err
		}
		return reserializeBody(r, body)

	case strings.HasPrefix(cleanPath, "/containers/"):
		rest := strings.TrimPrefix(cleanPath, "/containers/")
		parts := strings.Split(rest, "/")
		if len(parts) < 1 || !managedContainerIDRe.MatchString(parts[0]) {
			return errors.New("unmanaged container identifier")
		}
		if len(parts) == 2 {
			action := parts[1]
			switch {
			case r.Method == http.MethodGet && action == "json":
				return nil
			case r.Method == http.MethodPost && (action == "start" || action == "stop" || action == "kill" || action == "wait"):
				return nil
			case r.Method == http.MethodPost && action == "exec":
				body, err := readBoundedJSON(r)
				if err != nil {
					return err
				}
				if priv, _ := body["Privileged"].(bool); priv {
					return errors.New("privileged exec is forbidden")
				}
				if u, _ := body["User"].(string); strings.TrimSpace(u) == "0" || strings.HasPrefix(strings.TrimSpace(u), "0:") || strings.EqualFold(strings.TrimSpace(u), "root") {
					return errors.New("root exec is forbidden")
				}
				return reserializeBody(r, body)
			}
		}
		if len(parts) == 1 && r.Method == http.MethodDelete {
			return nil
		}

	case strings.HasPrefix(cleanPath, "/exec/"):
		rest := strings.TrimPrefix(cleanPath, "/exec/")
		parts := strings.Split(rest, "/")
		if len(parts) == 2 && execIDRe.MatchString(parts[0]) {
			if (r.Method == http.MethodPost && (parts[1] == "start" || parts[1] == "resize")) ||
				(r.Method == http.MethodGet && parts[1] == "json") {
				return nil
			}
		}
	}

	return fmt.Errorf("docker proxy blocked %s %s", r.Method, cleanPath)
}

func validateContainerCreatePayload(body map[string]any, allowedRoot string) error {
	user, _ := body["User"].(string)
	user = strings.TrimSpace(user)
	if user == "" || user == "0" || strings.HasPrefix(user, "0:") || strings.EqualFold(user, "root") {
		return errors.New("container must run as an explicit non-root uid:gid")
	}
	labels, _ := body["Labels"].(map[string]any)
	if labels == nil || labels["csai.managed"] != "task" {
		return errors.New("container must carry label csai.managed=task")
	}
	hc, _ := body["HostConfig"].(map[string]any)
	if hc == nil {
		return errors.New("HostConfig is required")
	}
	if priv, _ := hc["Privileged"].(bool); priv {
		return errors.New("Privileged containers are forbidden")
	}
	for _, modeKey := range []string{"PidMode", "IpcMode", "UTSMode", "UsernsMode", "CgroupnsMode"} {
		if v, _ := hc[modeKey].(string); strings.EqualFold(strings.TrimSpace(v), "host") {
			return fmt.Errorf("%s=host is forbidden", modeKey)
		}
	}
	if nm, _ := hc["NetworkMode"].(string); strings.EqualFold(strings.TrimSpace(nm), "host") || strings.HasPrefix(strings.ToLower(strings.TrimSpace(nm)), "container:") {
		return errors.New("host/container NetworkMode is forbidden")
	}
	if capAdd, _ := hc["CapAdd"].([]any); len(capAdd) > 0 {
		return errors.New("CapAdd is forbidden")
	}
	if ro, _ := hc["ReadonlyRootfs"].(bool); !ro {
		return errors.New("ReadonlyRootfs must be true")
	}
	secOpts, _ := hc["SecurityOpt"].([]any)
	hasNoNewPriv := false
	for _, item := range secOpts {
		s, _ := item.(string)
		if s == "no-new-privileges" || s == "no-new-privileges:true" {
			hasNoNewPriv = true
		}
	}
	if !hasNoNewPriv {
		return errors.New("no-new-privileges is required")
	}
	if binds, _ := hc["Binds"].([]any); len(binds) > 0 {
		for _, rawBind := range binds {
			bs, _ := rawBind.(string)
			src, _, _ := strings.Cut(bs, ":")
			if err := validateMountSource(src, allowedRoot); err != nil {
				return err
			}
		}
	}
	if mounts, _ := hc["Mounts"].([]any); len(mounts) > 0 {
		for _, rawMount := range mounts {
			m, _ := rawMount.(map[string]any)
			mType, _ := m["Type"].(string)
			if mType == "tmpfs" {
				continue
			}
			if mType != "bind" {
				return fmt.Errorf("unsupported mount type %q", mType)
			}
			src, _ := m["Source"].(string)
			if err := validateMountSource(src, allowedRoot); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateMountSource(src, allowedRoot string) error {
	cleaned := filepath.Clean(strings.TrimSpace(src))
	if cleaned == "" || !filepath.IsAbs(cleaned) || strings.Contains(cleaned, "docker.sock") {
		return errors.New("invalid or forbidden bind mount source")
	}
	if allowedRoot != "" {
		if cleaned != allowedRoot && !strings.HasPrefix(cleaned, allowedRoot+string(filepath.Separator)) {
			return fmt.Errorf("bind mount %q escapes allowed workspace root", cleaned)
		}
	}
	return nil
}

func readBoundedJSON(r *http.Request) (map[string]any, error) {
	if r.Body == nil {
		return nil, errors.New("missing JSON body")
	}
	defer r.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(r.Body, dockerProxyMaxRequestBody+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > dockerProxyMaxRequestBody {
		return nil, errors.New("request body exceeds 1 MiB")
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil, errors.New("invalid JSON body")
	}
	return obj, nil
}

func reserializeBody(r *http.Request, obj map[string]any) error {
	encoded, err := json.Marshal(obj)
	if err != nil {
		return err
	}
	r.Body = io.NopCloser(bytes.NewReader(encoded))
	r.ContentLength = int64(len(encoded))
	r.Header.Set("Content-Type", "application/json")
	return nil
}
