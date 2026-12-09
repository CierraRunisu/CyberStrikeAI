package multiagent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"cyberstrike-ai/internal/agentruntime"
	"cyberstrike-ai/internal/sandbox"
	"cyberstrike-ai/internal/security"
)

// Pi grep has no remote process operations hook. Execute the SDK tool itself
// under a host-managed ProcessScope against the confined directory rather than
// requiring Node.js and Pi dependencies inside custom Docker tool images.
func (r *piRun) executeNativeGrep(ctx context.Context, call agentruntime.ToolCall, path, root string) (agentruntime.ToolResult, error) {
	result := agentruntime.ToolResult{}
	worker, e := agentruntime.ResolveWorker(r.cfg.AgentRuntime.WorkerPath)
	if e != nil {
		return result, e
	}
	helper := filepath.Join(filepath.Dir(worker), "native-grep.js")
	if _, e = os.Stat(helper); e != nil {
		return result, fmt.Errorf("native Pi grep helper missing; rebuild the Pi runtime")
	}
	if root != "" {
		if path == "" {
			path = root
		}
		var confineErr error
		path, confineErr = sandbox.Confine(root, path, true)
		if confineErr != nil {
			return result, confineErr
		}
		if st, lerr := os.Lstat(path); lerr != nil || st.Mode()&os.ModeSymlink != 0 {
			return result, fmt.Errorf("native grep target must not be a symlink")
		}
	}
	args := map[string]any{}
	for k, v := range call.Arguments {
		if !strings.HasPrefix(k, "_") {
			args[k] = v
		}
	}
	args["path"] = path
	if args["glob"] == nil && args["include"] != nil {
		args["glob"] = args["include"]
	}
	delete(args, "include")
	cwd, _ := os.Getwd()
	if root != "" {
		cwd = root
	}
	body, e := json.Marshal(map[string]any{"cwd": cwd, "arguments": args})
	if e != nil {
		return result, e
	}
	runCtx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	node := r.cfg.AgentRuntime.NodePath
	if node == "" {
		node = "node"
	}
	cmd := exec.CommandContext(runCtx, node, helper)
	cmd.Dir = cwd
	cmd.Stdin = bytes.NewReader(body)
	output := &piBoundedOutput{}
	cmd.Stdout = output
	cmd.Stderr = &piBoundedOutput{}
	security.ConfigureShellCmdForAgentExecute(cmd)
	session, e := security.StartHostShellSessionContext(runCtx, cmd)
	if e != nil {
		return result, e
	}
	if e = session.Wait(); e != nil {
		return result, fmt.Errorf("native grep process failed (verify the current Pi runtime and ripgrep in the tool image): %w", e)
	}
	var raw struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		IsError           bool `json:"isError"`
		StructuredContent any  `json:"structuredContent"`
	}
	payload := ""
	for _, line := range strings.Split(output.String(), "\n") {
		if strings.HasPrefix(line, "CSAI_NATIVE_GREP_V1 ") {
			payload = strings.TrimPrefix(line, "CSAI_NATIVE_GREP_V1 ")
			break
		}
	}
	if e = json.Unmarshal([]byte(payload), &raw); e != nil {
		return result, fmt.Errorf("native grep returned invalid or oversized output")
	}
	for _, part := range raw.Content {
		if part.Type == "text" {
			if result.Content != "" {
				result.Content += "\n"
			}
			result.Content += part.Text
		}
	}
	result.IsError = raw.IsError
	if value, ok := raw.StructuredContent.(map[string]any); ok {
		result.StructuredContent = value
	} else if raw.StructuredContent != nil {
		result.StructuredContent = map[string]any{"_pi_native_value": raw.StructuredContent}
	}
	return result, nil
}
