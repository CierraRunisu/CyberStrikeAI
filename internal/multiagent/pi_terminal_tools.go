package multiagent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"cyberstrike-ai/internal/agentruntime"
	"cyberstrike-ai/internal/authctx"
	"cyberstrike-ai/internal/project"
	"cyberstrike-ai/internal/termsession"
)

func formatTerminalStepContent(step termsession.StepResult) string {
	var b strings.Builder
	s := step.Session
	fmt.Fprintf(&b, "[PTY Session: %s | State: %s | CWD: %s", s.ID, s.State, s.CWD)
	if s.LastPrompt != "" {
		fmt.Fprintf(&b, " | Prompt: %s", s.LastPrompt)
	}
	if s.State == termsession.StateIdle || s.State == termsession.StateExited {
		fmt.Fprintf(&b, " | ExitCode: %d", s.LastExitCode)
	}
	if s.Sandboxed {
		fmt.Fprintf(&b, " | Sandbox: %s", s.SandboxContainer)
	}
	b.WriteString("]\n")

	if step.OperatorLocked {
		b.WriteString("[Operator Takeover Active] 操作员正在 Web 终端人工接管此会话。请暂勿并发写入冲突命令；可稍后调用 terminal_session(action=\"poll\") 获取人工操作完成交还后的现场增量与回执。\n")
	}
	if strings.TrimSpace(step.HandbackDelta) != "" {
		if step.HandbackReceipt != "" {
			fmt.Fprintf(&b, "[Operator Takeover Handback · Receipt: %s]\n%s\n[/Operator Takeover Handback]\n", step.HandbackReceipt, strings.TrimRight(step.HandbackDelta, "\n"))
		} else {
			fmt.Fprintf(&b, "[Operator Takeover Handback]\n%s\n[/Operator Takeover Handback]\n", strings.TrimRight(step.HandbackDelta, "\n"))
		}
	}
	if step.Truncated {
		b.WriteString("[Note: Earlier unread buffer output exceeded 2 MiB and was ring-trimmed.]\n")
	}
	if step.Output != "" {
		b.WriteString(step.Output)
		if !strings.HasSuffix(step.Output, "\n") {
			b.WriteByte('\n')
		}
	}
	if step.Backgrounded {
		fmt.Fprintf(&b, "[Command still running in background at offset %d; call terminal_session(action=\"poll\", session_id=%q) to inspect further output or action=\"signal\" to interrupt.]\n", step.NextOffset, s.ID)
	}
	return strings.TrimRight(b.String(), "\n")
}

func (r *piRun) executePiTerminalSession(ctx context.Context, call agentruntime.ToolCall, sandboxRoot string) (agentruntime.ToolResult, error) {
	var result agentruntime.ToolResult
	argStr := func(key string) string { v, _ := call.Arguments[key].(string); return strings.TrimSpace(v) }
	action := strings.ToLower(argStr("action"))
	if action == "" {
		return result, fmt.Errorf("action is required (open | send | poll | signal | list | close)")
	}
	if strings.TrimSpace(r.conversationID) == "" {
		return result, fmt.Errorf("terminal_session requires an active conversation context")
	}
	p, _ := authctx.PrincipalFromContext(ctx)
	ownerID := strings.TrimSpace(p.UserID)
	if ownerID == "" {
		ownerID = "system"
	}

	// Active actions (open, send, signal) must pass project target scope & time-window RoE checks!
	// Passive inspection/cleanup (list, poll, close) remain permitted during off-hours.
	switch action {
	case "open", "send", "signal":
		if err := project.EvaluateProjectScope(r.db, ctx, r.projectID, r.conversationID, "terminal_session", call.Arguments); err != nil {
			return result, err
		}
	case "poll", "list", "close":
	default:
		return result, fmt.Errorf("unsupported terminal_session action %q", action)
	}

	waitMS := 0
	if w, ok := call.Arguments["wait_ms"].(float64); ok && w > 0 {
		waitMS = int(w)
	}
	waitDur := time.Duration(waitMS) * time.Millisecond
	if waitMS <= 0 {
		waitDur = 6 * time.Second
	}

	mgr := termsession.Default()
	execID := r.ag.BeginLocalToolExecution(ctx, call.Name, call.Arguments)

	var step termsession.StepResult
	var opErr error

	switch action {
	case "list":
		items := mgr.List(r.conversationID)
		raw, _ := json.MarshalIndent(items, "", "  ")
		content := string(raw)
		if len(items) == 0 {
			content = "[]"
		}
		result.Content = content
		result.StructuredContent = map[string]any{"sessions": items}
		result.ExecutionID = r.ag.FinishLocalToolExecution(ctx, execID, call.Name, call.Arguments, result.Content, nil)
		return result, nil

	case "open":
		cwd := argStr("cwd")
		if sandboxRoot != "" && cwd != "" {
			var cErr error
			_, cwd, cErr = r.confineSandboxToolPath(sandboxRoot, cwd, false)
			if cErr != nil {
				_ = r.ag.FinishLocalToolExecution(ctx, execID, call.Name, call.Arguments, "", cErr)
				return result, cErr
			}
		}
		initCmd := argStr("command")
		if initCmd == "" {
			initCmd = argStr("input")
		}
		step, opErr = mgr.Open(ctx, termsession.OpenRequest{
			OwnerUserID:    ownerID,
			ConversationID: r.conversationID,
			ProjectID:      r.projectID,
			WorkspaceRoot:  sandboxRoot,
			Command:        initCmd,
			CWD:            cwd,
			WaitMS:         waitMS,
		})

	case "send":
		sid := argStr("session_id")
		if sid == "" {
			opErr = fmt.Errorf("session_id is required for send")
			break
		}
		input := ""
		if rawIn, ok := call.Arguments["input"].(string); ok {
			input = rawIn
		} else if rawCmd, ok := call.Arguments["command"].(string); ok {
			input = rawCmd
		}
		pressEnter := true
		if pe, ok := call.Arguments["press_enter"].(bool); ok {
			pressEnter = pe
		}
		step, opErr = mgr.Send(ctx, sid, ownerID, input, pressEnter, waitDur)

	case "poll":
		sid := argStr("session_id")
		if sid == "" {
			opErr = fmt.Errorf("session_id is required for poll")
			break
		}
		var explicitOff *int64
		if off, ok := call.Arguments["offset"].(float64); ok && off >= 0 {
			v := int64(off)
			explicitOff = &v
		}
		if waitMS <= 0 {
			waitDur = 2500 * time.Millisecond
		}
		step, opErr = mgr.Poll(ctx, sid, explicitOff, waitDur)

	case "signal":
		sid := argStr("session_id")
		if sid == "" {
			opErr = fmt.Errorf("session_id is required for signal")
			break
		}
		sig := argStr("signal")
		if waitMS <= 0 {
			waitDur = 2 * time.Second
		}
		step, opErr = mgr.Signal(ctx, sid, sig, waitDur)

	case "close":
		sid := argStr("session_id")
		if sid == "" {
			opErr = fmt.Errorf("session_id is required for close")
			break
		}
		step, opErr = mgr.CloseSession(sid)
	}

	if opErr != nil {
		errContent := opErr.Error()
		if step.Session.ID != "" {
			errContent = formatTerminalStepContent(step) + "\nError: " + opErr.Error()
		}
		result.Content = errContent
		result.IsError = true
		result.ExecutionID = r.ag.FinishLocalToolExecution(ctx, execID, call.Name, call.Arguments, result.Content, opErr)
		return result, opErr
	}

	result.Content = formatTerminalStepContent(step)
	result.StructuredContent = map[string]any{
		"session_id":       step.Session.ID,
		"state":            step.Session.State,
		"cwd":              step.Session.CWD,
		"prompt":           step.Session.LastPrompt,
		"exit_code":        step.Session.LastExitCode,
		"next_offset":      step.NextOffset,
		"operator_locked":  step.OperatorLocked,
		"backgrounded":     step.Backgrounded,
		"handback_receipt": step.HandbackReceipt,
	}
	result.ExecutionID = r.ag.FinishLocalToolExecution(ctx, execID, call.Name, call.Arguments, result.Content, nil)
	return result, nil
}
