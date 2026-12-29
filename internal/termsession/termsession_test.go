package termsession

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestStripTerminalNoiseAndPromptDetection(t *testing.T) {
	// 1. ANSI colors, OSC shell-integration, bracketed paste ?2004h, and \r progress overwrites
	noisy := "\x1b]3008;type=shell;cwd=/tmp\x07\x1b[?2004hScanning 10%\rScanning 50%\r\x1b[32mScanning 100% done\x1b[0m\r\nmsf6 \x1b[31mexploit(multi/handler)\x1b[0m > "
	clean := StripTerminalNoise(noisy)
	if strings.Contains(clean, "\x1b") || strings.Contains(clean, "10%") || strings.Contains(clean, "50%") {
		t.Fatalf("expected ANSI and CR progress overwrites stripped, got %q", clean)
	}
	if !strings.Contains(clean, "Scanning 100% done") {
		t.Fatalf("expected final CR line preserved, got %q", clean)
	}
	prompt, ok := DetectInteractivePrompt(clean)
	if !ok || !strings.Contains(prompt, "msf6 exploit(multi/handler) >") {
		t.Fatalf("expected msf6 REPL prompt detected, got ok=%v prompt=%q", ok, prompt)
	}

	// 2. Password & gdb prompts
	for _, sample := range []string{"Password for admin@corp.local: ", "(gdb) ", "[0x00401000]> ", "Continue? [Y/n] "} {
		if p, matched := DetectInteractivePrompt(sample); !matched {
			t.Fatalf("expected interactive prompt %q to match, got p=%q", sample, p)
		}
	}
}

func TestPersistentPTYREPLAndOperatorTakeoverHandback(t *testing.T) {
	mgr := NewManager(time.Minute)
	defer mgr.Close()

	var hookedOperator, hookedDelta string
	mgr.SetHandbackHook(func(sum SessionSummary, operatorUserID string, cleanDelta string) string {
		hookedOperator = operatorUserID
		hookedDelta = cleanDelta
		return "receipt-takeover-001"
	})

	ctx := context.Background()
	opened, err := mgr.Open(ctx, OpenRequest{
		OwnerUserID:    "user-1",
		ConversationID: "conv-pty-test",
		ProjectID:      "proj-1",
		WaitMS:         2000,
	})
	if err != nil {
		t.Fatalf("Open PTY failed: %v", err)
	}
	sid := opened.Session.ID

	// Attach live WebSocket subscriber mirror
	_, _, liveCh, unsub, err := mgr.Subscribe(sid)
	if err != nil {
		t.Fatalf("Subscribe failed: %v", err)
	}
	defer unsub()

	// 1. Stateful shell persistence across calls (export var + cd)
	res1, err := mgr.Send(ctx, sid, "user-1", "export CSAI_DEMO_TOKEN=alpha42 && echo READY_$CSAI_DEMO_TOKEN", true, 4*time.Second)
	if err != nil {
		t.Fatalf("Send 1 failed: %v", err)
	}
	if !strings.Contains(res1.Output, "READY_alpha42") || res1.Session.State != StateIdle {
		t.Fatalf("unexpected Send 1 result: state=%s out=%q", res1.Session.State, res1.Output)
	}

	// 2. Launch an inline interactive sub-REPL (`python3` or `sh` read prompt) that waits for password input!
	replCmd := `sh -c 'printf "msf6 > "; IFS= read -r line; printf "EXEC_REPL:%s\n" "$line"'`
	res2, err := mgr.Send(ctx, sid, "user-1", replCmd, true, 4*time.Second)
	if err != nil {
		t.Fatalf("Send REPL failed: %v", err)
	}
	if res2.Session.State != StateAwaitingInput || !strings.Contains(res2.Session.LastPrompt, "msf6 >") {
		t.Fatalf("expected awaiting_input on msf6 > prompt, got state=%s prompt=%q out=%q", res2.Session.State, res2.Session.LastPrompt, res2.Output)
	}

	// 3. Operator pauses & takes over the live REPL, sends interactive command, and hands back to Agent!
	sumTake, _, _, err := mgr.SetTakeover(sid, "operator-admin", true)
	if err != nil || sumTake.State != StateOperatorTakeover {
		t.Fatalf("SetTakeover(true) failed: sum=%+v err=%v", sumTake, err)
	}
	// Agent attempting to send while operator holds lock gets OperatorLocked=true without corrupting PTY!
	lockedStep, err := mgr.Send(ctx, sid, "user-1", "should_not_execute", true, time.Second)
	if err != nil || !lockedStep.OperatorLocked {
		t.Fatalf("expected OperatorLocked=true while taken over, got %+v err=%v", lockedStep, err)
	}

	// Operator types answer into the waiting `msf6 > ` sub-REPL!
	if err := mgr.WriteOperatorInput(sid, "operator-admin", []byte("check_vuln_ok\n")); err != nil {
		t.Fatalf("WriteOperatorInput: %v", err)
	}
	// Wait briefly for PTY to echo & return to top-level shell sentinel
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if len(liveCh) > 0 {
			<-liveCh
		}
		time.Sleep(80 * time.Millisecond)
		s, _ := mgr.GetSummary(sid)
		if s.LastExitCode == 0 && time.Since(s.UpdatedAt) > 200*time.Millisecond {
			break
		}
	}

	// Hand back to Agent -> mints receipt & queues clean delta!
	_, delta, receiptID, err := mgr.SetTakeover(sid, "operator-admin", false)
	if err != nil {
		t.Fatalf("SetTakeover(false) failed: %v", err)
	}
	if hookedOperator != "operator-admin" || receiptID != "receipt-takeover-001" || !strings.Contains(delta, "EXEC_REPL:check_vuln_ok") {
		t.Fatalf("expected handback delta & receipt, got op=%q receipt=%q delta=%q (hooked=%q)", hookedOperator, receiptID, delta, hookedDelta)
	}

	// Agent's next Poll receives the exact HandbackDelta + HandbackReceipt AND sees the preserved env var!
	polled, err := mgr.Poll(ctx, sid, nil, 500*time.Millisecond)
	if err != nil {
		t.Fatalf("Poll after handback: %v", err)
	}
	if polled.HandbackReceipt != "receipt-takeover-001" || !strings.Contains(polled.HandbackDelta, "EXEC_REPL:check_vuln_ok") {
		t.Fatalf("expected Agent Poll to receive handback delta & receipt, got %+v", polled)
	}

	res3, err := mgr.Send(ctx, sid, "user-1", "echo STILL_$CSAI_DEMO_TOKEN", true, 3*time.Second)
	if err != nil || !strings.Contains(res3.Output, "STILL_alpha42") {
		t.Fatalf("expected shell env to persist after takeover, got out=%q err=%v", res3.Output, err)
	}
}
