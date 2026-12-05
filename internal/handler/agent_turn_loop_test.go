package handler

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

func TestAgentTurnLoopWaitsForForegroundTaskAndSerializes(t *testing.T) {
	tm := NewAgentTaskManager()
	defer tm.Shutdown()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	loops := NewAgentTurnLoopManager(ctx, tm, nil)

	fgCancel := func(error) {}
	fgTask, err := tm.StartTask("conv-1", "foreground", fgCancel)
	if err != nil {
		t.Fatalf("StartTask: %v", err)
	}

	var mu sync.Mutex
	var order []string
	done1 := make(chan error, 1)
	done2 := make(chan error, 1)

	go func() {
		done1 <- loops.EnqueueAndWait(ctx, "conv-1", "cont-1", func(turnCtx context.Context) error {
			task, startErr := tm.StartTask(
				"conv-1",
				"cont-1",
				func(error) {},
			)
			if startErr != nil {
				return startErr
			}
			mu.Lock()
			order = append(order, "cont-1")
			mu.Unlock()
			time.Sleep(20 * time.Millisecond)
			return tm.FinishTaskRun("conv-1", task.RunID, "completed")
		})
	}()

	time.Sleep(15 * time.Millisecond)
	go func() {
		done2 <- loops.EnqueueAndWait(ctx, "conv-1", "cont-2", func(turnCtx context.Context) error {
			task, startErr := tm.StartTask(
				"conv-1",
				"cont-2",
				func(error) {},
			)
			if startErr != nil {
				return startErr
			}
			mu.Lock()
			order = append(order, "cont-2")
			mu.Unlock()
			return tm.FinishTaskRun("conv-1", task.RunID, "completed")
		})
	}()

	time.Sleep(30 * time.Millisecond)
	mu.Lock()
	if len(order) != 0 {
		t.Fatalf("expected continuations to wait for foreground task, got %v", order)
	}
	mu.Unlock()

	if err := tm.FinishTaskRun("conv-1", fgTask.RunID, "completed"); err != nil {
		t.Fatalf("FinishTaskRun: %v", err)
	}

	select {
	case err := <-done1:
		if err != nil {
			t.Fatalf("cont-1 err: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for cont-1")
	}

	select {
	case err := <-done2:
		if err != nil {
			t.Fatalf("cont-2 err: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for cont-2")
	}

	mu.Lock()
	defer mu.Unlock()
	if len(order) != 2 || order[0] != "cont-1" || order[1] != "cont-2" {
		t.Fatalf("unexpected execution order: %v", order)
	}
}

func TestPushAgentTurnLoopSafePoint(t *testing.T) {
	tm := NewAgentTaskManager()
	defer tm.Shutdown()

	if tm.PushAgentTurnLoopSafePoint("conv-steer", "prompt") {
		t.Fatal("expected false when no task running")
	}

	task, err := tm.StartTask("conv-steer", "hello", func(error) {})
	if err != nil {
		t.Fatalf("StartTask: %v", err)
	}
	defer func() { _ = tm.FinishTaskRun("conv-steer", task.RunID, "completed") }()

	var received string
	unregister := tm.BindAgentTurnLoopInterrupt("conv-steer", func(note string) bool {
		received = note
		return true
	})
	if !tm.PushAgentTurnLoopSafePoint("conv-steer", "asm ready") {
		t.Fatal("expected safe point push to succeed")
	}
	if received != "asm ready" {
		t.Fatalf("unexpected pushed prompt: %q", received)
	}
	unregister()
	if tm.PushAgentTurnLoopSafePoint("conv-steer", "after unregister") {
		t.Fatal("expected false after unregister")
	}
}

func TestAgentTurnLoopRespectsCallerCancel(t *testing.T) {
	tm := NewAgentTaskManager()
	defer tm.Shutdown()

	task, err := tm.StartTask("conv-cancel", "busy", func(error) {})
	if err != nil {
		t.Fatalf("StartTask: %v", err)
	}
	defer func() { _ = tm.FinishTaskRun("conv-cancel", task.RunID, "completed") }()

	loops := NewAgentTurnLoopManager(context.Background(), tm, nil)
	reqCtx, reqCancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer reqCancel()

	err = loops.EnqueueAndWait(reqCtx, "conv-cancel", "item-1", func(context.Context) error {
		return nil
	})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded, got %v", err)
	}
}
