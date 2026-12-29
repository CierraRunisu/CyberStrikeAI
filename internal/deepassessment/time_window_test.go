package deepassessment

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

type stubWindowRuntime struct {
	hold     atomic.Pointer[TimeWindowHold]
	runCount atomic.Int32
}

func (s *stubWindowRuntime) CheckTimeWindow(_ *Task) *TimeWindowHold {
	return s.hold.Load()
}

func (s *stubWindowRuntime) Plan(_ context.Context, t *Task) (Proposal, error) {
	if len(t.Steps) == 0 {
		return Proposal{
			Strategy: "Test strategy",
			Summary:  "Planned s1",
			Steps: []Step{
				{ID: "s1", Title: "Probe target", Instruction: "Check HTTP surface"},
			},
		}, nil
	}
	return Proposal{Strategy: t.Strategy, Summary: t.Summary}, nil
}

func (s *stubWindowRuntime) Run(_ context.Context, _ *Task, _ Step, checkpoint func(string, string) error) (Outcome, error) {
	s.runCount.Add(1)
	_ = checkpoint("conv-1", "Probed")
	return Outcome{
		Status:         "completed",
		Summary:        "Verified HTTP surface",
		ConversationID: "conv-1",
	}, nil
}

func (s *stubWindowRuntime) Review(_ context.Context, _ *Task) (Verdict, error) {
	return Verdict{
		Complete: true,
		Summary:  "All verified",
		Evidence: []string{"s1"},
	}, nil
}

func TestEnginePausesIntoWaitingWindowAndAutoResumesOnWake(t *testing.T) {
	store, created := fixture(t)
	rt := &stubWindowRuntime{}
	wakeAt := time.Now().UTC().Add(1200 * time.Millisecond)
	rt.hold.Store(&TimeWindowHold{
		Reason:   "当前处于禁测封网期，等待下次开放时间窗",
		ResumeAt: &wakeAt,
	})

	eng := NewEngine(store, rt)
	defer eng.Close()

	if err := eng.Start(created.ID, created.ExecutorID, created.Revision); err != nil {
		t.Fatalf("Start: %v", err)
	}

	// Offline planning runs, then engine sees ready step s1 + active window hold -> enters waiting_window with 0 worker runs!
	cur := await(t, store, created.ID, func(task *Task) bool {
		return task.Status == "waiting_window"
	})
	if rt.runCount.Load() != 0 {
		t.Fatalf("expected 0 worker runs while window is closed, got %d", rt.runCount.Load())
	}
	if cur.NextWake == nil || !cur.NextWake.Equal(wakeAt) {
		t.Fatalf("expected NextWake=%v, got %+v", wakeAt, cur.NextWake)
	}

	// Clear hold and start recovery loop -> should automatically wake up after wakeAt and complete!
	rt.hold.Store(nil)
	eng.StartRecovery()

	done := await(t, store, created.ID, func(task *Task) bool {
		return task.Status == "completed"
	})
	if done.Status != "completed" {
		t.Fatalf("expected task to auto-wake and complete, got status=%v summary=%v", done.Status, done.Summary)
	}
	if rt.runCount.Load() != 1 {
		t.Fatalf("expected 1 worker run after window opened, got %d", rt.runCount.Load())
	}
}
