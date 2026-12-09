package agentruntime

import (
	"context"
	"testing"
)

func TestNativeBridgeDoesNotWidenApprovalOrRepeatOperations(t *testing.T) {
	calls := 0
	j := nativeJob{call: ToolCall{Name: "execute", Arguments: map[string]any{"command": "printf safe"}}, execute: func(context.Context, ToolCall) (ToolResult, error) { calls++; return ToolResult{Content: "safe"}, nil }}
	op := ToolCall{ID: "once", Arguments: map[string]any{"command": "printf safe"}}
	for i := 0; i < 2; i++ {
		if _, e := j.operate(context.Background(), op, "/workspace"); e != nil {
			t.Fatal(e)
		}
	}
	if calls != 1 {
		t.Fatal("repeated mutation", calls)
	}
	op.ID = "another"
	op.Arguments["command"] = "printf changed"
	if _, e := j.operate(context.Background(), op, "/workspace"); e == nil {
		t.Fatal("changed command allowed")
	}
	f := nativeJob{call: ToolCall{Name: "read_file", Arguments: map[string]any{"path": "allowed.txt"}}, execute: j.execute}
	if _, e := f.operate(context.Background(), ToolCall{ID: "path", Arguments: map[string]any{"path": "/etc/passwd", "_pi_operation": "read"}}, "/workspace"); e == nil {
		t.Fatal("expanded file scope")
	}
}

func TestNativeDirectoryStatStaysWithinApprovedRoot(t *testing.T) {
	job := nativeJob{call: ToolCall{Name: "ls", Arguments: map[string]any{"path": "/workspace"}}, execute: func(context.Context, ToolCall) (ToolResult, error) { return ToolResult{}, nil }}
	if _, e := job.operate(context.Background(), ToolCall{ID: "child", Arguments: map[string]any{"path": "/workspace/subdir", "_pi_operation": "stat"}}, "/workspace"); e != nil {
		t.Fatal(e)
	}
	if _, e := job.operate(context.Background(), ToolCall{ID: "escape", Arguments: map[string]any{"path": "/outside", "_pi_operation": "stat"}}, "/workspace"); e == nil {
		t.Fatal("directory scope widened")
	}
}
