package handler

import (
	"context"
	"errors"
	"fmt"
	"testing"
)

func TestDecompositionAbortErr(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := decompositionAbortErr(ctx, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("parent cancellation: %v", err)
	}
	if err := decompositionAbortErr(context.Background(), context.Canceled); !errors.Is(err, context.Canceled) {
		t.Fatalf("wrapped cancellation: %v", err)
	}
	plain := fmt.Errorf("Pi runtime error: context canceled")
	if err := decompositionAbortErr(context.Background(), plain); err != nil {
		t.Fatalf("unrelated model error was treated as cancellation: %v", err)
	}
	if err := decompositionAbortErr(context.Background(), nil); err != nil {
		t.Fatalf("live attempt: %v", err)
	}
}
