package maintenance

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
)

var gate sync.RWMutex
var active atomic.Bool

func Active() bool { return active.Load() }
func Begin() (func(), error) {
	if !gate.TryLock() {
		return nil, errors.New("实例仍有执行或写入操作，请暂停任务后重试")
	}
	active.Store(true)
	return func() { active.Store(false); gate.Unlock() }, nil
}
func Lease(ctx context.Context) (context.Context, func(), error) {
	if !gate.TryRLock() {
		return ctx, nil, errors.New("实例正在备份或迁移，请稍后重试")
	}
	return ctx, gate.RUnlock, nil
}
