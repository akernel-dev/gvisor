// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package cgroup2fs

import (
	"time"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/sync"
)

// memoryAccounting indexes the immutable parent chains by the IDs stored
// in pgalloc.memAcct. mu is a leaf lock: in particular, never acquire treeMu,
// tasksMu, or a MemoryFile lock while holding it. There is no polling worker.
type memoryAccounting struct {
	mu     sync.Mutex `state:"nosave"`
	owners map[uint32]*memory

	// Running requests finish before the faulting task can be checkpointed.
	active map[*memory]struct{} `state:"nosave"`

	// pending coalesces max notifications by limiting controller. While
	// non-nil, one worker is responsible for draining it. Protected by mu.
	pending       map[*memory]struct{}
	notifications sync.WaitGroup
}

func (a *memoryAccounting) register(m *memory) {
	a.mu.Lock()
	defer a.mu.Unlock()
	m.memoryOOMState = &memoryOOMState{}
	a.owners[m.id] = m
}

// retire preserves the charge on all surviving ancestors. Stored page IDs
// are stable until final DecRef, even if their original group is removed.
func (a *memoryAccounting) retire(m *memory) {
	a.mu.Lock()
	defer a.mu.Unlock()
	m.wakeWaiters()
	if m.charged == 0 {
		delete(a.owners, m.id)
	}
}

// limitedBy returns the first controller that would reject this charge.
// Preconditions: memoryAccounting.mu is held.
func (m *memory) limitedBy(bytes uint64) *memory {
	for p := m; p != nil; p = p.parent {
		if !p.detached.Load() {
			limit := uint64(p.maxBytes.Load())
			if p.charged > limit || bytes > limit-p.charged {
				return p
			}
		}
	}
	return nil
}

// TryCharge implements pgalloc.MemoryCgroupAccounting. Check the entire
// ancestor chain before updating any counters so rollback is never partial.
func (a *memoryAccounting) TryCharge(id uint32, bytes uint64, speculative bool) (uint32, func()) {
	a.mu.Lock()
	defer a.mu.Unlock()
	m := a.owners[id]
	if m == nil || m.detached.Load() {
		// An allocation raced controller removal. Do not silently admit an
		// unowned page. A fault can retry using the task's updated ID.
		return id, nil
	}
	if failed := m.limitedBy(bytes); failed != nil {
		if speculative {
			return failed.id, nil
		}
		failed.count(memoryMaxHit)
		return failed.id, failed.queueMaxEvent
	}
	for p := m; p != nil; p = p.parent {
		p.charged += bytes
	}
	return 0, nil
}

// queueMaxEvent runs after the allocator unlocks, including for callers that
// return ENOMEM directly. Dispatch asynchronously since Inotify.Read may be
// holding its event lock across a fault while copying to user memory.
func (m *memory) queueMaxEvent() {
	a := m.c.fs.accounting
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.pending == nil {
		a.pending = make(map[*memory]struct{})
		a.notifications.Go(a.notifyMaxEvents)
	}
	a.pending[m] = struct{}{}
}

func (a *memoryAccounting) notifyMaxEvents() {
	a.mu.Lock()
	for len(a.pending) != 0 {
		for m := range a.pending {
			// A new hit during notification must wake readers again.
			delete(a.pending, m)
			a.mu.Unlock()
			m.notify(context.Background())
			a.mu.Lock()
		}
	}
	a.pending = nil
	a.mu.Unlock()
}

// Uncharge implements pgalloc.MemoryCgroupAccounting.
func (a *memoryAccounting) Uncharge(id uint32, bytes uint64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for p := a.owners[id]; p != nil; p = p.parent {
		if p.charged < bytes {
			panic("memory cgroup charge underflow")
		}
		p.charged -= bytes
		if p.charged <= uint64(p.maxBytes.Load()) {
			p.wakeWaiters()
		}
		if p.charged == 0 && p.detached.Load() {
			delete(a.owners, p.id)
		}
	}
}

// wakeWaiters publishes a release or limit change without calling back
// into the scheduler under allocator locks.
// Preconditions: memoryAccounting.mu is held.
func (m *memory) wakeWaiters() {
	m.stalled = false
	if m.changed != nil {
		close(m.changed)
		m.changed = nil
	}
}

// waiter checks admission and subscribes under the same lock so a release
// between reclaim and the sleep cannot be missed.
func (a *memoryAccounting) waiter(leaf, domain *memory, bytes uint64) chan struct{} {
	a.mu.Lock()
	defer a.mu.Unlock()
	if leaf.detached.Load() || leaf.limitedBy(bytes) != domain {
		return nil
	}
	if domain.changed == nil {
		domain.changed = make(chan struct{})
	}
	return domain.changed
}

func (a *memoryAccounting) setLimit(ctx context.Context, m *memory, limit int64, fd *vfs.FileDescription) {
	// Serialize changes with the final pressure check and signal delivery.
	// Never hold either lock during reclaim or while waiting for exit.
	m.c.fs.treeMu.Lock()
	a.mu.Lock()
	m.maxBytes.Store(limit)
	m.wakeWaiters()
	over := m.charged > uint64(limit)
	a.mu.Unlock()
	m.c.fs.treeMu.Unlock()
	if !over || (fd != nil && fd.StatusFlags()&linux.O_NONBLOCK != 0) {
		return
	}
	m.count(memoryMaxHit)
	m.notify(ctx)
	// Several victims may be needed. Bound synchronous teardown time even
	// when all remaining tasks are protected or shared pages stay pinned.
	// New charges remain blocked until enough pages have been released.
	t := kernel.TaskFromContext(ctx)
	for attempts := 0; attempts < 10 && m.maxBytes.Load() == limit; attempts++ {
		wait := a.resolve(ctx, m, m, 0)
		if wait == nil || t == nil {
			return
		}
		if _, err := t.BlockWithTimeout(wait, true, 10*time.Millisecond); err != nil && err != linuxerr.ETIMEDOUT {
			return
		}
		if !a.stillLimited(m, m, 0) {
			return
		}
	}
}

// HandleMemoryPressure implements kernel.Cgroup2FS.HandleMemoryPressure.
// Recheck the original failure after dropping MM locks. A different limiting
// ancestor must be discovered by a new charge, never by expanding this one.
func (fs *filesystem) HandleMemoryPressure(t *kernel.Task, failure *pgalloc.MemoryCgroupLimitError) chan struct{} {
	a := fs.accounting
	if a == nil {
		return nil
	}
	a.mu.Lock()
	leaf := a.owners[failure.Owner]
	if leaf == nil || leaf.detached.Load() {
		a.mu.Unlock()
		return nil
	}
	domain := leaf.limitedBy(failure.Bytes)
	a.mu.Unlock()
	if domain == nil || domain.id != failure.Domain {
		return nil
	}
	return a.resolve(t, leaf, domain, failure.Bytes)
}

// resolve serializes overlapping subtrees only. It returns a wait channel
// if the caller should sleep interruptibly before retrying.
func (a *memoryAccounting) resolve(ctx context.Context, leaf, domain *memory, bytes uint64) chan struct{} {
	a.mu.Lock()
	for other := range a.active {
		if domain.c.isDescendantOf(other.c) || other.c.isDescendantOf(domain.c) {
			a.mu.Unlock()
			return a.waiter(leaf, domain, bytes)
		}
	}
	if a.active == nil {
		a.active = make(map[*memory]struct{})
	}
	a.active[domain] = struct{}{}
	ids := make(map[uint32]struct{})
	for id, m := range a.owners {
		if m.c.isDescendantOf(domain.c) {
			ids[id] = struct{}{}
		}
	}
	a.mu.Unlock()
	defer func() {
		a.mu.Lock()
		delete(a.active, domain)
		a.mu.Unlock()
	}()

	k := kernel.KernelFromContext(ctx)
	k.MemoryFile().ReclaimCgroupCache(ctx, ids, func() uint64 {
		a.mu.Lock()
		defer a.mu.Unlock()
		if leaf.detached.Load() || leaf.limitedBy(bytes) != domain {
			return 0
		}
		return hostarch.MustPageRoundUp(domain.charged + bytes - uint64(domain.maxBytes.Load()))
	})
	if !a.stillLimited(leaf, domain, bytes) {
		return nil
	}
	domain.selectAndKill(ctx, leaf, bytes)
	return a.waiter(leaf, domain, bytes)
}

func (a *memoryAccounting) stillLimited(leaf, domain *memory, bytes uint64) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return !leaf.detached.Load() && leaf.limitedBy(bytes) == domain
}
