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
	"bytes"
	"os"
	"strings"
	"testing"

	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/usage"
)

const page = hostarch.PageSize

func memoryTree() (*memoryAccounting, *memory, *memory, *memory) {
	a := &memoryAccounting{owners: make(map[uint32]*memory)}
	fs := &filesystem{accounting: a}
	parent := &memory{c: &cgroup{fs: fs}, id: 1}
	parent.maxBytes.Store(3 * page)
	a.register(parent)
	child := func(id uint32) *memory {
		m := &memory{c: &cgroup{fs: fs, parent: parent.c, level: 1}, parent: parent, id: id}
		m.maxBytes.Store(2 * page)
		a.register(m)
		return m
	}
	return a, parent, child(2), child(3)
}

func TestOOMChargeAndEvents(t *testing.T) {
	a, p, x, y := memoryTree()
	if a.TryCharge(x.id, 2*page, false) != 0 || a.TryCharge(x.id, page, false) != x.id ||
		a.TryCharge(y.id, page, false) != 0 || a.TryCharge(y.id, page, false) != p.id {
		t.Fatal("leaf and ancestor limits must each reject their own overage")
	}
	if a.current(p.id) != 3*page || a.current(y.id) != page {
		t.Fatal("a failed charge modified usage")
	}
	for _, tc := range []struct {
		m     *memory
		local bool
		want  string
	}{
		{p, false, "max 2"}, {p, true, "max 1"}, {x, true, "max 1"}, {y, false, "max 0"},
	} {
		var b bytes.Buffer
		e := memoryEvents{m: tc.m, local: tc.local}
		if err := e.Generate(context.Background(), &b); err != nil || !strings.Contains(b.String(), tc.want+"\noom 0\noom_kill 0\n") {
			t.Errorf("id=%d local=%t: want %s without a kill, got %q, %v", tc.m.id, tc.local, tc.want, b.String(), err)
		}
	}
	x.detach()
	if a.TryCharge(x.id, page, false) != x.id || a.current(p.id) != 3*page {
		t.Fatal("detaching lost outstanding charges or allowed new ones")
	}
	a.Uncharge(x.id, 2*page)
	if a.owners[x.id] != nil || a.current(p.id) != page || a.TryCharge(y.id, page, false) != 0 {
		t.Fatal("final release did not retire the account or return ancestor budget")
	}
}

func TestOOMConcurrentAdmission(t *testing.T) {
	a, p, x, y := memoryTree()
	const requests = 32
	results := make(chan bool, requests)
	for i := 0; i < requests; i++ {
		id := []uint32{x.id, y.id}[i%2]
		go func() { results <- a.TryCharge(id, page, false) == 0 }()
	}
	var accepted int
	for i := 0; i < requests; i++ {
		if <-results {
			accepted++
		}
	}
	if accepted != 3 || a.current(p.id) != 3*page {
		t.Fatalf("admitted %d one-page charges against a three-page parent", accepted)
	}
}

func newOOMMemoryFile(t *testing.T, a *memoryAccounting) *pgalloc.MemoryFile {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "memory")
	if err != nil {
		t.Fatal(err)
	}
	mf, err := pgalloc.NewMemoryFile(f, pgalloc.MemoryFileOpts{
		InSandboxOOMKiller:      true,
		DisableMemoryAccounting: true,
		DisableIMAWorkAround:    true,
		DelayedEviction:         pgalloc.DelayedEvictionManual,
	})
	if err != nil {
		f.Close()
		t.Fatal(err)
	}
	t.Cleanup(mf.Destroy)
	mf.SetMemoryCgroupAccounting(a)
	return mf
}

func TestOOMMemoryFileLastReference(t *testing.T) {
	a, p, x, y := memoryTree()
	mf := newOOMMemoryFile(t, a)
	opts := pgalloc.AllocOpts{MemCgID: x.id, Kind: usage.Anonymous}
	opts.Speculative = true
	if _, err := mf.Allocate(3*page, opts); err == nil || p.events[memoryMaxHit].Load() != 0 || a.current(p.id) != 0 {
		t.Fatal("failed preallocation consumed budget or counted a limit event")
	}
	opts.Speculative = false
	fr, err := mf.Allocate(2*page, opts)
	if err != nil {
		t.Fatal(err)
	}
	mf.IncRef(fr, y.id)
	mf.DecRef(fr)
	if a.current(y.id) != 0 || a.current(x.id) != 2*page {
		t.Fatal("sharing moved the charge")
	}
	_, err = mf.Allocate(page, opts)
	if rejected, ok := err.(*pgalloc.MemoryCgroupLimitError); !ok || rejected.Owner != x.id || rejected.Domain != x.id || rejected.Bytes != page {
		t.Fatalf("denial: got %v", err)
	}
	if errno, ok := linuxerr.TranslateError(err); !ok || errno != linuxerr.ENOMEM {
		t.Fatalf("want ENOMEM outside fault path, got %v", errno)
	}
	mf.DecRef(fr)
	if a.current(p.id) != 0 {
		t.Fatal("last reference did not release budget")
	}
	opts.MemCgID = y.id
	fr, err = mf.Allocate(2*page, opts)
	if err != nil {
		t.Fatal(err)
	}
	defer mf.DecRef(fr)
	if a.current(x.id) != 0 || a.current(y.id) != 2*page {
		t.Fatal("wrong owner after reuse")
	}
}

func TestOOMStaleChargeDoesNotEscalate(t *testing.T) {
	a, p, x, y := memoryTree()
	a.TryCharge(x.id, 2*page, false)
	a.TryCharge(y.id, page, false)
	rejected := &pgalloc.MemoryCgroupLimitError{Owner: x.id, Domain: x.id, Bytes: page}
	x.maxBytes.Store(3 * page)
	if a.stillLimited(x, x, page) || !a.stillLimited(x, p, page) {
		t.Fatal("expected only parent to be full")
	}
	if x.c.fs.HandleMemoryPressure(nil, rejected) != nil {
		t.Fatal("stale request escalated to parent")
	}
}

func TestOOMWakeOnRelease(t *testing.T) {
	a, p, x, y := memoryTree()
	a.TryCharge(x.id, 2*page, false)
	a.TryCharge(y.id, page, false)
	ch := a.waiter(y, p, page)
	a.Uncharge(x.id, page)
	select {
	case <-ch:
	default:
		t.Fatal("sibling release did not wake parent waiters")
	}
	if a.waiter(y, p, page) != nil {
		t.Fatal("waiter missed release before subscription")
	}
}

type oomCache struct{}

func (*oomCache) Evict(context.Context, pgalloc.EvictableRange) {}

func TestOOMCacheOwnership(t *testing.T) {
	a, _, x, y := memoryTree()
	mf := newOOMMemoryFile(t, a)
	cache := &oomCache{}
	mr := memmap.MappableRange{Start: 3 * page, End: 5 * page}
	fr, err := mf.Allocate(2*page, pgalloc.AllocOpts{MemCgID: x.id, Kind: usage.PageCache})
	if err != nil {
		t.Fatal(err)
	}
	defer mf.DecRef(fr)
	mf.MarkEvictable(cache, pgalloc.EvictableRange(mr))
	defer mf.MarkAllUnevictable(cache)
	take := func(id uint32) bool {
		got, ok := mf.TakeCgroupCacheRange(cache, mr, fr, map[uint32]struct{}{id: {}}, page)
		return ok && got.Length() == page
	}
	if take(y.id) || !take(x.id) || !take(x.id) || take(x.id) {
		t.Fatal("evictable offset did not match original owner exactly once")
	}
}

func TestOOMGroupBoundary(t *testing.T) {
	_, p, x, _ := memoryTree()
	p.oomGroup.Store(true)
	if x.oomGroupFor(x) != nil {
		t.Fatal("ancestor outside domain expanded kill")
	}
	x.oomGroup.Store(true)
	if x.oomGroupFor(x) != x || p.oomGroupFor(x) != p {
		t.Fatal("wrong highest enabled group")
	}
}

func TestOOMRanking(t *testing.T) {
	procs := []oomProcess{
		{OOMCandidate: OOMCandidate{PID: 2, RSS: 30 * page}},
		{OOMCandidate: OOMCandidate{PID: 3, RSS: 10 * page}, adj: 300},
	}
	if got := rankOOM(procs, nil, 100*page, nil); got.PID != 3 {
		t.Fatal("adjustment ignored")
	}
	if got := rankOOM(procs, nil, 40*page, nil); got.PID != 2 {
		t.Fatal("did not use domain capacity")
	}
	invalid := func(c []OOMCandidate, _ map[kernel.ThreadID]kernel.ThreadID, _ uint64) int {
		c[0].PID = 99
		return len(c)
	}
	if got := rankOOM(procs, nil, 40*page, invalid); got.PID != 2 {
		t.Fatal("policy changed the eligible set")
	}
	if rankOOM(nil, nil, 40*page, invalid) != nil {
		t.Fatal("selected empty candidate set")
	}
}
