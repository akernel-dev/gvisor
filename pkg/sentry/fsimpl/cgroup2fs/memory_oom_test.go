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
	"strconv"
	"strings"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/fspath"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/safemem"
	"gvisor.dev/gvisor/pkg/sentry/contexttest"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/kernfs"
	"gvisor.dev/gvisor/pkg/sentry/fsutil"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/usage"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/usermem"
	"gvisor.dev/gvisor/pkg/waiter"
)

const page = hostarch.PageSize

func (a *memoryAccounting) current(id uint32) uint64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	if m := a.owners[id]; m != nil {
		return m.charged
	}
	return 0
}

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

func (a *memoryAccounting) charge(id uint32, bytes uint64) uint32 {
	domain, notify := a.TryCharge(id, bytes, false)
	if notify != nil {
		notify()
	}
	return domain
}

func TestOOMChargeAndEvents(t *testing.T) {
	a, p, x, y := memoryTree()
	if a.charge(x.id, 2*page) != 0 || a.charge(x.id, page) != x.id ||
		a.charge(y.id, page) != 0 || a.charge(y.id, page) != p.id {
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
		if err := tc.m.generateEvents(&b, tc.local); err != nil || !strings.Contains(b.String(), tc.want+"\noom 0\noom_kill 0\n") {
			t.Errorf("id=%d local=%t: want %s without a kill, got %q, %v", tc.m.id, tc.local, tc.want, b.String(), err)
		}
	}
	x.detach()
	if a.charge(x.id, page) != x.id || a.current(p.id) != 3*page {
		t.Fatal("detaching lost outstanding charges or allowed new ones")
	}
	a.Uncharge(x.id, 2*page)
	if a.owners[x.id] != nil || a.current(p.id) != page || a.charge(y.id, page) != 0 {
		t.Fatal("final release did not retire the account or return ancestor budget")
	}
}

func TestOOMProtectedWait(t *testing.T) {
	a, _, x, _ := memoryTree()
	const limit = 2 * page
	a.charge(x.id, limit)
	for i := 0; i < 4; i++ {
		x.beginOOM(x, page, limit, false)
	}
	if n := x.events[memoryOOM].Load(); n != 1 {
		t.Fatalf("one blocked fault counted %d OOM events", n)
	}
	a.Uncharge(x.id, page)
	if x.beginOOM(x, page, limit, false) {
		t.Fatal("stale OOM after release")
	}
	a.charge(x.id, page)
	if !x.beginOOM(x, page, limit, false) || !x.beginOOM(x, page, limit, true) {
		t.Fatal("new pressure or a newly eligible victim was suppressed")
	}
}

func TestOOMConcurrentAdmission(t *testing.T) {
	a, p, x, y := memoryTree()
	const requests = 32
	results := make(chan bool, requests)
	for i := 0; i < requests; i++ {
		id := []uint32{x.id, y.id}[i%2]
		go func() { results <- a.charge(id, page) == 0 }()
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
	if err := usage.Init(); err != nil {
		t.Fatal(err)
	}
	f, err := os.CreateTemp(t.TempDir(), "memory")
	if err != nil {
		t.Fatal(err)
	}
	mf, err := pgalloc.NewMemoryFile(f, pgalloc.MemoryFileOpts{
		InSandboxOOMKiller:   true,
		MemoryAccounting:     pgalloc.MemoryAccountingAllocated,
		DisableIMAWorkAround: true,
		DelayedEviction:      pgalloc.DelayedEvictionManual,
	})
	if err != nil {
		f.Close()
		t.Fatal(err)
	}
	t.Cleanup(mf.Destroy)
	mf.SetMemoryCgroupAccounting(a)
	return mf
}

func TestOOMNonFaultMaxNotification(t *testing.T) {
	a, p, x, _ := memoryTree()
	mf := newOOMMemoryFile(t, a)
	ctx := &contexttest.TestContext{Context: context.Background()}
	creds := auth.NewRootCredentials(auth.NewRootUserNamespace())
	var v vfs.VirtualFilesystem
	if err := v.Init(ctx); err != nil {
		t.Fatal(err)
	}
	defer v.Release(ctx)

	// Mount the child directly so both event files go through eventFile.Open.
	fs := x.c.fs
	fs.VFSFilesystem().Init(&v, &FilesystemType{}, fs)
	defer fs.VFSFilesystem().DecRef(ctx)
	x.c.InodeAttrs.Init(ctx, creds, linux.UNNAMED_MAJOR, fs.devMinor, fs.NextIno(), linux.ModeDirectory|0755)
	x.c.OrderedChildren.Init(kernfs.OrderedChildrenOptions{Writable: true})
	x.c.populateInterfaceFiles(ctx, x)
	fs.root = &kernfs.Dentry{}
	fs.root.InitRoot(&fs.Filesystem, x.c)
	mnt := v.NewDisconnectedMount(fs.VFSFilesystem(), fs.root.VFSDentry(), &vfs.MountOptions{})
	defer mnt.DecRef(ctx)
	root := vfs.MakeVirtualDentry(mnt, mnt.Root())
	var checks []func(bool)
	for _, name := range []string{"memory.events", "memory.events.local"} {
		fd, err := v.OpenAt(ctx, creds, &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(name)}, &vfs.OpenOptions{})
		if err != nil {
			t.Fatal(err)
		}
		defer fd.DecRef(ctx)
		readMax := func(want string) {
			var buf [256]byte
			n, err := fd.PRead(ctx, usermem.BytesIOSequence(buf[:]), 0, vfs.ReadOptions{})
			if err != nil || !bytes.Contains(buf[:n], []byte("\nmax "+want+"\n")) || fd.Readiness(waiter.EventPri) != 0 {
				t.Fatalf("%s: want max %s and no pending POLLPRI after read, got %q, %v", name, want, buf[:n], err)
			}
		}
		readMax("0")
		w, ch := waiter.NewChannelEntry(waiter.EventPri)
		if err := fd.EventRegister(&w); err != nil {
			t.Fatal(err)
		}
		defer fd.EventUnregister(&w)
		checks = append(checks, func(hit bool) {
			woke, ready := len(ch) != 0, fd.Readiness(waiter.EventPri) != 0
			if woke != hit || ready != hit {
				t.Errorf("%s: wakeup=%t POLLPRI=%t, want both %t", name, woke, ready, hit)
			}
			if hit {
				readMax("1")
			} else {
				readMax("0")
			}
		})
	}
	opts := pgalloc.AllocOpts{MemCgID: x.id, Kind: usage.Anonymous, Speculative: true}
	if _, err := mf.Allocate(3*page, opts); err != pgalloc.ErrSpeculativeCharge || p.events[memoryMaxHit].Load() != 0 || a.current(p.id) != 0 {
		t.Fatal("failed preallocation consumed budget or counted a limit event")
	}
	a.notifications.Wait()
	for _, check := range checks {
		check(false)
	}
	opts.Speculative = false
	_, err := mf.Allocate(3*page, opts)
	if errno, ok := linuxerr.TranslateError(err); !ok || errno != linuxerr.ENOMEM {
		t.Fatalf("want ENOMEM outside fault path, got %v", err)
	}
	a.notifications.Wait()
	for _, check := range checks {
		check(true)
	}
}

func TestOOMMemoryFileLastReference(t *testing.T) {
	a, p, x, y := memoryTree()
	mf := newOOMMemoryFile(t, a)
	opts := pgalloc.AllocOpts{MemCgID: x.id, Kind: usage.Anonymous}
	fr, err := mf.Allocate(2*page, opts)
	if err != nil {
		t.Fatal(err)
	}

	// Host mappings contribute to both usage reports but consume no quota.
	var k kernel.Kernel
	k.SetMemoryFile(mf)
	ctx := k.SupervisorContext()
	p.c.fs.treeMu.Lock()
	p.c.children = map[*cgroup]struct{}{x.c: {}}
	x.c.ctrls[kernel.Cgroup2Memory] = x // +checklocksforce: same filesystem as p
	p.c.fs.treeMu.Unlock()
	usage.MemoryAccounting.Inc(page, usage.Mapped, x.id)
	defer usage.MemoryAccounting.Dec(page, usage.Mapped, x.id)
	var buf bytes.Buffer
	if err := (&memoryCurrent{m: x}).Generate(ctx, &buf); err != nil {
		t.Fatal(err)
	}
	if root, err := p.c.ReadControl(ctx, "memory.current"); err != nil || root != buf.String() || root != strconv.Itoa(3*page)+"\n" {
		t.Fatalf("memory.current: leaf=%q root=%q err=%v, want three pages", buf.String(), root, err)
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
	a.charge(x.id, 2*page)
	a.charge(y.id, page)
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
	a.charge(x.id, 2*page)
	a.charge(y.id, page)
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

func TestOOMGroupControl(t *testing.T) {
	ctx := &contexttest.TestContext{Context: context.Background()}
	const name = "memory.oom.group"
	for _, enforce := range []bool{false, true} {
		fs := &filesystem{}
		c := &cgroup{fs: fs, parent: &cgroup{fs: fs}}
		c.OrderedChildren.Init(kernfs.OrderedChildrenOptions{Writable: true})
		m := &memory{c: c, id: 1}
		if enforce {
			fs.accounting = &memoryAccounting{owners: make(map[uint32]*memory)}
			fs.accounting.register(m)
		}
		c.populateInterfaceFiles(ctx, m)
		if got, err := c.ReadControl(ctx, name); err != nil || got != "0\n" {
			t.Fatalf("enforce=%t: default = %q, %v", enforce, got, err)
		}
		if err := c.WriteControl(ctx, name, "1"); err != nil {
			t.Fatalf("enforce=%t: write: %v", enforce, err)
		}
		if got, err := c.ReadControl(ctx, name); err != nil || got != "1\n" {
			t.Fatalf("enforce=%t: readback = %q, %v", enforce, got, err)
		}
		c.removeInterfaceFiles(ctx, m)
		if _, err := c.ReadControl(ctx, name); err == nil {
			t.Fatalf("enforce=%t: control survived removal", enforce)
		}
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
	large := oomProcess{pid: 2, rss: 30 * page}
	small := oomProcess{pid: 3, rss: 10 * page, adj: 300}
	if !small.outranks(&large, 100*page) {
		t.Fatal("adjustment ignored")
	}
	if !large.outranks(&small, 40*page) {
		t.Fatal("did not use domain capacity")
	}
	tie := oomProcess{pid: 4, rss: large.rss}
	if !tie.outranks(nil, 40*page) || !tie.outranks(&large, 40*page) || large.outranks(&tie, 40*page) {
		t.Fatal("selection depends on candidate order")
	}
}

func TestOOMReadAhead(t *testing.T) {
	a, _, x, _ := memoryTree()
	mf := newOOMMemoryFile(t, a)
	var cache fsutil.FileRangeSet
	defer cache.DropAll(mf)
	opts := pgalloc.AllocOpts{MemCgID: x.id, Kind: usage.PageCache}
	// Two pages fit. An oversized request should read only the required
	// page and should not start an I/O for the failed read-ahead.
	for _, test := range []struct{ pages, want, offset uint64 }{
		{2, 2, 0}, {3, 1, page},
	} {
		reads := 0
		required := memmap.MappableRange{Start: page, End: 2 * page}
		optional := memmap.MappableRange{End: test.pages * page}
		n, err := cache.Fill(context.Background(), required, optional, optional.End, mf, opts, func(_ context.Context, dsts safemem.BlockSeq, off uint64) (uint64, error) {
			reads++
			if off != test.offset || dsts.NumBytes() != test.want*page {
				t.Fatalf("unexpected read offset=%d bytes=%d", off, dsts.NumBytes())
			}
			return dsts.NumBytes(), nil
		})
		if err != nil || n != test.want || reads != 1 || x.events[memoryMaxHit].Load() != 0 {
			t.Fatalf("read-ahead of %d pages: pages=%d reads=%d err=%v", test.pages, n, reads, err)
		}
		cache.DropAll(mf)
		if a.current(x.id) != 0 {
			t.Fatal("file cache charge was not released")
		}
	}
}

func TestOOMRestoreRetiredOwner(t *testing.T) {
	a, p, x, y := memoryTree()
	mf := newOOMMemoryFile(t, a)
	fr, err := mf.Allocate(2*page, pgalloc.AllocOpts{MemCgID: x.id, Kind: usage.Anonymous})
	if err != nil {
		t.Fatal(err)
	}
	x.detach()
	p.oomGroup.Store(true)
	p.count(memoryOOMKill)
	fs := p.c.fs
	saved := fs.SaveMemoryState()

	// Simulate restoring the controller tree and its existing pages. The
	// directory for x is gone, but it still owns both pages until DecRef.
	fs.accounting = nil
	for _, m := range []*memory{p, x, y} {
		m.memoryOOMState = nil
		m.oomGroup.Store(false)
	}
	if err := fs.RestoreMemoryState(mf, saved); err != nil {
		t.Fatal(err)
	}
	if fs.accounting.current(p.id) != 2*page || !p.oomGroup.Load() || p.events[memoryOOMKill].Load() != 1 {
		t.Fatal("incorrect parent usage, group policy or event count after restore")
	}
	mf.DecRef(fr)
	if fs.accounting.current(p.id) != 0 || fs.accounting.owners[x.id] != nil {
		t.Fatal("restored final release did not retire the original owner")
	}
}
