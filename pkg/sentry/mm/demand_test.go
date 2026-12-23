// Copyright 2018 The gVisor Authors.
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

package mm

import (
	"bytes"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/memutil"
	"gvisor.dev/gvisor/pkg/safemem"
	"gvisor.dev/gvisor/pkg/sentry/contexttest"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/platform"
	"gvisor.dev/gvisor/pkg/sentry/state/stateio"
	"gvisor.dev/gvisor/pkg/usermem"
)

func newHugeMemoryFile(t *testing.T) *pgalloc.MemoryFile {
	t.Helper()
	fd, err := memutil.CreateMemFD("demand", 0)
	if err != nil {
		t.Fatal(err)
	}
	mf, err := pgalloc.NewMemoryFile(os.NewFile(uintptr(fd), "demand"), pgalloc.MemoryFileOpts{
		DisableMemoryAccounting: true,
		ExpectHugepages:         true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mf.Destroy)
	return mf
}

type countingReader struct {
	stateio.AsyncReader
	bytes atomic.Uint64
}

func (r *countingReader) Wait(cs []stateio.Completion, n int) ([]stateio.Completion, error) {
	cs, err := r.AsyncReader.Wait(cs, n)
	for _, c := range cs {
		r.bytes.Add(c.N)
	}
	return cs, err
}

func restoreHugeMapping(t *testing.T, ctx context.Context) (*MemoryManager, hostarch.Addr) {
	mm, addr, _ := restoreCountedMapping(t, ctx)
	return mm, addr
}

// restoreCountedMapping checkpoints a real anonymous huge PMA, then reconnects
// the PMA to a fresh demand-loaded MemoryFile at its original file offset.
func restoreCountedMapping(t *testing.T, ctx context.Context) (*MemoryManager, hostarch.Addr, *countingReader) {
	t.Helper()
	if hostarch.HugePageSize != 2<<20 {
		t.Skip("requires 2 MiB huge pages")
	}
	mm := testMemoryManager(ctx, t)
	src := newHugeMemoryFile(t)
	dst := newHugeMemoryFile(t)
	mm.mf = src
	t.Cleanup(func() { mm.DecUsers(ctx) })
	addr, err := mm.MMap(ctx, memmap.MMapOpts{
		Addr: 32 << 20, Fixed: true, Length: hostarch.HugePageSize,
		Private: true, Perms: hostarch.ReadWrite, MaxPerms: hostarch.AnyAccess,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mm.CopyOut(ctx, addr, bytes.Repeat([]byte{0xab}, hostarch.HugePageSize), usermem.IOOpts{}); err != nil {
		t.Fatal(err)
	}
	name := filepath.Join(t.TempDir(), "pages.img")
	fd, err := unix.Open(name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL, 0600)
	if err != nil {
		t.Fatal(err)
	}
	saved := make(chan error, 1)
	writer, err := pgalloc.StartAsyncPagesFileSave(stateio.NewPagesFileFDWriterDefault(int32(fd)), func(err error) { saved <- err })
	if err != nil {
		t.Fatal(err)
	}
	var metadata bytes.Buffer
	if err := src.SaveTo(ctx, &metadata, &pgalloc.SaveOpts{PagesFile: writer}); err != nil {
		t.Fatal(err)
	}
	writer.MemoryFilesDone()
	if err := <-saved; err != nil {
		t.Fatal(err)
	}
	fd, err = unix.Open(name, unix.O_RDONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	reader := &countingReader{AsyncReader: stateio.NewPagesFileFDReaderDefault(int32(fd))}
	done := make(chan error, 1)
	loader, err := pgalloc.StartAsyncPagesFileLoadWithOptions(reader, func(err error) { done <- err }, nil, pgalloc.AsyncPagesFileLoadOptions{Prefetch: false})
	if err != nil {
		t.Fatal(err)
	}
	if err := dst.LoadFrom(ctx, &metadata, &pgalloc.LoadOpts{PagesFile: loader}); err != nil {
		t.Fatal(err)
	}
	loader.MemoryFilesDone()
	t.Cleanup(func() {
		loader.PrefetchAll()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(5 * time.Second):
			t.Error("loader failed to drain")
		}
	})
	mm.activeMu.Lock()
	seg := mm.pmas.FindSegment(addr)
	if !seg.Ok() || !seg.ValuePtr().huge || seg.Range().Length() != hostarch.HugePageSize {
		mm.activeMu.Unlock()
		t.Fatal("expected one huge PMA")
	}
	mm.unmapASLocked(seg.Range())
	src.DecRef(seg.fileRange())
	mm.mf = dst
	seg.ValuePtr().file = dst
	seg.ValuePtr().internalMappings = safemem.BlockSeq{}
	mm.activeMu.Unlock()
	return mm, addr, reader
}

func TestDemandInternalReadBounds(t *testing.T) {
	ctx := contexttest.Context(t)
	mm, a, r := restoreCountedMapping(t, ctx)
	var b [2]byte
	if _, err := mm.CopyIn(ctx, a+1, b[:1], usermem.IOOpts{}); err != nil || b[0] != 0xab || r.bytes.Load() != hostarch.PageSize {
		t.Fatalf("scalar read %x, %v fetched %d", b, err, r.bytes.Load())
	}
	last := a + hostarch.HugePageSize - 1
	ars := hostarch.AddrRangeSeqFromSlice([]hostarch.AddrRange{{a + hostarch.PageSize, a + hostarch.PageSize + 1}, {last, last + 1}})
	w := safemem.BlockSeqWriter{Blocks: safemem.BlockSeqOf(safemem.BlockFromSafeSlice(b[:]))}
	if n, err := mm.CopyInTo(ctx, ars, &w, usermem.IOOpts{}); n != 2 || err != nil || b != [2]byte{0xab, 0xab} || r.bytes.Load() != 3*hostarch.PageSize {
		t.Fatalf("vector read %d %x, %v fetched %d", n, b, err, r.bytes.Load())
	}
	if !mm.mf.IsAsyncLoading() {
		t.Fatal("unrelated pages loaded")
	}
}

func TestDecommitDemandHugePage(t *testing.T) {
	ctx := contexttest.Context(t)
	mm, addr := restoreHugeMapping(t, ctx)
	target := addr + hostarch.HugePageSize/2
	if err := mm.Decommit(target, hostarch.PageSize); err != nil {
		t.Fatal(err)
	}
	checkDecommittedPage(t, ctx, mm, target)
}

func checkDecommittedPage(t *testing.T, ctx context.Context, mm *MemoryManager, target hostarch.Addr) {
	t.Helper()
	want := bytes.Repeat([]byte{0xab}, 3*hostarch.PageSize)
	clear(want[hostarch.PageSize : 2*hostarch.PageSize])
	got := make([]byte, len(want))
	if _, err := mm.CopyIn(ctx, target-hostarch.PageSize, got, usermem.IOOpts{}); err != nil || !bytes.Equal(got, want) {
		t.Fatalf("decommitted page or neighbors differ after fault: %v", err)
	}
	if err := mm.mf.AwaitLoadAll(); err != nil {
		t.Fatal(err)
	}
	var saved bytes.Buffer
	if err := mm.mf.SaveTo(ctx, &saved, &pgalloc.SaveOpts{}); err != nil {
		t.Fatal(err)
	}
	next := newHugeMemoryFile(t)
	if err := next.LoadFrom(ctx, &saved, &pgalloc.LoadOpts{}); err != nil {
		t.Fatal(err)
	}
	for i := range 3 {
		off, _ := pmaAt(t, mm, target-hostarch.PageSize+hostarch.Addr(i*hostarch.PageSize))
		bs, err := next.MapInternal(memmap.FileRange{Start: off, End: off + hostarch.PageSize}, hostarch.Read)
		if err != nil || !bytes.Equal(bs.Head().ToSlice(), want[i*hostarch.PageSize:(i+1)*hostarch.PageSize]) {
			t.Fatalf("page %d changed across save: %v", i, err)
		}
	}
}

type boundedPlatform struct {
	platform.Platform
	unit uint64
}

func (p boundedPlatform) MapUnit() uint64 { return p.unit }

type demandAddressSpace struct {
	platform.AddressSpace
	mapped []memmap.FileRange
}

func (as *demandAddressSpace) MapFile(_ hostarch.Addr, f memmap.File, fr memmap.FileRange, _ hostarch.AccessType, _ bool) error {
	as.mapped = append(as.mapped, fr)
	_, err := f.DataFD(fr)
	return err
}

func TestMapUnitAcrossPMAs(t *testing.T) {
	ctx := contexttest.Context(t)
	mm, addr := restoreHugeMapping(t, ctx)
	// The first PMA has no load policy. The second must still limit the
	// mapped and awaited range to the single requested page.
	first, err := mm.MMap(ctx, memmap.MMapOpts{
		Addr: addr - hostarch.PageSize, Fixed: true, Length: hostarch.PageSize, Private: true,
		Perms: hostarch.ReadWrite, MaxPerms: hostarch.AnyAccess,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mm.CopyOut(ctx, first, []byte{1}, usermem.IOOpts{}); err != nil {
		t.Fatal(err)
	}
	mm.activeMu.Lock()
	defer mm.activeMu.Unlock()
	// Use a separate view to exercise a non-MemoryFile first mapping.
	type fileView struct{ memmap.File }
	seg := mm.pmas.FindSegment(first)
	seg.ValuePtr().file = fileView{mm.mf}
	defer func() { seg.ValuePtr().file = mm.mf }()
	p, as := mm.p, mm.as
	defer func() { mm.p, mm.as = p, as }()
	for _, unit := range []uint64{0, 16 << 20} {
		record := &demandAddressSpace{AddressSpace: as}
		mm.p, mm.as = boundedPlatform{p, unit}, record
		ar := hostarch.AddrRange{Start: first, End: addr + hostarch.PageSize}
		if err := mm.mapASLocked(ctx, seg, ar, memmap.PlatformEffectDefault); err != nil {
			t.Fatal(err)
		}
		if len(record.mapped) != 2 || record.mapped[1].Length() != hostarch.PageSize || !mm.mf.IsAsyncLoading() {
			t.Fatalf("platform unit %d: mapped %v, want one page per PMA and remaining pages cold", unit, record.mapped)
		}
	}
}
