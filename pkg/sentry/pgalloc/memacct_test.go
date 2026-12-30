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

package pgalloc

import (
	"bytes"
	"context"
	"os"
	"testing"

	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/memutil"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/usage"
)

// newTestNoReleaseMemoryFile creates a MemoryFile for testing memory
// accounting. It has no releaser goroutine, allowing tests to
// deterministically control page state transitions.
func newTestNoReleaseMemoryFile(t *testing.T, opts MemoryFileOpts) *MemoryFile {
	t.Helper()
	mfd, err := memutil.CreateMemFD("pgalloc-norelease-test", 0)
	if err != nil {
		t.Fatalf("memutil.CreateMemFD() failed: %v", err)
	}
	file := os.NewFile(uintptr(mfd), "pgalloc-norelease-test")
	f := &MemoryFile{opts: opts}
	t.Cleanup(func() {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.destroyed = true
		f.releaserDestroyLocked()
	})
	f.initFields()
	f.file = file
	return f
}

func requireUsageInit(t *testing.T) {
	t.Helper()
	if err := usage.Init(); err != nil {
		t.Fatalf("usage.Init() failed: %v", err)
	}
}

func checkAcctAllocatedBytes(t *testing.T, f *MemoryFile, want uint64) {
	t.Helper()
	if got := f.acctAllocatedBytes.Load(); got != want {
		t.Errorf("acctAllocatedBytes = %d; want %d", got, want)
	}
	if got, err := f.TotalUsage(); err != nil || got != want {
		t.Errorf("TotalUsage() = (%d, %v); want (%d, nil)", got, err, want)
	}
}

func checkAccounting(t *testing.T, f *MemoryFile, before usage.MemoryStats, beforeTotal, deltaTotal uint64, delta usage.MemoryStats) {
	t.Helper()
	// In committed mode, shmem THP may back more than the touched range.
	if f.opts.MemoryAccounting == MemoryAccountingAllocated {
		checkAcctAllocatedBytes(t, f, deltaTotal)
	} else if got, err := f.TotalUsage(); err != nil || got < deltaTotal || (f.opts.MemoryAccounting == MemoryAccountingDisabled && got != 0) {
		t.Errorf("TotalUsage() = (%d, %v), accounted %d", got, err, deltaTotal)
	}
	got, gotTotal := usage.MemoryAccounting.Copy()
	want := usage.MemoryStats{
		System:    before.System + delta.System,
		Anonymous: before.Anonymous + delta.Anonymous,
		PageCache: before.PageCache + delta.PageCache,
		Tmpfs:     before.Tmpfs + delta.Tmpfs,
		Mapped:    before.Mapped + delta.Mapped,
		Ramdiskfs: before.Ramdiskfs + delta.Ramdiskfs,
	}
	if got != want {
		t.Errorf("memory accounting = %+v; want %+v", got, want)
	}
	if wantTotal := beforeTotal + deltaTotal; gotTotal != wantTotal {
		t.Errorf("total memory accounting = %d; want %d", gotTotal, wantTotal)
	}
}

func releaseTestRange(f *MemoryFile, fr memmap.FileRange) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.unwasteSmall.InsertRange(fr, unwasteInfo{})
	f.releaseLocked(fr, false)
}

func TestMemoryAccounting(t *testing.T) {
	requireUsageInit(t)
	const size = 4 * hostarch.PageSize
	for _, tc := range []struct {
		name               string
		mode               MemoryAccountingMode
		immediate, scanned uint64
	}{
		{"allocated", MemoryAccountingAllocated, size, size},
		{"committed", MemoryAccountingCommitted, 0, size},
		{"disabled", MemoryAccountingDisabled, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newTestNoReleaseMemoryFile(t, MemoryFileOpts{MemoryAccounting: tc.mode})
			before, total := usage.MemoryAccounting.Copy()
			cg1, cg2 := usage.MemoryAccounting.TotalPerCg(1), usage.MemoryAccounting.TotalPerCg(2)
			check := func(anon, tmpfs, system, first, second uint64) {
				t.Helper()
				checkAccounting(t, f, before, total, anon+tmpfs+system, usage.MemoryStats{
					Anonymous: anon, Tmpfs: tmpfs, System: system,
				})
				if got := usage.MemoryAccounting.TotalPerCg(1); got != cg1+first {
					t.Errorf("cgroup 1 total = %d, want %d", got, cg1+first)
				}
				if got := usage.MemoryAccounting.TotalPerCg(2); got != cg2+second {
					t.Errorf("cgroup 2 total = %d, want %d", got, cg2+second)
				}
			}
			a, err := f.Allocate(size, AllocOpts{Kind: usage.Anonymous, MemCgID: 1})
			if err != nil {
				t.Fatal(err)
			}
			b, err := f.Allocate(size, AllocOpts{Kind: usage.Tmpfs, MemCgID: 2})
			if err != nil {
				t.Fatal(err)
			}
			n := tc.immediate
			check(n, n, 0, n, n)
			f.manuallyZero(a)
			f.manuallyZero(b)
			check(n, n, 0, n, n)
			if err := f.UpdateUsage(nil); err != nil {
				t.Fatal(err)
			}
			check(tc.scanned, tc.scanned, 0, tc.scanned, tc.scanned)
			f.Decommit(a)
			f.Decommit(b)
			check(n, n, 0, n, n)
			f.DecRef(a)
			check(0, n, n, n, n)
			releaseTestRange(f, a)
			check(0, n, 0, 0, n)
			f.DecRef(b)
			check(0, 0, n, 0, n)
			releaseTestRange(f, b)
			check(0, 0, 0, 0, 0)
		})
	}
}

func TestRecyclingMemoryAccounting(t *testing.T) {
	requireUsageInit(t)
	const size = 4 * hostarch.PageSize
	for _, mode := range []MemoryAccountingMode{MemoryAccountingCommitted, MemoryAccountingAllocated, MemoryAccountingDisabled} {
		for _, dir := range []Direction{BottomUp, TopDown} {
			f := newTestNoReleaseMemoryFile(t, MemoryFileOpts{MemoryAccounting: mode})
			before, total := usage.MemoryAccounting.Copy()
			cg1, cg2 := usage.MemoryAccounting.TotalPerCg(1), usage.MemoryAccounting.TotalPerCg(2)
			old, err := f.Allocate(size, AllocOpts{Kind: usage.Anonymous, MemCgID: 1, Dir: dir})
			if err != nil {
				t.Fatal(err)
			}
			writeTestRange(t, f, old, 0xab)
			f.DecRef(old)
			next, err := f.Allocate(size, AllocOpts{Kind: usage.Tmpfs, MemCgID: 2, Dir: dir})
			if err != nil {
				t.Fatal(err)
			}
			if recycled := old == next; recycled != (mode != MemoryAccountingCommitted) {
				t.Fatalf("mode %d dir %d: allocated %v after releasing %v", mode, dir, next, old)
			}
			if !bytes.Equal(readTestRange(t, f, next), make([]byte, size)) {
				t.Fatal("reused page contains stale data")
			}
			if mode == MemoryAccountingAllocated {
				checkAccounting(t, f, before, total, size, usage.MemoryStats{Tmpfs: size})
				if usage.MemoryAccounting.TotalPerCg(1) != cg1 || usage.MemoryAccounting.TotalPerCg(2) != cg2+size {
					t.Fatal("recycled pages were not transferred to their new owner")
				}
			}
			f.DecRef(next)
			releaseTestRange(f, next)
			if old != next {
				releaseTestRange(f, old)
			}
			checkAccounting(t, f, before, total, 0, usage.MemoryStats{})
		}
	}
}

// Both zero and populated ranges count once, even if the input stream ends
// between them. DiscardRestore must undo exactly the charges it published.
func TestAllocatedRestoreAccounting(t *testing.T) {
	requireUsageInit(t)
	ctx := context.Background()
	const size = 3 * hostarch.PageSize
	const id = 1234
	src := newTestNoReleaseMemoryFile(t, MemoryFileOpts{MemoryAccounting: MemoryAccountingAllocated})
	fr, err := src.Allocate(size, AllocOpts{Kind: usage.Anonymous, MemCgID: id})
	if err != nil {
		t.Fatal(err)
	}
	for _, off := range []uint64{fr.Start, fr.End - hostarch.PageSize} {
		writeTestRange(t, src, memmap.FileRange{Start: off, End: off + hostarch.PageSize}, 0xab)
	}
	var image bytes.Buffer
	if err := src.SaveTo(ctx, &image, &SaveOpts{ExcludeCommittedZeroPages: true}); err != nil {
		t.Fatal(err)
	}
	src.DecRef(fr)
	releaseTestRange(src, fr)
	before := usage.MemoryAccounting.TotalPerCg(id)
	for _, truncate := range []bool{false, true} {
		file, err := os.CreateTemp(t.TempDir(), "restore")
		if err != nil {
			t.Fatal(err)
		}
		dst, err := NewMemoryFile(file, MemoryFileOpts{
			MemoryAccounting: MemoryAccountingAllocated, DisableIMAWorkAround: true,
		})
		if err != nil {
			file.Close()
			t.Fatal(err)
		}
		data := image.Bytes()
		if truncate {
			data = data[:len(data)-1]
		}
		err = dst.LoadFrom(ctx, bytes.NewReader(data), &LoadOpts{})
		if (err != nil) != truncate {
			t.Errorf("truncate=%t: LoadFrom returned %v", truncate, err)
		}
		if !truncate {
			checkAcctAllocatedBytes(t, dst, size)
			if dst.knownCommittedBytes != 2*hostarch.PageSize {
				t.Errorf("committed bytes = %d", dst.knownCommittedBytes)
			}
			if got := usage.MemoryAccounting.TotalPerCg(id); got != before+size {
				t.Errorf("restored charge = %d, want %d", got-before, size)
			}
		}
		dst.DiscardRestore()
		if got := usage.MemoryAccounting.TotalPerCg(id); got != before {
			t.Fatalf("truncate=%t: charge after discard = %d, want %d", truncate, got, before)
		}
	}
}
