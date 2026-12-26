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
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/safemem"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/state/stateio"
	"gvisor.dev/gvisor/pkg/sentry/usage"
)

func TestDemandOnlyLoadsOnlyFaultedPagesAndZeroCopyPassthroughOnSave(t *testing.T) {
	dir := t.TempDir()
	const numPages = 32
	const totalBytes = numPages * hostarch.PageSize

	// 1. Allocate 32 distinct pages in MemoryFile A and save to pages_meta + pages.img.
	mfA := newTestMemoryFile(t, filepath.Join(dir, "mfA"), false)
	defer mfA.Destroy()
	fr, err := mfA.Allocate(totalBytes, AllocOpts{Kind: usage.Anonymous})
	if err != nil {
		t.Fatalf("Allocate: %v", err)
	}
	defer mfA.DecRef(fr)

	origPages := make([][]byte, numPages)
	for i := 0; i < numPages; i++ {
		p := bytes.Repeat([]byte{byte(0x10 + i), byte(0xa0 + i)}, hostarch.PageSize/2)
		origPages[i] = p
		pfr := memmap.FileRange{Start: fr.Start + uint64(i)*hostarch.PageSize, End: fr.Start + uint64(i+1)*hostarch.PageSize}
		bs, err := mfA.MapInternal(pfr, hostarch.ReadWrite)
		if err != nil {
			t.Fatalf("MapInternal write page %d: %v", i, err)
		}
		if _, err := safemem.CopySeq(bs, safemem.BlockSeqOf(safemem.BlockFromSafeSlice(p))); err != nil {
			t.Fatalf("CopySeq page %d: %v", i, err)
		}
	}

	parentPagesPath := filepath.Join(dir, "parent_pages.img")
	parentPagesFD, err := unix.Open(parentPagesPath, unix.O_RDWR|unix.O_CREAT|unix.O_TRUNC, 0600)
	if err != nil {
		t.Fatalf("open parent_pages.img: %v", err)
	}
	aw := stateio.NewPagesFileFDWriterDefault(int32(parentPagesFD))
	saveDone := make(chan error, 1)
	apfs, err := StartAsyncPagesFileSave(aw, func(err error) { saveDone <- err })
	if err != nil {
		t.Fatalf("StartAsyncPagesFileSave: %v", err)
	}
	var metaBuf bytes.Buffer
	if err := mfA.SaveTo(context.Background(), &metaBuf, &SaveOpts{PagesFile: apfs}); err != nil {
		t.Fatalf("SaveTo A: %v", err)
	}
	apfs.MemoryFilesDone()
	if err := <-saveDone; err != nil {
		t.Fatalf("parent async save failed: %v", err)
	}

	// 2. Restore into MemoryFile B with DemandOnly=true!
	mfB := newTestMemoryFile(t, filepath.Join(dir, "mfB"), false)
	mfB.EnableDirtyTracking()
	mfB.SetRestoreGeneration("parent")
	readFD, err := unix.Open(parentPagesPath, unix.O_RDONLY, 0)
	if err != nil {
		t.Fatalf("open parent_pages.img RO: %v", err)
	}
	ar := stateio.NewPagesFileFDReaderDefault(int32(readFD))
	if err := ar.EnableParentMapping(); err != nil {
		t.Fatal(err)
	}
	loadDone := make(chan error, 1)
	apfl, err := StartAsyncPagesFileLoadWithOptions(ar, func(err error) { loadDone <- err }, nil, AsyncPagesFileLoadOptions{MapUnit: hostarch.PageSize})
	if err != nil {
		t.Fatalf("StartAsyncPagesFileLoadWithOpts: %v", err)
	}
	if err := mfB.LoadFrom(context.Background(), bytes.NewReader(metaBuf.Bytes()), &LoadOpts{PagesFile: apfl}); err != nil {
		t.Fatalf("LoadFrom B: %v", err)
	}
	apfl.MemoryFilesDone()

	// A second restore uses the same immutable file but a different local
	// MemoryFile. Neither mapping should force an async read.
	mfC := newTestMemoryFile(t, filepath.Join(dir, "mfC"), false)
	fdC, err := unix.Open(parentPagesPath, unix.O_RDONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	rc := stateio.NewPagesFileFDReaderDefault(int32(fdC))
	if err := rc.EnableParentMapping(); err != nil {
		t.Fatal(err)
	}
	doneC := make(chan error, 1)
	pfC, err := StartAsyncPagesFileLoadWithOptions(rc, func(err error) { doneC <- err }, nil, AsyncPagesFileLoadOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if err := mfC.LoadFrom(context.Background(), bytes.NewReader(metaBuf.Bytes()), &LoadOpts{PagesFile: pfC}); err != nil {
		t.Fatal(err)
	}
	pfC.MemoryFilesDone()
	defer func() {
		mfC.DecRef(fr)
		mfC.Destroy()
		select {
		case err := <-doneC:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("reader not released")
		}
	}()
	page21 := memmap.FileRange{Start: fr.Start + 21*hostarch.PageSize, End: fr.Start + 22*hostarch.PageSize}
	mapPage := func(mf *MemoryFile) []byte {
		t.Helper()
		var mapped []byte
		ok, err := mf.WithParentMapping(page21, func(fd int, off uint64) error {
			if off != 21*hostarch.PageSize {
				t.Fatalf("bad source offset %d", off)
			}
			var err error
			mapped, err = unix.Mmap(fd, int64(off), hostarch.PageSize, unix.PROT_READ, unix.MAP_SHARED)
			return err
		})
		if err != nil || !ok {
			t.Fatalf("mapped=%v err=%v", ok, err)
		}
		t.Cleanup(func() { unix.Munmap(mapped) })
		if err := unix.Mprotect(mapped, unix.PROT_READ|unix.PROT_WRITE); err != unix.EACCES {
			t.Fatalf("mprotect = %v, want EACCES", err)
		}
		if !bytes.Equal(mapped, origPages[21]) {
			t.Fatal("wrong mapped contents")
		}
		return mapped
	}
	mapPage(mfB)
	sibling := mapPage(mfC)

	// Wait 40ms and verify ZERO eager prefetch occurred!
	time.Sleep(40 * time.Millisecond)
	loaded, unloaded := loadStats(mfB)
	if loaded != 0 || unloaded != totalBytes {
		t.Fatalf("DemandOnly prefetched unexpectedly: loaded=%d unloaded=%d (want 0, %d)", loaded, unloaded, totalBytes)
	}

	// 3. Fault ONLY 2 pages (page 3 and page 21).
	for _, idx := range []int{3, 21} {
		pfr := memmap.FileRange{Start: fr.Start + uint64(idx)*hostarch.PageSize, End: fr.Start + uint64(idx+1)*hostarch.PageSize}
		bs, err := mfB.MapInternal(pfr, hostarch.Read)
		if err != nil {
			t.Fatalf("MapInternal read page %d: %v", idx, err)
		}
		got := make([]byte, hostarch.PageSize)
		if _, err := safemem.CopySeq(safemem.BlockSeqOf(safemem.BlockFromSafeSlice(got)), bs); err != nil {
			t.Fatalf("CopySeq read page %d: %v", idx, err)
		}
		if !bytes.Equal(got, origPages[idx]) {
			t.Fatalf("demand-loaded page %d mismatch", idx)
		}
	}
	loaded, unloaded = loadStats(mfB)
	if loaded != 2*hostarch.PageSize || unloaded != (numPages-2)*hostarch.PageSize {
		t.Fatalf("after 2 faults: loaded=%d unloaded=%d (want %d, %d)", loaded, unloaded, 2*hostarch.PageSize, (numPages-2)*hostarch.PageSize)
	}

	// Mutate page 21 so hot save differs from parent.
	mutated21 := bytes.Repeat([]byte{0xde, 0xad, 0xbe, 0xef}, hostarch.PageSize/4)
	{
		pfr := memmap.FileRange{Start: fr.Start + 21*hostarch.PageSize, End: fr.Start + 22*hostarch.PageSize}
		bs, err := mfB.MapInternal(pfr, hostarch.ReadWrite)
		if err != nil {
			t.Fatalf("MapInternal write page 21: %v", err)
		}
		if _, err := safemem.CopySeq(bs, safemem.BlockSeqOf(safemem.BlockFromSafeSlice(mutated21))); err != nil {
			t.Fatalf("CopySeq write page 21: %v", err)
		}
	}

	if !bytes.Equal(sibling, origPages[21]) {
		t.Fatal("private store reached sibling")
	}
	for _, r := range []memmap.FileRange{page21, fr, {Start: fr.Start + 1, End: fr.End}, {}} {
		if ok, err := mfB.WithParentMapping(r, func(int, uint64) error { t.Fatal("used ineligible range"); return nil }); ok || err != nil {
			t.Fatalf("mapped ineligible %v: %v %v", r, ok, err)
		}
	}
	// 4. SaveTo B with SkipColdPages=true -> MUST NOT fault the 30 cold pages!
	hotPagesPath := filepath.Join(dir, "hot_pages.img")
	hotFD, err := unix.Open(hotPagesPath, unix.O_RDWR|unix.O_CREAT|unix.O_TRUNC, 0600)
	if err != nil {
		t.Fatalf("open hot_pages.img: %v", err)
	}
	aw2 := stateio.NewPagesFileFDWriterDefault(int32(hotFD))
	saveDone2 := make(chan error, 1)
	apfs2, err := StartAsyncPagesFileSave(aw2, func(err error) { saveDone2 <- err })
	if err != nil {
		t.Fatalf("StartAsyncPagesFileSave 2: %v", err)
	}
	var metaBuf2 bytes.Buffer
	var coldRanges []ColdPassthroughRange
	if err := mfB.SaveTo(context.Background(), &metaBuf2, &SaveOpts{
		PagesFile:                 apfs2,
		ExcludeCommittedZeroPages: true,
		SkipColdPages:             true,
		ColdPassthrough:           &coldRanges,
	}); err != nil {
		t.Fatalf("SaveTo B (SkipColdPages): %v", err)
	}
	apfs2.MemoryFilesDone()
	if err := <-saveDone2; err != nil {
		t.Fatalf("child async save failed: %v", err)
	}

	// Verify ZERO additional pages were faulted during SaveTo!
	loadedAfter, unloadedAfter := loadStats(mfB)
	if loadedAfter != 2*hostarch.PageSize || unloadedAfter != (numPages-2)*hostarch.PageSize {
		t.Fatalf("SaveTo(SkipColdPages) faulted cold pages! loaded=%d unloaded=%d", loadedAfter, unloadedAfter)
	}
	hotData, err := os.ReadFile(hotPagesPath)
	if err != nil {
		t.Fatalf("read hot_pages.img: %v", err)
	}
	if len(hotData) != 2*hostarch.PageSize {
		t.Fatalf("hot_pages.img size = %d, want %d (only 2 hot pages written)", len(hotData), 2*hostarch.PageSize)
	}
	// Verify ColdPassthrough ranges cover exact 30 cold pages: [0..3), [4..21), [22..32).
	if len(coldRanges) != 3 {
		t.Fatalf("coldRanges = %+v, want 3 ranges", coldRanges)
	}
	parentData, err := os.ReadFile(parentPagesPath)
	if err != nil {
		t.Fatalf("read parent_pages.img: %v", err)
	}
	// Stitch hotData + coldRanges from parentData and verify all 32 pages match bit-for-bit!
	reconstructed := make([]byte, totalBytes)
	coldMap := make(map[uint64]uint64) // logicalOff -> parentOff
	for _, r := range coldRanges {
		for off := uint64(0); off < r.Length; off += hostarch.PageSize {
			coldMap[r.OutLogicalOff+off] = r.ParentPagesOff + off
		}
	}
	hotCursor := 0
	for i := 0; i < numPages; i++ {
		logOff := uint64(i) * hostarch.PageSize
		if pOff, ok := coldMap[logOff]; ok {
			copy(reconstructed[logOff:logOff+hostarch.PageSize], parentData[pOff:pOff+hostarch.PageSize])
		} else {
			copy(reconstructed[logOff:logOff+hostarch.PageSize], hotData[hotCursor:hotCursor+hostarch.PageSize])
			hotCursor += hostarch.PageSize
		}
		want := origPages[i]
		if i == 21 {
			want = mutated21
		}
		if !bytes.Equal(reconstructed[logOff:logOff+hostarch.PageSize], want) {
			t.Fatalf("reconstructed page %d mismatch after cold passthrough stitch", i)
		}
	}

	// A tracked capture may inherit both the untouched cold pages and the
	// clean page that was actually read. Compare to an ordinary full capture
	// of the same frozen state, after checking that capture caused no reads.
	delta := &MemoryDelta{Parent: "parent", Generation: "child"}
	packed := captureTestPages(t, mfB, delta)
	if len(packed) != hostarch.PageSize || !bytes.Equal(packed, mutated21) {
		t.Fatalf("changed page payload, size %d", len(packed))
	}
	if l, u := loadStats(mfB); l != loadedAfter || u != unloadedAfter {
		t.Fatalf("tracked save faulted pages: loaded %d unloaded %d", l, u)
	}
	logical := append([]byte(nil), parentData...)
	var hotCursor2 uint64
	var outCursor uint64
	for _, run := range delta.Inherited {
		length := run.OutLogicalOff - outCursor
		copy(logical[outCursor:run.OutLogicalOff], packed[hotCursor2:hotCursor2+length])
		hotCursor2 += length
		copy(logical[run.OutLogicalOff:run.OutLogicalOff+run.Length], parentData[run.ParentPagesOff:run.ParentPagesOff+run.Length])
		outCursor = run.OutLogicalOff + run.Length
	}
	copy(logical[outCursor:], packed[hotCursor2:])
	if full := captureTestPages(t, mfB, nil); !bytes.Equal(full, logical) {
		t.Fatal("tracked image differs from full capture of the same frozen MemoryFile")
	}

	// 5. Destroy mfB and verify DemandOnly loader goroutine exits cleanly!
	mfB.DecRef(fr)
	mfB.Destroy()
	select {
	case err := <-loadDone:
		if err != nil {
			t.Fatalf("DemandOnly loader returned error on clean Destroy: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("DemandOnly AsyncPagesFileLoad goroutine leaked after MemoryFile.Destroy()")
	}
}

func TestDirtyTrackerRetainsWritableMappings(t *testing.T) {
	dir := t.TempDir()
	mf := newTestMemoryFile(t, filepath.Join(dir, "mfDirty"), false)
	defer mf.Destroy()
	fr, err := mf.Allocate(16*hostarch.PageSize, AllocOpts{Kind: usage.Anonymous})
	if err != nil {
		t.Fatalf("Allocate: %v", err)
	}
	defer mf.DecRef(fr)

	mf.EnableDirtyTracking()
	// Read-only MapInternal must NOT mark pages dirty.
	if _, err := mf.MapInternal(memmap.FileRange{Start: fr.Start, End: fr.Start + hostarch.PageSize}, hostarch.Read); err != nil {
		t.Fatalf("MapInternal read: %v", err)
	}
	if got := mf.SnapshotDirtyAndReset(); len(got) != 0 {
		t.Fatalf("read-only map marked pages dirty: %+v", got)
	}
	// Writable MapInternal on pages 2, 3, and 7 must coalesce into 2 dirty ranges.
	for _, idx := range []uint64{2, 3, 7} {
		pfr := memmap.FileRange{Start: fr.Start + idx*hostarch.PageSize, End: fr.Start + (idx+1)*hostarch.PageSize}
		if _, err := mf.MapInternal(pfr, hostarch.ReadWrite); err != nil {
			t.Fatalf("MapInternal write page %d: %v", idx, err)
		}
	}
	dirty := mf.SnapshotDirtyAndReset()
	want := []memmap.FileRange{
		{Start: fr.Start + 2*hostarch.PageSize, End: fr.Start + 4*hostarch.PageSize},
		{Start: fr.Start + 7*hostarch.PageSize, End: fr.Start + 8*hostarch.PageSize},
	}
	if len(dirty) != len(want) || dirty[0] != want[0] || dirty[1] != want[1] {
		t.Fatalf("SnapshotDirtyAndReset = %+v, want %+v", dirty, want)
	}
	if after := mf.SnapshotDirtyAndReset(); len(after) != len(want) {
		t.Fatalf("retained writable mappings lost after reset: %+v", after)
	}
}

func captureTestPages(t *testing.T, mf *MemoryFile, delta *MemoryDelta) []byte {
	t.Helper()
	path := filepath.Join(t.TempDir(), "pages")
	fd, err := unix.Open(path, unix.O_RDWR|unix.O_CREAT|unix.O_EXCL, 0600)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	ps, err := StartAsyncPagesFileSave(stateio.NewPagesFileFDWriterDefault(int32(fd)), func(err error) { done <- err })
	if err != nil {
		t.Fatal(err)
	}
	var meta bytes.Buffer
	err = mf.SaveTo(context.Background(), &meta, &SaveOpts{PagesFile: ps, MemoryDelta: delta, SkipColdPages: delta != nil})
	ps.MemoryFilesDone()
	if saveErr := <-done; saveErr != nil {
		t.Fatal(saveErr)
	}
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func loadStats(f *MemoryFile) (loaded uint64, unloaded uint64) {
	amfl := f.asyncPageLoad.Load()
	if amfl == nil {
		return 0, 0
	}
	apfl := amfl.pf
	apfl.mu.Lock()
	loaded = apfl.bytesLoaded
	for ulseg := amfl.unloaded.FirstSegment(); ulseg.Ok(); ulseg = ulseg.NextSegment() {
		unloaded += ulseg.Range().Length()
	}
	apfl.mu.Unlock()
	return loaded, unloaded
}

func TestParentMappingRejectsWritableFD(t *testing.T) {
	fd, err := unix.Open(filepath.Join(t.TempDir(), "pages"), unix.O_CREAT|unix.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	r := stateio.NewPagesFileFDReaderDefault(int32(fd))
	defer r.Close()
	if err := r.EnableParentMapping(); err == nil {
		t.Fatal("accepted writable parent")
	}
}

func composeDeltaPages(t *testing.T, parent, packed []byte, delta *MemoryDelta) []byte {
	t.Helper()
	var out []byte
	cursor := uint64(0)
	for _, r := range delta.Inherited {
		gap := r.OutLogicalOff - uint64(len(out))
		if cursor+gap > uint64(len(packed)) || r.ParentPagesOff+r.Length > uint64(len(parent)) {
			t.Fatalf("invalid delta range %+v (packed=%d parent=%d)", r, len(packed), len(parent))
		}
		out = append(out, packed[cursor:cursor+gap]...)
		cursor += gap
		out = append(out, parent[r.ParentPagesOff:r.ParentPagesOff+r.Length]...)
	}
	out = append(out, packed[cursor:]...)
	if uint64(len(out)) != delta.LogicalBytes {
		t.Fatalf("composed %d bytes, want %d", len(out), delta.LogicalBytes)
	}
	return out
}

func writeTestPageErr(mf *MemoryFile, base uint64, pageIdx int, fill byte) error {
	fr := memmap.FileRange{
		Start: base + uint64(pageIdx)*hostarch.PageSize,
		End:   base + uint64(pageIdx+1)*hostarch.PageSize,
	}
	bs, err := mf.MapInternalForPMA(fr, hostarch.ReadWrite)
	if err != nil {
		return fmt.Errorf("MapInternalForPMA(%d): %w", pageIdx, err)
	}
	buf := bytes.Repeat([]byte{fill}, hostarch.PageSize)
	if _, err := safemem.CopySeq(bs, safemem.BlockSeqOf(safemem.BlockFromSafeSlice(buf))); err != nil {
		return fmt.Errorf("CopySeq(%d): %w", pageIdx, err)
	}
	return nil
}

func writeTestPage(t *testing.T, mf *MemoryFile, base uint64, pageIdx int, fill byte) {
	t.Helper()
	if err := writeTestPageErr(mf, base, pageIdx, fill); err != nil {
		t.Fatal(err)
	}
}

func readLiveMemoryRange(t *testing.T, mf *MemoryFile, fr memmap.FileRange) []byte {
	t.Helper()
	live := make([]byte, fr.Length())
	bs, err := mf.MapInternalForPMA(fr, hostarch.Read)
	if err != nil {
		t.Fatalf("MapInternalForPMA(Read): %v", err)
	}
	if _, err := safemem.CopySeq(safemem.BlockSeqOf(safemem.BlockFromSafeSlice(live)), bs); err != nil {
		t.Fatalf("CopySeq(Read): %v", err)
	}
	return live
}

func TestStagedMemoryDeltaDiscardAndRetry(t *testing.T) {
	dir := t.TempDir()
	mf := newTestMemoryFile(t, filepath.Join(dir, "mf"), false)
	defer mf.Destroy()
	mf.EnableDirtyTracking()

	// SetRestoreGeneration must NOT make CommitPendingMemoryDelta succeed as an
	// idempotent replay before any staged commit occurred.
	mf.SetRestoreGeneration("restored-G0")
	if err := mf.CommitPendingMemoryDelta("restored-G0"); err == nil {
		t.Fatal("CommitPendingMemoryDelta accepted a restore baseline without a prior staged commit")
	}
	mf.SetRestoreGeneration("")

	// Allocate 5 pages: pages 0..3 non-zero, page 4 left zero (zeroLayout).
	const numPages = 5
	fr, err := mf.Allocate(numPages*hostarch.PageSize, AllocOpts{Kind: usage.Anonymous})
	if err != nil {
		t.Fatal(err)
	}
	defer mf.DecRef(fr)
	for i := range 4 {
		writeTestPage(t, mf, fr.Start, i, byte(0x10+i))
	}

	// First tracked capture G0 staged then discarded must strictly validate
	// generation IDs, disarm write protection, and never expose unpublished G0.
	g0Fail := &MemoryDelta{Generation: "G0"}
	_ = captureTestPages(t, mf, g0Fail)
	mf.StageMemoryDelta(g0Fail)
	if !mf.DirtyWriteProtectionActive() {
		t.Fatal("staged G0 did not arm write protection")
	}
	if err := mf.DiscardPendingMemoryDelta(""); err == nil {
		t.Fatal("empty generation discarded staged G0")
	}
	if err := mf.DiscardPendingMemoryDelta("wrong-gen"); err == nil {
		t.Fatal("wrong generation discarded staged G0")
	}
	if !mf.DirtyWriteProtectionActive() {
		t.Fatal("rejected discards disarmed write protection")
	}
	if err := mf.DiscardPendingMemoryDelta("G0"); err != nil {
		t.Fatalf("DiscardPendingMemoryDelta(G0): %v", err)
	}
	if err := mf.DiscardPendingMemoryDelta("G0"); err == nil {
		t.Fatal("duplicate DiscardPendingMemoryDelta(G0) succeeded")
	}
	if mf.DirtyWriteProtectionActive() {
		t.Fatal("discarded G0 left write protection armed without a committed baseline")
	}
	rogue := &MemoryDelta{Generation: "G1", Parent: "G0"}
	_ = captureTestPages(t, mf, rogue)
	if rogue.Parent != "" || len(rogue.Inherited) != 0 {
		t.Fatalf("capture inherited from discarded G0: %+v", rogue)
	}

	// Commit G0 cleanly as the published parent baseline (4 non-zero + 1 zero page).
	g0 := &MemoryDelta{Generation: "G0"}
	g0Pages := captureTestPages(t, mf, g0)
	if len(g0Pages) != 4*hostarch.PageSize {
		t.Fatalf("G0 packed %d bytes, want %d (page 4 zero excluded)", len(g0Pages), 4*hostarch.PageSize)
	}
	mf.StageMemoryDelta(g0)
	if err := mf.CommitPendingMemoryDelta(""); err == nil {
		t.Fatal("empty generation committed staged G0")
	}
	if err := mf.CommitPendingMemoryDelta("wrong-gen"); err == nil {
		t.Fatal("wrong generation committed staged G0")
	}
	if err := mf.CommitPendingMemoryDelta("G0"); err != nil {
		t.Fatalf("CommitPendingMemoryDelta(G0): %v", err)
	}
	// Exact replay of just-committed G0 is idempotent before another stage starts.
	if err := mf.CommitPendingMemoryDelta("G0"); err != nil {
		t.Fatalf("idempotent replay CommitPendingMemoryDelta(G0): %v", err)
	}
	if err := mf.DiscardPendingMemoryDelta("G0"); err == nil {
		t.Fatal("late DiscardPendingMemoryDelta(G0) succeeded after commit")
	}

	// Dirty page 1 before G1 attempt 1, then stage G1.
	writeTestPage(t, mf, fr.Start, 1, 0xA1)
	mf.MarkDirty(memmap.FileRange{Start: fr.Start + hostarch.PageSize, End: fr.Start + 2*hostarch.PageSize})
	g1Attempt1 := &MemoryDelta{Generation: "G1", Parent: "G0"}
	_ = captureTestPages(t, mf, g1Attempt1)
	if g1Attempt1.Parent != "G0" {
		t.Fatalf("attempt 1 parent = %q, want G0", g1Attempt1.Parent)
	}
	mf.StageMemoryDelta(g1Attempt1)
	// Once G1 is staged, replaying G0 must fail without disturbing G1.
	if err := mf.CommitPendingMemoryDelta("G0"); err == nil {
		t.Fatal("stale CommitPendingMemoryDelta(G0) succeeded while G1 is staged")
	}

	// Guest dirties page 2 and turns preexisting zero page 4 non-zero during
	// the host-side publication window before failure.
	writeTestPage(t, mf, fr.Start, 2, 0xA2)
	mf.MarkDirty(memmap.FileRange{Start: fr.Start + 2*hostarch.PageSize, End: fr.Start + 3*hostarch.PageSize})
	writeTestPage(t, mf, fr.Start, 4, 0xA4)
	mf.MarkDirty(memmap.FileRange{Start: fr.Start + 4*hostarch.PageSize, End: fr.Start + 5*hostarch.PageSize})

	if err := mf.DiscardPendingMemoryDelta("G1"); err != nil {
		t.Fatalf("DiscardPendingMemoryDelta(G1): %v", err)
	}
	// Even after discarding G1, stale replay of G0 must remain rejected.
	if err := mf.CommitPendingMemoryDelta("G0"); err == nil {
		t.Fatal("stale CommitPendingMemoryDelta(G0) succeeded after G1 was staged and discarded")
	}
	if !mf.DirtyWriteProtectionActive() {
		t.Fatal("discarding G1 disarmed write protection despite committed parent G0")
	}

	// Retry G1 against G0 must inherit clean pages 0 and 3 from G0 and capture
	// page 1 (pre-attempt-1), page 2 (in-window), and page 4 (preexisting zero
	// dirtied in-window).
	g1Retry := &MemoryDelta{Generation: "G1", Parent: "G0"}
	g1RetryPacked := captureTestPages(t, mf, g1Retry)
	if g1Retry.Parent != "G0" {
		t.Fatalf("retry parent = %q, want G0", g1Retry.Parent)
	}
	if got := len(g1RetryPacked); got != 3*hostarch.PageSize {
		t.Fatalf("retry packed %d bytes, want %d (pages 1, 2, 4)", got, 3*hostarch.PageSize)
	}
	gotG1 := composeDeltaPages(t, g0Pages, g1RetryPacked, g1Retry)
	wantG1 := bytes.Join([][]byte{
		bytes.Repeat([]byte{0x10}, hostarch.PageSize),
		bytes.Repeat([]byte{0xA1}, hostarch.PageSize),
		bytes.Repeat([]byte{0xA2}, hostarch.PageSize),
		bytes.Repeat([]byte{0x13}, hostarch.PageSize),
		bytes.Repeat([]byte{0xA4}, hostarch.PageSize),
	}, nil)
	if !bytes.Equal(gotG1, wantG1) {
		t.Fatal("reconstructed G1 retry pages do not match live memory")
	}

	// Stage G1 again and leave it orphaned (simulating host SIGKILL before
	// Commit/Discard). The next SaveTo must self-heal by clearing the orphaned
	// pending delta while keeping G0 and all accumulated writes intact.
	mf.StageMemoryDelta(g1Retry)
	writeTestPage(t, mf, fr.Start, 0, 0xA0)
	mf.MarkDirty(memmap.FileRange{Start: fr.Start, End: fr.Start + hostarch.PageSize})
	g1OrphanHeal := &MemoryDelta{Generation: "G1-healed", Parent: "G0"}
	g1HealPacked := captureTestPages(t, mf, g1OrphanHeal)
	if g1OrphanHeal.Parent != "G0" {
		t.Fatalf("orphan-healed parent = %q, want G0", g1OrphanHeal.Parent)
	}
	if got := len(g1HealPacked); got != 4*hostarch.PageSize {
		t.Fatalf("orphan-healed packed %d bytes, want %d (pages 0, 1, 2, 4)", got, 4*hostarch.PageSize)
	}
	if err := mf.CommitPendingMemoryDelta("G1"); err == nil {
		t.Fatal("stale orphaned G1 committed after subsequent SaveTo cleared it")
	}
	gotHeal := composeDeltaPages(t, g0Pages, g1HealPacked, g1OrphanHeal)
	wantHeal := bytes.Join([][]byte{
		bytes.Repeat([]byte{0xA0}, hostarch.PageSize),
		bytes.Repeat([]byte{0xA1}, hostarch.PageSize),
		bytes.Repeat([]byte{0xA2}, hostarch.PageSize),
		bytes.Repeat([]byte{0x13}, hostarch.PageSize),
		bytes.Repeat([]byte{0xA4}, hostarch.PageSize),
	}, nil)
	if !bytes.Equal(gotHeal, wantHeal) {
		t.Fatal("orphan-healed pages do not match live memory")
	}
}

func TestStagedMemoryDeltaCommitPreservesWindowWritesAndRaceSafety(t *testing.T) {
	dir := t.TempDir()
	mf := newTestMemoryFile(t, filepath.Join(dir, "mf"), false)
	defer mf.Destroy()
	mf.EnableDirtyTracking()

	const numPages = 5
	fr, err := mf.Allocate(numPages*hostarch.PageSize, AllocOpts{Kind: usage.Anonymous})
	if err != nil {
		t.Fatal(err)
	}
	defer mf.DecRef(fr)
	for i := range numPages {
		writeTestPage(t, mf, fr.Start, i, byte(0x20+i))
	}

	g0 := &MemoryDelta{Generation: "G0"}
	g0Pages := captureTestPages(t, mf, g0)
	mf.CommitMemoryDelta(g0)

	// Dirty page 1 before G1.
	writeTestPage(t, mf, fr.Start, 1, 0xB1)
	mf.MarkDirty(memmap.FileRange{Start: fr.Start + hostarch.PageSize, End: fr.Start + 2*hostarch.PageSize})
	g1 := &MemoryDelta{Generation: "G1", Parent: "G0"}
	g1Packed := captureTestPages(t, mf, g1)
	g1Pages := composeDeltaPages(t, g0Pages, g1Packed, g1)
	mf.StageMemoryDelta(g1)

	// Deterministic handshakes ensure concurrent background writes happen BOTH
	// inside the staging window (before commit) AND after commit. All exit
	// paths release waiters and deliver errors back to the main test goroutine.
	inWindowDone := make(chan struct{})
	commitDone := make(chan struct{})
	postCommitDone := make(chan struct{})
	bgErr := make(chan error, 1)
	var inWindowOnce, postCommitOnce sync.Once
	signalInWindow := func() { inWindowOnce.Do(func() { close(inWindowDone) }) }
	signalPostCommit := func() { postCommitOnce.Do(func() { close(postCommitDone) }) }
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer signalInWindow()
		defer signalPostCommit()

		// Inside staging window: dirty page 2 and mark page 3 untracked-writable.
		if err := writeTestPageErr(mf, fr.Start, 2, 0xB2); err != nil {
			bgErr <- err
			return
		}
		mf.MarkDirty(memmap.FileRange{Start: fr.Start + 2*hostarch.PageSize, End: fr.Start + 3*hostarch.PageSize})
		if err := writeTestPageErr(mf, fr.Start, 3, 0xB3); err != nil {
			bgErr <- err
			return
		}
		mf.MarkUntrackedWritable(memmap.FileRange{Start: fr.Start + 3*hostarch.PageSize, End: fr.Start + 4*hostarch.PageSize})
		signalInWindow()

		<-commitDone
		// Post-commit: dirty page 4 and reallocate page 3 (reclaiming its retained entry).
		if err := writeTestPageErr(mf, fr.Start, 4, 0xB4); err != nil {
			bgErr <- err
			return
		}
		mf.MarkDirty(memmap.FileRange{Start: fr.Start + 4*hostarch.PageSize, End: fr.Start + 5*hostarch.PageSize})
		if err := writeTestPageErr(mf, fr.Start, 3, 0xC3); err != nil {
			bgErr <- err
			return
		}
		mf.dirty.Reallocated(memmap.FileRange{Start: fr.Start + 3*hostarch.PageSize, End: fr.Start + 4*hostarch.PageSize})
		signalPostCommit()
	}()

	<-inWindowDone
	if err := mf.CommitPendingMemoryDelta(""); err == nil {
		close(commitDone)
		wg.Wait()
		t.Fatal("committed empty generation")
	}
	if err := mf.CommitPendingMemoryDelta("wrong-gen"); err == nil {
		close(commitDone)
		wg.Wait()
		t.Fatal("committed wrong generation")
	}
	if err := mf.CommitPendingMemoryDelta("G1"); err != nil {
		close(commitDone)
		wg.Wait()
		t.Fatalf("CommitPendingMemoryDelta(G1): %v", err)
	}
	close(commitDone)
	<-postCommitDone
	wg.Wait()
	select {
	case err := <-bgErr:
		t.Fatalf("background writer failed: %v", err)
	default:
	}

	// G2 against G1 must inherit pages 0 and 1, and capture pages 2, 3, and 4.
	g2 := &MemoryDelta{Generation: "G2", Parent: "G1"}
	g2Packed := captureTestPages(t, mf, g2)
	if g2.Parent != "G1" {
		t.Fatalf("G2 parent = %q, want G1", g2.Parent)
	}
	if got := len(g2Packed); got != 3*hostarch.PageSize {
		t.Fatalf("G2 packed %d bytes, want %d (pages 2, 3, 4)", got, 3*hostarch.PageSize)
	}
	gotG2 := composeDeltaPages(t, g1Pages, g2Packed, g2)
	wantG2 := bytes.Join([][]byte{
		bytes.Repeat([]byte{0x20}, hostarch.PageSize),
		bytes.Repeat([]byte{0xB1}, hostarch.PageSize),
		bytes.Repeat([]byte{0xB2}, hostarch.PageSize),
		bytes.Repeat([]byte{0xC3}, hostarch.PageSize),
		bytes.Repeat([]byte{0xB4}, hostarch.PageSize),
	}, nil)
	if !bytes.Equal(gotG2, wantG2) {
		t.Fatal("reconstructed G2 pages lost writes from staging or post-commit window")
	}
	mf.CommitMemoryDelta(g2)

	// Because Reallocated cleared page 3 from retained, G3 with no new writes
	// must inherit ALL 5 pages cleanly from G2 (0 packed bytes).
	g3 := &MemoryDelta{Generation: "G3", Parent: "G2"}
	g3Packed := captureTestPages(t, mf, g3)
	if g3.Parent != "G2" || len(g3Packed) != 0 {
		t.Fatalf("G3 after retained reclamation: parent=%q packed=%d, want G2 and 0", g3.Parent, len(g3Packed))
	}
	if gotG3 := composeDeltaPages(t, gotG2, g3Packed, g3); !bytes.Equal(gotG3, wantG2) {
		t.Fatal("reconstructed G3 pages differ from G2")
	}
}

func TestStagedMemoryDeltaUnserializedConcurrentStress(t *testing.T) {
	dir := t.TempDir()
	mf := newTestMemoryFile(t, filepath.Join(dir, "mf"), false)
	defer mf.Destroy()
	mf.EnableDirtyTracking()

	// 8 pages: workers mutate pages 0..5 while pages 6..7 remain untouched to
	// verify clean inheritance alongside concurrent mutations.
	const numPages = 8
	fr, err := mf.Allocate(numPages*hostarch.PageSize, AllocOpts{Kind: usage.Anonymous})
	if err != nil {
		t.Fatal(err)
	}
	defer mf.DecRef(fr)
	for i := range numPages {
		writeTestPage(t, mf, fr.Start, i, byte(0x10+i))
	}

	g0 := &MemoryDelta{Generation: "G0"}
	g0Pages := captureTestPages(t, mf, g0)
	mf.CommitMemoryDelta(g0)

	runConcurrentWriters := func(numWorkers int, rounds func(waitInterleaved func(string))) {
		stop := make(chan struct{})
		errCh := make(chan error, numWorkers)
		var readyWG sync.WaitGroup
		readyWG.Add(numWorkers)
		writes := make([]atomic.Int64, numWorkers)
		var wg sync.WaitGroup
		for worker := range numWorkers {
			wg.Add(1)
			go func(w int) {
				defer wg.Done()
				var readyOnce sync.Once
				signalReady := func() { readyOnce.Do(func() { readyWG.Done() }) }
				defer signalReady()

				pA := w * 2
				pB := w*2 + 1
				frA := memmap.FileRange{
					Start: fr.Start + uint64(pA)*hostarch.PageSize,
					End:   fr.Start + uint64(pA+1)*hostarch.PageSize,
				}
				frB := memmap.FileRange{
					Start: fr.Start + uint64(pB)*hostarch.PageSize,
					End:   fr.Start + uint64(pB+1)*hostarch.PageSize,
				}
				for iter := 0; ; iter++ {
					select {
					case <-stop:
						return
					default:
					}
					fill := byte(0x40 + ((w*31 + iter) & 0x3f))
					if err := writeTestPageErr(mf, fr.Start, pA, fill); err != nil {
						errCh <- err
						return
					}
					mf.MarkDirty(frA)
					switch iter % 3 {
					case 0:
						if err := writeTestPageErr(mf, fr.Start, pB, fill^0x55); err != nil {
							errCh <- err
							return
						}
						mf.MarkUntrackedWritable(frB)
					case 1:
						mf.dirty.Reallocated(frB)
					}
					writes[w].Add(1)
					signalReady()
				}
			}(worker)
		}

		readyWG.Wait()
		before := make([]int64, numWorkers)
		for i := range numWorkers {
			before[i] = writes[i].Load()
		}
		waitInterleaved := func(label string) {
			snap := make([]int64, numWorkers)
			for i := range numWorkers {
				snap[i] = writes[i].Load()
			}
			deadline := time.Now().Add(2 * time.Second)
			for time.Now().Before(deadline) {
				allAdvanced := true
				for i := range numWorkers {
					if writes[i].Load() <= snap[i] {
						allAdvanced = false
						break
					}
				}
				if allAdvanced {
					return
				}
				time.Sleep(time.Millisecond)
			}
			cur := make([]int64, numWorkers)
			for i := range numWorkers {
				cur[i] = writes[i].Load()
			}
			t.Errorf("timed out waiting for all %d concurrent writers to advance during %s (before=%v after=%v)", numWorkers, label, snap, cur)
		}
		rounds(waitInterleaved)
		// Snapshot writes immediately when rounds() returns (before stopping
		// writers) so the assertion proves writes genuinely interleaved with
		// the Stage/Commit/Discard transition loop.
		afterRounds := make([]int64, numWorkers)
		for i := range numWorkers {
			afterRounds[i] = writes[i].Load()
		}
		close(stop)
		wg.Wait()
		close(errCh)
		for err := range errCh {
			t.Fatalf("concurrent writer error: %v", err)
		}
		for i := range numWorkers {
			if got := afterRounds[i] - before[i]; got <= 0 {
				t.Fatalf("writer %d performed %d concurrent writes during transition rounds, want > 0", i, got)
			}
		}
	}

	// Phase A: unserialized Stage + Discard transitions under 3 continuous
	// writers on pages 0..5. Before rebuilding any baseline, verify the live
	// delta against G0 inherits untouched pages 6..7 and reconstructs exact
	// live bytes without losing any concurrent write.
	runConcurrentWriters(3, func(waitInterleaved func(string)) {
		for round := 1; round <= 40; round++ {
			gen := fmt.Sprintf("D%d", round)
			mf.StageMemoryDelta(&MemoryDelta{Generation: gen, Parent: "G0"})
			if round == 1 || round == 20 {
				waitInterleaved(fmt.Sprintf("phase-A-%s", gen))
			}
			if err := mf.DiscardPendingMemoryDelta(gen); err != nil {
				t.Errorf("round %d: DiscardPendingMemoryDelta(%q): %v", round, gen, err)
				return
			}
		}
	})
	postDiscard := &MemoryDelta{Generation: "PostDiscard", Parent: "G0"}
	postDiscardPacked := captureTestPages(t, mf, postDiscard)
	if postDiscard.Parent != "G0" {
		t.Fatalf("PostDiscard parent = %q, want G0", postDiscard.Parent)
	}
	var inheritedBytes uint64
	for _, r := range postDiscard.Inherited {
		inheritedBytes += r.Length
	}
	if inheritedBytes != 2*hostarch.PageSize {
		t.Fatalf("PostDiscard inherited %d bytes, want %d (clean pages 6..7)", inheritedBytes, 2*hostarch.PageSize)
	}
	liveAfterDiscard := readLiveMemoryRange(t, mf, fr)
	if got := composeDeltaPages(t, g0Pages, postDiscardPacked, postDiscard); !bytes.Equal(got, liveAfterDiscard) {
		t.Fatal("PostDiscard reconstruction lost concurrent writes against G0")
	}

	// Phase B: unserialized alternating Stage/Commit/Discard transitions under
	// continuous concurrent writers to stress lock/race safety.
	committedGen := "G0"
	runConcurrentWriters(3, func(waitInterleaved func(string)) {
		for round := 1; round <= 40; round++ {
			gen := fmt.Sprintf("S%d", round)
			mf.StageMemoryDelta(&MemoryDelta{Generation: gen, Parent: committedGen})
			if round == 1 || round == 20 {
				waitInterleaved(fmt.Sprintf("phase-B-%s", gen))
			}
			if round%2 == 0 {
				if err := mf.DiscardPendingMemoryDelta(gen); err != nil {
					t.Errorf("round %d: DiscardPendingMemoryDelta(%q): %v", round, gen, err)
					return
				}
			} else {
				if err := mf.CommitPendingMemoryDelta(gen); err != nil {
					t.Errorf("round %d: CommitPendingMemoryDelta(%q): %v", round, gen, err)
					return
				}
				committedGen = gen
			}
		}
	})

	// Rebuild a clean baseline B1 and verify staged-discard-retry against B1.
	baseline := &MemoryDelta{Generation: "B1"}
	committedPages := captureTestPages(t, mf, baseline)
	mf.CommitMemoryDelta(baseline)
	live := readLiveMemoryRange(t, mf, fr)
	if !bytes.Equal(committedPages, live) {
		t.Fatal("baseline capture diverged from live MemoryFile bytes after concurrent stress")
	}

	writeTestPage(t, mf, fr.Start, 0, 0xEE)
	mf.MarkDirty(memmap.FileRange{Start: fr.Start, End: fr.Start + hostarch.PageSize})
	staged := &MemoryDelta{Generation: "B2", Parent: "B1"}
	_ = captureTestPages(t, mf, staged)
	mf.StageMemoryDelta(staged)
	writeTestPage(t, mf, fr.Start, 1, 0xDD)
	mf.MarkDirty(memmap.FileRange{Start: fr.Start + hostarch.PageSize, End: fr.Start + 2*hostarch.PageSize})
	if err := mf.DiscardPendingMemoryDelta("B2"); err != nil {
		t.Fatalf("DiscardPendingMemoryDelta(B2): %v", err)
	}

	retry := &MemoryDelta{Generation: "B2", Parent: "B1"}
	retryPacked := captureTestPages(t, mf, retry)
	if retry.Parent != "B1" {
		t.Fatalf("retry parent = %q, want B1", retry.Parent)
	}
	gotRetry := composeDeltaPages(t, committedPages, retryPacked, retry)
	copy(live[0:hostarch.PageSize], bytes.Repeat([]byte{0xEE}, hostarch.PageSize))
	copy(live[hostarch.PageSize:2*hostarch.PageSize], bytes.Repeat([]byte{0xDD}, hostarch.PageSize))
	if !bytes.Equal(gotRetry, live) {
		t.Fatal("retried capture after stress+discard does not match live MemoryFile bytes")
	}
}

func TestStagedMemoryDeltaFirstStageAbandonedDisarmsOnInheritedRuns(t *testing.T) {
	mf := newTestMemoryFile(t, filepath.Join(t.TempDir(), "mf"), false)
	defer mf.Destroy()
	mf.EnableDirtyTracking()

	fr, err := mf.Allocate(4*hostarch.PageSize, AllocOpts{Kind: usage.Anonymous})
	if err != nil {
		t.Fatal(err)
	}
	defer mf.DecRef(fr)
	for i := range 4 {
		writeTestPage(t, mf, fr.Start, i, byte(0x10+i))
	}

	if mf.dirty.armed.Load() {
		t.Fatal("fresh MemoryFile armed before first stage")
	}
	g0 := &MemoryDelta{Generation: "G0"}
	_ = captureTestPages(t, mf, g0)
	mf.StageMemoryDelta(g0)
	if !mf.dirty.armed.Load() {
		t.Fatal("MemoryFile not armed after first StageMemoryDelta")
	}
	// Host dies before Commit/Discard; next capture enters inheritedRuns and
	// then fails before Stage/Commit. Self-healing must clear pending AND
	// disarm write-protection because no committed baseline exists.
	retry := &MemoryDelta{Generation: "G0-retry", Parent: "G0"}
	inh, zeroInh := mf.dirty.inheritedRuns(retry)
	if retry.Parent != "" || len(inh) != 0 || len(zeroInh) != 0 {
		t.Fatalf("unexpected inheritance after abandoned first stage: parent=%q inh=%v zero=%v", retry.Parent, inh, zeroInh)
	}
	if mf.dirty.armed.Load() {
		t.Fatal("MemoryFile remained armed after self-healing abandoned first stage with empty committed generation")
	}
}
