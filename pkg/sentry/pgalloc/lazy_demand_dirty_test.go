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
	"path/filepath"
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
