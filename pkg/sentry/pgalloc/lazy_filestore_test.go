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
	"encoding/binary"
	"os"
	"syscall"
	"testing"

	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/safemem"
	"gvisor.dev/gvisor/pkg/sentry/checkpoint"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/state/stateio"
)

func TestLazyFilestoreDelta(t *testing.T) {
	base, err := os.CreateTemp(t.TempDir(), "base")
	if err != nil {
		t.Fatal(err)
	}
	defer base.Close()
	local, err := os.CreateTemp(t.TempDir(), "local")
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()

	size := int64(5 * hostarch.PageSize)
	baseData := bytes.Repeat([]byte{0x41}, int(size))
	if _, err := base.Write(baseData); err != nil {
		t.Fatal(err)
	}
	if err := local.Truncate(size); err != nil {
		t.Fatal(err)
	}
	l := &lazyFilestore{baseline: &fileFilestoreBaseline{file: base, size: size}, size: size, pages: make(map[uint64]lazyFilestorePage)}
	f := &MemoryFile{file: local, lazy: l}
	for _, page := range []uint64{0, 1, 4} {
		fr := memmap.FileRange{Start: page * hostarch.PageSize, End: (page + 1) * hostarch.PageSize}
		if fd, err := f.DataFD(fr); err != nil || fd != int(local.Fd()) {
			t.Fatalf("DataFD(%v) = %d, %v", fr, fd, err)
		}
	}
	// Clear a page whose baseline was never loaded. The next fault may
	// use this range, but must never fill it from the old image.
	l.markCleared(memmap.FileRange{Start: 2 * hostarch.PageSize, End: 3 * hostarch.PageSize})
	if _, err := f.DataFD(memmap.FileRange{Start: 2 * hostarch.PageSize, End: 3 * hostarch.PageSize}); err != nil {
		t.Fatal(err)
	}
	if _, err := local.WriteAt([]byte{0x7a}, hostarch.PageSize+19); err != nil {
		t.Fatal(err)
	}
	if _, err := local.WriteAt([]byte{0x88}, size-1); err != nil {
		t.Fatal(err)
	}

	delta, fp, err := l.snapshotDelta(local, size)
	if err != nil {
		t.Fatal(err)
	}
	extents := []checkpoint.FilestoreExtent{
		{Offset: hostarch.PageSize, Length: hostarch.PageSize},
		{Offset: 2 * hostarch.PageSize, Length: hostarch.PageSize, Zero: true},
		{Offset: 4 * hostarch.PageSize, Length: hostarch.PageSize},
	}
	if len(delta.Extents) != len(extents) {
		t.Fatalf("delta extents = %+v, want %+v", delta.Extents, extents)
	}
	for i, want := range extents {
		if delta.Extents[i] != want {
			t.Errorf("extent %d = %+v, want %+v", i, delta.Extents[i], want)
		}
	}
	if delta.BaseReadBytes != 3*hostarch.PageSize || delta.ScannedBytes != 4*hostarch.PageSize {
		t.Errorf("read %d bytes and scanned %d bytes", delta.BaseReadBytes, delta.ScannedBytes)
	}
	baseData[hostarch.PageSize+19] = 0x7a
	clear(baseData[2*hostarch.PageSize : 3*hostarch.PageSize])
	baseData[size-1] = 0x88
	wantFP, err := checkpoint.FingerprintReaderAt(bytes.NewReader(baseData), size)
	if err != nil || fp != wantFP {
		t.Errorf("complete fingerprint = %q, want %q (%v)", fp, wantFP, err)
	}
}

func TestDualFilestorePageSources(t *testing.T) {
	const size = 3 * hostarch.PageSize
	base, err := os.CreateTemp(t.TempDir(), "g0")
	if err != nil {
		t.Fatal(err)
	}
	defer base.Close()
	data := bytes.Repeat([]byte{0x47}, size)
	clear(data[:hostarch.PageSize])
	if _, err := base.Write(data); err != nil {
		t.Fatal(err)
	}
	local, err := os.CreateTemp(t.TempDir(), "upper")
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	if err := local.Truncate(size); err != nil {
		t.Fatal(err)
	}
	f := &MemoryFile{file: local}
	l := &lazyFilestore{baseline: &fileFilestoreBaseline{file: base, size: size, mapping: data}, size: size, source: baselineFile{f}, pages: make(map[uint64]lazyFilestorePage)}
	f.lazy = l
	whole := memmap.FileRange{Start: 0, End: size}
	ro, run, err := f.ReadBacking(whole)
	if err != nil {
		t.Fatal(err)
	}
	if ro.FD() != int(base.Fd()) || run != whole {
		t.Fatalf("wrong initial source %v", run)
	}
	if _, err := ro.MapInternal(whole, hostarch.Write); err == nil {
		t.Fatal("writable baseline mapping")
	}
	buf := bytes.Repeat([]byte{0x95}, hostarch.PageSize)
	if err := f.OverwriteInheritedPage(hostarch.PageSize, safemem.BlockSeqOf(safemem.BlockFromSafeSlice(buf))); err != nil {
		t.Fatal(err)
	}
	if l.baseReadBytes != 0 {
		t.Fatalf("overwrite read %d old bytes", l.baseReadBytes)
	}
	for i, file := range []memmap.File{ro, f, ro} {
		actual, run, err := f.ReadBacking(memmap.FileRange{Start: uint64(i) * hostarch.PageSize, End: size})
		if err != nil {
			t.Fatal(err)
		}
		if actual != file || run.Length() != hostarch.PageSize {
			t.Fatalf("page %d source %T range %v", i, actual, run)
		}
	}
	// Simulate a failed full-page write to an inherited zero page.
	if _, err := local.WriteAt([]byte("partial"), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := f.DataFD(memmap.FileRange{Start: 0, End: hostarch.PageSize}); err != nil {
		t.Fatal(err)
	}
	if _, err := local.ReadAt(buf, 0); err != nil || !bytes.Equal(buf, data[:hostarch.PageSize]) {
		t.Fatal("stale upper bytes after retry", err)
	}
}

func TestFileFilestoreBaselineRejectsInvalidFD(t *testing.T) {
	rw, err := os.CreateTemp(t.TempDir(), "writable")
	if err != nil {
		t.Fatal(err)
	}
	defer rw.Close()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	for _, f := range []*os.File{rw, r} {
		if base, err := newFileFilestoreBaseline(f); err == nil {
			base.Close()
			t.Errorf("accepted invalid baseline %q", f.Name())
		}
	}
}

func TestCASFilestoreBaselineLazyReadOverwriteAndFreeze(t *testing.T) {
	dir := t.TempDir()
	// Build a 4-page logical RWFS:
	//   page 0: LZ4-compressed repetitive pattern
	//   page 1: ZERO page (no pack read)
	//   page 2: RAW incompressible bytes
	//   page 3: LZ4-compressed pattern (remains cold, verified via freezeLayer view!)
	p0 := bytes.Repeat([]byte("RWFS-PAGE-0-LZ4!"), hostarch.PageSize/16)
	p1 := make([]byte, hostarch.PageSize)
	p2 := make([]byte, hostarch.PageSize)
	for i := range p2 {
		p2[i] = byte((i*37 + 13) & 0xff)
	}
	p3 := bytes.Repeat([]byte("COLD-PAGE-3-LZ4!"), hostarch.PageSize/16)

	var p0CompBuf, p3CompBuf [hostarch.PageSize]byte
	n0, ok0 := stateio.CompressLZ4Block(p0CompBuf[:], p0)
	n3, ok3 := stateio.CompressLZ4Block(p3CompBuf[:], p3)
	if !ok0 || !ok3 {
		t.Fatalf("expected p0 and p3 to compress with LZ4")
	}
	p0Comp := p0CompBuf[:n0]
	p3Comp := p3CompBuf[:n3]

	packFile, err := os.CreateTemp(dir, "rwfs.pack")
	if err != nil {
		t.Fatal(err)
	}
	var packHdr [stateio.PackFileHeaderSize]byte
	copy(packHdr[0:8], stateio.PackFileMagic)
	binary.LittleEndian.PutUint32(packHdr[8:12], stateio.PackFileVersion)
	binary.LittleEndian.PutUint32(packHdr[12:16], hostarch.PageSize)
	if _, err := packFile.Write(packHdr[:]); err != nil {
		t.Fatal(err)
	}
	off0 := uint64(stateio.PackFileHeaderSize)
	if _, err := packFile.Write(p0Comp); err != nil {
		t.Fatal(err)
	}
	off2 := off0 + uint64(len(p0Comp))
	if _, err := packFile.Write(p2); err != nil {
		t.Fatal(err)
	}
	off3 := off2 + uint64(len(p2))
	if _, err := packFile.Write(p3Comp); err != nil {
		t.Fatal(err)
	}

	idxFile, err := os.CreateTemp(dir, "filestore_index.bin")
	if err != nil {
		t.Fatal(err)
	}
	var idxHdr [stateio.PagesIndexHeaderSize]byte
	copy(idxHdr[0:8], stateio.PagesIndexMagic)
	binary.LittleEndian.PutUint32(idxHdr[8:12], stateio.PagesIndexVersion)
	binary.LittleEndian.PutUint32(idxHdr[12:16], hostarch.PageSize)
	binary.LittleEndian.PutUint64(idxHdr[16:24], 4)
	if _, err := idxFile.Write(idxHdr[:]); err != nil {
		t.Fatal(err)
	}
	writeEntry := func(packIdx, flags uint16, storedLen uint32, off uint64) {
		var rec [stateio.PagesIndexEntrySize]byte
		binary.LittleEndian.PutUint16(rec[0:2], packIdx)
		binary.LittleEndian.PutUint16(rec[2:4], flags)
		binary.LittleEndian.PutUint32(rec[4:8], storedLen)
		binary.LittleEndian.PutUint64(rec[8:16], off)
		if _, err := idxFile.Write(rec[:]); err != nil {
			t.Fatal(err)
		}
	}
	writeEntry(0, stateio.PageFlagLZ4, uint32(len(p0Comp)), off0)
	writeEntry(stateio.PageIndexPackNone, stateio.PageFlagZero, 0, 0)
	writeEntry(0, 0, hostarch.PageSize, off2)
	writeEntry(0, stateio.PageFlagLZ4, uint32(len(p3Comp)), off3)

	local, err := os.CreateTemp(dir, "local")
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	const totalSize = 4 * hostarch.PageSize
	if err := local.Truncate(totalSize); err != nil {
		t.Fatal(err)
	}

	if err := packFile.Close(); err != nil {
		t.Fatal(err)
	}
	packFile, err = os.Open(packFile.Name())
	if err != nil {
		t.Fatal(err)
	}
	if err := idxFile.Close(); err != nil {
		t.Fatal(err)
	}
	idxFile, err = os.Open(idxFile.Name())
	if err != nil {
		t.Fatal(err)
	}
	base, err := newCASFilestoreBaseline(idxFile, []*os.File{packFile})
	if err != nil {
		t.Fatal(err)
	}
	defer base.Close()

	f := &MemoryFile{file: local}
	l := &lazyFilestore{baseline: base, size: base.Size(), source: baselineFile{f}, pages: make(map[uint64]lazyFilestorePage)}
	f.lazy = l

	// Reading page 0 via ReadBacking materializes only page 0 into local XFS.
	backing, rng, err := f.ReadBacking(memmap.FileRange{Start: 0, End: hostarch.PageSize})
	if err != nil {
		t.Fatal(err)
	}
	if backing != f || rng.Length() != hostarch.PageSize {
		t.Fatalf("CAS ReadBacking = (%T, %v), want (*MemoryFile, 4096)", backing, rng)
	}
	got0 := make([]byte, hostarch.PageSize)
	if _, err := local.ReadAt(got0, 0); err != nil || !bytes.Equal(got0, p0) {
		t.Fatalf("page 0 mismatch: err=%v", err)
	}
	// Overwrite page 2 locally without fetching old page 2 from CAS pack.
	newP2 := bytes.Repeat([]byte{0xab}, hostarch.PageSize)
	if err := f.OverwriteInheritedPage(2*hostarch.PageSize, safemem.BlockSeqOf(safemem.BlockFromSafeSlice(newP2))); err != nil {
		t.Fatal(err)
	}
	if l.baseReadBytes != hostarch.PageSize {
		t.Fatalf("baseReadBytes = %d, want %d (only page 0 fetched)", l.baseReadBytes, hostarch.PageSize)
	}
	// freezeLayer fingerprints the complete logical view (local pages 0,2 + cold CAS pages 1,3).
	delta, fp, err := l.freezeLayer(local, totalSize, "snap-cas-1")
	if err != nil {
		t.Fatal(err)
	}
	if delta.Frozen == nil || len(delta.Frozen.LocalRanges) != 2 {
		t.Fatalf("unexpected frozen layer: %+v", delta.Frozen)
	}
	full := append(append(append(append([]byte(nil), p0...), p1...), newP2...), p3...)
	wantFP, err := checkpoint.FingerprintReaderAt(bytes.NewReader(full), totalSize)
	if err != nil || fp != wantFP {
		t.Fatalf("CAS freezeLayer fingerprint = %q, want %q (%v)", fp, wantFP, err)
	}
	// Lose the backing data for the still-cold last page, after the index was
	// validated. Neither a readonly translation nor local ownership may escape.
	if err := os.Truncate(packFile.Name(), int64(off3)); err != nil {
		t.Fatal(err)
	}
	fr := memmap.FileRange{Start: 3 * hostarch.PageSize, End: totalSize}
	file, run, err := f.ReadBacking(fr)
	if err != syscall.EIO || file != nil || run.Length() != 0 {
		t.Fatalf("short pack: file=%v run=%v err=%v", file, run, err)
	}
	if _, owned := l.pages[fr.Start]; owned {
		t.Fatal("failed fill marked page local")
	}
	if _, err := f.DataFD(fr); err != syscall.EIO {
		t.Fatalf("retry exposed local FD: %v", err)
	}
}
