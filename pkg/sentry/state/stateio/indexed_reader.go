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

package stateio

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/hostfd"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sync"
)

const (
	// PagesIndexMagic identifies a binary pages_index.bin file.
	PagesIndexMagic = "AKPGIDX1"
	// PagesIndexVersion is the current pages_index.bin format version.
	PagesIndexVersion = 1
	// PagesIndexHeaderSize is the byte size of the pages_index.bin header.
	PagesIndexHeaderSize = 32
	// PagesIndexEntrySize is the byte size of each logical page entry.
	PagesIndexEntrySize = 24

	// PackFileMagic identifies an immutable CAS page pack file.
	PackFileMagic = "AKPACK01"
	// PackFileVersion is the current pack file format version.
	PackFileVersion = 1
	// PackFileHeaderSize is the byte size of the pack file header.
	PackFileHeaderSize = 32

	// PageIndexPackNone indicates no backing pack (used with PageFlagZero).
	PageIndexPackNone = uint16(0xffff)

	// PageFlagZero marks an all-zero logical page (no pack read required).
	PageFlagZero = uint16(1 << 0)
	// PageFlagLZ4 marks an LZ4-block-compressed 4 KiB page payload.
	PageFlagLZ4 = uint16(1 << 1)
	// pageFlagKnown is the bitmask of all supported entry flags.
	pageFlagKnown = PageFlagZero | PageFlagLZ4
)

type pageIndexEntry struct {
	packIdx    uint16
	flags      uint16
	storedLen  uint32
	packOffset uint64
	hashLo     uint64
}

type indexedReadJob struct {
	id    int
	off   int64
	total uint64
	dst   LocalClientRanges
}

// IndexedPagesReader implements AsyncReader over a pages_index.bin table and a
// bounded set of immutable read-only pack file descriptors.
type IndexedPagesReader struct {
	NoRegisterClientFD

	packFDs      []int32
	entries      []pageIndexEntry
	indexIno     uint64
	maxReadBytes uint32
	maxRanges    uint32
	maxParallel  int

	jobs chan indexedReadJob
	done chan Completion
	wg   sync.WaitGroup

	closeOnce sync.Once
	closeErr  error
}

// NewIndexedPagesReaderSync constructs an IndexedPagesReader for synchronous
// ReadAt access (e.g., RWFS CAS baseline) without spawning background workers.
// Takes ownership of indexFD and packFDs.
func NewIndexedPagesReaderSync(indexFD int32, packFDs []int32) (*IndexedPagesReader, error) {
	return newIndexedPagesReader(indexFD, packFDs, hostarch.PageSize, 1, 0)
}

// NewIndexedPagesReader constructs an IndexedPagesReader taking ownership of
// indexFD and packFDs (closing all on error or Close).
func NewIndexedPagesReader(indexFD int32, packFDs []int32, maxReadBytes uint64, maxRanges, maxParallel int) (*IndexedPagesReader, error) {
	if maxReadBytes == 0 || maxRanges <= 0 || maxParallel <= 0 {
		if indexFD >= 0 {
			_ = unix.Close(int(indexFD))
		}
		for _, fd := range packFDs {
			if fd >= 0 {
				_ = unix.Close(int(fd))
			}
		}
		return nil, fmt.Errorf("invalid indexed reader limits: maxReadBytes=%d maxRanges=%d maxParallel=%d", maxReadBytes, maxRanges, maxParallel)
	}
	return newIndexedPagesReader(indexFD, packFDs, maxReadBytes, maxRanges, maxParallel)
}

func newIndexedPagesReader(indexFD int32, packFDs []int32, maxReadBytes uint64, maxRanges, maxParallel int) (*IndexedPagesReader, error) {
	closeAll := func() {
		if indexFD >= 0 {
			_ = unix.Close(int(indexFD))
		}
		for _, fd := range packFDs {
			if fd >= 0 {
				_ = unix.Close(int(fd))
			}
		}
	}
	if len(packFDs) >= int(PageIndexPackNone) {
		closeAll()
		return nil, fmt.Errorf("too many pack FDs: %d", len(packFDs))
	}

	// Validate each pack header and record its size for bounds checking.
	packSizes := make([]uint64, len(packFDs))
	var packHdr [PackFileHeaderSize]byte
	for i, fd := range packFDs {
		var st unix.Stat_t
		if err := unix.Fstat(int(fd), &st); err != nil {
			closeAll()
			return nil, fmt.Errorf("fstat pack %d: %w", i, err)
		}
		if st.Size < PackFileHeaderSize {
			closeAll()
			return nil, fmt.Errorf("pack %d truncated: size %d", i, st.Size)
		}
		if err := preadFull(fd, packHdr[:], 0); err != nil {
			closeAll()
			return nil, fmt.Errorf("read pack %d header: %w", i, err)
		}
		if string(packHdr[0:8]) != PackFileMagic {
			closeAll()
			return nil, fmt.Errorf("pack %d invalid magic %q", i, string(packHdr[0:8]))
		}
		if ver := binary.LittleEndian.Uint32(packHdr[8:12]); ver != PackFileVersion {
			closeAll()
			return nil, fmt.Errorf("pack %d unsupported version %d", i, ver)
		}
		if ps := binary.LittleEndian.Uint32(packHdr[12:16]); ps != hostarch.PageSize {
			closeAll()
			return nil, fmt.Errorf("pack %d page size %d != %d", i, ps, hostarch.PageSize)
		}
		packSizes[i] = uint64(st.Size)
	}

	// Read and validate the entire pages_index.bin file, then close indexFD.
	var idxStat unix.Stat_t
	if err := unix.Fstat(int(indexFD), &idxStat); err != nil {
		closeAll()
		return nil, fmt.Errorf("fstat pages index: %w", err)
	}
	if idxStat.Size < PagesIndexHeaderSize {
		closeAll()
		return nil, fmt.Errorf("pages index truncated: size %d", idxStat.Size)
	}
	raw := make([]byte, idxStat.Size)
	if err := preadFull(indexFD, raw, 0); err != nil {
		closeAll()
		return nil, fmt.Errorf("read pages index: %w", err)
	}
	_ = unix.Close(int(indexFD))
	indexFD = -1

	if string(raw[0:8]) != PagesIndexMagic {
		closeAll()
		return nil, fmt.Errorf("invalid pages index magic %q", string(raw[0:8]))
	}
	if ver := binary.LittleEndian.Uint32(raw[8:12]); ver != PagesIndexVersion {
		closeAll()
		return nil, fmt.Errorf("unsupported pages index version %d", ver)
	}
	if ps := binary.LittleEndian.Uint32(raw[12:16]); ps != hostarch.PageSize {
		closeAll()
		return nil, fmt.Errorf("pages index page size %d != %d", ps, hostarch.PageSize)
	}
	numPages := binary.LittleEndian.Uint64(raw[16:24])
	entryBytes := len(raw) - PagesIndexHeaderSize
	if entryBytes%PagesIndexEntrySize != 0 || numPages != uint64(entryBytes/PagesIndexEntrySize) {
		closeAll()
		return nil, fmt.Errorf("pages index size %d inconsistent with %d pages", len(raw), numPages)
	}

	entries := make([]pageIndexEntry, numPages)
	for i := uint64(0); i < numPages; i++ {
		base := PagesIndexHeaderSize + int(i)*PagesIndexEntrySize
		e := pageIndexEntry{
			packIdx:    binary.LittleEndian.Uint16(raw[base : base+2]),
			flags:      binary.LittleEndian.Uint16(raw[base+2 : base+4]),
			storedLen:  binary.LittleEndian.Uint32(raw[base+4 : base+8]),
			packOffset: binary.LittleEndian.Uint64(raw[base+8 : base+16]),
			hashLo:     binary.LittleEndian.Uint64(raw[base+16 : base+24]),
		}
		if e.flags&^pageFlagKnown != 0 {
			closeAll()
			return nil, fmt.Errorf("pages index entry %d has unknown flags %#x", i, e.flags)
		}
		if e.flags&PageFlagZero != 0 {
			if e.packIdx != PageIndexPackNone || e.storedLen != 0 || e.flags&PageFlagLZ4 != 0 {
				closeAll()
				return nil, fmt.Errorf("pages index entry %d invalid zero entry: %+v", i, e)
			}
		} else {
			if int(e.packIdx) >= len(packFDs) {
				closeAll()
				return nil, fmt.Errorf("pages index entry %d references pack %d >= %d", i, e.packIdx, len(packFDs))
			}
			if e.flags&PageFlagLZ4 != 0 {
				if e.storedLen == 0 || e.storedLen > hostarch.PageSize {
					closeAll()
					return nil, fmt.Errorf("pages index entry %d invalid LZ4 stored length %d", i, e.storedLen)
				}
			} else if e.storedLen != hostarch.PageSize {
				closeAll()
				return nil, fmt.Errorf("pages index entry %d invalid raw stored length %d", i, e.storedLen)
			}
			size := packSizes[e.packIdx]
			if e.packOffset < PackFileHeaderSize || e.packOffset > size || uint64(e.storedLen) > size-e.packOffset {
				closeAll()
				return nil, fmt.Errorf("pages index entry %d out of pack %d bounds: offset %d length %d exceeds size %d",
					i, e.packIdx, e.packOffset, e.storedLen, size)
			}
		}
		entries[i] = e
	}

	r := &IndexedPagesReader{
		packFDs:      append([]int32(nil), packFDs...),
		entries:      entries,
		indexIno:     idxStat.Ino,
		maxReadBytes: uint32(min(maxReadBytes, uint64(linux.MAX_RW_COUNT))),
		maxRanges:    uint32(min(maxRanges, hostfd.MaxReadWriteIov)),
		maxParallel:  maxParallel,
	}
	if maxParallel > 0 {
		r.jobs = make(chan indexedReadJob, maxParallel)
		r.done = make(chan Completion, maxParallel)
		r.wg.Add(maxParallel)
		for i := 0; i < maxParallel; i++ {
			go r.worker()
		}
	}
	return r, nil
}

// LogicalSize returns the total logical byte size represented by the index.
func (r *IndexedPagesReader) LogicalSize() int64 {
	return int64(len(r.entries)) * hostarch.PageSize
}

// IndexInode returns the host inode number of the index file.
func (r *IndexedPagesReader) IndexInode() uint64 {
	return r.indexIno
}

// ReadAt reads logical bytes starting at off from the indexed CAS packs.
// Safe for concurrent use by multiple goroutines.
func (r *IndexedPagesReader) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, fmt.Errorf("negative offset %d", off)
	}
	logicalSize := r.LogicalSize()
	if off >= logicalSize {
		if len(p) == 0 {
			return 0, nil
		}
		return 0, io.EOF
	}
	toRead := len(p)
	var eof bool
	if int64(toRead) > logicalSize-off {
		toRead = int(logicalSize - off)
		eof = true
	}
	var pageBuf [hostarch.PageSize]byte
	var compBuf [hostarch.PageSize]byte
	done := 0
	curOff := off
	for done < toRead {
		pageIdx := uint64(curOff) / hostarch.PageSize
		inPage := int(uint64(curOff) % hostarch.PageSize)
		chunk := min(toRead-done, hostarch.PageSize-inPage)
		e := r.entries[pageIdx]
		if e.flags&PageFlagZero != 0 {
			clear(p[done : done+chunk])
		} else if e.flags&PageFlagLZ4 != 0 {
			cslice := compBuf[:e.storedLen]
			if err := preadFull(r.packFDs[e.packIdx], cslice, int64(e.packOffset)); err != nil {
				return done, fmt.Errorf("pread lz4 page %d: %w", pageIdx, err)
			}
			if inPage == 0 && chunk == hostarch.PageSize {
				n, err := DecompressLZ4Block(p[done:done+hostarch.PageSize], cslice)
				if err != nil || n != hostarch.PageSize {
					return done, fmt.Errorf("lz4 decompress page %d: n=%d err=%w", pageIdx, n, err)
				}
			} else {
				n, err := DecompressLZ4Block(pageBuf[:], cslice)
				if err != nil || n != hostarch.PageSize {
					return done, fmt.Errorf("lz4 decompress page %d: n=%d err=%w", pageIdx, n, err)
				}
				copy(p[done:done+chunk], pageBuf[inPage:inPage+chunk])
			}
		} else {
			if err := preadFull(r.packFDs[e.packIdx], p[done:done+chunk], int64(e.packOffset)+int64(inPage)); err != nil {
				return done, fmt.Errorf("pread raw page %d: %w", pageIdx, err)
			}
		}
		done += chunk
		curOff += int64(chunk)
	}
	if eof {
		return done, io.EOF
	}
	return done, nil
}

// Close implements AsyncReader.Close.
func (r *IndexedPagesReader) Close() error {
	r.closeOnce.Do(func() {
		if r.jobs != nil {
			close(r.jobs)
			r.wg.Wait()
		}
		var errs []error
		for _, fd := range r.packFDs {
			if fd >= 0 {
				if err := unix.Close(int(fd)); err != nil {
					errs = append(errs, err)
				}
			}
		}
		r.closeErr = errors.Join(errs...)
	})
	return r.closeErr
}

// MaxReadBytes implements AsyncReader.MaxReadBytes.
func (r *IndexedPagesReader) MaxReadBytes() uint64 {
	return uint64(r.maxReadBytes)
}

// MaxRanges implements AsyncReader.MaxRanges.
func (r *IndexedPagesReader) MaxRanges() int {
	return int(r.maxRanges)
}

// MaxParallel implements AsyncReader.MaxParallel.
func (r *IndexedPagesReader) MaxParallel() int {
	return r.maxParallel
}

// AddRead implements AsyncReader.AddRead.
func (r *IndexedPagesReader) AddRead(id int, off int64, _ DestinationFile, _ memmap.FileRange, dstMap []byte) {
	r.jobs <- indexedReadJob{
		id:    id,
		off:   off,
		total: uint64(len(dstMap)),
		dst:   LocalClientMapping(dstMap),
	}
}

// AddReadv implements AsyncReader.AddReadv.
func (r *IndexedPagesReader) AddReadv(id int, off int64, total uint64, _ DestinationFile, _ []memmap.FileRange, dstMaps []unix.Iovec) {
	r.jobs <- indexedReadJob{
		id:    id,
		off:   off,
		total: total,
		dst:   LocalClientMappings(dstMaps),
	}
}

// Wait implements AsyncReader.Wait.
func (r *IndexedPagesReader) Wait(cs []Completion, minCompletions int) ([]Completion, error) {
	return CompletionChanWait(r.done, cs, minCompletions)
}

func (r *IndexedPagesReader) worker() {
	defer r.wg.Done()
	// Reusable per-worker scratch buffers for coalesced compressed reads and
	// raw vectored reads.
	const maxCompressedBatch = 256 << 10
	compBuf := make([]byte, maxCompressedBatch)
	var iovScratch []unix.Iovec
	var pagesScratch [][]byte

	for job := range r.jobs {
		n, err := r.executeJob(job, compBuf, &iovScratch, &pagesScratch)
		r.done <- Completion{
			ID:  job.id,
			N:   n,
			Err: err,
		}
	}
}

func (r *IndexedPagesReader) executeJob(job indexedReadJob, compBuf []byte, iovScratch *[]unix.Iovec, pagesScratch *[][]byte) (uint64, error) {
	if job.off < 0 || uint64(job.off)%hostarch.PageSize != 0 || job.total%hostarch.PageSize != 0 {
		return 0, fmt.Errorf("unaligned indexed pages read: off=%d total=%d", job.off, job.total)
	}
	startPage := uint64(job.off) / hostarch.PageSize
	numPages := job.total / hostarch.PageSize
	if startPage+numPages > uint64(len(r.entries)) {
		return 0, fmt.Errorf("indexed pages read [%d, %d) exceeds index length %d: %w", startPage, startPage+numPages, len(r.entries), io.EOF)
	}

	// Flatten destination mappings into page-sized slices.
	pages := (*pagesScratch)[:0]
	for _, m := range job.dst.Mappings {
		if len(m)%hostarch.PageSize != 0 {
			return 0, fmt.Errorf("unaligned destination mapping length %d", len(m))
		}
		for pos := 0; pos < len(m); pos += hostarch.PageSize {
			pages = append(pages, m[pos:pos+hostarch.PageSize])
		}
	}
	*pagesScratch = pages
	if uint64(len(pages)) != numPages {
		return 0, fmt.Errorf("destination page count %d != expected %d", len(pages), numPages)
	}

	var doneBytes uint64
	i := uint64(0)
	for i < numPages {
		e := r.entries[startPage+i]

		// Fast path 1: ZERO pages require no I/O.
		if e.flags&PageFlagZero != 0 {
			clear(pages[i])
			doneBytes += hostarch.PageSize
			i++
			continue
		}

		// Fast path 2: coalesce contiguous RAW pages in the same pack into one preadv.
		if e.flags&PageFlagLZ4 == 0 {
			packIdx := e.packIdx
			baseOff := e.packOffset
			j := i + 1
			for j < numPages && j-i < uint64(hostfd.MaxReadWriteIov) {
				next := r.entries[startPage+j]
				if next.flags != 0 || next.packIdx != packIdx || next.packOffset != baseOff+(j-i)*hostarch.PageSize {
					break
				}
				j++
			}
			iovs := (*iovScratch)[:0]
			for k := i; k < j; k++ {
				pg := pages[k]
				if len(iovs) > 0 && canMergeSlice(iovs[len(iovs)-1], pg) {
					iovs[len(iovs)-1].Len += uint64(len(pg))
				} else {
					iovs = append(iovs, unix.Iovec{Base: &pg[0], Len: uint64(len(pg))})
				}
			}
			*iovScratch = iovs
			runBytes := (j - i) * hostarch.PageSize
			if err := preadvFull(r.packFDs[packIdx], iovs, int64(baseOff), runBytes); err != nil {
				return doneBytes, err
			}
			doneBytes += runBytes
			i = j
			continue
		}

		// Fast path 3: coalesce contiguous LZ4 pages in the same pack into a single
		// pread into compBuf, then decompress each page directly into destination.
		packIdx := e.packIdx
		baseOff := e.packOffset
		batchBytes := uint64(e.storedLen)
		j := i + 1
		for j < numPages {
			next := r.entries[startPage+j]
			if next.flags&PageFlagLZ4 == 0 || next.packIdx != packIdx || next.packOffset != baseOff+batchBytes {
				break
			}
			if batchBytes+uint64(next.storedLen) > uint64(len(compBuf)) {
				break
			}
			batchBytes += uint64(next.storedLen)
			j++
		}
		if err := preadFull(r.packFDs[packIdx], compBuf[:batchBytes], int64(baseOff)); err != nil {
			return doneBytes, err
		}
		cursor := uint64(0)
		for k := i; k < j; k++ {
			ek := r.entries[startPage+k]
			src := compBuf[cursor : cursor+uint64(ek.storedLen)]
			cursor += uint64(ek.storedLen)
			n, err := DecompressLZ4Block(pages[k], src)
			if err != nil {
				return doneBytes, fmt.Errorf("decompress page %d (pack %d off %d len %d): %w", startPage+k, packIdx, ek.packOffset, ek.storedLen, err)
			}
			if n != hostarch.PageSize {
				return doneBytes, fmt.Errorf("decompress page %d: got %d bytes, want %d: %w", startPage+k, n, hostarch.PageSize, errLZ4SizeMatch)
			}
			doneBytes += hostarch.PageSize
		}
		i = j
	}
	return doneBytes, nil
}

func preadFull(fd int32, buf []byte, off int64) error {
	for len(buf) > 0 {
		n, err := unix.Pread(int(fd), buf, off)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return io.EOF
		}
		buf = buf[n:]
		off += int64(n)
	}
	return nil
}

func preadvFull(fd int32, iovs []unix.Iovec, off int64, total uint64) error {
	if len(iovs) == 1 {
		return preadFull(fd, SliceFromIovec(iovs[0]), off)
	}
	rem := LocalClientMappings(iovs)
	var done uint64
	for done < total {
		if rem.Mapping != nil {
			return preadFull(fd, rem.Mapping, off)
		}
		n, errno := preadv2Iovecs(fd, rem.Iovecs, off)
		if errno == unix.EINTR {
			continue
		}
		if errno != 0 {
			return errno
		}
		if n == 0 {
			return io.EOF
		}
		done += uint64(n)
		off += int64(n)
		if done < total {
			rem = rem.DropFirst(uint64(n))
		}
	}
	return nil
}
