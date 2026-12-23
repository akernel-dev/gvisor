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
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/safemem"
	"gvisor.dev/gvisor/pkg/sentry/checkpoint"
	"gvisor.dev/gvisor/pkg/sentry/hostfd"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sync"
)

var zeroPageHash = sha256.Sum256(make([]byte, hostarch.PageSize))

type lazyFilestorePage struct {
	// inherited is set after filling the page from the base. Pages that
	// were allocated or decommitted locally do not inherit any old bytes.
	inherited bool
	hash      [sha256.Size]byte
}

type lazyFilestore struct {
	baseline *os.File
	mapping  []byte
	source   baselineFile
	size     int64

	// mu serializes filling and clearing. It is never held when acquiring
	// MemoryFile.mu or waiting on Sentry mappings.
	mu            sync.Mutex
	pages         map[uint64]lazyFilestorePage // key is a page-aligned byte offset
	baseReadBytes uint64
	baseHash      string
}

func newLazyFilestore(file *os.File) (*lazyFilestore, error) {
	info, err := file.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat filestore baseline: %w", err)
	}
	// The baseline is mapped MAP_SHARED. A read-only descriptor prevents the
	// mapping from later acquiring write access via mprotect.
	flags, err := unix.FcntlInt(file.Fd(), unix.F_GETFL, 0)
	if err != nil {
		return nil, fmt.Errorf("get filestore baseline flags: %w", err)
	}
	if flags&unix.O_ACCMODE != unix.O_RDONLY || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("filestore baseline must be a read-only regular file")
	}
	if info.Size()%hostarch.PageSize != 0 {
		return nil, fmt.Errorf("filestore baseline size %d is not page-aligned", info.Size())
	}
	var mapping []byte
	if info.Size() > 0 {
		mapping, err = unix.Mmap(int(file.Fd()), 0, int(info.Size()), unix.PROT_READ, unix.MAP_SHARED)
		if err != nil {
			return nil, fmt.Errorf("map filestore baseline: %w", err)
		}
	}
	return &lazyFilestore{
		baseline: file,
		mapping:  mapping,
		size:     info.Size(),
		pages:    make(map[uint64]lazyFilestorePage),
	}, nil
}

func (l *lazyFilestore) close() {
	if l.mapping != nil {
		_ = unix.Munmap(l.mapping)
	}
	_ = l.baseline.Close()
}

// UsesLazyFilestore reports whether the restored backing has a remote baseline.
func (f *MemoryFile) UsesLazyFilestore() bool {
	return f.lazy != nil
}

func (f *MemoryFile) ensureLazyRange(fr memmap.FileRange) error {
	l := f.lazy
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return f.ensureLazyRangeLocked(fr)
}

// Fault and IO errors can reach syscall return paths, which require a Linux
// errno. Preserve host errno, including ENOSPC, and translate a short
// baseline read into EIO.
func backingErrno(err error) error {
	var errno unix.Errno
	if errors.As(err, &errno) {
		return errno
	}
	return unix.EIO
}

func (f *MemoryFile) ensureLazyRangeLocked(fr memmap.FileRange) error {
	l := f.lazy
	// Calls with unaligned ranges are possible from internal file access.
	var buf [hostarch.PageSize]byte
	for offset := hostarch.PageRoundDown(fr.Start); offset < fr.End && offset < uint64(l.size); offset += hostarch.PageSize {
		if _, ready := l.pages[offset]; ready {
			continue
		}
		n, err := l.baseline.ReadAt(buf[:], int64(offset))
		if err != nil {
			return backingErrno(err)
		}
		if n != len(buf) {
			return unix.EIO
		}
		l.baseReadBytes += uint64(len(buf))
		hash := sha256.Sum256(buf[:])
		// Even an inherited zero page may cover a failed partial host write.
		// Publish the local location only after replacing every byte.
		if _, err := f.file.WriteAt(buf[:], int64(offset)); err != nil {
			return backingErrno(err)
		}
		l.pages[offset] = lazyFilestorePage{inherited: true, hash: hash}
	}
	return nil
}

// baselineFile shares allocation references with its owning MemoryFile. Its
// immutable host mapping can outlive any individual guest translation.
type baselineFile struct{ *MemoryFile }

func (b *baselineFile) FD() int { return int(b.lazy.baseline.Fd()) }
func (b *baselineFile) DataFD(fr memmap.FileRange) (int, error) {
	// Populate only the faulting page before mapping a single-page translation.
	// A host mmap fault can otherwise read ahead into unrelated remote blocks.
	if fr.Length() == hostarch.PageSize {
		var page [hostarch.PageSize]byte
		if _, err := b.lazy.baseline.ReadAt(page[:], int64(fr.Start)); err != nil {
			return -1, backingErrno(err)
		}
	}
	return b.FD(), nil
}
func (b *baselineFile) MapInternal(fr memmap.FileRange, at hostarch.AccessType) (safemem.BlockSeq, error) {
	mapping := b.lazy.mapping
	if at.Write || fr.End > uint64(len(mapping)) {
		return safemem.BlockSeq{}, unix.EACCES
	}
	return safemem.BlockSeqOf(safemem.BlockFromUnsafeSlice(mapping[fr.Start:fr.End])), nil
}

// ReadBacking returns the longest initial run sharing a backing file.
// The tmpfs data lock serializes selection with transitions for this inode.
func (f *MemoryFile) ReadBacking(fr memmap.FileRange) (memmap.File, memmap.FileRange) {
	l := f.lazy
	if l == nil {
		return f, fr
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	inherited := func(off uint64) bool {
		_, local := l.pages[off]
		return off < uint64(l.size) && !local
	}
	start := hostarch.PageRoundDown(fr.Start)
	base := inherited(start)
	for off := start + hostarch.PageSize; off < fr.End; off += hostarch.PageSize {
		if inherited(off) != base {
			fr.End = off
			break
		}
	}
	if base {
		return &l.source, fr
	}
	return f, fr
}

// OverwriteInheritedPage commits a completely supplied page without fetching
// its predecessor. A short write leaves the baseline authoritative.
func (f *MemoryFile) OverwriteInheritedPage(offset uint64, src safemem.BlockSeq) error {
	if offset%hostarch.PageSize != 0 || src.NumBytes() != hostarch.PageSize {
		panic("unaligned inherited page overwrite")
	}
	l := f.lazy
	l.mu.Lock()
	defer l.mu.Unlock()
	n, err := hostfd.Pwritev2(int32(f.file.Fd()), src, int64(offset), 0)
	if err != nil {
		return err
	}
	if n != hostarch.PageSize {
		return io.ErrShortWrite
	}
	l.pages[offset] = lazyFilestorePage{}
	return nil
}

// markCleared requires l.mu. The caller makes or has made the local contents
// zero. Future accesses use only the local backing, even after offset reuse.
func (l *lazyFilestore) markCleared(fr memmap.FileRange) {
	for offset := fr.Start; offset < fr.End; offset += hostarch.PageSize {
		l.pages[offset] = lazyFilestorePage{}
	}
}

// freezeLayer captures the interpretation of the immutable clone. It never
// reads candidate page contents; only the existing restore fingerprint is sampled.
func (l *lazyFilestore) freezeLayer(clone *os.File, size int64, id string) (*checkpoint.FilestoreDelta, string, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	var st unix.Stat_t
	if err := unix.Fstat(int(l.baseline.Fd()), &st); err != nil {
		return nil, "", err
	}
	layer := &checkpoint.FrozenLayer{SnapshotID: id, BaseInode: st.Ino, BaseSize: l.size, BaseFingerprint: l.baseHash}
	offsets := make([]uint64, 0, len(l.pages))
	for off := range l.pages {
		if off < uint64(size) {
			offsets = append(offsets, off)
		}
	}
	sort.Slice(offsets, func(i, j int) bool { return offsets[i] < offsets[j] })
	for _, off := range offsets {
		length := min(int64(hostarch.PageSize), size-int64(off))
		if n := len(layer.LocalRanges); n > 0 {
			last := &layer.LocalRanges[n-1]
			if last.Offset+last.Length == int64(off) {
				last.Length += length
				continue
			}
		}
		layer.LocalRanges = append(layer.LocalRanges, checkpoint.FilestoreExtent{Offset: int64(off), Length: length})
	}
	fp, err := checkpoint.FingerprintReaderAt(lazyFilestoreView{layer: l, local: clone}, size)
	return &checkpoint.FilestoreDelta{Frozen: layer}, fp, err
}

// snapshotDelta reads dirty candidates through the live inode and its page cache.
// All writers, including shared mappings, must stay quiesced through this call.
func (l *lazyFilestore) snapshotDelta(frozenLive *os.File, size int64) (*checkpoint.FilestoreDelta, string, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	offsets := make([]uint64, 0, len(l.pages))
	for offset := range l.pages {
		if offset < uint64(size) {
			offsets = append(offsets, offset)
		}
	}
	sort.Slice(offsets, func(i, j int) bool { return offsets[i] < offsets[j] })

	delta := &checkpoint.FilestoreDelta{
		BaseFingerprint: l.baseHash,
		BaseSize:        l.size,
		BaseReadBytes:   l.baseReadBytes,
	}
	var buf [hostarch.PageSize]byte
	for _, offset := range offsets {
		if _, err := frozenLive.ReadAt(buf[:], int64(offset)); err != nil {
			return nil, "", fmt.Errorf("scan local filestore at %d: %w", offset, err)
		}
		delta.ScannedBytes += uint64(len(buf))
		hash := sha256.Sum256(buf[:])
		page := l.pages[offset]
		if page.inherited && page.hash == hash {
			continue
		}
		zero := hash == zeroPageHash
		if zero && offset >= uint64(l.size) {
			continue // Extending the complete artifact already gives zeros.
		}
		if len(delta.Extents) > 0 {
			last := &delta.Extents[len(delta.Extents)-1]
			if last.Zero == zero && last.Offset+last.Length == int64(offset) {
				last.Length += hostarch.PageSize
				continue
			}
		}
		delta.Extents = append(delta.Extents, checkpoint.FilestoreExtent{
			Offset: int64(offset), Length: hostarch.PageSize, Zero: zero,
		})
	}
	fp, err := checkpoint.FingerprintReaderAt(lazyFilestoreView{layer: l, local: frozenLive}, size)
	if err != nil {
		return nil, "", fmt.Errorf("fingerprint complete filestore view: %w", err)
	}
	return delta, fp, nil
}

// lazyFilestoreView resolves the sampled ranges of an immutable save view.
type lazyFilestoreView struct {
	layer *lazyFilestore
	local *os.File
}

// The caller must hold view.layer.mu.
func (view lazyFilestoreView) ReadAt(data []byte, offset int64) (int, error) {
	read := 0
	for len(data) > 0 {
		pageOffset := hostarch.PageRoundDown(uint64(offset))
		length := min(len(data), hostarch.PageSize-int(uint64(offset)-pageOffset))
		var src io.ReaderAt = view.local
		if _, present := view.layer.pages[pageOffset]; !present && offset < view.layer.size {
			src = view.layer.baseline
		}
		n, err := src.ReadAt(data[:length], offset)
		read += n
		if err != nil {
			return read, err
		}
		if n != length {
			return read, io.ErrUnexpectedEOF
		}
		data = data[length:]
		offset += int64(length)
	}
	return read, nil
}
