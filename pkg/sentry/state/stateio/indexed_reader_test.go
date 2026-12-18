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
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/rand"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
)

func TestLZ4BlockRoundTrip(t *testing.T) {
	patterns := []struct {
		name string
		data []byte
	}{
		{"all_zeros", make([]byte, hostarch.PageSize)},
		{"repeating_byte", bytes.Repeat([]byte{'A'}, hostarch.PageSize)},
		{"repeating_pattern", bytes.Repeat([]byte("akernel-gvisor-cas-page-"), hostarch.PageSize/24+1)[:hostarch.PageSize]},
		{"mixed", func() []byte {
			b := make([]byte, hostarch.PageSize)
			copy(b[:1024], bytes.Repeat([]byte("hello-world-"), 90))
			_, _ = rand.Read(b[1024:2048])
			copy(b[2048:], bytes.Repeat([]byte{0x5a, 0xa5, 0x11}, 700))
			return b
		}()},
	}

	comp := make([]byte, hostarch.PageSize)
	decomp := make([]byte, hostarch.PageSize)
	for _, tc := range patterns {
		t.Run(tc.name, func(t *testing.T) {
			n, ok := CompressLZ4Block(comp, tc.data)
			if !ok {
				t.Fatalf("CompressLZ4Block failed to compress %s", tc.name)
			}
			if n >= len(tc.data) {
				t.Fatalf("expected %s to compress below %d bytes, got %d", tc.name, len(tc.data), n)
			}
			dn, err := DecompressLZ4Block(decomp, comp[:n])
			if err != nil {
				t.Fatalf("DecompressLZ4Block(%s) failed: %v", tc.name, err)
			}
			if dn != len(tc.data) {
				t.Fatalf("DecompressLZ4Block(%s) len = %d, want %d", tc.name, dn, len(tc.data))
			}
			if !bytes.Equal(decomp, tc.data) {
				t.Fatalf("DecompressLZ4Block(%s) output mismatch", tc.name)
			}
		})
	}
}

func TestIndexedPagesReaderMixedPacksAndVectorizedReads(t *testing.T) {
	dir := t.TempDir()

	// Create 2 pack files and 12 logical pages:
	// raw contiguous runs, LZ4 compressed runs, zero pages, cross-pack switches.
	const numPages = 12
	wantPages := make([][]byte, numPages)
	for i := 0; i < numPages; i++ {
		pg := make([]byte, hostarch.PageSize)
		switch i {
		case 2, 7:
			// All zero.
		case 0, 1, 5, 6:
			// Random (stored RAW).
			_, _ = rand.Read(pg)
		default:
			// Compressible (stored LZ4).
			pat := []byte{byte('a' + i), byte(i), 0x42, 0x99}
			for off := 0; off < hostarch.PageSize; off += len(pat) {
				copy(pg[off:], pat)
			}
			binary.LittleEndian.PutUint64(pg[0:8], uint64(0x1000+i))
		}
		wantPages[i] = pg
	}

	var packBufs [2]bytes.Buffer
	var packCounts [2]uint64
	for p := 0; p < 2; p++ {
		var hdr [PackFileHeaderSize]byte
		copy(hdr[0:8], PackFileMagic)
		binary.LittleEndian.PutUint32(hdr[8:12], PackFileVersion)
		binary.LittleEndian.PutUint32(hdr[12:16], hostarch.PageSize)
		packBufs[p].Write(hdr[:])
	}

	var idxBuf bytes.Buffer
	var idxHdr [PagesIndexHeaderSize]byte
	copy(idxHdr[0:8], PagesIndexMagic)
	binary.LittleEndian.PutUint32(idxHdr[8:12], PagesIndexVersion)
	binary.LittleEndian.PutUint32(idxHdr[12:16], hostarch.PageSize)
	binary.LittleEndian.PutUint64(idxHdr[16:24], numPages)
	binary.LittleEndian.PutUint32(idxHdr[24:28], 1)
	idxBuf.Write(idxHdr[:])

	comp := make([]byte, hostarch.PageSize)
	for i := 0; i < numPages; i++ {
		var entry [PagesIndexEntrySize]byte
		switch i {
		case 2, 7:
			binary.LittleEndian.PutUint16(entry[0:2], PageIndexPackNone)
			binary.LittleEndian.PutUint16(entry[2:4], PageFlagZero)
		default:
			packIdx := uint16(0)
			if i >= 5 {
				packIdx = 1
			}
			off := uint64(packBufs[packIdx].Len())
			if i == 0 || i == 1 || i == 5 || i == 6 {
				packBufs[packIdx].Write(wantPages[i])
				binary.LittleEndian.PutUint16(entry[0:2], packIdx)
				binary.LittleEndian.PutUint16(entry[2:4], 0)
				binary.LittleEndian.PutUint32(entry[4:8], hostarch.PageSize)
				binary.LittleEndian.PutUint64(entry[8:16], off)
			} else {
				cn, ok := CompressLZ4Block(comp, wantPages[i])
				if !ok {
					t.Fatalf("page %d did not compress", i)
				}
				packBufs[packIdx].Write(comp[:cn])
				binary.LittleEndian.PutUint16(entry[0:2], packIdx)
				binary.LittleEndian.PutUint16(entry[2:4], PageFlagLZ4)
				binary.LittleEndian.PutUint32(entry[4:8], uint32(cn))
				binary.LittleEndian.PutUint64(entry[8:16], off)
			}
			packCounts[packIdx]++
		}
		idxBuf.Write(entry[:])
	}

	packFDs := make([]int32, 2)
	for p := 0; p < 2; p++ {
		b := packBufs[p].Bytes()
		binary.LittleEndian.PutUint64(b[16:24], packCounts[p])
		path := filepath.Join(dir, "pack-"+string(rune('0'+p))+".pack")
		if err := os.WriteFile(path, b, 0600); err != nil {
			t.Fatal(err)
		}
		fd, err := unix.Open(path, unix.O_RDONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		packFDs[p] = int32(fd)
	}
	idxPath := filepath.Join(dir, "pages_index.bin")
	if err := os.WriteFile(idxPath, idxBuf.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	idxFD, err := unix.Open(idxPath, unix.O_RDONLY, 0)
	if err != nil {
		t.Fatal(err)
	}

	reader, err := NewIndexedPagesReader(int32(idxFD), packFDs, 4<<20, 1024, 4)
	if err != nil {
		t.Fatalf("NewIndexedPagesReader failed: %v", err)
	}
	defer func() {
		if err := reader.Close(); err != nil {
			t.Fatalf("Close failed: %v", err)
		}
	}()

	// The second page of a mapping beyond EOF raises SIGBUS on store.
	// Exercise both ZERO (page 2) and LZ4 (page 3) after a valid page.
	for _, page := range []int64{2, 3} {
		f, err := os.CreateTemp(dir, "short")
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if err := f.Truncate(hostarch.PageSize); err != nil {
			t.Fatal(err)
		}
		dst, err := unix.Mmap(int(f.Fd()), 0, 2*hostarch.PageSize, unix.PROT_WRITE|unix.PROT_READ, unix.MAP_SHARED)
		if err != nil {
			t.Fatal(err)
		}
		reader.AddRead(3, (page-1)*hostarch.PageSize, nil, memmap.FileRange{0, 2 * hostarch.PageSize}, dst)
		cs, err := reader.Wait(nil, 1)
		if err != nil || len(cs) != 1 || cs[0].Err == nil || cs[0].N != hostarch.PageSize || !bytes.Equal(dst[:hostarch.PageSize], wantPages[page-1]) {
			t.Fatalf("fault on page %d: %+v, %v", page, cs, err)
		}
		unix.Munmap(dst)
	}

	// 1. Contiguous AddRead spanning all 12 pages.
	fullBuf := make([]byte, numPages*hostarch.PageSize)
	// Pre-fill with non-zero poison to confirm ZERO pages are cleared.
	for i := range fullBuf {
		fullBuf[i] = 0xfe
	}
	reader.AddRead(0, 0, nil, memmap.FileRange{0, uint64(len(fullBuf))}, fullBuf)
	cs, err := reader.Wait(nil, 1)
	if err != nil {
		t.Fatalf("Wait failed: %v", err)
	}
	if len(cs) != 1 || cs[0].Err != nil || cs[0].N != uint64(len(fullBuf)) {
		t.Fatalf("unexpected completion: %+v", cs)
	}
	for i := 0; i < numPages; i++ {
		got := fullBuf[i*hostarch.PageSize : (i+1)*hostarch.PageSize]
		if !bytes.Equal(got, wantPages[i]) {
			t.Fatalf("AddRead page %d content mismatch", i)
		}
	}

	// 2. Concurrent AddReadv into discontiguous buffers.
	bufA := make([]byte, 2*hostarch.PageSize)
	bufB := make([]byte, 3*hostarch.PageSize)
	iovs := []unix.Iovec{
		{Base: &bufA[0], Len: uint64(len(bufA))},
		{Base: &bufB[0], Len: uint64(len(bufB))},
	}
	reader.AddReadv(1, 3*hostarch.PageSize, 5*hostarch.PageSize, nil, nil, iovs)
	single := make([]byte, hostarch.PageSize)
	reader.AddRead(2, 9*hostarch.PageSize, nil, memmap.FileRange{0, hostarch.PageSize}, single)

	cs, err = reader.Wait(nil, 2)
	if err != nil {
		t.Fatalf("Wait(2) failed: %v", err)
	}
	for _, c := range cs {
		if c.Err != nil {
			t.Fatalf("completion %+v returned error", c)
		}
	}
	for k := 0; k < 2; k++ {
		if !bytes.Equal(bufA[k*hostarch.PageSize:(k+1)*hostarch.PageSize], wantPages[3+k]) {
			t.Fatalf("AddReadv bufA page %d mismatch", k)
		}
	}
	for k := 0; k < 3; k++ {
		if !bytes.Equal(bufB[k*hostarch.PageSize:(k+1)*hostarch.PageSize], wantPages[5+k]) {
			t.Fatalf("AddReadv bufB page %d mismatch", k)
		}
	}
	if !bytes.Equal(single, wantPages[9]) {
		t.Fatalf("concurrent single page 9 mismatch")
	}
}

func TestIndexedPagesReaderInvalidIndex(t *testing.T) {
	for _, tc := range []struct {
		name  string
		pages uint64
		size  int64
		flags int
	}{
		{"short", 0, 31, 0}, {"unaligned", 1, 55, 0}, {"overflow", ^uint64(0), 32, 0},
		{"sparse", 1, 1 << 32, 0}, {"limit", maxIndexPages + 1, 32 + (maxIndexPages+1)*24, 0},
		{"writable", 0, 32, unix.O_RDWR}, {"path", 0, 32, unix.O_PATH},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "index")
			var b [32]byte
			copy(b[:], PagesIndexMagic)
			binary.LittleEndian.PutUint32(b[8:], PagesIndexVersion)
			binary.LittleEndian.PutUint32(b[12:], hostarch.PageSize)
			binary.LittleEndian.PutUint64(b[16:], tc.pages)
			if err := os.WriteFile(path, b[:], 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.Truncate(path, tc.size); err != nil {
				t.Fatal(err)
			}
			fd, err := unix.Open(path, tc.flags, 0)
			if err != nil {
				t.Fatal(err)
			}
			if r, err := NewIndexedPagesReaderSync(int32(fd), nil); err == nil {
				r.Close()
				t.Fatal("accepted invalid index")
			}
			if _, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); err != unix.EBADF {
				t.Errorf("index still open: %v", err)
			}
		})
	}
}

func TestIndexedPagesReaderRejectsOverflow(t *testing.T) {
	for _, tc := range []struct {
		name          string
		pages, offset uint64
	}{
		{"page-count", 1 + (1 << 61), PackFileHeaderSize},
		{"pack-offset", 1, ^uint64(0) - hostarch.PageSize + 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writeFD := func(name string, data []byte) int32 {
				path := filepath.Join(t.TempDir(), name)
				if err := os.WriteFile(path, data, 0600); err != nil {
					t.Fatal(err)
				}
				fd, err := unix.Open(path, unix.O_RDONLY, 0)
				if err != nil {
					t.Fatal(err)
				}
				return int32(fd)
			}
			pack := make([]byte, PackFileHeaderSize+hostarch.PageSize)
			copy(pack, PackFileMagic)
			binary.LittleEndian.PutUint32(pack[8:], PackFileVersion)
			binary.LittleEndian.PutUint32(pack[12:], hostarch.PageSize)
			index := make([]byte, PagesIndexHeaderSize+PagesIndexEntrySize)
			copy(index, PagesIndexMagic)
			binary.LittleEndian.PutUint32(index[8:], PagesIndexVersion)
			binary.LittleEndian.PutUint32(index[12:], hostarch.PageSize)
			binary.LittleEndian.PutUint64(index[16:], tc.pages)
			entry := index[PagesIndexHeaderSize:]
			binary.LittleEndian.PutUint32(entry[4:], hostarch.PageSize)
			binary.LittleEndian.PutUint64(entry[8:], tc.offset)
			reader, err := NewIndexedPagesReaderSync(writeFD("index", index), []int32{writeFD("pack", pack)})
			if err == nil {
				reader.Close()
				t.Fatal("accepted overflowing index")
			}
		})
	}
}
