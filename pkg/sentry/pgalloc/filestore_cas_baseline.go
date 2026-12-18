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
	"fmt"
	"io"
	"os"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/state/stateio"
)

// filestoreBaseline abstracts the read-only remote baseline of a lazy filestore.
// Legacy `complete` snapshots use fileFilestoreBaseline (a single host file
// with optional host mmap); M3 `cas-indexed` snapshots use casFilestoreBaseline
// backed by `filestore_index.bin` + immutable CAS extent pack FDs.
type filestoreBaseline interface {
	io.ReaderAt
	Size() int64
	Inode() (uint64, error)
	HasDirectMapping() bool
	DirectFD() int
	DirectMapping() []byte
	Close() error
}

// fileFilestoreBaseline wraps a single complete host baseline file (`filestore-0`).
type fileFilestoreBaseline struct {
	file    *os.File
	mapping []byte
	size    int64
}

func newFileFilestoreBaseline(file *os.File) (*fileFilestoreBaseline, error) {
	info, err := file.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat filestore baseline: %w", err)
	}
	// DirectFD is mapped MAP_SHARED. A read-only descriptor prevents the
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
	return &fileFilestoreBaseline{
		file:    file,
		mapping: mapping,
		size:    info.Size(),
	}, nil
}

func (b *fileFilestoreBaseline) ReadAt(p []byte, off int64) (int, error) {
	return b.file.ReadAt(p, off)
}

func (b *fileFilestoreBaseline) Size() int64 { return b.size }

func (b *fileFilestoreBaseline) Inode() (uint64, error) {
	var st unix.Stat_t
	if err := unix.Fstat(int(b.file.Fd()), &st); err != nil {
		return 0, err
	}
	return st.Ino, nil
}

func (b *fileFilestoreBaseline) HasDirectMapping() bool { return true }
func (b *fileFilestoreBaseline) DirectFD() int          { return int(b.file.Fd()) }
func (b *fileFilestoreBaseline) DirectMapping() []byte  { return b.mapping }

func (b *fileFilestoreBaseline) Close() error {
	if b.mapping != nil {
		_ = unix.Munmap(b.mapping)
		b.mapping = nil
	}
	if b.file != nil {
		return b.file.Close()
	}
	return nil
}

// casFilestoreBaseline resolves logical filestore pages on demand from
// `filestore_index.bin` and a bounded set of immutable read-only CAS pack FDs.
type casFilestoreBaseline struct {
	reader *stateio.IndexedPagesReader
}

// newCASFilestoreBaseline takes ownership of indexFile and packFiles (dupping FDs
// into IndexedPagesReader and closing the *os.File wrappers).
func newCASFilestoreBaseline(indexFile *os.File, packFiles []*os.File) (*casFilestoreBaseline, error) {
	idxFD, err := unix.Dup(int(indexFile.Fd()))
	if err != nil {
		return nil, fmt.Errorf("dup filestore CAS index FD: %w", err)
	}
	packFDs := make([]int32, 0, len(packFiles))
	for i, pf := range packFiles {
		fd, err := unix.Dup(int(pf.Fd()))
		if err != nil {
			_ = unix.Close(idxFD)
			for _, openFD := range packFDs {
				_ = unix.Close(int(openFD))
			}
			return nil, fmt.Errorf("dup filestore CAS pack FD %d: %w", i, err)
		}
		packFDs = append(packFDs, int32(fd))
	}
	reader, err := stateio.NewIndexedPagesReaderSync(int32(idxFD), packFDs)
	if err != nil {
		return nil, fmt.Errorf("open filestore CAS baseline: %w", err)
	}
	_ = indexFile.Close()
	for _, pf := range packFiles {
		_ = pf.Close()
	}
	return &casFilestoreBaseline{reader: reader}, nil
}

func (b *casFilestoreBaseline) ReadAt(p []byte, off int64) (int, error) {
	return b.reader.ReadAt(p, off)
}

func (b *casFilestoreBaseline) Size() int64            { return b.reader.LogicalSize() }
func (b *casFilestoreBaseline) Inode() (uint64, error) { return b.reader.IndexInode(), nil }
func (b *casFilestoreBaseline) HasDirectMapping() bool { return false }
func (b *casFilestoreBaseline) DirectFD() int          { return -1 }
func (b *casFilestoreBaseline) DirectMapping() []byte  { return nil }
func (b *casFilestoreBaseline) Close() error           { return b.reader.Close() }
