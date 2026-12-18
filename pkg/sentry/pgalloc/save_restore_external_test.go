// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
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
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/checkpoint"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/state/stateio"
	"gvisor.dev/gvisor/pkg/sentry/usage"
)

type countingPagesReader struct {
	*bytes.Reader
	readBytes atomic.Int64
	closed    atomic.Bool
}

func (r *countingPagesReader) Close() error {
	r.closed.Store(true)
	return nil
}

func (r *countingPagesReader) ReadAt(p []byte, off int64) (int, error) {
	n, err := r.Reader.ReadAt(p, off)
	r.readBytes.Add(int64(n))
	return n, err
}

func saveDemandPages(t *testing.T, size uint64) (memmap.FileRange, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	return saveDemandAllocation(t, size, false)
}

func saveDemandAllocation(t *testing.T, size uint64, huge bool) (memmap.FileRange, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	dir := t.TempDir()
	orig := newTestMemoryFile(t, filepath.Join(dir, "source"), false)
	orig.opts.ExpectHugepages = huge
	fr, err := orig.Allocate(size, AllocOpts{Kind: usage.Anonymous, Huge: huge})
	if err != nil {
		t.Fatal(err)
	}
	writeTestRange(t, orig, fr, 0xab)
	var metadata, pages bytes.Buffer
	saved := make(chan error, 1)
	apfs, err := StartAsyncPagesFileSave(stateio.NewIOWriter(&pages, hostarch.PageSize, 1, 1), func(err error) { saved <- err })
	if err != nil {
		t.Fatal(err)
	}
	if err := orig.SaveTo(context.Background(), &metadata, &SaveOpts{PagesFile: apfs}); err != nil {
		t.Fatal(err)
	}
	apfs.MemoryFilesDone()
	select {
	case err := <-saved:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("save timed out")
	}
	orig.DecRef(fr)
	orig.Destroy()
	return fr, &metadata, &pages
}

// Demand loading must retain the source after metadata completion, wake for
// later faults, drain before another save, and stop when unused pages are freed.
func TestDemandPagesLoad(t *testing.T) {
	for _, finish := range []string{"await", "cancel", "decommit", "prefetch"} {
		t.Run(finish, func(t *testing.T) {
			dir := t.TempDir()
			fr, metadata, pages := saveDemandPages(t, 3*hostarch.PageSize)
			reader := &countingPagesReader{Reader: bytes.NewReader(pages.Bytes())}
			loaded := make(chan error, 1)
			apfl, err := StartAsyncPagesFileLoadWithOptions(stateio.NewIOReader(reader, hostarch.PageSize, 1, 1), func(err error) { loaded <- err }, nil, AsyncPagesFileLoadOptions{Prefetch: false, MapUnit: 2 * hostarch.PageSize})
			if err != nil {
				t.Fatal(err)
			}
			mf := newTestMemoryFile(t, filepath.Join(dir, "target"), false)
			if err := mf.LoadFrom(context.Background(), metadata, &LoadOpts{PagesFile: apfl}); err != nil {
				t.Fatal(err)
			}
			apfl.MemoryFilesDone()
			if got := mf.AsyncLoadMapUnit(); got != 2*hostarch.PageSize {
				t.Fatalf("mapping granularity %d", got)
			}
			select {
			case err := <-loaded:
				t.Fatalf("completed before demanded pages were loaded: %v", err)
			case <-time.After(20 * time.Millisecond):
			}
			if got := reader.readBytes.Load(); got != 0 {
				t.Fatalf("prefetched %d bytes", got)
			}
			first := memmap.FileRange{Start: fr.Start, End: fr.Start + hostarch.PageSize}
			if got := readTestRange(t, mf, first); !bytes.Equal(got, bytes.Repeat([]byte{0xab}, int(hostarch.PageSize))) {
				t.Fatal("first page contents differ")
			}
			if got := reader.readBytes.Load(); got != int64(hostarch.PageSize) {
				t.Fatalf("read %d bytes for one page", got)
			}
			switch finish {
			case "decommit":
				mf.Decommit(fr)
				if got := reader.readBytes.Load(); got != int64(hostarch.PageSize) {
					t.Fatalf("decommit read unwanted pages: %d bytes", got)
				}
			case "cancel":
				mf.DecRef(fr)
			default:
				if finish == "prefetch" {
					apfl.PrefetchAll()
					apfl.PrefetchAll()
					select {
					case err := <-loaded:
						loaded <- err
					case <-time.After(5 * time.Second):
						t.Fatal("explicit prefetch did not complete unused pages")
					}
				}
				if err := mf.AwaitLoadAll(); err != nil {
					t.Fatal(err)
				}
				if got := readTestRange(t, mf, fr); !bytes.Equal(got, bytes.Repeat([]byte{0xab}, int(fr.Length()))) {
					t.Fatal("full contents differ")
				}
				if got := reader.readBytes.Load(); got != int64(fr.Length()) {
					t.Fatalf("full drain read %d bytes", got)
				}
				mf.DecRef(fr)
			}
			select {
			case err := <-loaded:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("loader did not finish after drain/cancel")
			}
			if !reader.closed.Load() || mf.AsyncLoadMapUnit() != 0 {
				t.Fatal("completed loader retained source or loading state")
			}
			if finish == "decommit" {
				mf.DecRef(fr)
			}
			mf.Destroy()
		})
	}
}

type blockedPagesReader struct {
	*bytes.Reader
	started chan struct{}
	resume  chan struct{}
	fail    bool
}

func (r *blockedPagesReader) ReadAt(p []byte, off int64) (int, error) {
	close(r.started)
	<-r.resume
	if r.fail {
		// Even an unsuccessful read can have modified the destination.
		n, _ := r.Reader.ReadAt(p[:len(p)/2], off)
		return n, io.ErrUnexpectedEOF
	}
	return r.Reader.ReadAt(p, off)
}

func TestTrackedSavePrefetchBarrier(t *testing.T) {
	for _, tc := range []struct {
		name       string
		huge, fail bool
	}{
		{"small", false, false}, {"huge", true, false}, {"lateError", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			size := uint64(hostarch.PageSize)
			if tc.huge {
				size = hostarch.HugePageSize
			}
			fr, meta, pages := saveDemandAllocation(t, size, tc.huge)
			gate := &blockedPagesReader{bytes.NewReader(pages.Bytes()), make(chan struct{}), make(chan struct{}), tc.fail}
			done := make(chan error, 1)
			loader, err := StartAsyncPagesFileLoadWithOptions(stateio.NewIOReader(gate, size, 1, 1), func(err error) { done <- err }, nil, AsyncPagesFileLoadOptions{Prefetch: !tc.huge})
			if err != nil {
				t.Fatal(err)
			}
			live := newTestMemoryFile(t, filepath.Join(t.TempDir(), "live"), false)
			defer live.Destroy()
			live.EnableDirtyTracking()
			live.SetRestoreGeneration("G0")
			if err := live.LoadFrom(ctx, meta, &LoadOpts{PagesFile: loader}); err != nil {
				t.Fatal(err)
			}
			defer live.DecRef(fr)
			loader.MemoryFilesDone()
			loader.PrefetchAll()
			<-gate.started
			if live.HasUniqueRef(fr) {
				t.Fatal("missing temporary reference")
			}
			var next, packed bytes.Buffer
			written := make(chan error, 1)
			writer, err := StartAsyncPagesFileSave(stateio.NewIOWriter(&packed, size, 1, 1), func(err error) { written <- err })
			if err != nil {
				t.Fatal(err)
			}
			delta := MemoryDelta{Generation: "G1", Parent: "G0"}
			result := make(chan error, 1)
			go func() {
				result <- live.SaveTo(ctx, &next, &SaveOpts{PagesFile: writer, MemoryDelta: &delta, SkipColdPages: true})
			}()
			deadline := time.After(5 * time.Second)
			for {
				live.mu.Lock()
				saving := live.saving
				live.mu.Unlock()
				if saving {
					break
				}
				select {
				case err := <-result:
					close(gate.resume)
					t.Fatalf("premature save: %v", err)
				case <-deadline:
					close(gate.resume)
					t.Fatal("save never reached barrier")
				default:
					runtime.Gosched()
				}
			}
			// A concurrent completion request cannot reintroduce temporary owners.
			loader.PrefetchAll()
			close(gate.resume)
			err = <-result
			writer.MemoryFilesDone()
			if writeErr := <-written; writeErr != nil {
				t.Fatal(writeErr)
			}
			if loadErr := <-done; (err != nil) != tc.fail || (loadErr != nil) != tc.fail {
				t.Fatalf("save=%v load=%v", err, loadErr)
			}
			if !live.HasUniqueRef(fr) || live.dirty.generation != "G0" {
				t.Fatal("temporary reference or unexpected epoch advance")
			}
			if tc.fail {
				if next.Len() != 0 {
					t.Fatal("failed input published metadata")
				}
				return
			}
			if packed.Len() != 0 || len(delta.Inherited) != 1 || delta.Inherited[0].Length != size {
				t.Fatalf("unexpected inherited runs %+v", delta.Inherited)
			}
			restored := newTestMemoryFile(t, filepath.Join(t.TempDir(), "G1"), false)
			defer restored.Destroy()
			loaded := make(chan error, 1)
			reader, err := StartAsyncPagesFileLoad(stateio.NewIOReader(bytes.NewReader(pages.Bytes()), size, 1, 1), func(err error) { loaded <- err }, nil)
			if err != nil {
				t.Fatal(err)
			}
			if err := restored.LoadFrom(ctx, &next, &LoadOpts{PagesFile: reader}); err != nil {
				t.Fatal(err)
			}
			reader.MemoryFilesDone()
			if err := <-loaded; err != nil {
				t.Fatal(err)
			}
			if !restored.HasUniqueRef(fr) || !bytes.Equal(readTestRange(t, restored, fr), pages.Bytes()) {
				t.Fatal("G1 lost unique ownership or bytes")
			}
			restored.DecRef(fr)
			restored.mu.Lock()
			defer restored.mu.Unlock()
			for _, set := range []*unfreeSet{&restored.unfreeSmall, &restored.unfreeHuge} {
				for seg := set.FirstSegment(); seg.Ok(); seg = seg.NextSegment() {
					if got := seg.Value().refs; got != 0 {
						t.Errorf("remaining refs %d for %v", got, seg.Range())
					}
				}
			}
		})
	}
}

func TestDemandFilestoreSnapshot(t *testing.T) {
	for _, fail := range []bool{false, true} {
		fr, meta, pages := saveDemandPages(t, 3*hostarch.PageSize)
		reader := &blockedPagesReader{bytes.NewReader(pages.Bytes()), make(chan struct{}), make(chan struct{}), fail}
		done := make(chan error, 1)
		loader, err := StartAsyncPagesFileLoadWithOptions(stateio.NewIOReader(reader, fr.Length(), 1, 1), func(err error) { done <- err }, nil, AsyncPagesFileLoadOptions{})
		if err != nil {
			t.Fatal(err)
		}
		dir := t.TempDir()
		live := newTestMemoryFile(t, filepath.Join(dir, "live"), false)
		live.opts.DiskBackedFile = true
		defer live.Destroy()
		if err := live.LoadFrom(context.Background(), meta, &LoadOpts{PagesFile: loader}); err != nil {
			t.Fatal(err)
		}
		loader.MemoryFilesDone()
		dest, err := os.Create(filepath.Join(dir, "snapshot"))
		if err != nil {
			t.Fatal(err)
		}
		defer dest.Close()
		result := make(chan error, 1)
		go func() { _, _, _, err := live.SnapshotToFd(dest, ""); result <- err }()
		select {
		case <-reader.started:
		case err := <-result:
			t.Fatalf("clone before demand read: %v", err)
		case <-time.After(5 * time.Second):
			t.Fatal("snapshot blocked")
		}
		close(reader.resume)
		err = <-result
		if loadErr := <-done; (loadErr != nil) != fail {
			t.Fatalf("load error %v", loadErr)
		}
		defer live.DecRef(fr)
		if fail {
			if err == nil || live.externalSavedFingerprint != "" {
				t.Fatal("published failed read")
			}
			continue
		}
		if errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.ENOTTY) {
			// On non-reflink test filesystems, copy the allocated range at
			// the clone boundary, before SaveTo gets a chance to fill holes.
			if err := dest.Truncate(int64(live.ChunkCount()) * chunkSize); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, fr.Length())
			if _, err := live.file.ReadAt(buf, int64(fr.Start)); err != nil {
				t.Fatal(err)
			}
			if _, err := dest.WriteAt(buf, int64(fr.Start)); err != nil {
				t.Fatal(err)
			}
		} else if err != nil {
			t.Fatal(err)
		}
		var next bytes.Buffer
		if err := live.SaveTo(context.Background(), &next, &SaveOpts{ExternalContent: true}); err != nil {
			t.Fatal(err)
		}
		adopted := newTestMemoryFile(t, dest.Name(), true)
		defer adopted.Destroy()
		if err := adopted.LoadFrom(context.Background(), &next, &LoadOpts{}); err != nil {
			t.Fatal(err)
		}
		if got := readTestRange(t, adopted, fr); !bytes.Equal(got, pages.Bytes()) {
			t.Fatal("cold filestore bytes changed across adoption")
		}
		adopted.DecRef(fr)
	}
}

func TestDecommitDuringDemandRead(t *testing.T) {
	for _, fail := range []bool{false, true} {
		name := "success"
		if fail {
			name = "partialRead"
		}
		t.Run(name, func(t *testing.T) {
			fr, metadata, pages := saveDemandPages(t, 2*hostarch.PageSize)
			reader := &blockedPagesReader{bytes.NewReader(pages.Bytes()), make(chan struct{}), make(chan struct{}), fail}
			done := make(chan error, 1)
			pf, err := StartAsyncPagesFileLoadWithOptions(stateio.NewIOReader(reader, hostarch.PageSize, 1, 1), func(err error) { done <- err }, nil, AsyncPagesFileLoadOptions{})
			if err != nil {
				t.Fatal(err)
			}
			mf := newTestMemoryFile(t, filepath.Join(t.TempDir(), "target"), false)
			defer mf.Destroy()
			if err := mf.LoadFrom(context.Background(), metadata, &LoadOpts{PagesFile: pf}); err != nil {
				t.Fatal(err)
			}
			pf.MemoryFilesDone()
			defer mf.DecRef(fr)
			first := memmap.FileRange{Start: fr.Start, End: fr.Start + hostarch.PageSize}
			amfl := mf.asyncPageLoad.Load()
			read := make(chan error, 1)
			go func() { read <- amfl.awaitLoad(first) }()
			<-reader.started
			decommitted := make(chan struct{})
			go func() {
				mf.Decommit(fr)
				close(decommitted)
			}()
			// Keep the first read blocked until Decommit joins its waiters.
			// The second page must be cancelled without starting another read.
			deadline := time.After(5 * time.Second)
			for {
				pf.mu.Lock()
				waiting := pf.numWaiters == 2
				pf.mu.Unlock()
				if waiting {
					break
				}
				select {
				case <-decommitted:
					close(reader.resume)
					<-read
					t.Fatal("decommit returned with a read in flight")
				case <-deadline:
					close(reader.resume)
					t.Fatal("decommit did not wait for the read")
				default:
					runtime.Gosched()
				}
			}
			close(reader.resume)
			<-decommitted
			if err := <-read; (err != nil) != fail {
				t.Fatalf("read error = %v, want failure=%t", err, fail)
			}
			if err := <-done; (err != nil) != fail {
				t.Fatalf("loader error = %v, want failure=%t", err, fail)
			}
			if got := readTestRange(t, mf, fr); !bytes.Equal(got, make([]byte, fr.Length())) {
				t.Error("read overwrote decommitted pages")
			}
		})
	}
}

func TestTrackedSaveRejectsFailedColdRead(t *testing.T) {
	fr, metadata, pages := saveDemandPages(t, 2*hostarch.PageSize)
	// Truncate the source after the hot page. Reading the inherited second
	// page then permanently fails the loader.
	src := stateio.NewIOReader(bytes.NewReader(pages.Bytes()[:hostarch.PageSize]), hostarch.PageSize, 1, 1)
	loaded := make(chan error, 1)
	pf, err := StartAsyncPagesFileLoadWithOptions(src, func(err error) { loaded <- err }, nil, AsyncPagesFileLoadOptions{})
	if err != nil {
		t.Fatal(err)
	}
	mf := newTestMemoryFile(t, filepath.Join(t.TempDir(), "target"), false)
	defer mf.Destroy()
	mf.EnableDirtyTracking()
	mf.SetRestoreGeneration("parent")
	if err := mf.LoadFrom(context.Background(), metadata, &LoadOpts{PagesFile: pf}); err != nil {
		t.Fatal(err)
	}
	pf.MemoryFilesDone()
	defer mf.DecRef(fr)
	first := memmap.FileRange{Start: fr.Start, End: fr.Start + hostarch.PageSize}
	readTestRange(t, mf, first)
	mf.MarkDirty(first)
	if err := mf.AwaitLoadAll(); err == nil {
		t.Fatal("truncated cold page loaded")
	}
	if err := <-loaded; err == nil {
		t.Fatal("loader reported success")
	}
	saved := make(chan error, 1)
	ps, err := StartAsyncPagesFileSave(stateio.NewIOWriter(io.Discard, hostarch.PageSize, 1, 1), func(err error) { saved <- err })
	if err != nil {
		t.Fatal(err)
	}
	err = mf.SaveTo(context.Background(), io.Discard, &SaveOpts{
		PagesFile: ps, MemoryDelta: &MemoryDelta{Parent: "parent", Generation: "child"}, SkipColdPages: true,
	})
	ps.MemoryFilesDone()
	if saveErr := <-saved; saveErr != nil {
		t.Fatal(saveErr)
	}
	if err == nil || !strings.Contains(err.Error(), "previous async page loading failed") {
		t.Fatalf("SaveTo = %v, want previous async page loading failure", err)
	}
}

func TestAsyncLoadRejectsInvalidMappingUnitAndClosesReader(t *testing.T) {
	for _, unit := range []uint64{1, hostarch.PageSize - 1, 3 * hostarch.PageSize} {
		reader := &countingPagesReader{Reader: bytes.NewReader(nil)}
		_, err := StartAsyncPagesFileLoadWithOptions(stateio.NewIOReader(reader, hostarch.PageSize, 1, 1), nil, nil, AsyncPagesFileLoadOptions{MapUnit: unit})
		if err == nil || !reader.closed.Load() {
			t.Fatalf("unit %d: err=%v closed=%v", unit, err, reader.closed.Load())
		}
	}
}

func newTestMemoryFile(t *testing.T, path string, adopt bool) *MemoryFile {
	t.Helper()
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0600)
	if err != nil {
		t.Fatalf("opening %q: %v", path, err)
	}
	mf, err := NewMemoryFile(f, MemoryFileOpts{
		DelayedEviction:         DelayedEvictionManual,
		DisableIMAWorkAround:    true,
		DisableMemoryAccounting: true,
		DecommitOnDestroy:       false,
		AdoptExistingFile:       adopt,
	})
	if err != nil {
		t.Fatalf("NewMemoryFile(%q): %v", path, err)
	}
	return mf
}

func writeTestRange(t *testing.T, mf *MemoryFile, fr memmap.FileRange, fill byte) {
	t.Helper()
	bs, err := mf.MapInternal(fr, hostarch.ReadWrite)
	if err != nil {
		t.Fatalf("MapInternal(%v): %v", fr, err)
	}
	for !bs.IsEmpty() {
		s := bs.Head().ToSlice()
		for i := range s {
			s[i] = fill
		}
		bs = bs.Tail()
	}
}

func readTestRange(t *testing.T, mf *MemoryFile, fr memmap.FileRange) []byte {
	t.Helper()
	bs, err := mf.MapInternal(fr, hostarch.Read)
	if err != nil {
		t.Fatalf("MapInternal(%v): %v", fr, err)
	}
	var out []byte
	for !bs.IsEmpty() {
		out = append(out, bs.Head().ToSlice()...)
		bs = bs.Tail()
	}
	if uint64(len(out)) != fr.Length() {
		t.Fatalf("read %d bytes, want %d", len(out), fr.Length())
	}
	return out
}

// TestExternalContentRoundtrip verifies that a MemoryFile saved with
// SaveOpts.ExternalContent only emits segment metadata, and that the metadata
// can be restored over the SAME host file with AdoptExistingFile without any
// page contents being serialized.
func TestExternalContentRoundtrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "filestore")

	// Build an original MemoryFile with two allocated segments with distinct
	// contents and a hole in between.
	orig := newTestMemoryFile(t, path, false)
	fr1, err := orig.Allocate(2*hostarch.PageSize, AllocOpts{Kind: usage.Anonymous})
	if err != nil {
		t.Fatalf("Allocate: %v", err)
	}
	writeTestRange(t, orig, fr1, 0xab)
	fr2, err := orig.Allocate(hostarch.PageSize, AllocOpts{Kind: usage.Anonymous})
	if err != nil {
		t.Fatalf("Allocate: %v", err)
	}
	writeTestRange(t, orig, fr2, 0xcd)

	// Save metadata-only.
	var buf bytes.Buffer
	saveOpts := &SaveOpts{ExternalContent: true}
	if err := orig.SaveTo(context.Background(), &buf, saveOpts); err != nil {
		t.Fatalf("SaveTo(ExternalContent): %v", err)
	}
	// The saved image must be tiny compared to the allocated data
	// (segment tables only, no pages).
	if maxMeta := 64 << 10; buf.Len() > maxMeta {
		t.Errorf("metadata-only save emitted %d bytes, want <= %d", buf.Len(), maxMeta)
	}
	metadataImage := buf.Bytes()

	// The host file must not have been truncated to zero by adoption.
	if fi, err := os.Stat(path); err != nil || fi.Size() == 0 {
		t.Fatalf("host file after save: size=%d err=%v (contents must be preserved)", fi.Size(), err)
	}

	// Restore over the same host file with AdoptExistingFile.
	adopted := newTestMemoryFile(t, path, true)
	if fi, err := os.Stat(path); err != nil || fi.Size() == 0 {
		t.Fatalf("host file truncated by NewMemoryFile(AdoptExistingFile): size=%d err=%v", fi.Size(), err)
	}
	if err := adopted.LoadFrom(context.Background(), bytes.NewReader(metadataImage), &LoadOpts{}); err != nil {
		t.Fatalf("LoadFrom(ContentExternal): %v", err)
	}

	// Contents must be identical, served from the adopted file itself.
	got1 := readTestRange(t, adopted, fr1)
	for i, b := range got1 {
		if b != 0xab {
			t.Fatalf("fr1 byte %d = %#x, want 0xab", i, b)
		}
	}
	got2 := readTestRange(t, adopted, fr2)
	for i, b := range got2 {
		if b != 0xcd {
			t.Fatalf("fr2 byte %d = %#x, want 0xcd", i, b)
		}
	}
}

func TestExternalContentEmptyRoundtrip(t *testing.T) {
	for _, grow := range []bool{false, true} {
		name := "empty"
		if grow {
			name = "unexpected_contents"
		}
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "filestore")
			orig := newTestMemoryFile(t, path, false)
			defer orig.Destroy()
			var buf bytes.Buffer
			if err := orig.SaveTo(context.Background(), &buf, &SaveOpts{ExternalContent: true}); err != nil {
				t.Fatal(err)
			}
			if grow {
				if err := os.WriteFile(path, []byte("unexpected contents"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			adopted := newTestMemoryFile(t, path, true)
			defer adopted.Destroy()
			err := adopted.LoadFrom(context.Background(), &buf, &LoadOpts{})
			if grow {
				if err == nil || !strings.Contains(err.Error(), "file size") {
					t.Fatalf("LoadFrom: got %v, want size mismatch", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := adopted.ChunkCount(); got != 0 {
				t.Fatalf("restored chunk count = %d, want 0", got)
			}
			// The restored empty layer must remain usable for new writes.
			fr, err := adopted.Allocate(hostarch.PageSize, AllocOpts{Kind: usage.Anonymous})
			if err != nil {
				t.Fatal(err)
			}
			writeTestRange(t, adopted, fr, 0x5a)
			if got := readTestRange(t, adopted, fr); !bytes.Equal(got, bytes.Repeat([]byte{0x5a}, int(hostarch.PageSize))) {
				t.Fatal("write to restored empty layer did not persist")
			}
		})
	}
}

func TestExternalContentRejectsShortFingerprint(t *testing.T) {
	path := filepath.Join(t.TempDir(), "filestore")
	orig := newTestMemoryFile(t, path, false)
	defer orig.Destroy()
	// Emulate malformed snapshot credentials in serialized metadata.
	orig.mu.Lock()
	orig.externalSavedFingerprint = "x"
	orig.mu.Unlock()
	var buf bytes.Buffer
	if err := orig.SaveTo(context.Background(), &buf, &SaveOpts{ExternalContent: true}); err != nil {
		t.Fatal(err)
	}
	adopted := newTestMemoryFile(t, path, true)
	defer adopted.Destroy()
	if err := adopted.LoadFrom(context.Background(), &buf, &LoadOpts{}); err == nil || !strings.Contains(err.Error(), "fingerprint mismatch") {
		t.Fatalf("LoadFrom: got %v, want fingerprint mismatch", err)
	}
}

// TestExternalContentRequiresAdoption verifies that ContentExternal metadata
// is rejected when the backing file was not adopted (i.e. was truncated empty
// at creation), which would otherwise silently restore zero pages.
func TestExternalContentRequiresAdoption(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "filestore")

	orig := newTestMemoryFile(t, path, false)
	fr, err := orig.Allocate(hostarch.PageSize, AllocOpts{Kind: usage.Anonymous})
	if err != nil {
		t.Fatalf("Allocate: %v", err)
	}
	writeTestRange(t, orig, fr, 0x11)

	var buf bytes.Buffer
	if err := orig.SaveTo(context.Background(), &buf, &SaveOpts{ExternalContent: true}); err != nil {
		t.Fatalf("SaveTo(ExternalContent): %v", err)
	}
	metadataImage := buf.Bytes()

	// A fresh (non-adopted) MemoryFile is created empty; loading
	// ContentExternal metadata into it must fail loudly.
	fresh := newTestMemoryFile(t, filepath.Join(dir, "fresh"), false)
	if err := fresh.LoadFrom(context.Background(), bytes.NewReader(metadataImage), &LoadOpts{}); err == nil {
		t.Fatal("LoadFrom(ContentExternal) on non-adopted empty file unexpectedly succeeded")
	}
}

// TestExternalContentRejectsUndersizedAdoption verifies that adopting a file
// smaller than the saved chunk table requires fails instead of silently
// restoring holes.
func TestExternalContentRejectsUndersizedAdoption(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "filestore")

	orig := newTestMemoryFile(t, path, false)
	fr, err := orig.Allocate(hostarch.PageSize, AllocOpts{Kind: usage.Anonymous})
	if err != nil {
		t.Fatalf("Allocate: %v", err)
	}
	writeTestRange(t, orig, fr, 0x22)

	var buf bytes.Buffer
	if err := orig.SaveTo(context.Background(), &buf, &SaveOpts{ExternalContent: true}); err != nil {
		t.Fatalf("SaveTo(ExternalContent): %v", err)
	}
	metadataImage := buf.Bytes()

	// Both an undersized file and an empty file must be rejected when
	// the saved chunk table describes a nonempty writable layer.
	for _, size := range []int64{hostarch.PageSize, 0} {
		if err := os.Truncate(path, size); err != nil {
			t.Fatalf("truncate: %v", err)
		}
		adopted := newTestMemoryFile(t, path, true)
		if err := adopted.LoadFrom(context.Background(), bytes.NewReader(metadataImage), &LoadOpts{}); err == nil {
			t.Fatalf("LoadFrom(ContentExternal) with file size %d unexpectedly succeeded", size)
		}
	}
}

// TestExternalContentRejectsSizeMismatch verifies that adopting a file whose
// size differs from the checkpointed filestore size fails exactly (a larger
// artifact is no longer accepted either).
func TestExternalContentRejectsSizeMismatch(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "filestore")

	orig := newTestMemoryFile(t, path, false)
	fr, err := orig.Allocate(hostarch.PageSize, AllocOpts{Kind: usage.Anonymous})
	if err != nil {
		t.Fatalf("Allocate: %v", err)
	}
	writeTestRange(t, orig, fr, 0x33)

	var buf bytes.Buffer
	if err := orig.SaveTo(context.Background(), &buf, &SaveOpts{ExternalContent: true}); err != nil {
		t.Fatalf("SaveTo(ExternalContent): %v", err)
	}
	metadataImage := buf.Bytes()

	// Grow the host file beyond the saved size: large enough per the legacy
	// lower-bound check, but not the exact recorded size.
	if err := os.Truncate(path, 4*hostarch.PageSize); err != nil {
		t.Fatalf("truncate: %v", err)
	}

	adopted := newTestMemoryFile(t, path, true)
	if err := adopted.LoadFrom(context.Background(), bytes.NewReader(metadataImage), &LoadOpts{}); err == nil {
		t.Fatal("LoadFrom(ContentExternal) with oversized adopted file unexpectedly succeeded")
	}
}

// TestExternalContentRejectsDivergedContents verifies the sampled
// fingerprint: an adopted file with the SAME size but DIFFERENT contents
// (e.g. the original filestore kept running after a leave-running
// checkpoint) must be rejected instead of silently restoring foreign data.
func TestExternalContentRejectsDivergedContents(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "filestore")

	orig := newTestMemoryFile(t, path, false)
	// Ensure the file is larger than the 4KiB fingerprint sampling chunk so
	// the mutation lands inside a sampled region (first chunk).
	const nPages = 3
	for i := 0; i < nPages; i++ {
		fr, err := orig.Allocate(hostarch.PageSize, AllocOpts{Kind: usage.Anonymous})
		if err != nil {
			t.Fatalf("Allocate: %v", err)
		}
		writeTestRange(t, orig, fr, 0x44)
	}

	var buf bytes.Buffer
	if err := orig.SaveTo(context.Background(), &buf, &SaveOpts{ExternalContent: true}); err != nil {
		t.Fatalf("SaveTo(ExternalContent): %v", err)
	}
	metadataImage := buf.Bytes()

	// Diverge the contents at the same size (post-leave-running divergence).
	func() {
		f, err := os.OpenFile(path, os.O_RDWR, 0)
		if err != nil {
			t.Fatalf("open for mutation: %v", err)
		}
		defer f.Close()
		mutation := make([]byte, hostarch.PageSize)
		for i := range mutation {
			mutation[i] = 0x99
		}
		if _, err := f.WriteAt(mutation, 0); err != nil {
			t.Fatalf("WriteAt: %v", err)
		}
	}()

	adopted := newTestMemoryFile(t, path, true)
	if err := adopted.LoadFrom(context.Background(), bytes.NewReader(metadataImage), &LoadOpts{}); err == nil {
		t.Fatal("LoadFrom(ContentExternal) with diverged same-size contents unexpectedly succeeded")
	}
}

// newTestMemoryFileDecommit is newTestMemoryFile with a DecommitOnDestroy
// override, mimicking runsc's createPrivateMemoryFile (upstream default:
// DecommitOnDestroy true for disk-backed private memory files).
func newTestMemoryFileDecommit(t *testing.T, path string, decommit bool) *MemoryFile {
	t.Helper()
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0600)
	if err != nil {
		t.Fatalf("opening %q: %v", path, err)
	}
	mf, err := NewMemoryFile(f, MemoryFileOpts{
		DelayedEviction:         DelayedEvictionManual,
		DisableIMAWorkAround:    true,
		DisableMemoryAccounting: true,
		DecommitOnDestroy:       decommit,
	})
	if err != nil {
		t.Fatalf("NewMemoryFile(%q): %v", path, err)
	}
	return mf
}

// checkDestroyedRange waits for the asynchronous releaser to close the backing
// file, then checks only the allocated range through a fresh host descriptor.
func checkDestroyedRange(t *testing.T, mf *MemoryFile, path string, fr memmap.FileRange, want byte) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		mf.mu.Lock()
		released := mf.file == nil
		mf.mu.Unlock()
		if released {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for MemoryFile destruction")
		}
		time.Sleep(time.Millisecond)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	got := make([]byte, fr.Length())
	if _, err := f.ReadAt(got, int64(fr.Start)); err != nil {
		t.Fatal(err)
	}
	for off, value := range got {
		if value != want {
			t.Fatalf("host backing at offset %d after Destroy: got %#x, want %#x", fr.Start+uint64(off), value, want)
		}
	}
}

// TestExternalContentSurvivesDestroy verifies the fd-hold invariant: after
// SaveTo(ExternalContent), destroying the MemoryFile must NOT decommit the
// backing host file - an external fd holder or snapshot references the same
// inode, and the checkpoint is useless without the file's contents.
func TestExternalContentSurvivesDestroy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "filestore")
	const size = 1 << 20
	const fill = 0x5a

	mf := newTestMemoryFileDecommit(t, path, true /* decommit */)
	fr, err := mf.Allocate(size, AllocOpts{Kind: usage.Anonymous})
	if err != nil {
		t.Fatalf("Allocate: %v", err)
	}
	writeTestRange(t, mf, fr, fill)
	if err := mf.SaveTo(context.Background(), &bytes.Buffer{}, &SaveOpts{ExternalContent: true}); err != nil {
		t.Fatalf("SaveTo(ExternalContent): %v", err)
	}
	mf.Destroy()

	checkDestroyedRange(t, mf, path, fr, fill)
}

// TestDefaultSaveStillDecommitsOnDestroy is the control for the above: the
// default save path does not arm contentExternal, so DecommitOnDestroy must
// still release the host file's disk space.
func TestDefaultSaveStillDecommitsOnDestroy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "filestore")
	const size = 1 << 20
	const fill = 0xa5

	mf := newTestMemoryFileDecommit(t, path, true /* decommit */)
	fr, err := mf.Allocate(size, AllocOpts{Kind: usage.Anonymous})
	if err != nil {
		t.Fatalf("Allocate: %v", err)
	}
	writeTestRange(t, mf, fr, fill)
	if err := mf.SaveTo(context.Background(), &bytes.Buffer{}, &SaveOpts{}); err != nil {
		t.Fatalf("SaveTo: %v", err)
	}
	mf.Destroy()

	checkDestroyedRange(t, mf, path, fr, 0)
}

// TestExternalContentSnapshotCredentialsResetPerSaveWindow verifies that the
// snapshot credentials stashed by SnapshotToFd() during one save window do
// not leak into a subsequent window's ExternalContent metadata. Simulates a
// --filestore-snapshot-dir checkpoint followed (on the same live MemoryFile)
// by a plain --skip-filestore-pages checkpoint after the original diverged:
// the second save must describe the backing file's current contents.
func TestExternalContentSnapshotCredentialsResetPerSaveWindow(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "filestore")
	stalePath := filepath.Join(dir, "filestore-stale-snapshot")

	orig := newTestMemoryFile(t, path, false)
	const nPages = 3
	for i := 0; i < nPages; i++ {
		fr, err := orig.Allocate(hostarch.PageSize, AllocOpts{Kind: usage.Anonymous})
		if err != nil {
			t.Fatalf("Allocate: %v", err)
		}
		writeTestRange(t, orig, fr, 0x44)
	}

	// The "stale snapshot artifact": same size, different contents in the
	// fingerprint-sampled region (what the file looked like at window 1).
	staleData := make([]byte, nPages*hostarch.PageSize)
	for i := range staleData {
		staleData[i] = 0x77
	}
	if err := os.WriteFile(stalePath, staleData, 0600); err != nil {
		t.Fatalf("WriteFile(stale): %v", err)
	}

	// Emulate the state left behind by a completed window-1 SnapshotToFd()
	// (FICLONE is not available on all test filesystems, so stash the
	// credentials the snapshot would have recorded directly).
	func() {
		sf, err := os.Open(stalePath)
		if err != nil {
			t.Fatalf("open stale: %v", err)
		}
		defer sf.Close()
		fp, err := checkpoint.FingerprintFile(sf)
		if err != nil {
			t.Fatalf("checkpoint.FingerprintFile(stale): %v", err)
		}
		fi, err := sf.Stat()
		if err != nil {
			t.Fatalf("stat stale: %v", err)
		}
		orig.mu.Lock()
		defer orig.mu.Unlock()
		orig.externalSavedSize = uint64(fi.Size())
		orig.externalSavedFingerprint = fp
	}()

	// Window 2 (plain ExternalContent save): BeginSaveWindow must discard
	// the stale credentials so the metadata describes the current file.
	orig.BeginSaveWindow()
	var buf bytes.Buffer
	if err := orig.SaveTo(context.Background(), &buf, &SaveOpts{ExternalContent: true}); err != nil {
		t.Fatalf("SaveTo(ExternalContent): %v", err)
	}
	metadataImage := buf.Bytes()

	// Adopting the CURRENT backing file must succeed; without the reset it
	// would be rejected against the stale window-1 fingerprint.
	adopted := newTestMemoryFile(t, path, true)
	if err := adopted.LoadFrom(context.Background(), bytes.NewReader(metadataImage), &LoadOpts{}); err != nil {
		t.Fatalf("LoadFrom(ContentExternal) against current file failed (stale window-1 credentials leaked): %v", err)
	}

	// Adopting the stale snapshot artifact for window-2 metadata must fail:
	// it no longer describes the backing file's contents.
	staleAdopted := newTestMemoryFile(t, stalePath, true)
	if err := staleAdopted.LoadFrom(context.Background(), bytes.NewReader(metadataImage), &LoadOpts{}); err == nil {
		t.Fatal("LoadFrom(ContentExternal) against stale snapshot artifact unexpectedly succeeded")
	}
}
