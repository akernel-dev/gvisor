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

package kernel

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"runtime"
	"testing"
	"testing/synctest"
	"time"

	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/cpuid"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/checkpoint"
	"gvisor.dev/gvisor/pkg/sentry/contexttest"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/state/stateio"
	"gvisor.dev/gvisor/pkg/sentry/usage"
)

func TestAsyncMFLoaderStartupError(t *testing.T) {
	// The bubble detects a missing mainMFStartWg completion as a deadlock,
	// without a timeout. This test does not depend on virtual time.
	synctest.Test(t, func(t *testing.T) {
		// A sub-page read limit fails before metadata or mainMF is loaded.
		pages := stateio.NewIOReader(bytes.NewReader(nil), 1, 1, 1)
		metadata := io.NopCloser(bytes.NewReader(nil))
		loader := NewAsyncMFLoader(metadata, pages, nil, nil)
		loader.PrefetchAll()

		startErr := loader.WaitMainMFStart()
		if startErr == nil {
			t.Fatal("WaitMainMFStart() succeeded with a sub-page read limit")
		}
		if err := loader.WaitMetadata(); err != startErr {
			t.Errorf("WaitMetadata() = %v, want %v", err, startErr)
		}
		if err := loader.Wait(); err != startErr {
			t.Errorf("Wait() = %v, want %v", err, startErr)
		}
		loader.PrefetchAll()
	})
}

func TestAbortAfterPrivateKickoff(t *testing.T) {
	ctx := context.Background()
	newMF := func() *pgalloc.MemoryFile {
		f, err := os.CreateTemp(t.TempDir(), "restore")
		if err != nil {
			t.Fatal(err)
		}
		mf, err := pgalloc.NewMemoryFile(f, pgalloc.MemoryFileOpts{MemoryAccounting: pgalloc.MemoryAccountingDisabled, DisableIMAWorkAround: true})
		if err != nil {
			t.Fatal(err)
		}
		return mf
	}
	source := newMF()
	defer source.Destroy()
	var metadata, pages bytes.Buffer
	done := make(chan error, 1)
	writer, err := pgalloc.StartAsyncPagesFileSave(stateio.NewIOWriter(&pages, hostarch.PageSize, 1, 1), func(err error) { done <- err })
	if err != nil {
		t.Fatal(err)
	}
	opts := pgalloc.SaveOpts{PagesFile: writer}
	if err := source.SaveTo(ctx, &metadata, &opts); err != nil {
		t.Fatal(err)
	}
	id := checkpoint.ResourceID{ContainerName: "root", Path: "/"}
	private := newMF()
	defer private.Destroy()
	fr, err := private.Allocate(hostarch.PageSize, pgalloc.AllocOpts{})
	if err != nil {
		t.Fatal(err)
	}
	defer private.DecRef(fr)
	if _, err := private.File().WriteAt([]byte{42}, int64(fr.Start)); err != nil {
		t.Fatal(err)
	}
	if err := savePrivateMFs(ctx, &metadata, map[checkpoint.ResourceID]*pgalloc.MemoryFile{id: private}, &opts); err != nil {
		t.Fatal(err)
	}
	writer.MemoryFilesDone()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	main, target := newMF(), newMF()
	files := []*os.File{main.File(), target.File()}
	loader := NewAsyncMFLoaderWithOptions(io.NopCloser(&metadata), stateio.NewIOReader(bytes.NewReader(pages.Bytes()), hostarch.PageSize, 1, 1), main, nil, pgalloc.AsyncPagesFileLoadOptions{})
	loader.KickoffPrivate(ctx, map[checkpoint.ResourceID]*pgalloc.MemoryFile{id: target})
	if err := loader.WaitMetadata(); err != nil || !target.IsAsyncLoading() {
		t.Fatalf("private kickoff: %v", err)
	}
	var k Kernel
	k.SetMemoryFile(main)
	if err := k.LoadFrom(ctx, bytes.NewReader(nil), loader, nil, nil, nil, nil, nil); err == nil {
		t.Fatal("missing CPUID accepted")
	}
	loader.Abort()
	main.DiscardRestore()
	target.DiscardRestore()
	for _, f := range files {
		if _, err := f.Stat(); err == nil {
			t.Fatal("orphan file still open after abort")
		}
	}
}

func TestCheckpointRegistrationDuringNotification(t *testing.T) {
	var k Kernel
	w := &k.CheckpointWait
	w.k = &k
	gen := CheckpointGeneration{Count: 1}
	wantErr := errors.New("checkpoint failed")
	type result struct {
		gen CheckpointGeneration
		err error
	}
	results := make(chan result, 2)
	registered := make(chan any, 1)
	notified := make(chan struct{})

	// Hold the generation lock as a checkpoint producer does. Registration
	// must not hold the waiters lock while waiting to read this generation.
	k.checkpointMu.Lock()
	k.checkpointGen = gen
	go func() {
		registered <- w.Register(func(gen CheckpointGeneration, err error) {
			results <- result{gen, err}
		}, gen.Count)
	}()
	go func() {
		for {
			w.mu.Lock()
			pending := len(w.waiters) != 0
			w.mu.Unlock()
			if pending {
				break
			}
			runtime.Gosched()
		}
		w.signal(gen, wantErr)
		close(notified)
	}()

	// Mutex contention is not durably blocking in synctest, so its clock
	// cannot advance a watchdog when the original lock inversion occurs.
	// Use a real-time deadline to release both goroutines on that failure.
	var blocked bool
	select {
	case <-notified:
	case <-time.After(5 * time.Second):
		blocked = true
	}
	// Release the generation lock even on failure, so the original lock
	// inversion cannot strand either goroutine during test cleanup.
	k.checkpointMu.Unlock()
	key := <-registered
	<-notified
	w.Unregister(key)
	if blocked {
		t.Fatal("checkpoint notification blocked on registration")
	}
	if len(results) != 1 {
		t.Fatalf("got %d callbacks, want 1", len(results))
	}
	if got := <-results; got.gen != gen || got.err != wantErr {
		t.Fatalf("callback = (%+v, %v), want (%+v, %v)", got.gen, got.err, gen, wantErr)
	}
}

type failingCheckpointWriter struct{}

func (failingCheckpointWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }
func (failingCheckpointWriter) Close() error              { return nil }

type discardCheckpointWriter struct{ io.Writer }

func (discardCheckpointWriter) Close() error { return nil }

func TestFailedKernelSavePreservesDirtyEpoch(t *testing.T) {
	ctx := contexttest.Context(t)
	mf := pgalloc.MemoryFileFromContext(ctx)
	defer mf.Destroy()
	mf.EnableDirtyTracking()
	fr, err := mf.Allocate(hostarch.PageSize, pgalloc.AllocOpts{Kind: usage.Anonymous})
	if err != nil {
		t.Fatal(err)
	}
	defer mf.DecRef(fr)
	tk, params := stateTestClocklessTimekeeper(t)
	tk.SetClocks(&mockClocks{}, params)
	defer tk.Destroy()
	k := Kernel{featureSet: cpuid.HostFeatureSet(), mf: mf, tasks: &TaskSet{Root: &PIDNamespace{}}, timekeeper: tk, vdsoParams: params}
	var manifest bytes.Buffer
	err = k.SaveTo(ctx, failingCheckpointWriter{}, discardCheckpointWriter{io.Discard},
		stateio.NewIOWriter(io.Discard, hostarch.PageSize, 1, 1),
		&SaveOpts{MemoryGeneration: "rejected", MemoryDelta: discardCheckpointWriter{&manifest}, Resume: true}, nil)
	if err == nil {
		t.Fatal("checkpoint with a failed state writer succeeded")
	}
	if mf.DirtyWriteProtectionActive() || manifest.Len() != 0 {
		t.Fatal("failed checkpoint published an epoch")
	}
	if dirty := mf.SnapshotDirtyAndReset(); len(dirty) != 1 || dirty[0] != fr {
		t.Fatalf("dirty ranges after failed checkpoint = %v, want %v", dirty, fr)
	}
}

func TestAbortDemandLoaderBeforePrivateRegistration(t *testing.T) {
	ctx := contexttest.Context(t)
	src := pgalloc.MemoryFileFromContext(ctx)
	defer src.Destroy()
	fr, err := src.Allocate(hostarch.PageSize, pgalloc.AllocOpts{Kind: usage.Anonymous})
	if err != nil {
		t.Fatal(err)
	}
	defer src.DecRef(fr)
	mapping, err := src.MapInternal(fr, hostarch.Write)
	if err != nil {
		t.Fatal(err)
	}
	mapping.Head().ToSlice()[0] = 42
	var metadata, pages bytes.Buffer
	saved := make(chan error, 1)
	writer, err := pgalloc.StartAsyncPagesFileSave(stateio.NewIOWriter(&pages, hostarch.PageSize, 1, 1), func(err error) { saved <- err })
	if err != nil {
		t.Fatal(err)
	}
	err = src.SaveTo(ctx, &metadata, &pgalloc.SaveOpts{PagesFile: writer})
	writer.MemoryFilesDone()
	if saveErr := <-saved; saveErr != nil || err != nil {
		t.Fatalf("saving test pages: %v/%v", err, saveErr)
	}
	dst := pgalloc.MemoryFileFromContext(contexttest.Context(t))
	loader := NewAsyncMFLoaderWithOptions(io.NopCloser(&metadata),
		stateio.NewIOReader(bytes.NewReader(pages.Bytes()), hostarch.PageSize, 1, 1),
		dst, nil, pgalloc.AsyncPagesFileLoadOptions{})
	if err := loader.WaitMainMFStart(); err != nil {
		t.Fatal(err)
	}
	loader.Abort()
	loader.Abort()
	if err := loader.Wait(); err == nil {
		t.Fatal("aborted restore reported success")
	}
	dst.DecRef(fr)
	dst.Destroy()
}

func TestCheckpointSidecarFailureDiscardsGeneration(t *testing.T) {
	cpuid.Initialize()
	ctx := contexttest.Context(t)
	mf := pgalloc.MemoryFileFromContext(ctx)
	defer mf.Destroy()
	mf.EnableDirtyTracking()
	fr, err := mf.Allocate(hostarch.PageSize, pgalloc.AllocOpts{Kind: usage.Anonymous})
	if err != nil {
		t.Fatal(err)
	}
	defer mf.DecRef(fr)
	mapping, err := mf.MapInternalForPMA(fr, hostarch.ReadWrite)
	if err != nil {
		t.Fatal(err)
	}
	mapping.Head().ToSlice()[0] = 42
	tk, params := stateTestClocklessTimekeeper(t)
	tk.SetClocks(&mockClocks{}, params)
	defer tk.Destroy()
	k := Kernel{featureSet: cpuid.HostFeatureSet(), mf: mf, tasks: &TaskSet{Root: &PIDNamespace{}}, timekeeper: tk, vdsoParams: params}
	save := func(parent, generation string, sidecar io.Writer) (pgalloc.MemoryDelta, []byte, error) {
		t.Helper()
		var manifest, pages bytes.Buffer
		err := k.SaveTo(ctx, discardCheckpointWriter{io.Discard}, discardCheckpointWriter{io.Discard},
			stateio.NewIOWriter(&pages, hostarch.PageSize, 1, 1),
			&SaveOpts{MemoryGeneration: generation, MemoryParent: parent, MemoryDelta: discardCheckpointWriter{&manifest}, DeferMemoryDeltaCommit: true, Resume: true, FilestoreSidecar: sidecar}, nil)
		var delta pgalloc.MemoryDelta
		if decodeErr := json.Unmarshal(manifest.Bytes(), &delta); decodeErr != nil {
			t.Fatalf("saving %s: %v, decoding delta: %v", generation, err, decodeErr)
		}
		return delta, pages.Bytes(), err
	}
	_, parent, err := save("", "G0", io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if err := mf.CommitPendingMemoryDelta("G0"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := save("G0", "failed", failingCheckpointWriter{}); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("sidecar failure: %v", err)
	}
	if err := mf.CommitPendingMemoryDelta("failed"); err == nil {
		t.Fatal("failed sidecar left a committable generation")
	}
	delta, pages, err := save("G0", "retry", io.Discard)
	if err != nil || delta.Parent != "G0" || len(delta.Inherited) != 1 || len(pages) != 0 {
		t.Fatalf("retry: %+v, %d page bytes, %v", delta, len(pages), err)
	}
	r := delta.Inherited[0]
	if r.OutLogicalOff != 0 || r.Length != hostarch.PageSize || !bytes.Equal(parent[r.ParentPagesOff:r.ParentPagesOff+r.Length], mapping.Head().ToSlice()) {
		t.Fatal("retry failed to reconstruct the parent page")
	}
	if err := mf.CommitPendingMemoryDelta("retry"); err != nil {
		t.Fatal(err)
	}
}
