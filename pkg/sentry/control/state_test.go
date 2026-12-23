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

package control

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/checkpoint"
	"gvisor.dev/gvisor/pkg/sentry/contexttest"
	"gvisor.dev/gvisor/pkg/sentry/fscheckpoint"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/tmpfs"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/state"
	"gvisor.dev/gvisor/pkg/sentry/state/stateio"
	"gvisor.dev/gvisor/pkg/sentry/usage"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
)

func TestFilestoreSnapshotFilePayload(t *testing.T) {
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	for _, pages := range []bool{false, true} {
		for _, split := range []bool{false, true} {
			for _, snapshots := range []int{-1, 0, 1} {
				t.Run(fmt.Sprintf("pages=%t/split=%t/snapshots=%d", pages, split, snapshots), func(t *testing.T) {
					o := &SaveOpts{HavePagesFile: pages}
					addFile := func() int {
						f, err := os.CreateTemp(t.TempDir(), "checkpoint")
						if err != nil {
							t.Fatal(err)
						}
						t.Cleanup(func() { f.Close() })
						o.Files = append(o.Files, f)
						return len(o.Files) - 1
					}
					addFile() // state
					if pages {
						addFile()
						addFile()
					}
					if split {
						o.SplitFSCheckpointPaths = []fscheckpoint.Bundle{{Paths: []checkpoint.ResourceID{{ContainerName: "test", Path: "/"}}}}
						for i := 0; i < 4; i++ {
							addFile()
						}
					}
					for i := 0; i < snapshots; i++ {
						o.FilestoreSnapshot = append(o.FilestoreSnapshot, FilestoreSnapshotTarget{
							ResourceID: checkpoint.ResourceID{ContainerName: "test", Path: "/"},
							Name:       "filestore-0",
							FDIndex:    addFile(),
						})
					}
					// -1 is an ordinary checkpoint. Zero still donates the
					// sidecar, exactly as --filestore-snapshot-dir does.
					if snapshots >= 0 {
						o.FilestoreSidecarFDIndex = addFile()
					}
					opts, err := ConvertToStateSaveOpts(o)
					if err != nil {
						t.Fatal(err)
					}
					var donated []*os.File
					defer func() {
						if err := opts.Close(); err != nil {
							t.Error(err)
						}
						if err := opts.Close(); err != nil {
							t.Error(err)
						}
						for _, f := range donated {
							if _, err := f.Stat(); err == nil {
								t.Errorf("%q still open", f.Name())
							}
						}
					}()
					for _, s := range opts.FilestoreSnapshots {
						donated = append(donated, s.Dest)
					}
					wantSnapshots := snapshots
					if wantSnapshots < 0 {
						wantSnapshots = 0
					}
					if got := len(opts.FilestoreSnapshots); got != wantSnapshots {
						t.Errorf("snapshot count = %d, want %d", got, wantSnapshots)
					}
					if (opts.FilestoreSidecar != nil) != (snapshots >= 0) {
						t.Fatalf("sidecar presence does not match request")
					}
					if snapshots >= 0 {
						f := opts.FilestoreSidecar.(*os.File)
						donated = append(donated, f)
						if _, err := f.WriteString("sidecar"); err != nil {
							t.Fatal(err)
						}
						// Verify that the absolute FD index still selects
						// the sidecar after pages and splitFS files.
						data, err := os.ReadFile(o.Files[o.FilestoreSidecarFDIndex].Name())
						if err != nil {
							t.Fatal(err)
						}
						if string(data) != "sidecar" {
							t.Errorf("sidecar contents = %q", data)
						}
					}
				})
			}
		}
	}
}

func TestPartialFilestoreDonation(t *testing.T) {
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	o := &SaveOpts{
		FilestoreSidecarFDIndex: 2,
		FilestoreSnapshot: []FilestoreSnapshotTarget{{
			Name:       "filestore-0",
			ResourceID: checkpoint.ResourceID{ContainerName: "test", Path: "/"},
			FDIndex:    1,
		}},
	}
	for i := 0; i < 3; i++ {
		f, err := os.CreateTemp(t.TempDir(), "save")
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		o.Files = append(o.Files, f)
	}
	o.Files[2].Close()
	count := func() int {
		files, err := os.ReadDir("/proc/self/fd")
		if err != nil {
			t.Fatal(err)
		}
		return len(files)
	}
	before := count()
	if _, err := ConvertToStateSaveOpts(o); err == nil {
		t.Fatal("accepted closed sidecar")
	}
	if after := count(); after != before {
		t.Errorf("open descriptors %d -> %d", before, after)
	}
}

func TestDeferMemoryDeltaCommitValidation(t *testing.T) {
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	openTemp := func() *os.File {
		f, err := os.CreateTemp(t.TempDir(), "save")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.Close() })
		return f
	}

	t.Run("valid-leave-running-tracked", func(t *testing.T) {
		o := &SaveOpts{
			Resume:                 true,
			HavePagesFile:          true,
			MemoryGeneration:       "G1",
			MemoryParent:           "G0",
			DeferMemoryDeltaCommit: true,
		}
		// state, pages_meta, pages, memory-delta
		for i := 0; i < 4; i++ {
			o.Files = append(o.Files, openTemp())
		}
		got, err := ConvertToStateSaveOpts(o)
		if err != nil {
			t.Fatalf("ConvertToStateSaveOpts: %v", err)
		}
		defer got.Close()
		if !got.DeferMemoryDeltaCommit || !got.Resume || got.MemoryGeneration != "G1" || got.MemoryParent != "G0" {
			t.Fatalf("unexpected converted SaveOpts: %+v", got)
		}
	})

	for _, tc := range []struct {
		name string
		opts SaveOpts
	}{
		{
			name: "reject-with-checkpoint-gofer",
			opts: SaveOpts{
				Resume:                 true,
				UseCheckpointGofer:     true,
				MemoryGeneration:       "G1",
				DeferMemoryDeltaCommit: true,
			},
		},
		{
			name: "reject-without-memory-generation",
			opts: SaveOpts{
				Resume:                 true,
				HavePagesFile:          true,
				DeferMemoryDeltaCommit: true,
			},
		},
		{
			name: "reject-without-resume",
			opts: SaveOpts{
				Resume:                 false,
				HavePagesFile:          true,
				MemoryGeneration:       "G1",
				DeferMemoryDeltaCommit: true,
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := tc.opts
			o.Files = append(o.Files, openTemp())
			if _, err := ConvertToStateSaveOpts(&o); err == nil {
				t.Fatalf("ConvertToStateSaveOpts unexpectedly accepted %s", tc.name)
			}
		})
	}
}

func TestResumePublishOptsValidation(t *testing.T) {
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	openTemp := func() *os.File {
		f, err := os.CreateTemp(t.TempDir(), "save")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.Close() })
		return f
	}
	countFDs := func() int {
		files, err := os.ReadDir("/proc/self/fd")
		if err != nil {
			t.Fatal(err)
		}
		return len(files)
	}

	t.Run("valid-stopping-tracked-extent", func(t *testing.T) {
		before := countFDs()
		o := &SaveOpts{
			Resume:           false,
			HavePagesFile:    true,
			MemoryGeneration: "G1",
			MemoryParent:     "G0",
		}
		add := func() int {
			f := openTemp()
			o.Files = append(o.Files, f)
			return len(o.Files) - 1
		}
		stateIdx := add()
		metaIdx := add()
		pagesIdx := add()
		fsIdx := add()
		sidecarIdx := add()
		imgReceiptIdx := add()
		snapReceiptIdx := add()
		deltaIdx := add()
		o.FilestoreSnapshot = []FilestoreSnapshotTarget{{
			SnapshotID: "SNAP-1",
			ResourceID: checkpoint.ResourceID{ContainerName: "c", Path: "/"},
			Name:       "filestore-0",
			FDIndex:    fsIdx,
		}}
		o.FilestoreSidecarFDIndex = sidecarIdx
		o.ResumePublish = &ResumePublishOpts{
			CaptureID:                  "cap-1",
			SandboxID:                  "sb-1",
			ContainerID:                "c-1",
			ContainerCreatedAtUnixNano: 1700000000123456789,
			SandboxStartTimeUnixNano:   1700000000987654321,
			ExtentMode:                 true,
			ExtentPublisher:            "external",
			SnapshotID:                 "SNAP-1",
			ImageReceiptFDIndex:        imgReceiptIdx,
			SnapshotReceiptFDIndex:     snapReceiptIdx,
		}
		got, err := ConvertToStateSaveOpts(o)
		if err != nil {
			t.Fatalf("ConvertToStateSaveOpts: %v", err)
		}
		// Write sample bytes via original file handles to simulate closed writers.
		if _, err := o.Files[stateIdx].WriteString("state-data"); err != nil {
			t.Fatal(err)
		}
		if _, err := o.Files[metaIdx].WriteString("meta-data"); err != nil {
			t.Fatal(err)
		}
		if _, err := o.Files[pagesIdx].Write(make([]byte, 4096)); err != nil {
			t.Fatal(err)
		}
		if _, err := o.Files[deltaIdx].WriteString(`{"generation":"G1","main_logical_bytes":4096}`); err != nil {
			t.Fatal(err)
		}
		if _, err := o.Files[fsIdx].WriteString("filestore-bytes"); err != nil {
			t.Fatal(err)
		}
		sidecarBytes, err := checkpoint.MarshalFilestoreSidecar(nil)
		if err != nil {
			t.Fatal(err)
		}
		var sidecarSt unix.Stat_t
		if err := unix.Fstat(int(o.Files[sidecarIdx].Fd()), &sidecarSt); err != nil {
			t.Fatal(err)
		}
		sidecarSum := sha256.Sum256(sidecarBytes)
		sidecarSHA256 := hex.EncodeToString(sidecarSum[:])
		if err := checkpoint.WriteResumePublishReceipts(got.ResumePublish, int64(len(sidecarBytes)), sidecarSHA256, sidecarSt.Dev, sidecarSt.Ino); err != nil {
			t.Fatalf("WriteResumePublishReceipts: %v", err)
		}
		if err := checkpoint.WriteAndSyncFilestoreSidecar(got.FilestoreSidecar, sidecarBytes); err != nil {
			t.Fatalf("WriteAndSyncFilestoreSidecar: %v", err)
		}
		// Double-close must be idempotent and leave zero leaked FDs.
		if err := got.Close(); err != nil {
			t.Fatalf("Close 1: %v", err)
		}
		if err := got.Close(); err != nil {
			t.Fatalf("Close 2: %v", err)
		}
		imgBytes, err := os.ReadFile(o.Files[imgReceiptIdx].Name())
		if err != nil {
			t.Fatal(err)
		}
		snapBytes, err := os.ReadFile(o.Files[snapReceiptIdx].Name())
		if err != nil {
			t.Fatal(err)
		}
		if string(imgBytes) != string(snapBytes) {
			t.Fatalf("receipts differ:\nimg=%s\nsnap=%s", imgBytes, snapBytes)
		}
		var r checkpoint.ResumePublishReceipt
		if err := json.Unmarshal(imgBytes, &r); err != nil {
			t.Fatalf("unmarshal receipt: %v", err)
		}
		if r.Version != checkpoint.ResumePublishReceiptVersion ||
			r.CaptureID != "cap-1" ||
			r.SandboxID != "sb-1" ||
			r.ContainerID != "c-1" ||
			r.ContainerCreatedAtUnixNano != 1700000000123456789 ||
			r.SandboxStartTimeUnixNano != 1700000000987654321 ||
			!r.ExtentMode ||
			r.ExtentPublisher != "external" ||
			r.SnapshotID != "SNAP-1" {
			t.Fatalf("unexpected receipt header: %+v", r)
		}
		if r.ImageFiles["checkpoint.img"] != int64(len("state-data")) ||
			r.ImageFiles["pages_meta.img"] != int64(len("meta-data")) ||
			r.ImageFiles["pages.img"] != 4096 ||
			r.ImageFiles["memory-delta.json"] != int64(len(`{"generation":"G1","main_logical_bytes":4096}`)) ||
			r.SnapshotFiles["filestore-0"] != int64(len("filestore-bytes")) ||
			r.SidecarBytes != int64(len(sidecarBytes)) ||
			r.SidecarSHA256 != sidecarSHA256 ||
			r.SidecarDev != sidecarSt.Dev ||
			r.SidecarIno != sidecarSt.Ino {
			t.Fatalf("unexpected receipt sizes: %+v", r)
		}
		// Original o.Files are still open until t.Cleanup; close them now to verify zero FD leak.
		for _, f := range o.Files {
			_ = f.Close()
		}
		if after := countFDs(); after != before {
			t.Fatalf("FD leak: before=%d after=%d", before, after)
		}
	})

	t.Run("valid-stopping-standalone-extent", func(t *testing.T) {
		before := countFDs()
		o := &SaveOpts{
			Resume:        false,
			HavePagesFile: true,
		}
		add := func() int {
			f := openTemp()
			o.Files = append(o.Files, f)
			return len(o.Files) - 1
		}
		stateIdx := add()
		metaIdx := add()
		pagesIdx := add()
		fsIdx := add()
		sidecarIdx := add()
		imgReceiptIdx := add()
		snapReceiptIdx := add()
		o.FilestoreSnapshot = []FilestoreSnapshotTarget{{
			SnapshotID: "SNAP-STD",
			ResourceID: checkpoint.ResourceID{ContainerName: "c", Path: "/"},
			Name:       "filestore-0",
			FDIndex:    fsIdx,
		}}
		o.FilestoreSidecarFDIndex = sidecarIdx
		o.ResumePublish = &ResumePublishOpts{
			CaptureID:              "cap-std",
			SandboxID:              "sb-std",
			ContainerID:            "c-std",
			ExtentMode:             true,
			ExtentPublisher:        "standalone",
			SnapshotID:             "SNAP-STD",
			ImageReceiptFDIndex:    imgReceiptIdx,
			SnapshotReceiptFDIndex: snapReceiptIdx,
		}
		got, err := ConvertToStateSaveOpts(o)
		if err != nil {
			t.Fatalf("ConvertToStateSaveOpts: %v", err)
		}
		if _, err := o.Files[stateIdx].WriteString("state-data"); err != nil {
			t.Fatal(err)
		}
		if _, err := o.Files[metaIdx].WriteString("meta-data"); err != nil {
			t.Fatal(err)
		}
		if _, err := o.Files[pagesIdx].Write(make([]byte, 4096)); err != nil {
			t.Fatal(err)
		}
		if _, err := o.Files[fsIdx].WriteString("filestore-bytes"); err != nil {
			t.Fatal(err)
		}
		sidecarBytes, err := checkpoint.MarshalFilestoreSidecar(nil)
		if err != nil {
			t.Fatal(err)
		}
		var sidecarSt unix.Stat_t
		if err := unix.Fstat(int(o.Files[sidecarIdx].Fd()), &sidecarSt); err != nil {
			t.Fatal(err)
		}
		sidecarSum := sha256.Sum256(sidecarBytes)
		sidecarSHA256 := hex.EncodeToString(sidecarSum[:])
		if err := checkpoint.WriteResumePublishReceipts(got.ResumePublish, int64(len(sidecarBytes)), sidecarSHA256, sidecarSt.Dev, sidecarSt.Ino); err != nil {
			t.Fatalf("WriteResumePublishReceipts: %v", err)
		}
		if err := got.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		imgBytes, err := os.ReadFile(o.Files[imgReceiptIdx].Name())
		if err != nil {
			t.Fatal(err)
		}
		var r checkpoint.ResumePublishReceipt
		if err := json.Unmarshal(imgBytes, &r); err != nil {
			t.Fatalf("unmarshal receipt: %v", err)
		}
		if !r.ExtentMode || r.ExtentPublisher != "standalone" || r.SnapshotID != "SNAP-STD" {
			t.Fatalf("unexpected standalone receipt header: %+v", r)
		}
		for _, f := range o.Files {
			_ = f.Close()
		}
		if after := countFDs(); after != before {
			t.Fatalf("FD leak: before=%d after=%d", before, after)
		}
	})

	withFiles := func(o *SaveOpts, n int) *SaveOpts {
		for i := 0; i < n; i++ {
			o.Files = append(o.Files, openTemp())
		}
		return o
	}
	for _, tc := range []struct {
		name  string
		build func() *SaveOpts
	}{
		{
			name: "reject-checkpoint-gofer",
			build: func() *SaveOpts {
				return withFiles(&SaveOpts{
					UseCheckpointGofer: true,
					ResumePublish:      &ResumePublishOpts{CaptureID: "c", SandboxID: "s", ContainerID: "k", ImageReceiptFDIndex: 1, SnapshotReceiptFDIndex: 2},
				}, 1)
			},
		},
		{
			name: "reject-leave-running",
			build: func() *SaveOpts {
				return withFiles(&SaveOpts{
					Resume:                  true,
					FilestoreSidecarFDIndex: 1,
					ResumePublish:           &ResumePublishOpts{CaptureID: "c", SandboxID: "s", ContainerID: "k", ImageReceiptFDIndex: 2, SnapshotReceiptFDIndex: 3},
				}, 4)
			},
		},
		{
			name: "reject-split-fs",
			build: func() *SaveOpts {
				return withFiles(&SaveOpts{
					SplitFSCheckpointPaths:  []fscheckpoint.Bundle{{Paths: []checkpoint.ResourceID{{ContainerName: "c", Path: "/"}}}},
					FilestoreSidecarFDIndex: 5,
					ResumePublish:           &ResumePublishOpts{CaptureID: "c", SandboxID: "s", ContainerID: "k", ImageReceiptFDIndex: 6, SnapshotReceiptFDIndex: 7},
				}, 8)
			},
		},
		{
			name: "reject-missing-ids",
			build: func() *SaveOpts {
				return withFiles(&SaveOpts{
					FilestoreSidecarFDIndex: 1,
					ResumePublish:           &ResumePublishOpts{CaptureID: "c", ImageReceiptFDIndex: 2, SnapshotReceiptFDIndex: 3},
				}, 4)
			},
		},
		{
			name: "reject-extent-without-snapshot-id",
			build: func() *SaveOpts {
				return withFiles(&SaveOpts{
					FilestoreSidecarFDIndex: 1,
					ResumePublish:           &ResumePublishOpts{CaptureID: "c", SandboxID: "s", ContainerID: "k", ExtentMode: true, ImageReceiptFDIndex: 2, SnapshotReceiptFDIndex: 3},
				}, 4)
			},
		},
		{
			name: "reject-non-extent-with-snapshot-id",
			build: func() *SaveOpts {
				return withFiles(&SaveOpts{
					FilestoreSidecarFDIndex: 1,
					ResumePublish:           &ResumePublishOpts{CaptureID: "c", SandboxID: "s", ContainerID: "k", ExtentMode: false, SnapshotID: "SNAP", ImageReceiptFDIndex: 2, SnapshotReceiptFDIndex: 3},
				}, 4)
			},
		},
		{
			name: "reject-invalid-extent-publisher",
			build: func() *SaveOpts {
				return withFiles(&SaveOpts{
					FilestoreSnapshot:       []FilestoreSnapshotTarget{{SnapshotID: "SNAP-1", Name: "filestore-0", ResourceID: checkpoint.ResourceID{ContainerName: "c", Path: "/"}, FDIndex: 1}},
					FilestoreSidecarFDIndex: 2,
					ResumePublish:           &ResumePublishOpts{CaptureID: "c", SandboxID: "s", ContainerID: "k", ExtentMode: true, ExtentPublisher: "bogus", SnapshotID: "SNAP-1", ImageReceiptFDIndex: 3, SnapshotReceiptFDIndex: 4},
				}, 5)
			},
		},
		{
			name: "reject-non-extent-with-extent-publisher",
			build: func() *SaveOpts {
				return withFiles(&SaveOpts{
					FilestoreSidecarFDIndex: 1,
					ResumePublish:           &ResumePublishOpts{CaptureID: "c", SandboxID: "s", ContainerID: "k", ExtentMode: false, ExtentPublisher: "standalone", ImageReceiptFDIndex: 2, SnapshotReceiptFDIndex: 3},
				}, 4)
			},
		},
		{
			name: "reject-standalone-extent-with-memory-tracking",
			build: func() *SaveOpts {
				return withFiles(&SaveOpts{
					HavePagesFile:           true,
					MemoryGeneration:        "G1",
					MemoryParent:            "G0",
					FilestoreSnapshot:       []FilestoreSnapshotTarget{{SnapshotID: "SNAP-1", Name: "filestore-0", ResourceID: checkpoint.ResourceID{ContainerName: "c", Path: "/"}, FDIndex: 3}},
					FilestoreSidecarFDIndex: 4,
					ResumePublish:           &ResumePublishOpts{CaptureID: "c", SandboxID: "s", ContainerID: "k", ExtentMode: true, ExtentPublisher: "standalone", SnapshotID: "SNAP-1", ImageReceiptFDIndex: 5, SnapshotReceiptFDIndex: 6},
				}, 8)
			},
		},
		{
			name: "reject-without-sidecar",
			build: func() *SaveOpts {
				return withFiles(&SaveOpts{
					ResumePublish: &ResumePublishOpts{CaptureID: "c", SandboxID: "s", ContainerID: "k", ImageReceiptFDIndex: 1, SnapshotReceiptFDIndex: 2},
				}, 3)
			},
		},
		{
			name: "reject-aliased-receipt-fds",
			build: func() *SaveOpts {
				return withFiles(&SaveOpts{
					FilestoreSidecarFDIndex: 1,
					ResumePublish:           &ResumePublishOpts{CaptureID: "c", SandboxID: "s", ContainerID: "k", ImageReceiptFDIndex: 2, SnapshotReceiptFDIndex: 2},
				}, 4)
			},
		},
		{
			name: "reject-out-of-bounds-filestore-target-fd-index",
			build: func() *SaveOpts {
				return withFiles(&SaveOpts{
					FilestoreSnapshot:       []FilestoreSnapshotTarget{{Name: "filestore-0", ResourceID: checkpoint.ResourceID{ContainerName: "c", Path: "/"}, FDIndex: 99}},
					FilestoreSidecarFDIndex: 2,
					ResumePublish:           &ResumePublishOpts{CaptureID: "c", SandboxID: "s", ContainerID: "k", ImageReceiptFDIndex: 3, SnapshotReceiptFDIndex: 4},
				}, 5)
			},
		},
		{
			name: "reject-negative-filestore-target-fd-index",
			build: func() *SaveOpts {
				return withFiles(&SaveOpts{
					FilestoreSnapshot:       []FilestoreSnapshotTarget{{Name: "filestore-0", ResourceID: checkpoint.ResourceID{ContainerName: "c", Path: "/"}, FDIndex: -1}},
					FilestoreSidecarFDIndex: 2,
				}, 3)
			},
		},
		{
			name: "reject-filestore-target-aliases-pages-file",
			build: func() *SaveOpts {
				return withFiles(&SaveOpts{
					HavePagesFile:           true,
					FilestoreSnapshot:       []FilestoreSnapshotTarget{{Name: "filestore-0", ResourceID: checkpoint.ResourceID{ContainerName: "c", Path: "/"}, FDIndex: 2}},
					FilestoreSidecarFDIndex: 4,
				}, 5)
			},
		},
		{
			name: "reject-filestore-target-aliases-sidecar",
			build: func() *SaveOpts {
				return withFiles(&SaveOpts{
					FilestoreSnapshot:       []FilestoreSnapshotTarget{{Name: "filestore-0", ResourceID: checkpoint.ResourceID{ContainerName: "c", Path: "/"}, FDIndex: 1}},
					FilestoreSidecarFDIndex: 1,
				}, 3)
			},
		},
		{
			name: "reject-sidecar-aliases-pages-file",
			build: func() *SaveOpts {
				return withFiles(&SaveOpts{
					HavePagesFile:           true,
					FilestoreSidecarFDIndex: 1,
				}, 4)
			},
		},
		{
			name: "reject-duplicate-filestore-target-fd-index",
			build: func() *SaveOpts {
				return withFiles(&SaveOpts{
					FilestoreSnapshot: []FilestoreSnapshotTarget{
						{Name: "filestore-0", ResourceID: checkpoint.ResourceID{ContainerName: "c", Path: "/"}, FDIndex: 1},
						{Name: "filestore-1", ResourceID: checkpoint.ResourceID{ContainerName: "c", Path: "/a"}, FDIndex: 1},
					},
					FilestoreSidecarFDIndex: 3,
				}, 4)
			},
		},
		{
			name: "reject-invalid-filestore-target-name",
			build: func() *SaveOpts {
				return withFiles(&SaveOpts{
					FilestoreSnapshot:       []FilestoreSnapshotTarget{{Name: "../evil", ResourceID: checkpoint.ResourceID{ContainerName: "c", Path: "/"}, FDIndex: 1}},
					FilestoreSidecarFDIndex: 2,
					ResumePublish:           &ResumePublishOpts{CaptureID: "c", SandboxID: "s", ContainerID: "k", ImageReceiptFDIndex: 3, SnapshotReceiptFDIndex: 4},
				}, 5)
			},
		},
		{
			name: "reject-duplicate-filestore-target-name",
			build: func() *SaveOpts {
				return withFiles(&SaveOpts{
					FilestoreSnapshot: []FilestoreSnapshotTarget{
						{Name: "filestore-0", ResourceID: checkpoint.ResourceID{ContainerName: "c", Path: "/"}, FDIndex: 1},
						{Name: "filestore-0", ResourceID: checkpoint.ResourceID{ContainerName: "c", Path: "/a"}, FDIndex: 2},
					},
					FilestoreSidecarFDIndex: 3,
					ResumePublish:           &ResumePublishOpts{CaptureID: "c", SandboxID: "s", ContainerID: "k", ImageReceiptFDIndex: 4, SnapshotReceiptFDIndex: 5},
				}, 6)
			},
		},
		{
			name: "reject-receipt-extent-mode-without-target",
			build: func() *SaveOpts {
				return withFiles(&SaveOpts{
					FilestoreSidecarFDIndex: 1,
					ResumePublish:           &ResumePublishOpts{CaptureID: "c", SandboxID: "s", ContainerID: "k", ExtentMode: true, SnapshotID: "SNAP-1", ImageReceiptFDIndex: 2, SnapshotReceiptFDIndex: 3},
				}, 4)
			},
		},
		{
			name: "reject-receipt-extent-snapshot-id-mismatch-target",
			build: func() *SaveOpts {
				return withFiles(&SaveOpts{
					FilestoreSnapshot:       []FilestoreSnapshotTarget{{SnapshotID: "SNAP-OTHER", Name: "filestore-0", ResourceID: checkpoint.ResourceID{ContainerName: "c", Path: "/"}, FDIndex: 1}},
					FilestoreSidecarFDIndex: 2,
					ResumePublish:           &ResumePublishOpts{CaptureID: "c", SandboxID: "s", ContainerID: "k", ExtentMode: true, SnapshotID: "SNAP-1", ImageReceiptFDIndex: 3, SnapshotReceiptFDIndex: 4},
				}, 5)
			},
		},
		{
			name: "reject-receipt-non-extent-with-extent-target",
			build: func() *SaveOpts {
				return withFiles(&SaveOpts{
					FilestoreSnapshot:       []FilestoreSnapshotTarget{{SnapshotID: "SNAP-1", Name: "filestore-0", ResourceID: checkpoint.ResourceID{ContainerName: "c", Path: "/"}, FDIndex: 1}},
					FilestoreSidecarFDIndex: 2,
					ResumePublish:           &ResumePublishOpts{CaptureID: "c", SandboxID: "s", ContainerID: "k", ExtentMode: false, ImageReceiptFDIndex: 3, SnapshotReceiptFDIndex: 4},
				}, 5)
			},
		},
		{
			name: "reject-nil-donated-file",
			build: func() *SaveOpts {
				o := withFiles(&SaveOpts{
					FilestoreSidecarFDIndex: 1,
					ResumePublish:           &ResumePublishOpts{CaptureID: "c", SandboxID: "s", ContainerID: "k", ImageReceiptFDIndex: 2, SnapshotReceiptFDIndex: 3},
				}, 4)
				o.Files[2] = nil
				return o
			},
		},
		{
			name: "reject-empty-filestore-target-name-without-receipt",
			build: func() *SaveOpts {
				return withFiles(&SaveOpts{
					Resume:                  true,
					FilestoreSnapshot:       []FilestoreSnapshotTarget{{Name: "", ResourceID: checkpoint.ResourceID{ContainerName: "c", Path: "/"}, FDIndex: 1}},
					FilestoreSidecarFDIndex: 2,
				}, 3)
			},
		},
		{
			name: "reject-invalid-filestore-target-name-without-receipt",
			build: func() *SaveOpts {
				return withFiles(&SaveOpts{
					Resume:                  true,
					FilestoreSnapshot:       []FilestoreSnapshotTarget{{Name: "filestore-01", ResourceID: checkpoint.ResourceID{ContainerName: "c", Path: "/"}, FDIndex: 1}},
					FilestoreSidecarFDIndex: 2,
				}, 3)
			},
		},
		{
			name: "reject-duplicate-filestore-resource-without-receipt",
			build: func() *SaveOpts {
				return withFiles(&SaveOpts{
					Resume: true,
					FilestoreSnapshot: []FilestoreSnapshotTarget{
						{Name: "filestore-0", ResourceID: checkpoint.ResourceID{ContainerName: "c", Path: "/"}, FDIndex: 1},
						{Name: "filestore-1", ResourceID: checkpoint.ResourceID{ContainerName: "c", Path: "/"}, FDIndex: 2},
					},
					FilestoreSidecarFDIndex: 3,
				}, 4)
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ConvertToStateSaveOpts(tc.build()); err == nil {
				t.Fatalf("ConvertToStateSaveOpts unexpectedly accepted %s", tc.name)
			}
		})
	}
}

type nopWriteCloser struct{ io.Writer }

func (nopWriteCloser) Close() error { return nil }

func addTestPrivateTmpfsMount(t *testing.T, k *kernel.Kernel, rid checkpoint.ResourceID, filestoreOrigin, fileDir string) {
	t.Helper()
	ctx := contexttest.Context(t)
	if fileDir == "" {
		fileDir = t.TempDir()
	}
	privFile, err := os.CreateTemp(fileDir, "private-filestore")
	if err != nil {
		t.Fatal(err)
	}
	privOpts := pgalloc.MemoryFileOpts{
		DiskBackedFile:          true,
		DisableMemoryAccounting: true,
		DisableIMAWorkAround:    true,
		ResourceID:              rid,
	}
	switch filestoreOrigin {
	case "non-lazy":
	case "lazy-flat":
		baseTmp, err := os.CreateTemp(t.TempDir(), "flat-base")
		if err != nil {
			privFile.Close()
			t.Fatal(err)
		}
		if _, err := baseTmp.Write(bytes.Repeat([]byte{0x33}, hostarch.PageSize)); err != nil {
			baseTmp.Close()
			privFile.Close()
			t.Fatal(err)
		}
		if err := baseTmp.Close(); err != nil {
			privFile.Close()
			t.Fatal(err)
		}
		baseRO, err := os.Open(baseTmp.Name())
		if err != nil {
			privFile.Close()
			t.Fatal(err)
		}
		privOpts.LazyBase = baseRO
	default:
		privFile.Close()
		t.Fatalf("unknown filestoreOrigin %q", filestoreOrigin)
	}
	privMF, err := pgalloc.NewMemoryFile(privFile, privOpts)
	if err != nil {
		privFile.Close()
		t.Fatal(err)
	}
	creds := auth.CredentialsFromContext(ctx)
	vfsFS, rootDentry, err := tmpfs.FilesystemType{}.GetFilesystem(ctx, k.VFS(), creds, "", vfs.GetFilesystemOptions{
		InternalData: tmpfs.FilesystemOpts{MemoryFile: privMF},
	})
	if err != nil {
		privMF.Destroy()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		rootDentry.DecRef(ctx)
		vfsFS.DecRef(ctx)
	})
}

func newTestLiveKernelForSaveValidation(t *testing.T, tracked bool, filestoreOrigin string) (*kernel.Kernel, checkpoint.ResourceID) {
	t.Helper()
	ctx := contexttest.Context(t)
	mainFile, err := os.CreateTemp(t.TempDir(), "main-mf")
	if err != nil {
		t.Fatal(err)
	}
	mainMF, err := pgalloc.NewMemoryFile(mainFile, pgalloc.MemoryFileOpts{
		DisableMemoryAccounting: true,
		DisableIMAWorkAround:    true,
	})
	if err != nil {
		mainFile.Close()
		t.Fatal(err)
	}
	t.Cleanup(mainMF.Destroy)
	if tracked {
		mainMF.EnableDirtyTracking()
	}
	k := &kernel.Kernel{}
	k.SetMemoryFile(mainMF)
	if err := k.VFS().Init(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { k.VFS().Release(ctx) })
	rootID := checkpoint.ResourceID{ContainerName: "root", Path: "/"}
	if filestoreOrigin != "" {
		addTestPrivateTmpfsMount(t, k, rootID, filestoreOrigin, "")
	}
	return k, rootID
}

func TestPreSaveValidatesLiveKernelStateBeforeStop(t *testing.T) {
	newSnapDest := func(t *testing.T) *os.File {
		t.Helper()
		f, err := os.CreateTemp(t.TempDir(), "filestore-0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.Close() })
		return f
	}
	newPagesWriter := func() stateio.AsyncWriter {
		return stateio.NewIOWriter(io.Discard, hostarch.PageSize, 1, 1)
	}

	// Negative matrix: nil Watchdog and nil TaskSet would panic if SaveWithOpts
	// entered state.SaveOpts.Save; clean errors prove rejection precedes stop.
	for _, tc := range []struct {
		name      string
		tracked   bool
		origin    string
		buildOpts func(t *testing.T, rootID checkpoint.ResourceID) *state.SaveOpts
		wantErr   string
	}{
		{
			name:   "non_lazy_external_extent",
			origin: "non-lazy",
			buildOpts: func(t *testing.T, rootID checkpoint.ResourceID) *state.SaveOpts {
				return &state.SaveOpts{
					PrivateMFExternalContent: true,
					PagesMetadata:            nopWriteCloser{io.Discard},
					PagesFile:                newPagesWriter(),
					FilestoreSnapshots:       []checkpoint.FilestoreSnapshot{{SnapshotID: "S1", ID: rootID, Name: "filestore-0", Dest: newSnapDest(t)}},
					ResumePublish:            &checkpoint.ResumePublishTarget{ExtentMode: true, ExtentPublisher: "external", SnapshotID: "S1"},
				}
			},
			wantErr: "extent snapshot requires a lazy filestore origin",
		},
		{
			name:   "untracked_memory_generation",
			origin: "non-lazy",
			buildOpts: func(t *testing.T, _ checkpoint.ResourceID) *state.SaveOpts {
				return &state.SaveOpts{
					MemoryGeneration: "G1",
					MemoryDelta:      nopWriteCloser{io.Discard},
					PagesMetadata:    nopWriteCloser{io.Discard},
					PagesFile:        newPagesWriter(),
				}
			},
			wantErr: "memory delta requires tracked split pages",
		},
		{
			name:   "lazy_flat_missing_filestore_flags",
			origin: "lazy-flat",
			buildOpts: func(t *testing.T, _ checkpoint.ResourceID) *state.SaveOpts {
				return &state.SaveOpts{}
			},
			wantErr: "lazy filestore checkpoint requires --skip-filestore-pages and --filestore-snapshot-dir",
		},
		{
			name:   "lazy_flat_missing_snapshot_dir",
			origin: "lazy-flat",
			buildOpts: func(t *testing.T, _ checkpoint.ResourceID) *state.SaveOpts {
				return &state.SaveOpts{PrivateMFExternalContent: true}
			},
			wantErr: "lazy filestore checkpoint requires --skip-filestore-pages and --filestore-snapshot-dir",
		},
		{
			name:   "mismatched_filestore_target",
			origin: "non-lazy",
			buildOpts: func(t *testing.T, _ checkpoint.ResourceID) *state.SaveOpts {
				return &state.SaveOpts{
					PrivateMFExternalContent: true,
					FilestoreSnapshots: []checkpoint.FilestoreSnapshot{{
						ID:   checkpoint.ResourceID{ContainerName: "other", Path: "/data"},
						Name: "filestore-0",
						Dest: newSnapDest(t),
					}},
				}
			},
			wantErr: "filestore snapshot targets do not cover private memory file",
		},
		{
			name:   "split_fs_zero_match_path",
			origin: "non-lazy",
			buildOpts: func(t *testing.T, _ checkpoint.ResourceID) *state.SaveOpts {
				return &state.SaveOpts{FSSaveOpts: &kernel.FSSaveOpts{Paths: []checkpoint.ResourceID{{Path: "/no-such-mount"}}}}
			},
			wantErr: "no checkpointable filesystems",
		},
		{
			name:   "split_fs_all_tmpfs_zero_mounts",
			origin: "",
			buildOpts: func(t *testing.T, _ checkpoint.ResourceID) *state.SaveOpts {
				return &state.SaveOpts{FSSaveOpts: &kernel.FSSaveOpts{Paths: []checkpoint.ResourceID{{Path: fscheckpoint.AllTmpfsPath}}}}
			},
			wantErr: "no checkpointable filesystems",
		},
	} {
		t.Run("reject/"+tc.name, func(t *testing.T) {
			k, rootID := newTestLiveKernelForSaveValidation(t, tc.tracked, tc.origin)
			saveOpts := tc.buildOpts(t, rootID)
			t.Cleanup(func() { _ = saveOpts.Close() })
			err := (&State{Kernel: k}).SaveWithOpts(saveOpts, &SaveRestoreExecOpts{})
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("SaveWithOpts(%s) = %v, want %q", tc.name, err, tc.wantErr)
			}
		})
	}

	// Non-root split-FS matching, partial match, and explicit sidecar zero-target checks.
	t.Run("split_fs_and_sidecar_zero_target_coverage", func(t *testing.T) {
		k, _ := newTestLiveKernelForSaveValidation(t, false, "")
		dataID := checkpoint.ResourceID{ContainerName: "sub", Path: "/data"}
		addTestPrivateTmpfsMount(t, k, dataID, "non-lazy", "")

		// Wrong container or default "/" fails; matching / partial match passes.
		for _, badPaths := range [][]checkpoint.ResourceID{nil, {{ContainerName: "other", Path: "/data"}}} {
			o := &state.SaveOpts{FSSaveOpts: &kernel.FSSaveOpts{Paths: badPaths}}
			t.Cleanup(func() { _ = o.Close() })
			if err := (&State{Kernel: k}).SaveWithOpts(o, &SaveRestoreExecOpts{}); err == nil || !strings.Contains(err.Error(), "no checkpointable filesystems") {
				t.Fatalf("SaveWithOpts(bad split-FS %+v) = %v", badPaths, err)
			}
		}
		for _, okPaths := range [][]checkpoint.ResourceID{{dataID}, {{Path: "/data"}}, {{Path: fscheckpoint.AllTmpfsPath}}, {{Path: "/data"}, {Path: "/missing"}}} {
			if err := k.ValidateSave(k.SupervisorContext(), &kernel.SaveOpts{}, false, &kernel.FSSaveOpts{Paths: okPaths}); err != nil {
				t.Fatalf("ValidateSave(split-FS %+v) = %v", okPaths, err)
			}
		}

		// Explicit FilestoreSidecar != nil with zero targets must reject uncovered subcontainer MF.
		sidecarReject := &state.SaveOpts{PrivateMFExternalContent: true, FilestoreSidecar: nopWriteCloser{io.Discard}}
		t.Cleanup(func() { _ = sidecarReject.Close() })
		if err := (&State{Kernel: k}).SaveWithOpts(sidecarReject, &SaveRestoreExecOpts{}); err == nil || !strings.Contains(err.Error(), "filestore snapshot targets do not cover private memory file") {
			t.Fatalf("SaveWithOpts(sidecar!=nil, zero targets) = %v", err)
		}
		// Caller-managed backing file (sidecar == nil) and empty sandbox (sidecar != nil) both pass.
		if err := k.ValidateSave(k.SupervisorContext(), &kernel.SaveOpts{PrivateMFExternalContent: true}, false, nil); err != nil {
			t.Fatalf("ValidateSave(caller-managed) = %v", err)
		}
		kEmpty, _ := newTestLiveKernelForSaveValidation(t, false, "")
		if err := kEmpty.ValidateSave(kEmpty.SupervisorContext(), &kernel.SaveOpts{PrivateMFExternalContent: true, FilestoreSidecar: nopWriteCloser{io.Discard}}, false, nil); err != nil {
			t.Fatalf("ValidateSave(empty sandbox sidecar!=nil) = %v", err)
		}
	})

	// Second mount cross-device FICLONE must fail pre-save with EXDEV.
	t.Run("reject/cross_device_second_mount", func(t *testing.T) {
		sameDir := t.TempDir()
		var baseSt unix.Stat_t
		if err := unix.Stat(sameDir, &baseSt); err != nil {
			t.Fatal(err)
		}
		var otherDir string
		for _, cand := range []string{"/dev/shm", "/run", "/tmp", "/var/tmp"} {
			var st unix.Stat_t
			if unix.Stat(cand, &st) == nil && st.Dev != baseSt.Dev {
				if f, err := os.CreateTemp(cand, "xdev-*"); err == nil {
					_ = os.Remove(f.Name())
					_ = f.Close()
					otherDir = cand
					break
				}
			}
		}
		if otherDir == "" {
			t.Skip("no writable second filesystem device available")
		}
		k, _ := newTestLiveKernelForSaveValidation(t, false, "")
		rid1 := checkpoint.ResourceID{ContainerName: "root", Path: "/"}
		rid2 := checkpoint.ResourceID{ContainerName: "root", Path: "/data"}
		addTestPrivateTmpfsMount(t, k, rid1, "non-lazy", sameDir)
		addTestPrivateTmpfsMount(t, k, rid2, "non-lazy", sameDir)
		dest1, err := os.CreateTemp(sameDir, "fs0-*")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = dest1.Close() })
		dest2, err := os.CreateTemp(otherDir, "fs1-*")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Remove(dest2.Name()); _ = dest2.Close() })
		o := &state.SaveOpts{
			PrivateMFExternalContent: true,
			FilestoreSidecar:         nopWriteCloser{io.Discard},
			FilestoreSnapshots: []checkpoint.FilestoreSnapshot{
				{ID: rid1, Name: "filestore-0", Dest: dest1},
				{ID: rid2, Name: "filestore-1", Dest: dest2},
			},
		}
		t.Cleanup(func() { _ = o.Close() })
		if err := (&State{Kernel: k}).SaveWithOpts(o, &SaveRestoreExecOpts{}); err == nil || !strings.Contains(err.Error(), "different filesystem") {
			t.Fatalf("SaveWithOpts(cross-device) = %v, want different filesystem error", err)
		}
	})

	// Positive controls: valid external extent (tracked & untracked),
	// standalone flat extent, reflink, and tracked plain capture all pass.
	for _, tc := range []struct {
		name    string
		tracked bool
		origin  string
		opts    func(t *testing.T, rid checkpoint.ResourceID) *kernel.SaveOpts
	}{
		{
			name:   "lazy_flat_external_extent_untracked",
			origin: "lazy-flat",
			opts: func(t *testing.T, rid checkpoint.ResourceID) *kernel.SaveOpts {
				return &kernel.SaveOpts{
					PrivateMFExternalContent: true,
					FilestoreSnapshots:       []checkpoint.FilestoreSnapshot{{SnapshotID: "S1", ID: rid, Name: "filestore-0", Dest: newSnapDest(t)}},
					ResumePublish:            &checkpoint.ResumePublishTarget{ExtentMode: true, ExtentPublisher: "external", SnapshotID: "S1"},
				}
			},
		},
		{
			name:    "lazy_flat_external_extent_tracked",
			tracked: true,
			origin:  "lazy-flat",
			opts: func(t *testing.T, rid checkpoint.ResourceID) *kernel.SaveOpts {
				return &kernel.SaveOpts{
					MemoryGeneration:         "G1",
					MemoryDelta:              nopWriteCloser{io.Discard},
					SkipColdPages:            true,
					PrivateMFExternalContent: true,
					FilestoreSnapshots:       []checkpoint.FilestoreSnapshot{{SnapshotID: "S2", ID: rid, Name: "filestore-0", Dest: newSnapDest(t)}},
					ResumePublish:            &checkpoint.ResumePublishTarget{ExtentMode: true, ExtentPublisher: "external", SnapshotID: "S2"},
				}
			},
		},
		{
			name:   "lazy_flat_standalone_extent",
			origin: "lazy-flat",
			opts: func(t *testing.T, rid checkpoint.ResourceID) *kernel.SaveOpts {
				return &kernel.SaveOpts{
					PrivateMFExternalContent: true,
					FilestoreSnapshots:       []checkpoint.FilestoreSnapshot{{SnapshotID: "S3", ID: rid, Name: "filestore-0", Dest: newSnapDest(t)}},
					ResumePublish:            &checkpoint.ResumePublishTarget{ExtentMode: true, ExtentPublisher: "standalone", SnapshotID: "S3"},
				}
			},
		},
		{
			name:   "non_lazy_reflink",
			origin: "non-lazy",
			opts: func(t *testing.T, rid checkpoint.ResourceID) *kernel.SaveOpts {
				return &kernel.SaveOpts{
					PrivateMFExternalContent: true,
					FilestoreSnapshots:       []checkpoint.FilestoreSnapshot{{ID: rid, Name: "filestore-0", Dest: newSnapDest(t)}},
				}
			},
		},
		{
			name:    "tracked_plain_generation",
			tracked: true,
			origin:  "non-lazy",
			opts: func(t *testing.T, _ checkpoint.ResourceID) *kernel.SaveOpts {
				return &kernel.SaveOpts{MemoryGeneration: "G1", MemoryDelta: nopWriteCloser{io.Discard}, SkipColdPages: true}
			},
		},
	} {
		t.Run("accept/"+tc.name, func(t *testing.T) {
			k, rid := newTestLiveKernelForSaveValidation(t, tc.tracked, tc.origin)
			if err := k.ValidateSave(k.SupervisorContext(), tc.opts(t, rid), true, nil); err != nil {
				t.Fatalf("ValidateSave(%s) = %v, want nil", tc.name, err)
			}
		})
	}
}

func TestCheckpointPostResumeFailureDiscardsGeneration(t *testing.T) {
	k, _ := newTestLiveKernelForSaveValidation(t, true, "")
	s := State{Kernel: k}
	mf := k.MemoryFile()
	ctx := contexttest.Context(t)
	fr, err := mf.Allocate(2*hostarch.PageSize, pgalloc.AllocOpts{Kind: usage.Anonymous})
	if err != nil {
		t.Fatal(err)
	}
	defer mf.DecRef(fr)
	mapping, err := mf.MapInternalForPMA(fr, hostarch.ReadWrite)
	if err != nil {
		t.Fatal(err)
	}
	live := mapping.Head().ToSlice()
	live[0], live[hostarch.PageSize] = 1, 2
	capture := func(parent, generation string) (pgalloc.MemoryDelta, []byte) {
		t.Helper()
		var pages bytes.Buffer
		done := make(chan error, 1)
		w, err := pgalloc.StartAsyncPagesFileSave(stateio.NewIOWriter(&pages, hostarch.PageSize, 1, 1), func(err error) { done <- err })
		if err != nil {
			t.Fatal(err)
		}
		d := pgalloc.MemoryDelta{Parent: parent, Generation: generation}
		err = mf.SaveTo(ctx, io.Discard, &pgalloc.SaveOpts{PagesFile: w, MemoryDelta: &d})
		w.MemoryFilesDone()
		if saveErr := <-done; err != nil || saveErr != nil {
			t.Fatalf("capture: %v, %v", err, saveErr)
		}
		mf.StageMemoryDelta(&d)
		return d, pages.Bytes()
	}
	_, parent := capture("", "G0")
	if err := mf.CommitPendingMemoryDelta("G0"); err != nil {
		t.Fatal(err)
	}
	capture("G0", "failed")
	// A guest write while the post-resume hook runs must survive rollback.
	live[hostarch.PageSize] = 3
	dirty := fr
	dirty.Start += hostarch.PageSize
	mf.MarkDirty(dirty)
	if err := s.finishResume("failed", io.ErrClosedPipe); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("post-resume failure: %v", err)
	}
	if err := mf.CommitPendingMemoryDelta("failed"); err == nil {
		t.Fatal("post-resume failure left a committable generation")
	}
	retry, changed := capture("G0", "retry")
	if retry.Parent != "G0" || len(retry.Inherited) != 1 || retry.Inherited[0] != (pgalloc.ColdPassthroughRange{Length: hostarch.PageSize}) || !bytes.Equal(append(parent[:hostarch.PageSize:hostarch.PageSize], changed...), live) {
		t.Fatalf("retry failed to reconstruct pages from G0: %+v, %d changed bytes", retry, len(changed))
	}
	// An unrelated request that never staged anything cannot revoke retry.
	if err := s.finishResume("", io.ErrClosedPipe); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatal(err)
	}
	if err := mf.CommitPendingMemoryDelta("retry"); err != nil {
		t.Fatal(err)
	}
}
