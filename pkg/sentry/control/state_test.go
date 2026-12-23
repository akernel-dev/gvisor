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
	"fmt"
	"os"
	"runtime/debug"
	"testing"

	"gvisor.dev/gvisor/pkg/sentry/checkpoint"
	"gvisor.dev/gvisor/pkg/sentry/fscheckpoint"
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
	o := &SaveOpts{FilestoreSidecarFDIndex: 2, FilestoreSnapshot: []FilestoreSnapshotTarget{{FDIndex: 1}}}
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
