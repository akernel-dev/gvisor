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

package sandbox

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/sentry/checkpoint"
	"gvisor.dev/gvisor/pkg/sentry/control"
	"gvisor.dev/gvisor/pkg/sentry/state/checkpointfiles"
	"gvisor.dev/gvisor/runsc/config"
)

// TestCheckpointManagedRuntimeMetadataCoexistence verifies Stage 17 P1-1:
// caller-owned non-checkpoint metadata pre-written in imagePath (such as
// sandboxd's managed-runtime.json and hard-linked .managed-runtime.lease)
// coexists cleanly with stopping captures, stopping --resume-publish, and
// --leave-running same-directory retries in D + D/filestores without altering
// file bytes or lease (dev, ino, nlink), while undeclared checkpoint-namespace
// artifacts are strictly rejected before RPC and during ResumeCheckpointPublish.
func TestCheckpointManagedRuntimeMetadataCoexistence(t *testing.T) {
	setupManagedDir := func(t *testing.T) (imgDir, snapDir, metaPath, leasePath string, leaseSt syscall.Stat_t) {
		t.Helper()
		imgDir = t.TempDir()
		snapDir = filepath.Join(imgDir, "filestores")
		if err := os.Mkdir(snapDir, 0700); err != nil {
			t.Fatal(err)
		}
		metaPath = filepath.Join(imgDir, "managed-runtime.json")
		if err := os.WriteFile(metaPath, []byte(`{"version":1,"collection":"managed-test"}`+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		leaseAnchorDir := t.TempDir()
		leaseAnchor := filepath.Join(leaseAnchorDir, "lease-anchor")
		if err := os.WriteFile(leaseAnchor, []byte("lease-token-1\n"), 0600); err != nil {
			t.Fatal(err)
		}
		leasePath = filepath.Join(imgDir, ".managed-runtime.lease")
		if err := os.Link(leaseAnchor, leasePath); err != nil {
			t.Fatal(err)
		}
		fi, err := os.Lstat(leasePath)
		if err != nil {
			t.Fatal(err)
		}
		st := *fi.Sys().(*syscall.Stat_t)
		if st.Nlink != 2 {
			t.Fatalf("initial lease nlink = %d, want 2", st.Nlink)
		}
		return imgDir, snapDir, metaPath, leasePath, st
	}

	assertManagedMetadataIntact := func(t *testing.T, metaPath, leasePath string, wantLease syscall.Stat_t) {
		t.Helper()
		b, err := os.ReadFile(metaPath)
		if err != nil || string(b) != "{\"version\":1,\"collection\":\"managed-test\"}\n" {
			t.Fatalf("managed-runtime.json altered or missing: %q %v", b, err)
		}
		fi, err := os.Lstat(leasePath)
		if err != nil {
			t.Fatalf(".managed-runtime.lease missing: %v", err)
		}
		got := *fi.Sys().(*syscall.Stat_t)
		if got.Dev != wantLease.Dev || got.Ino != wantLease.Ino || got.Nlink != 2 {
			t.Fatalf(".managed-runtime.lease identity changed: got (dev=%d ino=%d nlink=%d), want (dev=%d ino=%d nlink=2)",
				got.Dev, got.Ino, got.Nlink, wantLease.Dev, wantLease.Ino)
		}
	}

	t.Run("stopping_clean_save_preserves_managed_metadata_and_lease", func(t *testing.T) {
		resetCheckpointTestHooks(t)
		imgDir, snapDir, metaPath, leasePath, wantLease := setupManagedDir(t)
		sb := startFakeCheckpointControlServer(t, &containerManager{
			checkpointFn: func(o *control.SaveOpts) error {
				return simulateSentrySaveFiles(o, 1, false)
			},
		})
		fsFile, tmpFile := openTestSnapshotFiles(t, snapDir)
		if err := sb.Checkpoint(&config.Config{}, "c", imgDir, CheckpointOpts{
			Compression:              "none",
			Resume:                   false,
			SkipFilestorePages:       true,
			FilestoreSnapshotDir:     snapDir,
			FilestoreSnapshotTargets: []checkpoint.ResourceID{{ContainerName: "c", Path: "/"}},
			FilestoreSnapshotFiles:   []*os.File{fsFile},
			FilestoreSidecarFile:     tmpFile,
		}); err != nil {
			t.Fatalf("stopping Checkpoint with managed metadata failed: %v", err)
		}
		if !sb.Checkpointed {
			t.Fatal("sb.Checkpointed not set")
		}
		assertManagedMetadataIntact(t, metaPath, leasePath, wantLease)
		if _, serr := os.Stat(filepath.Join(snapDir, "filestores.json")); serr != nil {
			t.Fatalf("filestores.json missing: %v", serr)
		}
	})

	t.Run("stopping_pre_rename_fail_and_resume_publish_preserves_managed_metadata_and_lease", func(t *testing.T) {
		resetCheckpointTestHooks(t)
		imgDir, snapDir, metaPath, leasePath, wantLease := setupManagedDir(t)
		sb := startFakeCheckpointControlServer(t, &containerManager{
			checkpointFn: func(o *control.SaveOpts) error {
				return simulateSentrySaveFiles(o, 1, false)
			},
		})
		origRename := publishFileAtFn
		publishFileAtFn = failPublishSidecarEPERM
		fsFile, tmpFile := openTestSnapshotFiles(t, snapDir)
		err := sb.Checkpoint(&config.Config{}, "c", imgDir, CheckpointOpts{
			Compression:              "none",
			Resume:                   false,
			SkipFilestorePages:       true,
			FilestoreSnapshotDir:     snapDir,
			FilestoreSnapshotTargets: []checkpoint.ResourceID{{ContainerName: "c", Path: "/"}},
			FilestoreSnapshotFiles:   []*os.File{fsFile},
			FilestoreSidecarFile:     tmpFile,
		})
		if !errors.Is(err, syscall.EPERM) {
			t.Fatalf("Checkpoint = %v, want EPERM", err)
		}
		assertManagedMetadataIntact(t, metaPath, leasePath, wantLease)

		// ResumeCheckpointPublish must succeed alongside managed-runtime.json & lease!
		publishFileAtFn = origRename
		published, rerr := ResumeCheckpointPublish(imgDir, CheckpointOpts{
			FilestoreSnapshotDir: snapDir,
			ExpectedSandboxID:    sb.ID,
			ExpectedContainerID:  "c",
		})
		if !published || rerr != nil {
			t.Fatalf("ResumeCheckpointPublish with managed metadata = (%t, %v), want (true, nil)", published, rerr)
		}
		assertManagedMetadataIntact(t, metaPath, leasePath, wantLease)
		if _, serr := os.Stat(filepath.Join(snapDir, "filestores.json")); serr != nil {
			t.Fatalf("filestores.json missing after resume-publish: %v", serr)
		}
		for _, rp := range []string{
			filepath.Join(imgDir, checkpoint.ImageResumePublishReceiptName),
			filepath.Join(snapDir, checkpoint.SnapshotResumePublishReceiptName),
		} {
			if _, serr := os.Lstat(rp); !errors.Is(serr, fs.ErrNotExist) {
				t.Fatalf("receipt %s left behind after resume-publish: %v", rp, serr)
			}
		}
	})

	t.Run("leave_running_pre_rename_fail_and_retry_preserves_managed_metadata_and_lease", func(t *testing.T) {
		resetCheckpointTestHooks(t)
		imgDir, snapDir, metaPath, leasePath, wantLease := setupManagedDir(t)
		blockerPath := filepath.Join(snapDir, "filestores.json")
		var attempt int
		sb := startFakeCheckpointControlServer(t, &containerManager{
			checkpointFn: func(o *control.SaveOpts) error {
				attempt++
				if err := simulateSentrySaveFiles(o, attempt, false); err != nil {
					return err
				}
				if attempt == 1 {
					return os.WriteFile(blockerPath, []byte("blocker"), 0600)
				}
				return nil
			},
		})
		fsFile1, tmpFile1 := openTestSnapshotFiles(t, snapDir)
		err := sb.Checkpoint(&config.Config{}, "c", imgDir, CheckpointOpts{
			Compression:              "none",
			Resume:                   true,
			SkipFilestorePages:       true,
			FilestoreSnapshotDir:     snapDir,
			FilestoreSnapshotTargets: []checkpoint.ResourceID{{ContainerName: "c", Path: "/"}},
			FilestoreSnapshotFiles:   []*os.File{fsFile1},
			FilestoreSidecarFile:     tmpFile1,
		})
		if !errors.Is(err, os.ErrExist) {
			t.Fatalf("attempt 1 = %v, want os.ErrExist", err)
		}
		assertManagedMetadataIntact(t, metaPath, leasePath, wantLease)
		if err := os.Remove(blockerPath); err != nil {
			t.Fatal(err)
		}
		fsFile2, tmpFile2 := openTestSnapshotFiles(t, snapDir)
		if err := sb.Checkpoint(&config.Config{}, "c", imgDir, CheckpointOpts{
			Compression:              "none",
			Resume:                   true,
			SkipFilestorePages:       true,
			FilestoreSnapshotDir:     snapDir,
			FilestoreSnapshotTargets: []checkpoint.ResourceID{{ContainerName: "c", Path: "/"}},
			FilestoreSnapshotFiles:   []*os.File{fsFile2},
			FilestoreSidecarFile:     tmpFile2,
		}); err != nil {
			t.Fatalf("attempt 2 retry failed: %v", err)
		}
		assertManagedMetadataIntact(t, metaPath, leasePath, wantLease)
		if _, serr := os.Stat(filepath.Join(snapDir, "filestores.json")); serr != nil {
			t.Fatalf("filestores.json missing after retry: %v", serr)
		}
	})

	t.Run("rejects_undeclared_checkpoint_artifacts_alongside_managed_metadata", func(t *testing.T) {
		for _, artifact := range []string{"pages.img", "pages_meta.img", "memory-delta.json", "capture.json", "checkpoint.img", "filestores.json", "filestore-0"} {
			t.Run("pre_rpc_"+artifact, func(t *testing.T) {
				resetCheckpointTestHooks(t)
				imgDir, snapDir, metaPath, leasePath, wantLease := setupManagedDir(t)
				stale := filepath.Join(imgDir, artifact)
				if err := os.WriteFile(stale, []byte("stale"), 0600); err != nil {
					t.Fatal(err)
				}
				var rpcCalls atomic.Int32
				sb := startFakeCheckpointControlServer(t, &containerManager{
					checkpointFn: func(*control.SaveOpts) error { rpcCalls.Add(1); return nil },
				})
				fsFile, tmpFile := openTestSnapshotFiles(t, snapDir)
				err := sb.Checkpoint(&config.Config{}, "c", imgDir, CheckpointOpts{
					Compression:              "none",
					Resume:                   false,
					SkipFilestorePages:       true,
					FilestoreSnapshotDir:     snapDir,
					FilestoreSnapshotTargets: []checkpoint.ResourceID{{ContainerName: "c", Path: "/"}},
					FilestoreSnapshotFiles:   []*os.File{fsFile},
					FilestoreSidecarFile:     tmpFile,
				})
				if !errors.Is(err, fs.ErrExist) {
					t.Fatalf("Checkpoint(%s) = %v, want fs.ErrExist", artifact, err)
				}
				if rpcCalls.Load() != 0 {
					t.Fatalf("Sentry RPC called despite preexisting %s", artifact)
				}
				assertManagedMetadataIntact(t, metaPath, leasePath, wantLease)
				if b, rerr := os.ReadFile(stale); rerr != nil || string(b) != "stale" {
					t.Fatalf("stale %s modified: %q %v", artifact, b, rerr)
				}
			})
		}

		for _, artifact := range []string{"memory-delta.json", "capture.json", "filestore-0"} {
			t.Run("resume_publish_"+artifact, func(t *testing.T) {
				resetCheckpointTestHooks(t)
				imgDir, snapDir, metaPath, leasePath, wantLease := setupManagedDir(t)
				sb := startFakeCheckpointControlServer(t, &containerManager{
					checkpointFn: func(o *control.SaveOpts) error {
						return simulateSentrySaveFiles(o, 1, false)
					},
				})
				origRename := publishFileAtFn
				publishFileAtFn = failPublishSidecarEPERM
				fsFile, tmpFile := openTestSnapshotFiles(t, snapDir)
				if err := sb.Checkpoint(&config.Config{}, "c", imgDir, CheckpointOpts{
					Compression:              "none",
					Resume:                   false,
					SkipFilestorePages:       true,
					FilestoreSnapshotDir:     snapDir,
					FilestoreSnapshotTargets: []checkpoint.ResourceID{{ContainerName: "c", Path: "/"}},
					FilestoreSnapshotFiles:   []*os.File{fsFile},
					FilestoreSidecarFile:     tmpFile,
				}); !errors.Is(err, syscall.EPERM) {
					t.Fatalf("Checkpoint = %v, want EPERM", err)
				}
				publishFileAtFn = origRename
				extra := filepath.Join(imgDir, artifact)
				if err := os.WriteFile(extra, []byte("unexpected"), 0600); err != nil {
					t.Fatal(err)
				}
				if published, rerr := ResumeCheckpointPublish(imgDir, CheckpointOpts{
					FilestoreSnapshotDir: snapDir,
					ExpectedSandboxID:    sb.ID,
					ExpectedContainerID:  "c",
				}); published || rerr == nil {
					t.Fatalf("ResumeCheckpointPublish accepted undeclared %s: (%t, %v)", artifact, published, rerr)
				}
				assertManagedMetadataIntact(t, metaPath, leasePath, wantLease)
				if _, serr := os.Lstat(filepath.Join(snapDir, "filestores.json")); !errors.Is(serr, fs.ErrNotExist) {
					t.Fatalf("filestores.json created despite undeclared %s: %v", artifact, serr)
				}
			})
		}
	})
}

// TestValidateCheckpointDirLayoutDoesNotLeakDirFDs verifies Stage 17 P2-1:
// every single-FD and dual-FD error branch in validateCheckpointDirLayout
// closes every opened directory FD before returning, leaving zero open
// references to the test directories in /proc/self/fd.
func TestValidateCheckpointDirLayoutDoesNotLeakDirFDs(t *testing.T) {
	type devIno struct {
		dev uint64
		ino uint64
	}
	dirIdentity := func(t *testing.T, path string) devIno {
		t.Helper()
		fi, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		st := fi.Sys().(*syscall.Stat_t)
		return devIno{dev: uint64(st.Dev), ino: st.Ino}
	}
	countOpenRefs := func(t *testing.T, watched map[devIno]string) []string {
		t.Helper()
		entries, err := os.ReadDir("/proc/self/fd")
		if err != nil {
			t.Fatalf("reading /proc/self/fd: %v", err)
		}
		var leaked []string
		for _, e := range entries {
			fi, err := os.Stat(filepath.Join("/proc/self/fd", e.Name()))
			if err != nil {
				continue
			}
			st, ok := fi.Sys().(*syscall.Stat_t)
			if !ok {
				continue
			}
			key := devIno{dev: uint64(st.Dev), ino: st.Ino}
			if label, hit := watched[key]; hit {
				leaked = append(leaked, fmt.Sprintf("fd=%s(%s)", e.Name(), label))
			}
		}
		return leaked
	}

	base := t.TempDir()
	realImg := filepath.Join(base, "real-img")
	realSnap := filepath.Join(base, "real-snap")
	nestedBase := filepath.Join(base, "nested-base")
	nestedFilestores := filepath.Join(nestedBase, "filestores")
	nestedSnap := filepath.Join(nestedBase, "snap")
	nestedDeep := filepath.Join(nestedFilestores, "sub")
	reverseSnap := filepath.Join(base, "reverse-snap")
	reverseImg := filepath.Join(reverseSnap, "img")
	symNestedBase := filepath.Join(base, "sym-nested-base")
	symTarget := filepath.Join(base, "sym-target")
	for _, d := range []string{realImg, realSnap, nestedFilestores, nestedSnap, nestedDeep, reverseImg, symNestedBase, symTarget} {
		if err := os.MkdirAll(d, 0755); err != nil {
			t.Fatal(err)
		}
	}
	snapSymlink := filepath.Join(base, "snap-symlink")
	if err := os.Symlink(realSnap, snapSymlink); err != nil {
		t.Fatal(err)
	}
	symNestedFilestores := filepath.Join(symNestedBase, "filestores")
	if err := os.Symlink(symTarget, symNestedFilestores); err != nil {
		t.Fatal(err)
	}

	watched := map[devIno]string{
		dirIdentity(t, realImg):          "realImg",
		dirIdentity(t, realSnap):         "realSnap",
		dirIdentity(t, nestedBase):       "nestedBase",
		dirIdentity(t, nestedFilestores): "nestedFilestores",
		dirIdentity(t, nestedSnap):       "nestedSnap",
		dirIdentity(t, nestedDeep):       "nestedDeep",
		dirIdentity(t, reverseSnap):      "reverseSnap",
		dirIdentity(t, reverseImg):       "reverseImg",
		dirIdentity(t, symNestedBase):    "symNestedBase",
		dirIdentity(t, symTarget):        "symTarget",
	}

	cases := []struct {
		name            string
		imgDir          string
		snapDir         string
		extent          bool
		requireNoFollow bool
	}{
		// 1-FD error branches (imgDir opened, snapDir open fails):
		{name: "1fd_stopping_symlink_snap", imgDir: realImg, snapDir: snapSymlink, requireNoFollow: true},
		{name: "1fd_stopping_missing_snap", imgDir: realImg, snapDir: filepath.Join(base, "does-not-exist"), requireNoFollow: true},
		{name: "1fd_leave_running_nested_symlink_filestores", imgDir: symNestedBase, snapDir: symNestedFilestores, requireNoFollow: false},
		// 2-FD error branches (both dirs opened, layout validation rejects):
		{name: "2fd_extent_rejects_nested_filestores", imgDir: nestedBase, snapDir: nestedFilestores, extent: true, requireNoFollow: true},
		{name: "2fd_equal_directories", imgDir: realImg, snapDir: realImg, requireNoFollow: true},
		{name: "2fd_reverse_nested_img_inside_snap", imgDir: reverseImg, snapDir: reverseSnap, requireNoFollow: true},
		{name: "2fd_non_filestores_subdir", imgDir: nestedBase, snapDir: nestedSnap, requireNoFollow: true},
		{name: "2fd_deep_nested_subdir", imgDir: nestedBase, snapDir: nestedDeep, requireNoFollow: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for i := 0; i < 8; i++ {
				nested, imgFD, snapFD, err := validateCheckpointDirLayout(tc.imgDir, tc.snapDir, tc.extent, tc.requireNoFollow)
				if err == nil {
					if imgFD >= 0 {
						_ = unix.Close(imgFD)
					}
					if snapFD >= 0 {
						_ = unix.Close(snapFD)
					}
					t.Fatalf("iteration %d: validateCheckpointDirLayout(%s) unexpectedly succeeded (nested=%t)", i, tc.name, nested)
				}
				if imgFD != -1 || snapFD != -1 {
					t.Fatalf("iteration %d: error return gave non-negative FDs (%d, %d)", i, imgFD, snapFD)
				}
			}
			if leaked := countOpenRefs(t, watched); len(leaked) != 0 {
				t.Fatalf("validateCheckpointDirLayout(%s) leaked directory FDs: %v", tc.name, leaked)
			}
		})
	}
}

// TestCheckpointDirectSubdirFSManifestDetection verifies Stage 19 P1-1:
// stopping pre-check and ResumeCheckpointPublish share 1-level direct-subdir
// fscheckpoint.pb detection aligned with discoverFSCheckpointPrefixes (covering
// both disjoint D/<subdir>/fscheckpoint.pb and verified nested
// D/filestores/fscheckpoint.pb), without following directory symlinks,
// recursing deeper than 1 level, leaking child directory FDs, or breaking
// normal caller subdirectories and managed runtime metadata.
func TestCheckpointDirectSubdirFSManifestDetection(t *testing.T) {
	writeFSBundle := func(t *testing.T, dir string, fullBundle bool) {
		t.Helper()
		if err := os.MkdirAll(dir, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, checkpointfiles.FSCheckpointManifestFileName), []byte("stale-fs-manifest"), 0600); err != nil {
			t.Fatal(err)
		}
		if fullBundle {
			for _, name := range []string{
				checkpointfiles.FSCheckpointMultiTarFileName,
				checkpointfiles.PagesMetadataFileName,
				checkpointfiles.PagesFileName,
			} {
				if err := os.WriteFile(filepath.Join(dir, name), []byte("stale-"+name), 0600); err != nil {
					t.Fatal(err)
				}
			}
		}
	}

	for _, fullBundle := range []bool{false, true} {
		label := "single_manifest"
		if fullBundle {
			label = "full_legacy_bundle"
		}
		t.Run("disjoint_pre_rpc_rejects_"+label, func(t *testing.T) {
			resetCheckpointTestHooks(t)
			imgDir, snapDir := t.TempDir(), t.TempDir()
			cacheDir := filepath.Join(imgDir, "cache")
			writeFSBundle(t, cacheDir, fullBundle)

			var rpcCalls atomic.Int32
			sb := startFakeCheckpointControlServer(t, &containerManager{
				checkpointFn: func(*control.SaveOpts) error { rpcCalls.Add(1); return nil },
			})
			fsFile, tmpFile := openTestSnapshotFiles(t, snapDir)
			err := sb.Checkpoint(&config.Config{}, "c", imgDir, CheckpointOpts{
				Compression:              "none",
				Resume:                   false,
				SkipFilestorePages:       true,
				FilestoreSnapshotDir:     snapDir,
				FilestoreSnapshotTargets: []checkpoint.ResourceID{{ContainerName: "c", Path: "/"}},
				FilestoreSnapshotFiles:   []*os.File{fsFile},
				FilestoreSidecarFile:     tmpFile,
			})
			if !errors.Is(err, fs.ErrExist) {
				t.Fatalf("Checkpoint(D/cache/fscheckpoint.pb, %s) = %v, want fs.ErrExist", label, err)
			}
			if rpcCalls.Load() != 0 {
				t.Fatalf("Sentry RPC called despite D/cache/fscheckpoint.pb (%s)", label)
			}
			if b, rerr := os.ReadFile(filepath.Join(cacheDir, checkpointfiles.FSCheckpointManifestFileName)); rerr != nil || string(b) != "stale-fs-manifest" {
				t.Fatalf("D/cache/fscheckpoint.pb altered: %q %v", b, rerr)
			}
			if entries, rerr := os.ReadDir(snapDir); rerr != nil || len(entries) != 0 {
				t.Fatalf("snapshot dir not cleaned after pre-RPC rejection: %v %v", entries, rerr)
			}
		})

		t.Run("disjoint_resume_publish_rejects_"+label, func(t *testing.T) {
			resetCheckpointTestHooks(t)
			imgDir, snapDir := t.TempDir(), t.TempDir()
			sb := startFakeCheckpointControlServer(t, &containerManager{
				checkpointFn: func(o *control.SaveOpts) error {
					return simulateSentrySaveFiles(o, 1, false)
				},
			})
			origRename := publishFileAtFn
			publishFileAtFn = failPublishSidecarEPERM
			fsFile, tmpFile := openTestSnapshotFiles(t, snapDir)
			if err := sb.Checkpoint(&config.Config{}, "c", imgDir, CheckpointOpts{
				Compression:              "none",
				Resume:                   false,
				SkipFilestorePages:       true,
				FilestoreSnapshotDir:     snapDir,
				FilestoreSnapshotTargets: []checkpoint.ResourceID{{ContainerName: "c", Path: "/"}},
				FilestoreSnapshotFiles:   []*os.File{fsFile},
				FilestoreSidecarFile:     tmpFile,
			}); !errors.Is(err, syscall.EPERM) {
				t.Fatalf("Checkpoint = %v, want EPERM", err)
			}
			publishFileAtFn = origRename

			// Drop D/cache/fscheckpoint.pb (or full bundle) before --resume-publish.
			cacheDir := filepath.Join(imgDir, "cache")
			writeFSBundle(t, cacheDir, fullBundle)

			published, rerr := ResumeCheckpointPublish(imgDir, CheckpointOpts{
				FilestoreSnapshotDir: snapDir,
				ExpectedSandboxID:    sb.ID,
				ExpectedContainerID:  "c",
			})
			if published || rerr == nil || !strings.Contains(rerr.Error(), "fscheckpoint.pb") {
				t.Fatalf("ResumeCheckpointPublish(%s) = (%t, %v), want error mentioning fscheckpoint.pb", label, published, rerr)
			}
			if sb.Checkpointed {
				t.Fatal("sb.Checkpointed unexpectedly set")
			}
			if _, serr := os.Lstat(filepath.Join(snapDir, "filestores.json")); !errors.Is(serr, fs.ErrNotExist) {
				t.Fatalf("filestores.json created despite D/cache/fscheckpoint.pb: %v", serr)
			}
			if b, err := os.ReadFile(filepath.Join(cacheDir, checkpointfiles.FSCheckpointManifestFileName)); err != nil || string(b) != "stale-fs-manifest" {
				t.Fatalf("D/cache/fscheckpoint.pb modified: %q %v", b, err)
			}
			if _, serr := os.Stat(filepath.Join(imgDir, "checkpoint.img")); serr != nil {
				t.Fatalf("core checkpoint.img deleted after rejected resume-publish: %v", serr)
			}
		})
	}

	t.Run("nested_filestores_pre_rpc_rejects_fscheckpoint_manifest", func(t *testing.T) {
		resetCheckpointTestHooks(t)
		imgDir := t.TempDir()
		snapDir := filepath.Join(imgDir, "filestores")
		writeFSBundle(t, snapDir, false)
		metaPath := filepath.Join(imgDir, "managed-runtime.json")
		if err := os.WriteFile(metaPath, []byte(`{"version":1}`+"\n"), 0600); err != nil {
			t.Fatal(err)
		}

		var rpcCalls atomic.Int32
		sb := startFakeCheckpointControlServer(t, &containerManager{
			checkpointFn: func(*control.SaveOpts) error { rpcCalls.Add(1); return nil },
		})
		fsFile, tmpFile := openTestSnapshotFiles(t, snapDir)
		err := sb.Checkpoint(&config.Config{}, "c", imgDir, CheckpointOpts{
			Compression:              "none",
			Resume:                   false,
			SkipFilestorePages:       true,
			FilestoreSnapshotDir:     snapDir,
			FilestoreSnapshotTargets: []checkpoint.ResourceID{{ContainerName: "c", Path: "/"}},
			FilestoreSnapshotFiles:   []*os.File{fsFile},
			FilestoreSidecarFile:     tmpFile,
		})
		if !errors.Is(err, fs.ErrExist) {
			t.Fatalf("Checkpoint(D/filestores/fscheckpoint.pb) = %v, want fs.ErrExist", err)
		}
		if rpcCalls.Load() != 0 {
			t.Fatal("Sentry RPC called despite D/filestores/fscheckpoint.pb")
		}
		if b, rerr := os.ReadFile(filepath.Join(snapDir, checkpointfiles.FSCheckpointManifestFileName)); rerr != nil || string(b) != "stale-fs-manifest" {
			t.Fatalf("D/filestores/fscheckpoint.pb altered: %q %v", b, rerr)
		}
		if b, rerr := os.ReadFile(metaPath); rerr != nil || string(b) != "{\"version\":1}\n" {
			t.Fatalf("managed-runtime.json altered: %q %v", b, rerr)
		}
		if entries, rerr := os.ReadDir(snapDir); rerr != nil || len(entries) != 1 || entries[0].Name() != checkpointfiles.FSCheckpointManifestFileName {
			t.Fatalf("unexpected entries left in D/filestores after pre-RPC rejection: %v %v", entries, rerr)
		}
	})

	t.Run("nested_filestores_resume_publish_rejects_fscheckpoint_manifest", func(t *testing.T) {
		resetCheckpointTestHooks(t)
		imgDir := t.TempDir()
		snapDir := filepath.Join(imgDir, "filestores")
		if err := os.Mkdir(snapDir, 0755); err != nil {
			t.Fatal(err)
		}
		sb := startFakeCheckpointControlServer(t, &containerManager{
			checkpointFn: func(o *control.SaveOpts) error {
				return simulateSentrySaveFiles(o, 1, false)
			},
		})
		origRename := publishFileAtFn
		publishFileAtFn = failPublishSidecarEPERM
		fsFile, tmpFile := openTestSnapshotFiles(t, snapDir)
		if err := sb.Checkpoint(&config.Config{}, "c", imgDir, CheckpointOpts{
			Compression:              "none",
			Resume:                   false,
			SkipFilestorePages:       true,
			FilestoreSnapshotDir:     snapDir,
			FilestoreSnapshotTargets: []checkpoint.ResourceID{{ContainerName: "c", Path: "/"}},
			FilestoreSnapshotFiles:   []*os.File{fsFile},
			FilestoreSidecarFile:     tmpFile,
		}); !errors.Is(err, syscall.EPERM) {
			t.Fatalf("Checkpoint = %v, want EPERM", err)
		}
		publishFileAtFn = origRename

		writeFSBundle(t, snapDir, false)
		published, rerr := ResumeCheckpointPublish(imgDir, CheckpointOpts{
			FilestoreSnapshotDir: snapDir,
			ExpectedSandboxID:    sb.ID,
			ExpectedContainerID:  "c",
		})
		if published || rerr == nil || !strings.Contains(rerr.Error(), "fscheckpoint.pb") {
			t.Fatalf("ResumeCheckpointPublish(D/filestores/fscheckpoint.pb) = (%t, %v), want error mentioning fscheckpoint.pb", published, rerr)
		}
		if _, serr := os.Lstat(filepath.Join(snapDir, "filestores.json")); !errors.Is(serr, fs.ErrNotExist) {
			t.Fatalf("filestores.json created despite D/filestores/fscheckpoint.pb: %v", serr)
		}
		if b, err := os.ReadFile(filepath.Join(snapDir, checkpointfiles.FSCheckpointManifestFileName)); err != nil || string(b) != "stale-fs-manifest" {
			t.Fatalf("D/filestores/fscheckpoint.pb altered: %q %v", b, err)
		}
	})

	t.Run("positive_coexistence_normal_subdirs_level2_symlink_and_managed_metadata", func(t *testing.T) {
		resetCheckpointTestHooks(t)
		imgDir := t.TempDir()
		snapDir := filepath.Join(imgDir, "filestores")
		if err := os.Mkdir(snapDir, 0700); err != nil {
			t.Fatal(err)
		}
		// Empty ordinary subdir, normal subdir with notes.txt, 2-level nested
		// fscheckpoint.pb (not discovered by discoverFSCheckpointPrefixes),
		// symlink directory pointing to external dir with fscheckpoint.pb
		// (not followed by discoverFSCheckpointPrefixes), plus managed metadata
		// and hard-linked lease.
		emptyDir := filepath.Join(imgDir, "userdir")
		notesDir := filepath.Join(imgDir, "notesdir")
		deepDir := filepath.Join(imgDir, "nested", "deep")
		extWithManifest := t.TempDir()
		for _, d := range []string{emptyDir, notesDir, deepDir} {
			if err := os.MkdirAll(d, 0755); err != nil {
				t.Fatal(err)
			}
		}
		writeFSBundle(t, deepDir, false)
		writeFSBundle(t, extWithManifest, false)
		if err := os.WriteFile(filepath.Join(notesDir, "notes.txt"), []byte("caller-notes\n"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(extWithManifest, filepath.Join(imgDir, "symsub")); err != nil {
			t.Fatal(err)
		}
		metaPath := filepath.Join(imgDir, "managed-runtime.json")
		if err := os.WriteFile(metaPath, []byte(`{"version":1,"tag":"coexist"}`+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		anchor := filepath.Join(t.TempDir(), "lease-anchor")
		if err := os.WriteFile(anchor, []byte("lease\n"), 0600); err != nil {
			t.Fatal(err)
		}
		leasePath := filepath.Join(imgDir, ".managed-runtime.lease")
		if err := os.Link(anchor, leasePath); err != nil {
			t.Fatal(err)
		}
		leaseFI, err := os.Lstat(leasePath)
		if err != nil {
			t.Fatal(err)
		}
		wantLease := *leaseFI.Sys().(*syscall.Stat_t)

		sb := startFakeCheckpointControlServer(t, &containerManager{
			checkpointFn: func(o *control.SaveOpts) error {
				return simulateSentrySaveFiles(o, 1, false)
			},
		})
		origRename := publishFileAtFn
		publishFileAtFn = failPublishSidecarEPERM
		fsFile, tmpFile := openTestSnapshotFiles(t, snapDir)
		if err := sb.Checkpoint(&config.Config{}, "c", imgDir, CheckpointOpts{
			Compression:              "none",
			Resume:                   false,
			SkipFilestorePages:       true,
			FilestoreSnapshotDir:     snapDir,
			FilestoreSnapshotTargets: []checkpoint.ResourceID{{ContainerName: "c", Path: "/"}},
			FilestoreSnapshotFiles:   []*os.File{fsFile},
			FilestoreSidecarFile:     tmpFile,
		}); !errors.Is(err, syscall.EPERM) {
			t.Fatalf("Checkpoint with benign subdirs = %v, want EPERM (passing pre-check)", err)
		}
		publishFileAtFn = origRename
		published, rerr := ResumeCheckpointPublish(imgDir, CheckpointOpts{
			FilestoreSnapshotDir: snapDir,
			ExpectedSandboxID:    sb.ID,
			ExpectedContainerID:  "c",
		})
		if !published || rerr != nil {
			t.Fatalf("ResumeCheckpointPublish with benign subdirs = (%t, %v), want (true, nil)", published, rerr)
		}
		if HasFSCheckpointManifest(imgDir) {
			t.Fatal("HasFSCheckpointManifest unexpectedly true for benign subdirs")
		}
		if b, err := os.ReadFile(filepath.Join(notesDir, "notes.txt")); err != nil || string(b) != "caller-notes\n" {
			t.Fatalf("notesdir/notes.txt altered: %q %v", b, err)
		}
		if b, err := os.ReadFile(filepath.Join(deepDir, checkpointfiles.FSCheckpointManifestFileName)); err != nil || string(b) != "stale-fs-manifest" {
			t.Fatalf("nested/deep/fscheckpoint.pb altered: %q %v", b, err)
		}
		gotLeaseFI, err := os.Lstat(leasePath)
		if err != nil {
			t.Fatal(err)
		}
		gotLease := *gotLeaseFI.Sys().(*syscall.Stat_t)
		if gotLease.Dev != wantLease.Dev || gotLease.Ino != wantLease.Ino || gotLease.Nlink != 2 {
			t.Fatalf("lease identity changed: got (%d,%d,%d), want (%d,%d,2)", gotLease.Dev, gotLease.Ino, gotLease.Nlink, wantLease.Dev, wantLease.Ino)
		}
	})

	t.Run("no_fd_leak_on_subdir_probe_and_rejection", func(t *testing.T) {
		type devIno struct {
			dev uint64
			ino uint64
		}
		idOf := func(path string) devIno {
			fi, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			st := fi.Sys().(*syscall.Stat_t)
			return devIno{dev: uint64(st.Dev), ino: st.Ino}
		}
		checkNoLeaks := func(watched map[devIno]string, phase string) {
			entries, err := os.ReadDir("/proc/self/fd")
			if err != nil {
				t.Fatalf("reading /proc/self/fd: %v", err)
			}
			var leaked []string
			for _, e := range entries {
				fi, err := os.Stat(filepath.Join("/proc/self/fd", e.Name()))
				if err != nil {
					continue
				}
				st, ok := fi.Sys().(*syscall.Stat_t)
				if !ok {
					continue
				}
				if label, hit := watched[devIno{dev: uint64(st.Dev), ino: st.Ino}]; hit {
					leaked = append(leaked, fmt.Sprintf("fd=%s(%s)", e.Name(), label))
				}
			}
			if len(leaked) != 0 {
				t.Fatalf("%s leaked directory FDs: %v", phase, leaked)
			}
		}

		imgDir := t.TempDir()
		snapDir := filepath.Join(imgDir, "filestores")
		userDir := filepath.Join(imgDir, "userdir")
		cacheDir := filepath.Join(imgDir, "cache")
		for _, d := range []string{snapDir, userDir, cacheDir} {
			if err := os.MkdirAll(d, 0755); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(userDir, "notes.txt"), []byte("ok"), 0600); err != nil {
			t.Fatal(err)
		}
		watched := map[devIno]string{
			idOf(imgDir):   "imgDir",
			idOf(snapDir):  "snapDir",
			idOf(userDir):  "userDir",
			idOf(cacheDir): "cacheDir",
		}

		// Clean scan (no fscheckpoint.pb anywhere).
		for i := 0; i < 8; i++ {
			imgFD, err := openDirNoFollow(imgDir)
			if err != nil {
				t.Fatal(err)
			}
			snapFD, err := openDirNoFollow(snapDir)
			if err != nil {
				_ = unix.Close(imgFD)
				t.Fatal(err)
			}
			err = checkStoppingImageDirClean(imgFD, imgDir, snapFD, true, false)
			_ = unix.Close(imgFD)
			_ = unix.Close(snapFD)
			if err != nil {
				t.Fatalf("clean iteration %d failed: %v", i, err)
			}
		}
		checkNoLeaks(watched, "clean_subdir_scan")

		// Rejection scan on D/cache/fscheckpoint.pb.
		writeFSBundle(t, cacheDir, false)
		for i := 0; i < 8; i++ {
			imgFD, err := openDirNoFollow(imgDir)
			if err != nil {
				t.Fatal(err)
			}
			snapFD, err := openDirNoFollow(snapDir)
			if err != nil {
				_ = unix.Close(imgFD)
				t.Fatal(err)
			}
			err = checkStoppingImageDirClean(imgFD, imgDir, snapFD, true, false)
			_ = unix.Close(imgFD)
			_ = unix.Close(snapFD)
			if !errors.Is(err, fs.ErrExist) {
				t.Fatalf("reject iteration %d = %v, want fs.ErrExist", i, err)
			}
		}
		checkNoLeaks(watched, "reject_cache_manifest_scan")

		// Exercise openAndValidateCheckpointImageFiles directly on the same
		// directory with a valid receipt + D/cache/fscheckpoint.pb to confirm
		// ResumeCheckpointPublish's subdir probe also leaks zero FDs.
		if err := os.WriteFile(filepath.Join(imgDir, "checkpoint.img"), []byte("state"), 0600); err != nil {
			t.Fatal(err)
		}
		rec := &checkpoint.ResumePublishReceipt{
			Version:       checkpoint.ResumePublishReceiptVersion,
			CaptureID:     "cap-fd",
			SandboxID:     "sb-fd",
			ContainerID:   "c-fd",
			ImageFiles:    map[string]int64{"checkpoint.img": 5},
			SnapshotFiles: map[string]int64{},
			SidecarBytes:  20,
		}
		writeTestReceipts(t, imgDir, snapDir, rec)
		for i := 0; i < 8; i++ {
			imgFD, err := openDirNoFollow(imgDir)
			if err != nil {
				t.Fatal(err)
			}
			snapFD, err := openDirNoFollow(snapDir)
			if err != nil {
				_ = unix.Close(imgFD)
				t.Fatal(err)
			}
			_, closeImgs, err := openAndValidateCheckpointImageFiles(imgFD, imgDir, snapFD, true, false, rec)
			if closeImgs != nil {
				closeImgs()
			}
			_ = unix.Close(imgFD)
			_ = unix.Close(snapFD)
			if err == nil || !strings.Contains(err.Error(), "fscheckpoint.pb") {
				t.Fatalf("openAndValidateCheckpointImageFiles reject iteration %d = %v, want fscheckpoint.pb error", i, err)
			}
		}
		checkNoLeaks(watched, "resume_publish_reject_cache_manifest_scan")
	})
}

// TestCheckpointStandaloneExtentStrictImageDir verifies Stage 19 P2-1:
// --filestore-extent-publisher=standalone enforces an empty imagePath before
// RPC (both stopping and leave-running) and an exact receipt-declared image
// file set during ResumeCheckpointPublish (matching publish.py's contract),
// while external extent mode continues allowing caller-owned non-checkpoint
// files so sandboxd is unaffected.
func TestCheckpointStandaloneExtentStrictImageDir(t *testing.T) {
	t.Run("stopping_standalone_pre_rpc_rejects_extra_file_and_subdir", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			setup func(t *testing.T, imgDir string)
			check func(t *testing.T, imgDir string)
		}{
			{
				name: "extra_notes_txt",
				setup: func(t *testing.T, imgDir string) {
					if err := os.WriteFile(filepath.Join(imgDir, "notes.txt"), []byte("caller-notes\n"), 0600); err != nil {
						t.Fatal(err)
					}
				},
				check: func(t *testing.T, imgDir string) {
					if b, err := os.ReadFile(filepath.Join(imgDir, "notes.txt")); err != nil || string(b) != "caller-notes\n" {
						t.Fatalf("notes.txt modified: %q %v", b, err)
					}
				},
			},
			{
				name: "extra_subdir",
				setup: func(t *testing.T, imgDir string) {
					if err := os.Mkdir(filepath.Join(imgDir, "userdir"), 0755); err != nil {
						t.Fatal(err)
					}
				},
				check: func(t *testing.T, imgDir string) {
					if fi, err := os.Stat(filepath.Join(imgDir, "userdir")); err != nil || !fi.IsDir() {
						t.Fatalf("userdir modified: %v %v", fi, err)
					}
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				resetCheckpointTestHooks(t)
				imgDir, snapDir := t.TempDir(), t.TempDir()
				tc.setup(t, imgDir)

				var rpcCalls atomic.Int32
				sb := startFakeCheckpointControlServer(t, &containerManager{
					checkpointFn: func(*control.SaveOpts) error { rpcCalls.Add(1); return nil },
				})
				sb.FlatFilestoreOrigin = true
				fsFile, tmpFile := openTestSnapshotFiles(t, snapDir)
				err := sb.Checkpoint(&config.Config{}, "c", imgDir, CheckpointOpts{
					Compression:              "none",
					Resume:                   false,
					SkipFilestorePages:       true,
					ExtentSnapshot:           true,
					ExtentPublisher:          "standalone",
					FilestoreSnapshotDir:     snapDir,
					FilestoreSnapshotTargets: []checkpoint.ResourceID{{ContainerName: "c", Path: "/"}},
					FilestoreSnapshotFiles:   []*os.File{fsFile},
					FilestoreSidecarFile:     tmpFile,
				})
				if !errors.Is(err, fs.ErrExist) {
					t.Fatalf("Checkpoint(standalone, %s) = %v, want fs.ErrExist", tc.name, err)
				}
				if rpcCalls.Load() != 0 {
					t.Fatalf("Sentry RPC called despite %s in standalone imagePath", tc.name)
				}
				tc.check(t, imgDir)
				if entries, rerr := os.ReadDir(snapDir); rerr != nil || len(entries) != 0 {
					t.Fatalf("snapshot dir not cleaned after pre-RPC rejection: %v %v", entries, rerr)
				}
			})
		}
	})

	t.Run("leave_running_standalone_pre_rpc_rejects_extra_file", func(t *testing.T) {
		resetCheckpointTestHooks(t)
		imgDir, snapDir := t.TempDir(), t.TempDir()
		notesPath := filepath.Join(imgDir, "notes.txt")
		if err := os.WriteFile(notesPath, []byte("caller-notes\n"), 0600); err != nil {
			t.Fatal(err)
		}
		var rpcCalls atomic.Int32
		sb := startFakeCheckpointControlServer(t, &containerManager{
			checkpointFn: func(*control.SaveOpts) error { rpcCalls.Add(1); return nil },
		})
		sb.FlatFilestoreOrigin = true
		fsFile, tmpFile := openTestSnapshotFiles(t, snapDir)
		err := sb.Checkpoint(&config.Config{}, "c", imgDir, CheckpointOpts{
			Compression:              "none",
			Resume:                   true,
			SkipFilestorePages:       true,
			ExtentSnapshot:           true,
			ExtentPublisher:          "standalone",
			FilestoreSnapshotDir:     snapDir,
			FilestoreSnapshotTargets: []checkpoint.ResourceID{{ContainerName: "c", Path: "/"}},
			FilestoreSnapshotFiles:   []*os.File{fsFile},
			FilestoreSidecarFile:     tmpFile,
		})
		if !errors.Is(err, fs.ErrExist) {
			t.Fatalf("Checkpoint(leave-running standalone, notes.txt) = %v, want fs.ErrExist", err)
		}
		if rpcCalls.Load() != 0 {
			t.Fatal("Sentry RPC called despite notes.txt in leave-running standalone imagePath")
		}
		if b, rerr := os.ReadFile(notesPath); rerr != nil || string(b) != "caller-notes\n" {
			t.Fatalf("notes.txt modified: %q %v", b, rerr)
		}
	})

	t.Run("stopping_external_extent_allows_extra_file", func(t *testing.T) {
		resetCheckpointTestHooks(t)
		imgDir, snapDir := t.TempDir(), t.TempDir()
		notesPath := filepath.Join(imgDir, "notes.txt")
		if err := os.WriteFile(notesPath, []byte("external-caller-notes\n"), 0600); err != nil {
			t.Fatal(err)
		}
		sb := startFakeCheckpointControlServer(t, &containerManager{
			checkpointFn: func(o *control.SaveOpts) error {
				if o.ResumePublish == nil || o.ResumePublish.ExtentPublisher != "external" {
					return fmt.Errorf("unexpected ResumePublish.ExtentPublisher: %+v", o.ResumePublish)
				}
				return simulateSentrySaveFiles(o, 1, true)
			},
		})
		fsFile, tmpFile := openTestSnapshotFiles(t, snapDir)
		if err := sb.Checkpoint(&config.Config{}, "c", imgDir, CheckpointOpts{
			Compression:              "none",
			Resume:                   false,
			SkipFilestorePages:       true,
			ExtentSnapshot:           true,
			ExtentPublisher:          "external",
			FilestoreSnapshotDir:     snapDir,
			FilestoreSnapshotTargets: []checkpoint.ResourceID{{ContainerName: "c", Path: "/"}},
			FilestoreSnapshotFiles:   []*os.File{fsFile},
			FilestoreSidecarFile:     tmpFile,
		}); err != nil {
			t.Fatalf("stopping external extent Checkpoint with notes.txt failed: %v", err)
		}
		if b, rerr := os.ReadFile(notesPath); rerr != nil || string(b) != "external-caller-notes\n" {
			t.Fatalf("notes.txt modified in external extent mode: %q %v", b, rerr)
		}
		assertCaptureJSONMatchesDisk(t, snapDir, imgDir, false)
	})

	t.Run("stopping_standalone_resume_publish_rejects_extra_file_then_succeeds_after_removal", func(t *testing.T) {
		resetCheckpointTestHooks(t)
		imgDir, snapDir := t.TempDir(), t.TempDir()
		sb := startFakeCheckpointControlServer(t, &containerManager{
			checkpointFn: func(o *control.SaveOpts) error {
				if o.ResumePublish == nil || o.ResumePublish.ExtentPublisher != "standalone" {
					return fmt.Errorf("unexpected ResumePublish.ExtentPublisher: %+v", o.ResumePublish)
				}
				return simulateSentrySaveFiles(o, 1, true)
			},
		})
		sb.FlatFilestoreOrigin = true
		origRename := publishFileAtFn
		publishFileAtFn = failPublishSidecarEPERM
		fsFile, tmpFile := openTestSnapshotFiles(t, snapDir)
		err := sb.Checkpoint(&config.Config{}, "c", imgDir, CheckpointOpts{
			Compression:              "none",
			Resume:                   false,
			SkipFilestorePages:       true,
			ExtentSnapshot:           true,
			ExtentPublisher:          "standalone",
			FilestoreSnapshotDir:     snapDir,
			FilestoreSnapshotTargets: []checkpoint.ResourceID{{ContainerName: "c", Path: "/"}},
			FilestoreSnapshotFiles:   []*os.File{fsFile},
			FilestoreSidecarFile:     tmpFile,
		})
		if !errors.Is(err, syscall.EPERM) {
			t.Fatalf("Checkpoint(standalone) = %v, want EPERM", err)
		}
		publishFileAtFn = origRename

		// Confirm Sentry receipts durably recorded extent_publisher="standalone".
		recBytes, err := os.ReadFile(filepath.Join(imgDir, checkpoint.ImageResumePublishReceiptName))
		if err != nil {
			t.Fatal(err)
		}
		var rec checkpoint.ResumePublishReceipt
		if err := json.Unmarshal(recBytes, &rec); err != nil {
			t.Fatal(err)
		}
		if !rec.ExtentMode || rec.ExtentPublisher != "standalone" {
			t.Fatalf("unexpected standalone receipt: %+v", rec)
		}

		// Drop extra notes.txt before --resume-publish: must be rejected without
		// touching notes.txt or writing capture.json/filestores.json.
		notesPath := filepath.Join(imgDir, "notes.txt")
		if err := os.WriteFile(notesPath, []byte("extra-before-resume\n"), 0600); err != nil {
			t.Fatal(err)
		}
		published, rerr := ResumeCheckpointPublish(imgDir, CheckpointOpts{
			FilestoreSnapshotDir: snapDir,
			ExtentSnapshot:       true,
			ExpectedSandboxID:    sb.ID,
			ExpectedContainerID:  "c",
		})
		if published || rerr == nil || !strings.Contains(rerr.Error(), "standalone") {
			t.Fatalf("ResumeCheckpointPublish(standalone + notes.txt) = (%t, %v), want standalone rejection", published, rerr)
		}
		if b, err := os.ReadFile(notesPath); err != nil || string(b) != "extra-before-resume\n" {
			t.Fatalf("notes.txt modified on rejected resume-publish: %q %v", b, err)
		}
		for _, p := range []string{filepath.Join(snapDir, "filestores.json")} {
			if _, serr := os.Lstat(p); !errors.Is(serr, fs.ErrNotExist) {
				t.Fatalf("%s created despite extra notes.txt: %v", p, serr)
			}
		}

		// Remove notes.txt, drop an extra subdir userdir/, verify rejected too,
		// then remove userdir/ and retry --resume-publish: must succeed cleanly
		// and leave strictly the declared image files matching capture.json.
		if err := os.Remove(notesPath); err != nil {
			t.Fatal(err)
		}
		extraSubdir := filepath.Join(imgDir, "userdir")
		if err := os.Mkdir(extraSubdir, 0755); err != nil {
			t.Fatal(err)
		}
		published, rerr = ResumeCheckpointPublish(imgDir, CheckpointOpts{
			FilestoreSnapshotDir: snapDir,
			ExtentSnapshot:       true,
			ExpectedSandboxID:    sb.ID,
			ExpectedContainerID:  "c",
		})
		if published || rerr == nil || !strings.Contains(rerr.Error(), "standalone") {
			t.Fatalf("ResumeCheckpointPublish(standalone + userdir) = (%t, %v), want standalone rejection", published, rerr)
		}
		if fi, err := os.Stat(extraSubdir); err != nil || !fi.IsDir() {
			t.Fatalf("userdir modified on rejected resume-publish: %v %v", fi, err)
		}
		if err := os.Remove(extraSubdir); err != nil {
			t.Fatal(err)
		}
		published, rerr = ResumeCheckpointPublish(imgDir, CheckpointOpts{
			FilestoreSnapshotDir: snapDir,
			ExtentSnapshot:       true,
			ExpectedSandboxID:    sb.ID,
			ExpectedContainerID:  "c",
		})
		if !published || rerr != nil {
			t.Fatalf("ResumeCheckpointPublish(standalone after removing notes.txt) = (%t, %v), want (true, nil)", published, rerr)
		}
		assertCaptureJSONMatchesDisk(t, snapDir, imgDir, false)
		entries, err := os.ReadDir(imgDir)
		if err != nil {
			t.Fatal(err)
		}
		gotNames := make(map[string]bool, len(entries))
		for _, e := range entries {
			gotNames[e.Name()] = true
		}
		wantNames := map[string]bool{"checkpoint.img": true, "pages_meta.img": true, "pages.img": true}
		if len(gotNames) != len(wantNames) {
			t.Fatalf("final standalone imagePath entries = %v, want %v", gotNames, wantNames)
		}
		for k := range wantNames {
			if !gotNames[k] {
				t.Fatalf("missing %q in final standalone imagePath: %v", k, gotNames)
			}
		}
	})
}

func TestValidateConsistentDirPathAndPeerPID(t *testing.T) {
	t.Run("consistent_and_divergent_paths", func(t *testing.T) {
		base := t.TempDir()
		dirA := filepath.Join(base, "a")
		dirB := filepath.Join(base, "b")
		if err := os.MkdirAll(filepath.Join(dirA, "img"), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(dirB, "child"), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(dirB, "child"), filepath.Join(dirA, "link")); err != nil {
			t.Fatal(err)
		}

		// Canonical existing and missing-leaf paths succeed.
		for _, p := range []string{filepath.Join(dirA, "img"), filepath.Join(dirA, "new-dir"), filepath.Join(dirA, "img", ".", "sub")} {
			if _, err := ValidateConsistentDirPath(p); err != nil {
				t.Fatalf("ValidateConsistentDirPath(%q) = %v, want nil", p, err)
			}
		}
		// Divergent existing and missing-leaf symlink/.. paths are rejected.
		for _, p := range []string{dirA + "/link/../img", dirA + "/link/../new-snap"} {
			if _, err := ValidateConsistentDirPath(p); err == nil {
				t.Fatalf("ValidateConsistentDirPath(%q) unexpectedly succeeded", p)
			}
		}
	})

	t.Run("so_peercred_pid_mismatch_rejects_before_rpc", func(t *testing.T) {
		resetCheckpointTestHooks(t)
		imgDir := t.TempDir()
		var rpcCalls atomic.Int32
		sb := startFakeCheckpointControlServer(t, &containerManager{
			checkpointFn: func(*control.SaveOpts) error { rpcCalls.Add(1); return nil },
		})
		// Peer is this test process (os.Getpid()); set expected PID to a different
		// positive PID so SO_PEERCRED must reject before sending the RPC.
		sb.Pid.Store(os.Getpid() + 100000)
		err := sb.Checkpoint(&config.Config{}, "c", imgDir, CheckpointOpts{Compression: "none"})
		if err == nil || !strings.Contains(err.Error(), "peer PID") {
			t.Fatalf("Checkpoint(mismatched peer PID) = %v, want peer PID mismatch", err)
		}
		if rpcCalls.Load() != 0 {
			t.Fatalf("RPC called %d times despite SO_PEERCRED mismatch", rpcCalls.Load())
		}
		if entries, rerr := os.ReadDir(imgDir); rerr != nil || len(entries) != 0 {
			t.Fatalf("imgDir not cleaned after SO_PEERCRED rejection: %v %v", entries, rerr)
		}

		// Setting the actual peer PID succeeds cleanly.
		sb.Pid.Store(os.Getpid())
		if err := sb.Checkpoint(&config.Config{}, "c", imgDir, CheckpointOpts{Compression: "none"}); err != nil {
			t.Fatalf("Checkpoint(matching peer PID) = %v, want nil", err)
		}
		if rpcCalls.Load() != 1 {
			t.Fatalf("rpcCalls = %d, want 1", rpcCalls.Load())
		}
	})

	t.Run("pinned_dir_cleanup_and_split_subdir_rotation", func(t *testing.T) {
		resetCheckpointTestHooks(t)
		base := t.TempDir()
		imgDir := filepath.Join(base, "img")
		rotatedDir := filepath.Join(base, "img-old")
		if err := os.Mkdir(imgDir, 0755); err != nil {
			t.Fatal(err)
		}

		// Rotate imgDir out from under the RPC before returning an error; pinned
		// dirFD cleanup must clean rotatedDir and leave the newly created imgDir untouched.
		sb := startFakeCheckpointControlServer(t, &containerManager{
			checkpointFn: func(*control.SaveOpts) error {
				if err := os.Rename(imgDir, rotatedDir); err != nil {
					return err
				}
				if err := os.Mkdir(imgDir, 0755); err != nil {
					return err
				}
				if err := os.WriteFile(filepath.Join(imgDir, checkpointfiles.StateFileName), []byte("new-owner"), 0600); err != nil {
					return err
				}
				return errors.New("simulated pre-save rejection")
			},
		})
		err := sb.Checkpoint(&config.Config{}, "c", imgDir, CheckpointOpts{
			Compression:            "none",
			SplitFSCheckpointPaths: []string{"rootfs=/"},
		})
		if err == nil {
			t.Fatal("Checkpoint unexpectedly succeeded")
		}
		// New directory's file with the same name must be untouched.
		if b, rerr := os.ReadFile(filepath.Join(imgDir, checkpointfiles.StateFileName)); rerr != nil || string(b) != "new-owner" {
			t.Fatalf("new imgDir state file modified: %q %v", b, rerr)
		}
		// Rotated original directory must be completely cleaned (including split-FS files).
		if entries, rerr := os.ReadDir(rotatedDir); rerr != nil || len(entries) != 0 {
			t.Fatalf("rotated original imgDir still has entries: %v %v", entries, rerr)
		}
	})

	t.Run("split_subdir_cleanup_removes_empty_created_subdir", func(t *testing.T) {
		resetCheckpointTestHooks(t)
		imgDir := t.TempDir()
		sb := startFakeCheckpointControlServer(t, &containerManager{
			checkpointFn: func(*control.SaveOpts) error {
				return errors.New("simulated pre-save rejection")
			},
		})
		err := sb.Checkpoint(&config.Config{}, "c", imgDir, CheckpointOpts{
			Compression:            "none",
			SplitFSCheckpointPaths: []string{"rootfs/=/"},
		})
		if err == nil {
			t.Fatal("Checkpoint unexpectedly succeeded")
		}
		if entries, rerr := os.ReadDir(imgDir); rerr != nil || len(entries) != 0 {
			t.Fatalf("imgDir not clean after split-FS subdir failure: %v %v", entries, rerr)
		}
	})
}
