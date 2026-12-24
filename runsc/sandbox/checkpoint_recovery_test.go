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
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/sentry/checkpoint"
	"gvisor.dev/gvisor/pkg/sentry/control"
	"gvisor.dev/gvisor/pkg/urpc"
	"gvisor.dev/gvisor/runsc/config"
	"gvisor.dev/gvisor/runsc/donation"
)

func assertReplayedSidecar(t *testing.T, imgDir, snapDir string, private bool) {
	t.Helper()
	if _, serr := os.Stat(filepath.Join(snapDir, "filestores.json")); serr != nil {
		t.Fatalf("filestores.json missing after resume: %v", serr)
	}
	for _, gone := range []string{"filestores.json.tmp", "capture.json.tmp"} {
		if _, serr := os.Lstat(filepath.Join(snapDir, gone)); !errors.Is(serr, fs.ErrNotExist) {
			t.Fatalf("stray temp %s left after resume: %v", gone, serr)
		}
	}
	for _, receipt := range []string{
		filepath.Join(snapDir, checkpoint.SnapshotResumePublishReceiptName),
		filepath.Join(imgDir, checkpoint.ImageResumePublishReceiptName),
	} {
		_, err := os.Lstat(receipt)
		if private && err != nil || !private && !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("receipt %s after replay (private=%t): %v", receipt, private, err)
		}
	}
}

func TestResumePublishHardExitSubprocess(t *testing.T) {
	if stage := os.Getenv("RUNSC_TEST_HARD_EXIT_STAGE"); stage != "" {
		imgDir := os.Getenv("RUNSC_TEST_IMG_DIR")
		snapDir := os.Getenv("RUNSC_TEST_SNAP_DIR")
		private := os.Getenv("RUNSC_TEST_PRIVATE") == "1"
		extent := os.Getenv("RUNSC_TEST_EXTENT") != "0"

		sb := startFakeCheckpointControlServer(t, &containerManager{
			checkpointFn: func(o *control.SaveOpts) error {
				return simulateSentrySaveFiles(o, 1, extent)
			},
		})
		sb.ID = "sb-hard-exit"

		origPub := publishFileAtFn
		origRenameat2 := renameat2AtNoReplace
		origUnlink := unlinkatAtFn
		origUnlinkRec := unlinkReceiptAtFn

		switch stage {
		case "before-rename":
			publishFileAtFn = func(dirFD int, oldName, newName, oldDisplay, newDisplay string) (bool, error) {
				if newName == "filestores.json" {
					os.Exit(42)
				}
				return origPub(dirFD, oldName, newName, oldDisplay, newDisplay)
			}
		case "post-link-before-unlink":
			renameat2AtNoReplace = func(dirFD int, oldName, newName string) error {
				if newName == "filestores.json" {
					return unix.ENOSYS
				}
				return origRenameat2(dirFD, oldName, newName)
			}
			unlinkatAtFn = func(dirFD int, name string) error {
				if name == "filestores.json.tmp" {
					os.Exit(42)
				}
				return origUnlink(dirFD, name)
			}
		case "after-rename-before-sync":
			syncDirFDFn = func(int, string) error {
				os.Exit(42)
				return nil
			}
		case "between-receipt-unlinks":
			unlinkReceiptAtFn = func(dirFD int, name, displayPath string, dev, ino uint64) error {
				if err := origUnlinkRec(dirFD, name, displayPath, dev, ino); err != nil {
					return err
				}
				if name == checkpoint.SnapshotResumePublishReceiptName {
					os.Exit(42)
				}
				return nil
			}
		default:
			t.Fatalf("unknown stage %q", stage)
		}

		opts := CheckpointOpts{
			Compression:              "none",
			Resume:                   false,
			SkipFilestorePages:       true,
			extentSnapshot:           extent,
			FilestoreSnapshotDir:     snapDir,
			FilestoreSnapshotTargets: []checkpoint.ResourceID{{ContainerName: "c", Path: "/"}},
		}
		if private {
			opts.automatic = true
		}
		_ = sb.Checkpoint(&config.Config{}, "c", imgDir, opts)
		os.Exit(99)
	}

	for _, tc := range []struct {
		name    string
		stage   string
		extent  bool
		private bool
	}{
		{name: "extent_before_rename", stage: "before-rename", extent: true},
		{name: "extent_post_link_before_unlink", stage: "post-link-before-unlink", extent: true},
		{name: "extent_after_rename_before_sync", stage: "after-rename-before-sync", extent: true},
		{name: "extent_between_receipt_unlinks", stage: "between-receipt-unlinks", extent: true},
		{name: "private_before_rename", stage: "before-rename", extent: true, private: true},
		{name: "private_after_rename_before_sync", stage: "after-rename-before-sync", extent: true, private: true},
		{name: "non_extent_between_receipt_unlinks", stage: "between-receipt-unlinks", extent: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resetCheckpointTestHooks(t)
			imgDir, snapDir := t.TempDir(), t.TempDir()
			cmd := exec.Command(os.Args[0], "-test.run=^TestResumePublishHardExitSubprocess$")
			env := append(os.Environ(),
				"RUNSC_TEST_HARD_EXIT_STAGE="+tc.stage,
				"RUNSC_TEST_IMG_DIR="+imgDir,
				"RUNSC_TEST_SNAP_DIR="+snapDir,
			)
			if tc.private {
				env = append(env, "RUNSC_TEST_PRIVATE=1")
			}
			if !tc.extent {
				env = append(env, "RUNSC_TEST_EXTENT=0")
			}
			cmd.Env = env
			out, err := cmd.CombinedOutput()
			var exitErr *exec.ExitError
			if !errors.As(err, &exitErr) || exitErr.ExitCode() != 42 {
				t.Fatalf("subprocess(%s) = (%v, out=%s), want exit 42", tc.stage, err, out)
			}

			published, rerr := ResumeCheckpointPublish(imgDir, CheckpointOpts{
				FilestoreSnapshotDir: snapDir,
				extentSnapshot:       tc.extent,
				automatic:            tc.private,
				ExpectedSandboxID:    "sb-hard-exit",
				ExpectedContainerID:  "c",
			})
			if !published || rerr != nil {
				t.Fatalf("ResumeCheckpointPublish(%s) = (%t, %v), want (true, nil)", tc.name, published, rerr)
			}
			assertReplayedSidecar(t, imgDir, snapDir, tc.private)
			if tc.extent {
				assertCaptureJSONMatchesDisk(t, snapDir, imgDir, false)
			}
			if tc.private {
				// The next publication may fail again. Revalidate the same
				// completed private sidecar instead of trusting its existence.
				opts := CheckpointOpts{automatic: true, FilestoreSnapshotDir: snapDir, extentSnapshot: tc.extent, ExpectedSandboxID: "sb-hard-exit", ExpectedContainerID: "c"}
				if published, err := ResumeCheckpointPublish(imgDir, opts); err != nil || !published {
					t.Fatalf("second private replay = %t, %v", published, err)
				}
				if err := os.WriteFile(filepath.Join(snapDir, "filestores.json"), []byte("{}"), 0600); err != nil {
					t.Fatal(err)
				}
				if _, err := ResumeCheckpointPublish(imgDir, opts); err == nil {
					t.Fatal("accepted modified private sidecar")
				}
				// Match private capture's strict exact-image-fileset contract.
				entries, err := os.ReadDir(imgDir)
				if err != nil {
					t.Fatal(err)
				}
				got := make(map[string]bool, len(entries))
				for _, e := range entries {
					got[e.Name()] = true
				}
				for _, want := range []string{"checkpoint.img", "pages_meta.img", "pages.img", checkpoint.ImageResumePublishReceiptName} {
					if !got[want] {
						t.Fatalf("missing %q in private imgDir %v", want, got)
					}
				}
				if len(got) != 4 {
					t.Fatalf("unexpected entries in private imgDir: %v", got)
				}
			}
		})
	}
}

func TestResumePublishStateTableAndSecurity(t *testing.T) {
	setupStoppedCapture := func(t *testing.T, extent bool) (string, string, *Sandbox) {
		t.Helper()
		resetCheckpointTestHooks(t)
		imgDir, snapDir := t.TempDir(), t.TempDir()
		sb := startFakeCheckpointControlServer(t, &containerManager{
			checkpointFn: func(o *control.SaveOpts) error {
				return simulateSentrySaveFiles(o, 1, extent)
			},
		})
		origPub := publishFileAtFn
		publishFileAtFn = failPublishSidecarEPERM
		err := sb.Checkpoint(&config.Config{}, "c", imgDir, CheckpointOpts{
			Compression:              "none",
			Resume:                   false,
			SkipFilestorePages:       true,
			extentSnapshot:           extent,
			FilestoreSnapshotDir:     snapDir,
			FilestoreSnapshotTargets: []checkpoint.ResourceID{{ContainerName: "c", Path: "/"}},
		})
		publishFileAtFn = origPub
		if !errors.Is(err, syscall.EPERM) {
			t.Fatalf("setup stopping Checkpoint = %v, want EPERM", err)
		}
		return imgDir, snapDir, sb
	}

	t.Run("legacy_v1_receipt_returns_clear_migration_error", func(t *testing.T) {
		resetCheckpointTestHooks(t)
		imgDir, snapDir := t.TempDir(), t.TempDir()
		if err := os.WriteFile(filepath.Join(imgDir, "checkpoint.img"), []byte("state"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(snapDir, "filestores.json.tmp"), []byte("{\"filestores\":[]}\n"), 0600); err != nil {
			t.Fatal(err)
		}
		v1 := `{"version":1,"capture_id":"cap-v1","sandbox_id":"sb","container_id":"c","container_created_at_unix_nano":0,"sandbox_start_time_unix_nano":0,"extent_mode":false,"image_files":{"checkpoint.img":5},"snapshot_files":{},"sidecar_bytes":18}` + "\n"
		for _, p := range []string{
			filepath.Join(imgDir, checkpoint.ImageResumePublishReceiptName),
			filepath.Join(snapDir, checkpoint.SnapshotResumePublishReceiptName),
		} {
			if err := os.WriteFile(p, []byte(v1), 0600); err != nil {
				t.Fatal(err)
			}
		}
		published, err := ResumeCheckpointPublish(imgDir, CheckpointOpts{FilestoreSnapshotDir: snapDir})
		if published || err == nil || !strings.Contains(err.Error(), "legacy version 1") {
			t.Fatalf("ResumeCheckpointPublish(v1) = (%t, %v), want legacy version 1 error", published, err)
		}
	})

	t.Run("equal_length_sidecar_tampering_rejected_by_sha256", func(t *testing.T) {
		imgDir, snapDir, sb := setupStoppedCapture(t, false)
		tmpPath := filepath.Join(snapDir, "filestores.json.tmp")
		orig, err := os.ReadFile(tmpPath)
		if err != nil {
			t.Fatal(err)
		}
		tampered := bytes.Replace(orig, []byte(`"resource_path":"/"`), []byte(`"resource_path":"X"`), 1)
		if len(tampered) != len(orig) || bytes.Equal(tampered, orig) {
			t.Fatalf("failed to build equal-length tampered sidecar")
		}
		// Overwrite in place so (dev, ino) and size remain identical!
		f, err := os.OpenFile(tmpPath, os.O_WRONLY, 0600)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.WriteAt(tampered, 0); err != nil {
			_ = f.Close()
			t.Fatal(err)
		}
		_ = f.Close()

		published, rerr := ResumeCheckpointPublish(imgDir, CheckpointOpts{
			FilestoreSnapshotDir: snapDir,
			ExpectedSandboxID:    sb.ID,
			ExpectedContainerID:  "c",
		})
		if published || rerr == nil || !strings.Contains(rerr.Error(), "sha256") {
			t.Fatalf("ResumeCheckpointPublish(equal-length tamper) = (%t, %v), want sha256 error", published, rerr)
		}
	})

	t.Run("swapped_sidecar_inode_rejected_by_dev_ino", func(t *testing.T) {
		imgDir, snapDir, sb := setupStoppedCapture(t, false)
		tmpPath := filepath.Join(snapDir, "filestores.json.tmp")
		orig, err := os.ReadFile(tmpPath)
		if err != nil {
			t.Fatal(err)
		}
		// Replace filestores.json.tmp with a new inode containing identical bytes.
		altPath := filepath.Join(snapDir, "filestores.alt")
		if err := os.WriteFile(altPath, orig, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(altPath, tmpPath); err != nil {
			t.Fatal(err)
		}
		published, rerr := ResumeCheckpointPublish(imgDir, CheckpointOpts{
			FilestoreSnapshotDir: snapDir,
			ExpectedSandboxID:    sb.ID,
			ExpectedContainerID:  "c",
		})
		if published || rerr == nil || !strings.Contains(rerr.Error(), "identity") {
			t.Fatalf("ResumeCheckpointPublish(swapped sidecar inode) = (%t, %v), want identity error", published, rerr)
		}
	})

	t.Run("single_snap_receipt_rejected_for_both_extent_and_non_extent", func(t *testing.T) {
		for _, extent := range []bool{false, true} {
			t.Run(fmt.Sprintf("extent=%t", extent), func(t *testing.T) {
				imgDir, snapDir, sb := setupStoppedCapture(t, extent)
				if err := os.Rename(filepath.Join(snapDir, "filestores.json.tmp"), filepath.Join(snapDir, "filestores.json")); err != nil {
					t.Fatal(err)
				}
				if err := os.Remove(filepath.Join(imgDir, checkpoint.ImageResumePublishReceiptName)); err != nil {
					t.Fatal(err)
				}
				published, rerr := ResumeCheckpointPublish(imgDir, CheckpointOpts{
					FilestoreSnapshotDir: snapDir,
					extentSnapshot:       extent,
					ExpectedSandboxID:    sb.ID,
					ExpectedContainerID:  "c",
				})
				if published || rerr == nil || !strings.Contains(rerr.Error(), "single-snapshot-receipt") {
					t.Fatalf("ResumeCheckpointPublish(snapReceipt-only, extent=%t) = (%t, %v), want single-snapshot-receipt rejection", extent, published, rerr)
				}
			})
		}
	})

	t.Run("distinct_inode_final_and_tmp_and_single_receipt_with_tmp_rejected", func(t *testing.T) {
		imgDir, snapDir, sb := setupStoppedCapture(t, false)
		tmpBytes, err := os.ReadFile(filepath.Join(snapDir, "filestores.json.tmp"))
		if err != nil {
			t.Fatal(err)
		}
		// Distinct-inode filestores.json alongside filestores.json.tmp must fail.
		if err := os.WriteFile(filepath.Join(snapDir, "filestores.json"), tmpBytes, 0600); err != nil {
			t.Fatal(err)
		}
		published, rerr := ResumeCheckpointPublish(imgDir, CheckpointOpts{
			FilestoreSnapshotDir: snapDir,
			ExpectedSandboxID:    sb.ID,
			ExpectedContainerID:  "c",
		})
		if published || !errors.Is(rerr, fs.ErrExist) {
			t.Fatalf("ResumeCheckpointPublish(distinct inodes) = (%t, %v), want (false, ErrExist)", published, rerr)
		}

		// Replace filestores.json with hard link to tmp, but drop snapReceipt:
		// single-receipt + tmp coexistence must also fail.
		if err := os.Remove(filepath.Join(snapDir, "filestores.json")); err != nil {
			t.Fatal(err)
		}
		if err := os.Link(filepath.Join(snapDir, "filestores.json.tmp"), filepath.Join(snapDir, "filestores.json")); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(filepath.Join(snapDir, checkpoint.SnapshotResumePublishReceiptName)); err != nil {
			t.Fatal(err)
		}
		published, rerr = ResumeCheckpointPublish(imgDir, CheckpointOpts{
			FilestoreSnapshotDir: snapDir,
			ExpectedSandboxID:    sb.ID,
			ExpectedContainerID:  "c",
		})
		if published || rerr == nil {
			t.Fatalf("ResumeCheckpointPublish(single-receipt + hardlink tmp) = (%t, %v), want error", published, rerr)
		}
	})

	t.Run("conflict_capture_json_preserves_stale_capture_json_tmp", func(t *testing.T) {
		imgDir, snapDir, sb := setupStoppedCapture(t, true)
		capPath := filepath.Join(snapDir, "capture.json")
		capTmpPath := filepath.Join(snapDir, "capture.json.tmp")
		if err := os.WriteFile(capPath, []byte(`{"snapshot_id":"WRONG","images":{}}`+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(capTmpPath, []byte("stale-tmp-bytes"), 0600); err != nil {
			t.Fatal(err)
		}
		published, rerr := ResumeCheckpointPublish(imgDir, CheckpointOpts{
			FilestoreSnapshotDir: snapDir,
			extentSnapshot:       true,
			ExpectedSandboxID:    sb.ID,
			ExpectedContainerID:  "c",
		})
		if published || rerr == nil {
			t.Fatalf("ResumeCheckpointPublish(conflicting capture.json) = (%t, %v), want error", published, rerr)
		}
		if b, err := os.ReadFile(capTmpPath); err != nil || string(b) != "stale-tmp-bytes" {
			t.Fatalf("capture.json.tmp modified/deleted on capture.json conflict: %q %v", b, err)
		}
	})

	t.Run("non_extent_rejects_preexisting_capture_files_symmetrically", func(t *testing.T) {
		for _, fname := range []string{"capture.json", "capture.json.tmp"} {
			t.Run(fname, func(t *testing.T) {
				resetCheckpointTestHooks(t)
				imgDir, snapDir := t.TempDir(), t.TempDir()
				if err := os.WriteFile(filepath.Join(snapDir, fname), []byte("preexisting"), 0600); err != nil {
					t.Fatal(err)
				}
				var rpcCalls atomic.Int32
				sb := startFakeCheckpointControlServer(t, &containerManager{
					checkpointFn: func(*control.SaveOpts) error { rpcCalls.Add(1); return nil },
				})
				err := sb.Checkpoint(&config.Config{}, "c", imgDir, CheckpointOpts{
					Compression:              "none",
					Resume:                   false,
					SkipFilestorePages:       true,
					extentSnapshot:           false,
					FilestoreSnapshotDir:     snapDir,
					FilestoreSnapshotTargets: []checkpoint.ResourceID{{ContainerName: "c", Path: "/"}},
				})
				if !errors.Is(err, fs.ErrExist) || rpcCalls.Load() != 0 {
					t.Fatalf("Checkpoint(non-extent + %s) = %v (rpc=%d), want ErrExist & 0 RPC", fname, err, rpcCalls.Load())
				}
			})
		}
	})

	t.Run("capture_json_hardlink_unlink_fail_leave_running_vs_stopping", func(t *testing.T) {
		for _, leaveRunning := range []bool{true, false} {
			t.Run(fmt.Sprintf("leaveRunning=%t", leaveRunning), func(t *testing.T) {
				resetCheckpointTestHooks(t)
				imgDir, snapDir := t.TempDir(), t.TempDir()
				sb := startFakeCheckpointControlServer(t, &containerManager{
					checkpointFn: func(o *control.SaveOpts) error {
						return simulateSentrySaveFiles(o, 1, true)
					},
				})
				origRenameat2 := renameat2AtNoReplace
				origUnlink := unlinkatAtFn
				renameat2AtNoReplace = func(dirFD int, oldName, newName string) error {
					if newName == "capture.json" {
						return unix.ENOSYS
					}
					return origRenameat2(dirFD, oldName, newName)
				}
				failOnce := true
				unlinkatAtFn = func(dirFD int, name string) error {
					if name == "capture.json.tmp" && failOnce {
						failOnce = false
						return syscall.EPERM
					}
					return origUnlink(dirFD, name)
				}

				err := sb.Checkpoint(&config.Config{}, "c", imgDir, CheckpointOpts{
					Compression:              "none",
					Resume:                   leaveRunning,
					SkipFilestorePages:       true,
					extentSnapshot:           true,
					FilestoreSnapshotDir:     snapDir,
					FilestoreSnapshotTargets: []checkpoint.ResourceID{{ContainerName: "c", Path: "/"}},
				})
				if !errors.Is(err, syscall.EPERM) {
					t.Fatalf("Checkpoint(capture link-ok/unlink-fail, resume=%t) = %v, want EPERM", leaveRunning, err)
				}
				renameat2AtNoReplace = origRenameat2
				unlinkatAtFn = origUnlink

				if leaveRunning {
					// Both capture.json and capture.json.tmp must be rolled back so same-dir retry succeeds.
					for _, gone := range []string{"capture.json", "capture.json.tmp", "filestores.json", "filestores.json.tmp"} {
						if _, serr := os.Lstat(filepath.Join(snapDir, gone)); !errors.Is(serr, fs.ErrNotExist) {
							t.Fatalf("leave-running left %s behind after capture unlink failure: %v", gone, serr)
						}
					}
					if err := sb.Checkpoint(&config.Config{}, "c", imgDir, CheckpointOpts{
						Compression:              "none",
						Resume:                   true,
						SkipFilestorePages:       true,
						extentSnapshot:           true,
						FilestoreSnapshotDir:     snapDir,
						FilestoreSnapshotTargets: []checkpoint.ResourceID{{ContainerName: "c", Path: "/"}},
					}); err != nil {
						t.Fatalf("leave-running same-dir retry failed: %v", err)
					}
				} else {
					// Stopping must preserve capture.json + same-inode capture.json.tmp, and --resume-publish cleans alias & finishes!
					if _, serr := os.Stat(filepath.Join(snapDir, "capture.json")); serr != nil {
						t.Fatalf("stopping removed published capture.json: %v", serr)
					}
					published, rerr := ResumeCheckpointPublish(imgDir, CheckpointOpts{
						FilestoreSnapshotDir: snapDir,
						extentSnapshot:       true,
						ExpectedSandboxID:    sb.ID,
						ExpectedContainerID:  "c",
					})
					if !published || rerr != nil {
						t.Fatalf("stopping ResumeCheckpointPublish after capture link-ok/unlink-fail = (%t, %v), want (true, nil)", published, rerr)
					}
					if _, serr := os.Lstat(filepath.Join(snapDir, "capture.json.tmp")); !errors.Is(serr, fs.ErrNotExist) {
						t.Fatalf("capture.json.tmp alias still present after resume: %v", serr)
					}
					assertCaptureJSONMatchesDisk(t, snapDir, imgDir, false)
				}
			})
		}
	})

	t.Run("first_receipt_unlink_failure_preserves_image_receipt_and_recovers", func(t *testing.T) {
		resetCheckpointTestHooks(t)
		imgDir, snapDir := t.TempDir(), t.TempDir()
		sb := startFakeCheckpointControlServer(t, &containerManager{
			checkpointFn: func(o *control.SaveOpts) error {
				return simulateSentrySaveFiles(o, 1, false)
			},
		})
		origUnlinkRec := unlinkReceiptAtFn
		unlinkReceiptAtFn = func(dirFD int, name, displayPath string, dev, ino uint64) error {
			if name == checkpoint.SnapshotResumePublishReceiptName {
				return syscall.EPERM
			}
			return origUnlinkRec(dirFD, name, displayPath, dev, ino)
		}
		err := sb.Checkpoint(&config.Config{}, "c", imgDir, CheckpointOpts{
			Compression:              "none",
			Resume:                   false,
			SkipFilestorePages:       true,
			FilestoreSnapshotDir:     snapDir,
			FilestoreSnapshotTargets: []checkpoint.ResourceID{{ContainerName: "c", Path: "/"}},
		})
		unlinkReceiptAtFn = origUnlinkRec
		if !errors.Is(err, syscall.EPERM) {
			t.Fatalf("Checkpoint(snap receipt unlink EPERM) = %v, want EPERM", err)
		}
		// Both receipts must still exist because snap receipt failed first and stopped.
		for _, rp := range []string{
			filepath.Join(snapDir, checkpoint.SnapshotResumePublishReceiptName),
			filepath.Join(imgDir, checkpoint.ImageResumePublishReceiptName),
		} {
			if _, serr := os.Stat(rp); serr != nil {
				t.Fatalf("receipt %s unexpectedly removed on first-receipt unlink error: %v", rp, serr)
			}
		}
		// Retry via ResumeCheckpointPublish completes cleanly.
		published, rerr := ResumeCheckpointPublish(imgDir, CheckpointOpts{
			FilestoreSnapshotDir: snapDir,
			ExpectedSandboxID:    sb.ID,
			ExpectedContainerID:  "c",
		})
		if !published || rerr != nil {
			t.Fatalf("ResumeCheckpointPublish retry = (%t, %v), want (true, nil)", published, rerr)
		}
		for _, rp := range []string{
			filepath.Join(snapDir, checkpoint.SnapshotResumePublishReceiptName),
			filepath.Join(imgDir, checkpoint.ImageResumePublishReceiptName),
		} {
			if _, serr := os.Lstat(rp); !errors.Is(serr, fs.ErrNotExist) {
				t.Fatalf("receipt %s left after retry: %v", rp, serr)
			}
		}
	})
}

func TestLocalCaptureReservedMarker(t *testing.T) {
	resetCheckpointTestHooks(t)
	called := false
	checkpointCallFn = func(_ *Sandbox, _ string, _, _ any) error {
		called = true
		return urpc.RemoteError{Message: "stop-after-open"}
	}
	sb := &Sandbox{ID: "reserved"}
	for _, kind := range []string{"file", "directory", "symlink"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			marker := filepath.Join(dir, "memory-delta.json")
			var err error
			switch kind {
			case "file":
				err = os.WriteFile(marker, []byte("keep"), 0600)
			case "directory":
				err = os.Mkdir(marker, 0700)
			case "symlink":
				err = os.Symlink("missing", marker)
			}
			if err != nil {
				t.Fatal(err)
			}
			before, err := os.Stat(dir)
			if err != nil {
				t.Fatal(err)
			}
			for _, opts := range []CheckpointOpts{
				{Compression: "none"},
				{Compression: "flate-best-speed", Resume: true},
				{Compression: "none", generation: "G1", Resume: true},
				{Compression: "none", SplitFSCheckpointPaths: []string{"fs/=/"}},
			} {
				if err := sb.Checkpoint(&config.Config{CheckpointMode: "incremental"}, "c", dir, opts); !errors.Is(err, fs.ErrExist) || called {
					t.Fatalf("checkpoint %+v returned %v, RPC called %t", opts, err, called)
				}
			}
			if _, err := openFSCheckpointLocalFiles(dir, "fs/", os.O_CREATE|os.O_EXCL|os.O_RDWR, false); !errors.Is(err, fs.ErrExist) {
				t.Fatalf("FS-only save returned %v", err)
			}
			args := &Args{Spec: &specs.Spec{Annotations: map[string]string{"dev.gvisor.internal.checkpoint.path": dir}}}
			var donations donation.Agency
			defer donations.Close()
			if err := sb.maybeConfigureSandboxProcessForWorkloadTriggerSave(&config.Config{}, args, exec.Command("/bin/true"), &donations); !errors.Is(err, fs.ErrExist) {
				t.Fatalf("annotation save returned %v", err)
			}
			after, err := os.Stat(dir)
			if err != nil || !after.ModTime().Equal(before.ModTime()) {
				t.Fatalf("capture changed directory: %v", err)
			}
		})
	}
	for _, prefix := range []string{"memory-delta.json/", "memory-delta.json", "memory-delta-backup/", "runsc/", "runsc", "runsc-backup/"} {
		called = false
		dir := t.TempDir()
		opts := CheckpointOpts{Compression: "none", SplitFSCheckpointPaths: []string{prefix + "=/"}}
		err := sb.Checkpoint(&config.Config{}, "c", dir, opts)
		if err == nil || called != (prefix != "memory-delta.json/" && prefix != "runsc/") {
			t.Fatalf("prefix %q returned %v, RPC called %t", prefix, err, called)
		}
		if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
			t.Fatalf("prefix %q left %v, %v", prefix, entries, err)
		}
	}
}

func TestCompressedSaveReservesSplitPageNames(t *testing.T) {
	resetCheckpointTestHooks(t)
	checkpointCallFn = func(*Sandbox, string, any, any) error {
		t.Fatal("stopping RPC attempted for a mixed image")
		return nil
	}
	for _, name := range []string{"pages_meta.img", "pages.img"} {
		t.Run(name, func(t *testing.T) {
			sb := &Sandbox{ID: "full"}
			dir := t.TempDir()
			opts := CheckpointOpts{Compression: "flate-best-speed"}
			path := filepath.Join(dir, name)
			if err := os.WriteFile(path, []byte("keep"), 0600); err != nil {
				t.Fatal(err)
			}
			if err := sb.Checkpoint(&config.Config{}, sb.ID, dir, opts); !errors.Is(err, fs.ErrExist) {
				t.Fatalf("stale file: %v", err)
			}
			if data, err := os.ReadFile(path); err != nil || string(data) != "keep" {
				t.Fatalf("changed existing file: %q, %v", data, err)
			}
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			opts.SplitFSCheckpointPaths = []string{name + "/=/"}
			if err := sb.Checkpoint(&config.Config{}, sb.ID, dir, opts); err == nil {
				t.Fatal("accepted split-FS directory at a reserved page filename")
			}
			if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
				t.Fatalf("unexpected files: %v, %v", entries, err)
			}
		})
	}
}

func TestCheckpointNamespaces(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "runsc"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := CheckLocalCapture(dir, nil); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("flat save with reserved directory: %v", err)
	}
	if err := checkIncrementalLayout(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "checkpoint.img"), []byte("flat"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := checkIncrementalLayout(dir); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("mixed checkpoint layout: %v", err)
	}
}
