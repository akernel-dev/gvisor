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
	"io"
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
	"gvisor.dev/gvisor/pkg/urpc"
	"gvisor.dev/gvisor/runsc/config"
)

func TestCheckpointRenameNoReplaceFallback(t *testing.T) {
	for _, fallbackErr := range []unix.Errno{unix.ENOSYS, unix.EINVAL, unix.EOPNOTSUPP} {
		t.Run(fallbackErr.Error(), func(t *testing.T) {
			t.Run("existing_destination_conflict", func(t *testing.T) {
				resetCheckpointTestHooks(t)
				dir := t.TempDir()
				oldPath := filepath.Join(dir, "filestores.json.tmp")
				newPath := filepath.Join(dir, "filestores.json")
				if err := os.WriteFile(oldPath, []byte("new-data"), 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(newPath, []byte("existing-data"), 0600); err != nil {
					t.Fatal(err)
				}
				dirFD, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
				if err != nil {
					t.Fatal(err)
				}
				defer unix.Close(dirFD)
				renameat2AtNoReplace = func(int, string, string) error { return fallbackErr }
				published, err := publishFileAtNoReplace(dirFD, "filestores.json.tmp", "filestores.json", oldPath, newPath)
				if published || !errors.Is(err, os.ErrExist) {
					t.Fatalf("publishFileAtNoReplace = (%t, %v), want (false, ErrExist)", published, err)
				}
				if b, rerr := os.ReadFile(newPath); rerr != nil || string(b) != "existing-data" {
					t.Fatalf("destination overwritten: %q %v", b, rerr)
				}
			})

			t.Run("success_publishes_and_unlinks_tmp", func(t *testing.T) {
				resetCheckpointTestHooks(t)
				dir := t.TempDir()
				oldPath := filepath.Join(dir, "filestores.json.tmp")
				newPath := filepath.Join(dir, "filestores.json")
				if err := os.WriteFile(oldPath, []byte("new-data"), 0600); err != nil {
					t.Fatal(err)
				}
				dirFD, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
				if err != nil {
					t.Fatal(err)
				}
				defer unix.Close(dirFD)
				renameat2AtNoReplace = func(int, string, string) error { return fallbackErr }
				published, err := publishFileAtNoReplace(dirFD, "filestores.json.tmp", "filestores.json", oldPath, newPath)
				if !published || err != nil {
					t.Fatalf("publishFileAtNoReplace = (%t, %v), want (true, nil)", published, err)
				}
				if b, rerr := os.ReadFile(newPath); rerr != nil || string(b) != "new-data" {
					t.Fatalf("published bytes = %q %v, want new-data", b, rerr)
				}
				if _, serr := os.Lstat(oldPath); !errors.Is(serr, fs.ErrNotExist) {
					t.Fatalf("temp sidecar not unlinked: %v", serr)
				}
			})

			t.Run("post_link_remove_tmp_failure_preserves_published_and_syncs_dir", func(t *testing.T) {
				for _, failDirSync := range []bool{false, true} {
					t.Run(fmt.Sprintf("dirSyncFail=%t", failDirSync), func(t *testing.T) {
						resetCheckpointTestHooks(t)
						cm := &containerManager{
							checkpointFn: func(o *control.SaveOpts) error {
								return simulateSentrySaveFiles(o, 1, true)
							},
						}
						sb := startFakeCheckpointControlServer(t, cm)
						imgDir, snapDir := t.TempDir(), t.TempDir()
						origRenameat2 := renameat2AtNoReplace
						renameat2AtNoReplace = func(dirFD int, oldName, newName string) error {
							if newName == "filestores.json" {
								return fallbackErr
							}
							return origRenameat2(dirFD, oldName, newName)
						}
						origUnlink := unlinkatAtFn
						unlinkatAtFn = func(dirFD int, name string) error {
							if name == "filestores.json.tmp" {
								return syscall.EPERM
							}
							return origUnlink(dirFD, name)
						}
						syncCalls := 0
						origSyncDir := syncDirFDFn
						syncDirFDFn = func(dirFD int, dir string) error {
							syncCalls++
							if failDirSync {
								return syscall.EIO
							}
							return origSyncDir(dirFD, dir)
						}

						fsFile, tmpFile := openTestSnapshotFiles(t, snapDir)
						err := sb.Checkpoint(&config.Config{}, "c", imgDir, CheckpointOpts{
							Compression:              "none",
							Resume:                   false,
							SkipFilestorePages:       true,
							ExtentSnapshot:           true,
							FilestoreSnapshotDir:     snapDir,
							FilestoreSnapshotTargets: []checkpoint.ResourceID{{ContainerName: "c", Path: "/"}},
							FilestoreSnapshotFiles:   []*os.File{fsFile},
							FilestoreSidecarFile:     tmpFile,
						})
						if !errors.Is(err, syscall.EPERM) {
							t.Fatalf("Checkpoint = %v, want EPERM", err)
						}
						if failDirSync && !errors.Is(err, syscall.EIO) {
							t.Fatalf("Checkpoint = %v, want joined EPERM+EIO", err)
						}
						if syncCalls != 1 {
							t.Fatalf("syncFilestoreSnapshotDir calls = %d, want 1", syncCalls)
						}
						if !sb.Checkpointed {
							t.Fatal("Checkpointed not set after hard-link publication succeeded")
						}
						assertCaptureJSONMatchesDisk(t, snapDir, imgDir, false)
					})
				}
			})
		})
	}
}

// TestCheckpointStoppingPostCoreAuxiliaryFailurePreservesCore verifies P1-1
// and P2-2 end to end through the exact production function
// checkpoint.WritePostCoreFilestoreMetadata (invoked by Kernel.saveToLocked):
// any failure during receipt Write/Sync/Close (including after the second
// receipt is fully written or synced) leaves filestores.json.tmp at 0 bytes on
// disk, and a sidecar sync failure truncates filestores.json.tmp to 0 bytes.
// Feeding those exact on-disk files directly into ResumeCheckpointPublish
// deterministically rejects publication (hitting the exact size mismatch on
// EOF) across both delivered structured replies and dropped EOF replies, while
// preserving core files + clones and keeping sb.Checkpointed == false. A true
// core save failure (RemoteError, CoreSaved=false) still cleans up all partial
// files, and a zero-mount post-core failure is also covered.
func TestCheckpointStoppingPostCoreAuxiliaryFailurePreservesCore(t *testing.T) {
	writeCoreAndBuildTarget := func(o *control.SaveOpts, firstReceiptReadOnlyPath string) ([]checkpoint.FilestoreSidecarEntry, *checkpoint.ResumePublishTarget, func(), error) {
		if _, err := o.Files[0].WriteString("complete-state-image"); err != nil {
			return nil, nil, nil, err
		}
		imgStatFiles := map[string]*os.File{"checkpoint.img": o.Files[0]}
		if o.HavePagesFile {
			if _, err := o.Files[1].WriteString("complete-pages-meta"); err != nil {
				return nil, nil, nil, err
			}
			imgStatFiles["pages_meta.img"] = o.Files[1]
			if _, err := o.Files[2].Write(bytes.Repeat([]byte("P"), checkpointPageSize)); err != nil {
				return nil, nil, nil, err
			}
			imgStatFiles["pages.img"] = o.Files[2]
		}
		snapStatFiles := make(map[string]*os.File, len(o.FilestoreSnapshot))
		var entries []checkpoint.FilestoreSidecarEntry
		for _, target := range o.FilestoreSnapshot {
			fsData := "complete-filestore-clone"
			fsFile := o.Files[target.FDIndex]
			if _, err := fsFile.WriteString(fsData); err != nil {
				return nil, nil, nil, err
			}
			if _, err := fsFile.Seek(0, io.SeekStart); err != nil {
				return nil, nil, nil, err
			}
			fp, err := checkpoint.FingerprintFile(fsFile)
			if err != nil {
				return nil, nil, nil, err
			}
			entries = append(entries, checkpoint.FilestoreSidecarEntry{
				File:              target.Name,
				ResourceContainer: target.ResourceID.ContainerName,
				ResourcePath:      target.ResourceID.Path,
				SizeBytes:         uint64(len(fsData)),
				Fingerprint:       fp,
			})
			snapStatFiles[target.Name] = fsFile
		}

		var imgReceiptFile *os.File
		if firstReceiptReadOnlyPath != "" {
			f, err := os.OpenFile(firstReceiptReadOnlyPath, os.O_RDONLY, 0600)
			if err != nil {
				return nil, nil, nil, err
			}
			imgReceiptFile = f
		} else {
			dupFD, err := unix.Dup(int(o.Files[o.ResumePublish.ImageReceiptFDIndex].Fd()))
			if err != nil {
				return nil, nil, nil, err
			}
			imgReceiptFile = os.NewFile(uintptr(dupFD), "img-receipt")
		}
		snapDupFD, err := unix.Dup(int(o.Files[o.ResumePublish.SnapshotReceiptFDIndex].Fd()))
		if err != nil {
			_ = imgReceiptFile.Close()
			return nil, nil, nil, err
		}
		target := &checkpoint.ResumePublishTarget{
			CaptureID:                  o.ResumePublish.CaptureID,
			SandboxID:                  o.ResumePublish.SandboxID,
			ContainerID:                o.ResumePublish.ContainerID,
			ContainerCreatedAtUnixNano: o.ResumePublish.ContainerCreatedAtUnixNano,
			SandboxStartTimeUnixNano:   o.ResumePublish.SandboxStartTimeUnixNano,
			ExtentMode:                 o.ResumePublish.ExtentMode,
			ExtentPublisher:            o.ResumePublish.ExtentPublisher,
			SnapshotID:                 o.ResumePublish.SnapshotID,
			ImageReceipt:               imgReceiptFile,
			SnapshotReceipt:            os.NewFile(uintptr(snapDupFD), "snap-receipt"),
			ImageStatFiles:             imgStatFiles,
			SnapshotStatFiles:          snapStatFiles,
		}
		cleanupTarget := func() {
			if target.ImageReceipt != nil {
				_ = target.ImageReceipt.Close()
			}
			if target.SnapshotReceipt != nil {
				_ = target.SnapshotReceipt.Close()
			}
		}
		return entries, target, cleanupTarget, nil
	}

	type failPoint struct {
		name               string
		bothReceiptsOnDisk bool
		firstReadOnly      bool
		installHooks       func() func()
		wantSizeMismatch   bool
	}
	failPoints := []failPoint{
		{
			name:          "first_receipt_write_fail",
			firstReadOnly: true,
			installHooks:  func() func() { return func() {} },
		},
		{
			name:               "second_receipt_full_write_then_sync_fail",
			bothReceiptsOnDisk: true,
			wantSizeMismatch:   true,
			installHooks: func() func() {
				var calls atomic.Int32
				return checkpoint.SetPostCoreWriteHooksForTest(
					func(f *os.File) error {
						if calls.Add(1) == 2 {
							return syscall.ENOSPC
						}
						return f.Sync()
					},
					nil,
					nil,
				)
			},
		},
		{
			name:               "second_receipt_full_write_and_sync_then_close_fail",
			bothReceiptsOnDisk: true,
			wantSizeMismatch:   true,
			installHooks: func() func() {
				var calls atomic.Int32
				return checkpoint.SetPostCoreWriteHooksForTest(
					nil,
					func(f *os.File) error {
						err := f.Close()
						if calls.Add(1) == 2 {
							return syscall.EIO
						}
						return err
					},
					nil,
				)
			},
		},
		{
			name:               "deferred_sidecar_sync_fail",
			bothReceiptsOnDisk: true,
			wantSizeMismatch:   true,
			installHooks: func() func() {
				var calls atomic.Int32
				return checkpoint.SetPostCoreWriteHooksForTest(
					nil,
					nil,
					func(f *os.File) error {
						if calls.Add(1) == 1 {
							return syscall.ENOSPC
						}
						return f.Sync()
					},
				)
			},
		},
	}

	for _, fp := range failPoints {
		for _, dropReply := range []bool{false, true} {
			mode := "reply_delivered"
			if dropReply {
				mode = "reply_dropped_eof"
			}
			t.Run(fp.name+"/"+mode, func(t *testing.T) {
				resetCheckpointTestHooks(t)
				imgDir, snapDir := t.TempDir(), t.TempDir()
				runProductionPostCore := func(o *control.SaveOpts) (*checkpoint.PostCoreSaveError, error) {
					roPath := ""
					if fp.firstReadOnly {
						roPath = filepath.Join(imgDir, checkpoint.ImageResumePublishReceiptName)
					}
					entries, target, closeTarget, err := writeCoreAndBuildTarget(o, roPath)
					if err != nil {
						return nil, err
					}
					defer closeTarget()
					restoreHooks := fp.installHooks()
					defer restoreHooks()

					// Call the EXACT production function used by Kernel.saveToLocked.
					metaErr := checkpoint.WritePostCoreFilestoreMetadata(o.Files[o.FilestoreSidecarFDIndex], entries, target)
					var pce *checkpoint.PostCoreSaveError
					if !errors.As(metaErr, &pce) || pce.SidecarWritten {
						return nil, fmt.Errorf("WritePostCoreFilestoreMetadata = %v, want *PostCoreSaveError{SidecarWritten:false}", metaErr)
					}
					return pce, nil
				}

				var sb *Sandbox
				if dropReply {
					sb = &Sandbox{ID: "sb-postcore"}
					checkpointCallFn = func(_ *Sandbox, _ string, arg, _ any) error {
						if _, err := runProductionPostCore(arg.(*control.SaveOpts)); err != nil {
							return err
						}
						return io.ErrUnexpectedEOF
					}
				} else {
					cm := &containerManager{
						checkpointResultFn: func(o *control.SaveOpts, res *control.SaveResult) error {
							pce, err := runProductionPostCore(o)
							if err != nil {
								return err
							}
							res.CoreSaved = true
							res.SidecarWritten = pce.SidecarWritten
							res.PostSaveError = pce.Error()
							return nil
						},
					}
					sb = startFakeCheckpointControlServer(t, cm)
				}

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
				if err == nil {
					t.Fatal("Checkpoint succeeded despite post-core auxiliary failure")
				}
				if sb.Checkpointed {
					t.Fatal("sb.Checkpointed set despite post-core auxiliary failure")
				}

				// Core capture files MUST be preserved in every case!
				for _, p := range []string{
					filepath.Join(imgDir, "checkpoint.img"),
					filepath.Join(imgDir, "pages_meta.img"),
					filepath.Join(imgDir, "pages.img"),
					filepath.Join(snapDir, "filestore-0"),
				} {
					if fi, serr := os.Stat(p); serr != nil || fi.Size() == 0 {
						t.Fatalf("core capture artifact %s was deleted or empty: %v", p, serr)
					}
				}
				if _, serr := os.Lstat(filepath.Join(snapDir, "filestores.json")); !errors.Is(serr, fs.ErrNotExist) {
					t.Fatalf("filestores.json must not be published on post-core metadata failure: %v", serr)
				}
				if !dropReply {
					// Delivered structured error removes incomplete receipts and
					// filestores.json.tmp (SidecarWritten=false).
					for _, rp := range []string{
						filepath.Join(imgDir, checkpoint.ImageResumePublishReceiptName),
						filepath.Join(snapDir, checkpoint.SnapshotResumePublishReceiptName),
						filepath.Join(snapDir, "filestores.json.tmp"),
					} {
						if _, serr := os.Lstat(rp); !errors.Is(serr, fs.ErrNotExist) {
							t.Fatalf("incomplete auxiliary file %s left behind on structured post-core error: %v", rp, serr)
						}
					}
				} else {
					// Dropped EOF reply preserves everything until terminal state
					// is distinguishable; filestores.json.tmp MUST be 0 bytes on disk
					// even when both receipts are byte-identical!
					tmpInfo, serr := os.Stat(filepath.Join(snapDir, "filestores.json.tmp"))
					if serr != nil || tmpInfo.Size() != 0 {
						t.Fatalf("filestores.json.tmp after %s+EOF = (%v, %v), want 0 bytes", fp.name, tmpInfo, serr)
					}
					if fp.bothReceiptsOnDisk {
						b1, err1 := os.ReadFile(filepath.Join(imgDir, checkpoint.ImageResumePublishReceiptName))
						b2, err2 := os.ReadFile(filepath.Join(snapDir, checkpoint.SnapshotResumePublishReceiptName))
						if err1 != nil || err2 != nil || len(b1) == 0 || !bytes.Equal(b1, b2) {
							t.Fatalf("expected non-empty byte-identical receipts on disk for %s+EOF: len=%d/%d err=%v/%v", fp.name, len(b1), len(b2), err1, err2)
						}
					}
				}
				// Feed the EXACT files produced by WritePostCoreFilestoreMetadata
				// into ResumeCheckpointPublish: it MUST reject publication!
				published, rerr := ResumeCheckpointPublish(imgDir, CheckpointOpts{FilestoreSnapshotDir: snapDir})
				if rerr == nil || published {
					t.Fatalf("ResumeCheckpointPublish published capture after %s/%s: published=%t err=%v", fp.name, mode, published, rerr)
				}
				if dropReply && fp.wantSizeMismatch && !strings.Contains(rerr.Error(), "size 0 does not match completion receipt") {
					t.Fatalf("ResumeCheckpointPublish(%s/EOF) err = %v, want exact sidecar size-0 mismatch", fp.name, rerr)
				}
				if _, serr := os.Lstat(filepath.Join(snapDir, "filestores.json")); !errors.Is(serr, fs.ErrNotExist) {
					t.Fatalf("ResumeCheckpointPublish created filestores.json after %s/%s: %v", fp.name, mode, serr)
				}
				for _, p := range []string{
					filepath.Join(imgDir, "checkpoint.img"),
					filepath.Join(snapDir, "filestore-0"),
				} {
					if fi, serr := os.Stat(p); serr != nil || fi.Size() == 0 {
						t.Fatalf("core/clone %s missing after rejected ResumeCheckpointPublish: %v", p, serr)
					}
				}
			})
		}
	}

	// Zero-mount control through the exact production function + EOF:
	// 2nd receipt Sync fails with zero filestore mounts -> receipts identical,
	// filestores.json.tmp stays 0 bytes, ResumeCheckpointPublish rejects with
	// exact size-0 mismatch while preserving core checkpoint files.
	t.Run("zero_mount_second_receipt_sync_fail_reply_dropped_eof", func(t *testing.T) {
		resetCheckpointTestHooks(t)
		imgDir, snapDir := t.TempDir(), t.TempDir()
		sb := &Sandbox{ID: "sb-zero-postcore"}
		checkpointCallFn = func(_ *Sandbox, _ string, arg, _ any) error {
			o := arg.(*control.SaveOpts)
			entries, target, closeTarget, err := writeCoreAndBuildTarget(o, "")
			if err != nil {
				return err
			}
			defer closeTarget()
			var calls atomic.Int32
			restoreHooks := checkpoint.SetPostCoreWriteHooksForTest(
				func(f *os.File) error {
					if calls.Add(1) == 2 {
						return syscall.ENOSPC
					}
					return f.Sync()
				},
				nil,
				nil,
			)
			defer restoreHooks()
			metaErr := checkpoint.WritePostCoreFilestoreMetadata(o.Files[o.FilestoreSidecarFDIndex], entries, target)
			var pce *checkpoint.PostCoreSaveError
			if !errors.As(metaErr, &pce) || pce.SidecarWritten {
				return fmt.Errorf("WritePostCoreFilestoreMetadata = %v, want *PostCoreSaveError{SidecarWritten:false}", metaErr)
			}
			return io.ErrUnexpectedEOF
		}

		tmpFile, err := os.OpenFile(filepath.Join(snapDir, "filestores.json.tmp"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			t.Fatal(err)
		}
		err = sb.Checkpoint(&config.Config{}, "c", imgDir, CheckpointOpts{
			Compression:          "none",
			Resume:               false,
			SkipFilestorePages:   true,
			FilestoreSnapshotDir: snapDir,
			FilestoreSidecarFile: tmpFile,
		})
		if err == nil {
			t.Fatal("expected EOF error")
		}
		if sb.Checkpointed {
			t.Fatal("sb.Checkpointed unexpectedly set")
		}
		b1, err1 := os.ReadFile(filepath.Join(imgDir, checkpoint.ImageResumePublishReceiptName))
		b2, err2 := os.ReadFile(filepath.Join(snapDir, checkpoint.SnapshotResumePublishReceiptName))
		if err1 != nil || err2 != nil || len(b1) == 0 || !bytes.Equal(b1, b2) {
			t.Fatalf("expected non-empty byte-identical zero-mount receipts: len=%d/%d err=%v/%v", len(b1), len(b2), err1, err2)
		}
		tmpInfo, serr := os.Stat(filepath.Join(snapDir, "filestores.json.tmp"))
		if serr != nil || tmpInfo.Size() != 0 {
			t.Fatalf("zero-mount filestores.json.tmp size = (%v, %v), want 0", tmpInfo, serr)
		}
		published, rerr := ResumeCheckpointPublish(imgDir, CheckpointOpts{FilestoreSnapshotDir: snapDir})
		if published || rerr == nil || !strings.Contains(rerr.Error(), "size 0 does not match completion receipt") {
			t.Fatalf("ResumeCheckpointPublish(zero-mount 2nd sync fail+EOF) = (%t, %v), want size-0 mismatch", published, rerr)
		}
		if _, serr := os.Lstat(filepath.Join(snapDir, "filestores.json")); !errors.Is(serr, fs.ErrNotExist) {
			t.Fatalf("filestores.json created on rejected zero-mount capture: %v", serr)
		}
		if fi, serr := os.Stat(filepath.Join(imgDir, "checkpoint.img")); serr != nil || fi.Size() == 0 {
			t.Fatalf("zero-mount checkpoint.img missing: %v", serr)
		}
	})

	// Control case: a true core save failure (RemoteError, CoreSaved=false)
	// through real uRPC still cleans up all invalid/incomplete artifacts.
	t.Run("true_core_save_failure_remote_error_cleans_up", func(t *testing.T) {
		resetCheckpointTestHooks(t)
		cm := &containerManager{
			checkpointResultFn: func(o *control.SaveOpts, _ *control.SaveResult) error {
				_, _ = o.Files[0].WriteString("partial-header-only")
				return errors.New("ENOSPC during core kernel save")
			},
		}
		sb := startFakeCheckpointControlServer(t, cm)
		imgDir, snapDir := t.TempDir(), t.TempDir()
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
		if err == nil {
			t.Fatal("expected RemoteError")
		}
		for _, p := range []string{
			filepath.Join(imgDir, "checkpoint.img"),
			filepath.Join(imgDir, "pages_meta.img"),
			filepath.Join(imgDir, "pages.img"),
			filepath.Join(imgDir, checkpoint.ImageResumePublishReceiptName),
			filepath.Join(snapDir, "filestore-0"),
			filepath.Join(snapDir, "filestores.json.tmp"),
			filepath.Join(snapDir, checkpoint.SnapshotResumePublishReceiptName),
		} {
			if _, serr := os.Lstat(p); !errors.Is(serr, fs.ErrNotExist) {
				t.Errorf("core-save RemoteError left partial file %s: %v", p, serr)
			}
		}
	})
}

// TestCheckpointStoppingTooManyFilesRealURPCCleansUp verifies P2-1 using a real
// controlserver + urpc.Client.Call: when the donated FD count exceeds urpc's
// 128-FD limit (123 filestores + 3 split-page files + 1 sidecar + 2 receipts =
// 129 FDs), Client.Call returns urpc.ErrTooManyFiles before writing a single
// byte, so callWithSendStatus classifies it as rpcNotSentError and cleans up
// every empty file without leaving O_EXCL conflicts.
func TestCheckpointStoppingTooManyFilesRealURPCCleansUp(t *testing.T) {
	resetCheckpointTestHooks(t)
	var rpcCalls atomic.Int32
	cm := &containerManager{
		checkpointFn: func(*control.SaveOpts) error {
			rpcCalls.Add(1)
			return nil
		},
	}
	sb := startFakeCheckpointControlServer(t, cm)
	imgDir, snapDir := t.TempDir(), t.TempDir()

	const numFilestores = 123
	targets := make([]checkpoint.ResourceID, numFilestores)
	files := make([]*os.File, numFilestores)
	for i := 0; i < numFilestores; i++ {
		targets[i] = checkpoint.ResourceID{ContainerName: "c", Path: fmt.Sprintf("/m%d", i)}
		f, err := os.OpenFile(filepath.Join(snapDir, fmt.Sprintf("filestore-%d", i)), os.O_RDWR|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			t.Fatalf("create filestore-%d: %v", i, err)
		}
		files[i] = f
	}
	tmpFile, err := os.OpenFile(filepath.Join(snapDir, "filestores.json.tmp"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatalf("create filestores.json.tmp: %v", err)
	}

	err = sb.Checkpoint(&config.Config{}, "c", imgDir, CheckpointOpts{
		Compression:              "none",
		Resume:                   false,
		SkipFilestorePages:       true,
		FilestoreSnapshotDir:     snapDir,
		FilestoreSnapshotTargets: targets,
		FilestoreSnapshotFiles:   files,
		FilestoreSidecarFile:     tmpFile,
	})
	if !errors.Is(err, urpc.ErrTooManyFiles) {
		t.Fatalf("Checkpoint = %v, want urpc.ErrTooManyFiles", err)
	}
	if got := rpcCalls.Load(); got != 0 {
		t.Fatalf("Sentry received %d RPC calls despite ErrTooManyFiles, want 0", got)
	}
	for _, dir := range []string{imgDir, snapDir} {
		entries, rerr := os.ReadDir(dir)
		if rerr != nil {
			t.Fatal(rerr)
		}
		if len(entries) != 0 {
			t.Fatalf("directory %s left %d files behind after ErrTooManyFiles: %v", dir, len(entries), entries[0].Name())
		}
	}
}

func writeExtentImageManifest(snapshot, image, id string, split, tracked bool) error {
	snap, err := os.Open(snapshot)
	if err != nil {
		return err
	}
	defer snap.Close()
	img, err := os.Open(image)
	if err != nil {
		return err
	}
	defer img.Close()
	_, _, err = writeExtentImageManifestAt(int(snap.Fd()), int(img.Fd()), snapshot, image, id, split, tracked)
	return err
}

func TestCheckpointFirstFstatFailure(t *testing.T) {
	for _, tc := range []struct {
		name     string
		failures int
	}{
		{"transient", 1},
		{"permanent", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resetCheckpointTestHooks(t)
			orig := checkpointFstat
			t.Cleanup(func() { checkpointFstat = orig })
			calls, stats := 0, 0
			checkpointFstat = func(fd int, st *unix.Stat_t) error {
				stats++
				if stats <= tc.failures {
					return unix.EIO
				}
				return orig(fd, st)
			}
			checkpointCallFn = func(_ *Sandbox, _ string, _, _ any) error {
				calls++
				return nil
			}
			dir := t.TempDir()
			keep := filepath.Join(dir, "keep")
			if err := os.WriteFile(keep, []byte("unrelated"), 0600); err != nil {
				t.Fatal(err)
			}
			sb := &Sandbox{ID: "first-stat"}
			save := func() error {
				return sb.Checkpoint(&config.Config{}, "c", dir, CheckpointOpts{Compression: "none", Resume: true})
			}
			err := save()
			state := filepath.Join(dir, checkpointfiles.StateFileName)
			if !errors.Is(err, unix.EIO) || !strings.Contains(err.Error(), state) || calls != 0 || stats != 2 {
				t.Fatalf("save error=%v, RPCs=%d, stats=%d", err, calls, stats)
			}
			if got, err := os.ReadFile(keep); err != nil || string(got) != "unrelated" {
				t.Fatalf("preexisting file changed: %q, %v", got, err)
			}
			if tc.failures == 2 {
				if _, statErr := os.Lstat(state); statErr != nil || !strings.Contains(err.Error(), "leaving") {
					t.Fatalf("unidentified file not preserved and reported: %v, %v", statErr, err)
				}
				return
			}
			if _, err := os.Lstat(state); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("state file after rollback: %v", err)
			}
			if err := save(); err != nil || calls != 1 {
				t.Fatalf("same-directory retry: %v, RPCs=%d", err, calls)
			}
		})
	}
}

func TestCheckpointFirstFstatSnapshotRollback(t *testing.T) {
	dir := t.TempDir()
	pinned, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer pinned.Close()
	o := CheckpointOpts{PinnedSnapshotDir: pinned, FilestoreSnapshotDir: dir}
	orig := checkpointFstat
	t.Cleanup(func() { checkpointFstat = orig })
	stats := 0
	checkpointFstat = func(fd int, st *unix.Stat_t) error {
		stats++
		if stats == 2 { // First stat of the sidecar after creating filestore-0.
			return unix.EIO
		}
		return orig(fd, st)
	}
	targets := []checkpoint.ResourceID{{ContainerName: "root", Path: "/"}}
	if err := o.PrepareFilestoreSnapshot(targets); !errors.Is(err, unix.EIO) {
		t.Fatalf("preparing sidecar: %v", err)
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 0 {
		t.Fatalf("snapshot rollback left %v: %v", files, err)
	}
	if err := o.PrepareFilestoreSnapshot(targets); err != nil {
		t.Fatal(err)
	}
	defer o.FilestoreSnapshotFiles[0].Close()
	defer o.FilestoreSidecarFile.Close()
	if len(o.snapshotIDs) != 2 || stats != 5 {
		t.Fatalf("got %d file identities after %d stats", len(o.snapshotIDs), stats)
	}
}
