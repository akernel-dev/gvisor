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
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/sentry/checkpoint"
	"gvisor.dev/gvisor/pkg/sentry/control"
	"gvisor.dev/gvisor/pkg/unet"
	"gvisor.dev/gvisor/pkg/urpc"
	"gvisor.dev/gvisor/runsc/config"
)

// TestCheckpointPreRPCResumableLayoutGuards verifies P2-2: overlapping
// directories and preexisting extraneous files in imagePath are rejected before
// making any RPC, and ordinary stopping captures with split-FS bundles never
// emit a false --resume-publish hint on pre-rename failure.
func TestCheckpointPreRPCResumableLayoutGuards(t *testing.T) {
	t.Run("rejects_overlapping_and_nested_directories", func(t *testing.T) {
		for _, tc := range []string{"equal", "snap_inside_img", "img_inside_snap"} {
			t.Run(tc, func(t *testing.T) {
				resetCheckpointTestHooks(t)
				var rpcCalls atomic.Int32
				cm := &containerManager{
					checkpointFn: func(*control.SaveOpts) error {
						rpcCalls.Add(1)
						return nil
					},
				}
				sb := startFakeCheckpointControlServer(t, cm)
				parent := t.TempDir()
				var imgDir, snapDir string
				switch tc {
				case "equal":
					imgDir, snapDir = parent, parent
				case "snap_inside_img":
					imgDir = parent
					snapDir = filepath.Join(parent, "snap")
					if err := os.Mkdir(snapDir, 0755); err != nil {
						t.Fatal(err)
					}
				case "img_inside_snap":
					snapDir = parent
					imgDir = filepath.Join(parent, "img")
					if err := os.Mkdir(imgDir, 0755); err != nil {
						t.Fatal(err)
					}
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
				if err == nil || !strings.Contains(err.Error(), "disjoint") {
					t.Fatalf("Checkpoint(%s) = %v, want disjoint directory error", tc, err)
				}
				if rpcCalls.Load() != 0 {
					t.Fatal("Sentry RPC called despite overlapping directories")
				}
				for _, f := range []*os.File{fsFile, tmpFile} {
					if _, serr := os.Lstat(f.Name()); !errors.Is(serr, fs.ErrNotExist) {
						t.Errorf("snapshot file %s left behind: %v", f.Name(), serr)
					}
				}
			})
		}
	})

	t.Run("rejects_preexisting_checkpoint_artifacts_in_image_dir", func(t *testing.T) {
		for _, artifact := range []string{
			"checkpoint.img",
			"pages_meta.img",
			"pages.img",
			"memory-delta.json",
			"capture.json",
			"filestores.json",
			"filestore-0",
			"multi-container.img",
		} {
			t.Run(artifact, func(t *testing.T) {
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
				existing := filepath.Join(imgDir, artifact)
				if err := os.WriteFile(existing, []byte("keep-artifact"), 0600); err != nil {
					t.Fatal(err)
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
				if !errors.Is(err, fs.ErrExist) {
					t.Fatalf("Checkpoint(%s) = %v, want fs.ErrExist", artifact, err)
				}
				if rpcCalls.Load() != 0 {
					t.Fatalf("Sentry RPC called despite preexisting checkpoint artifact %q", artifact)
				}
				if b, rerr := os.ReadFile(existing); rerr != nil || string(b) != "keep-artifact" {
					t.Fatalf("preexisting %s modified: %q %v", artifact, b, rerr)
				}
				for _, f := range []*os.File{fsFile, tmpFile} {
					if _, serr := os.Lstat(f.Name()); !errors.Is(serr, fs.ErrNotExist) {
						t.Errorf("snapshot file %s left behind: %v", f.Name(), serr)
					}
				}
			})
		}
	})

	t.Run("stopping_split_fs_pre_rename_fail_omits_resume_publish_hint", func(t *testing.T) {
		resetCheckpointTestHooks(t)
		cm := &containerManager{
			checkpointFn: func(o *control.SaveOpts) error {
				if o.ResumePublish != nil {
					return errors.New("unexpected ResumePublish on split-FS capture")
				}
				return simulateSentrySaveFiles(o, 1, false)
			},
		}
		sb := startFakeCheckpointControlServer(t, cm)
		imgDir, snapDir := t.TempDir(), t.TempDir()
		publishFileAtFn = failPublishSidecarEPERM
		fsFile, tmpFile := openTestSnapshotFiles(t, snapDir)
		err := sb.Checkpoint(&config.Config{}, "c", imgDir, CheckpointOpts{
			Compression:              "none",
			Resume:                   false,
			SkipFilestorePages:       true,
			SplitFSCheckpointPaths:   []string{"/"},
			FilestoreSnapshotDir:     snapDir,
			FilestoreSnapshotTargets: []checkpoint.ResourceID{{ContainerName: "c", Path: "/"}},
			FilestoreSnapshotFiles:   []*os.File{fsFile},
			FilestoreSidecarFile:     tmpFile,
		})
		if err == nil {
			t.Fatal("expected rename EPERM error")
		}
		if strings.Contains(err.Error(), "retry with 'runsc checkpoint --resume-publish'") {
			t.Fatalf("split-FS stopping error promised impossible --resume-publish retry: %v", err)
		}
		if !strings.Contains(err.Error(), "--resume-publish is not supported") {
			t.Fatalf("split-FS stopping error missing clear scope note: %v", err)
		}
		// Core files and filestores.json.tmp are preserved, and no receipts exist.
		if _, serr := os.Stat(filepath.Join(imgDir, "checkpoint.img")); serr != nil {
			t.Fatalf("checkpoint.img missing: %v", serr)
		}
		if _, serr := os.Stat(filepath.Join(snapDir, "filestores.json.tmp")); serr != nil {
			t.Fatalf("filestores.json.tmp missing: %v", serr)
		}
		for _, rp := range []string{
			filepath.Join(imgDir, checkpoint.ImageResumePublishReceiptName),
			filepath.Join(snapDir, checkpoint.SnapshotResumePublishReceiptName),
		} {
			if _, serr := os.Lstat(rp); !errors.Is(serr, fs.ErrNotExist) {
				t.Fatalf("unexpected receipt %s created for split-FS capture: %v", rp, serr)
			}
		}
	})

	t.Run("rejects_trailing_symlink_directories_before_rpc", func(t *testing.T) {
		for _, tc := range []struct {
			name         string
			symlinkImage bool
			trailingSep  bool
		}{
			{name: "image_symlink", symlinkImage: true},
			{name: "image_symlink_trailing_slash", symlinkImage: true, trailingSep: true},
			{name: "snapshot_symlink", symlinkImage: false},
			{name: "snapshot_symlink_trailing_slash", symlinkImage: false, trailingSep: true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				resetCheckpointTestHooks(t)
				var rpcCalls atomic.Int32
				cm := &containerManager{
					checkpointFn: func(*control.SaveOpts) error {
						rpcCalls.Add(1)
						return nil
					},
				}
				sb := startFakeCheckpointControlServer(t, cm)
				realImg, realSnap := t.TempDir(), t.TempDir()
				linkBase := t.TempDir()
				imgArg, snapArg := realImg, realSnap
				if tc.symlinkImage {
					imgArg = filepath.Join(linkBase, "img-link")
					if err := os.Symlink(realImg, imgArg); err != nil {
						t.Fatal(err)
					}
					if tc.trailingSep {
						imgArg += string(filepath.Separator)
					}
				} else {
					snapArg = filepath.Join(linkBase, "snap-link")
					if err := os.Symlink(realSnap, snapArg); err != nil {
						t.Fatal(err)
					}
					if tc.trailingSep {
						snapArg += string(filepath.Separator)
					}
				}
				fsFile, tmpFile := openTestSnapshotFiles(t, snapArg)
				err := sb.Checkpoint(&config.Config{}, "c", imgArg, CheckpointOpts{
					Compression:              "none",
					Resume:                   false,
					SkipFilestorePages:       true,
					FilestoreSnapshotDir:     snapArg,
					FilestoreSnapshotTargets: []checkpoint.ResourceID{{ContainerName: "c", Path: "/"}},
					FilestoreSnapshotFiles:   []*os.File{fsFile},
					FilestoreSidecarFile:     tmpFile,
				})
				if err == nil {
					t.Fatalf("Checkpoint(%s) succeeded despite symlink directory", tc.name)
				}
				if rpcCalls.Load() != 0 {
					t.Fatalf("Sentry received %d RPC calls despite symlink directory, want 0", rpcCalls.Load())
				}
				for _, dir := range []string{realImg, realSnap} {
					entries, rerr := os.ReadDir(dir)
					if rerr != nil {
						t.Fatal(rerr)
					}
					if len(entries) != 0 {
						t.Fatalf("dir %s left %d files behind: %v", dir, len(entries), entries[0].Name())
					}
				}
			})
		}
	})

	t.Run("rejects_preexisting_extra_filestore_artifact_before_rpc", func(t *testing.T) {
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
		extraPath := filepath.Join(snapDir, "filestore-99")
		if err := os.WriteFile(extraPath, []byte("foreign-filestore"), 0600); err != nil {
			t.Fatal(err)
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
		if err == nil || !strings.Contains(err.Error(), "filestore-99") {
			t.Fatalf("Checkpoint = %v, want unexpected filestore-99 error", err)
		}
		if rpcCalls.Load() != 0 {
			t.Fatalf("Sentry received %d RPC calls despite extra filestore-99, want 0", rpcCalls.Load())
		}
		if b, rerr := os.ReadFile(extraPath); rerr != nil || string(b) != "foreign-filestore" {
			t.Fatalf("preexisting filestore-99 altered or removed: %q %v", b, rerr)
		}
		for _, p := range []string{
			filepath.Join(snapDir, "filestore-0"),
			filepath.Join(snapDir, "filestores.json.tmp"),
		} {
			if _, serr := os.Lstat(p); !errors.Is(serr, fs.ErrNotExist) {
				t.Errorf("attempt artifact %s not cleaned up: %v", p, serr)
			}
		}
		if entries, rerr := os.ReadDir(imgDir); rerr != nil || len(entries) != 0 {
			t.Fatalf("imgDir not clean: %v %v", entries, rerr)
		}
	})
}

// TestCheckpointStoppingRealURPCSendBoundaryClassification verifies P2-1 end to
// end over real Unix domain sockets and urpc.Client.Call:
//   - zero bytes written on first WriteVec -> NotSentError -> cleans up empty
//     files and allows immediate same-directory retry to succeed;
//   - partial write then peer close (written > 0) -> NOT NotSentError ->
//     conservatively preserves files;
//   - full request sent then reply EOF -> NOT NotSentError -> conservatively
//     preserves files.
func TestCheckpointStoppingRealURPCSendBoundaryClassification(t *testing.T) {
	t.Run("zero_byte_first_write_cleans_up_and_same_dir_retry_succeeds", func(t *testing.T) {
		resetCheckpointTestHooks(t)
		cm := &containerManager{
			checkpointFn: func(o *control.SaveOpts) error {
				return simulateSentrySaveFiles(o, 1, false)
			},
		}
		sb := startFakeCheckpointControlServer(t, cm)
		imgDir, snapDir := t.TempDir(), t.TempDir()

		// Attempt 1: control socket is connected, but peer closed before the
		// first WriteVec, so 0 bytes are written and urpc returns NotSentError.
		origConnect := sandboxConnectFn
		sandboxConnectFn = func(*Sandbox) (*urpc.Client, error) {
			serverSock, clientSock, err := unet.SocketPair(false)
			if err != nil {
				return nil, err
			}
			_ = serverSock.Close()
			return urpc.NewClient(clientSock), nil
		}

		fsFile1, tmpFile1 := openTestSnapshotFiles(t, snapDir)
		err := sb.Checkpoint(&config.Config{}, "c", imgDir, CheckpointOpts{
			Compression:              "none",
			Resume:                   false,
			SkipFilestorePages:       true,
			FilestoreSnapshotDir:     snapDir,
			FilestoreSnapshotTargets: []checkpoint.ResourceID{{ContainerName: "c", Path: "/"}},
			FilestoreSnapshotFiles:   []*os.File{fsFile1},
			FilestoreSidecarFile:     tmpFile1,
		})
		if err == nil {
			t.Fatal("Attempt 1 unexpectedly succeeded on closed peer socket")
		}
		var notSent urpc.NotSentError
		if !errors.As(err, &notSent) {
			t.Fatalf("Attempt 1 error = %v (%T), want urpc.NotSentError", err, err)
		}
		// Every empty attempt file must be cleaned so same-directory retry works.
		for _, dir := range []string{imgDir, snapDir} {
			entries, rerr := os.ReadDir(dir)
			if rerr != nil {
				t.Fatal(rerr)
			}
			if len(entries) != 0 {
				t.Fatalf("dir %s left %d files behind after zero-byte NotSentError: %v", dir, len(entries), entries[0].Name())
			}
		}

		// Attempt 2: restore real control server connection and retry in the
		// EXACT same imgDir and snapDir -> must succeed!
		sandboxConnectFn = origConnect
		fsFile2, tmpFile2 := openTestSnapshotFiles(t, snapDir)
		if err := sb.Checkpoint(&config.Config{}, "c", imgDir, CheckpointOpts{
			Compression:              "none",
			Resume:                   false,
			SkipFilestorePages:       true,
			FilestoreSnapshotDir:     snapDir,
			FilestoreSnapshotTargets: []checkpoint.ResourceID{{ContainerName: "c", Path: "/"}},
			FilestoreSnapshotFiles:   []*os.File{fsFile2},
			FilestoreSidecarFile:     tmpFile2,
		}); err != nil {
			t.Fatalf("same-directory retry after zero-byte NotSentError failed: %v", err)
		}
		if !sb.Checkpointed {
			t.Fatal("sb.Checkpointed not set after successful retry")
		}
		if _, serr := os.Stat(filepath.Join(snapDir, "filestores.json")); serr != nil {
			t.Fatalf("filestores.json missing after retry: %v", serr)
		}
	})

	t.Run("partial_write_then_peer_close_preserves_files", func(t *testing.T) {
		resetCheckpointTestHooks(t)
		sb := &Sandbox{ID: "sb-partial"}
		imgDir, snapDir := t.TempDir(), t.TempDir()

		var wg sync.WaitGroup
		sandboxConnectFn = func(*Sandbox) (*urpc.Client, error) {
			serverSock, clientSock, err := unet.SocketPair(false)
			if err != nil {
				return nil, err
			}
			_ = unix.SetsockoptInt(clientSock.FD(), unix.SOL_SOCKET, unix.SO_SNDBUF, 4096)
			_ = unix.SetsockoptInt(serverSock.FD(), unix.SOL_SOCKET, unix.SO_RCVBUF, 4096)
			wg.Add(1)
			go func() {
				defer wg.Done()
				var b [1]byte
				_, _ = serverSock.Read(b[:])
				_ = serverSock.Close()
			}()
			return urpc.NewClient(clientSock), nil
		}

		fsFile, tmpFile := openTestSnapshotFiles(t, snapDir)
		err := sb.Checkpoint(&config.Config{}, "c", imgDir, CheckpointOpts{
			Compression:              "none",
			Resume:                   false,
			SkipFilestorePages:       true,
			CudaCheckpointPath:       strings.Repeat("x", 2<<20),
			FilestoreSnapshotDir:     snapDir,
			FilestoreSnapshotTargets: []checkpoint.ResourceID{{ContainerName: "c", Path: "/"}},
			FilestoreSnapshotFiles:   []*os.File{fsFile},
			FilestoreSidecarFile:     tmpFile,
		})
		wg.Wait()
		if err == nil {
			t.Fatal("expected partial-write error")
		}
		var notSent urpc.NotSentError
		if errors.As(err, &notSent) {
			t.Fatalf("partial write misclassified as NotSentError: %v", err)
		}
		// Files must be conservatively preserved because written > 0.
		for _, p := range []string{
			filepath.Join(imgDir, "checkpoint.img"),
			filepath.Join(snapDir, "filestore-0"),
			filepath.Join(snapDir, "filestores.json.tmp"),
		} {
			if _, serr := os.Lstat(p); serr != nil {
				t.Fatalf("file %s deleted after partial write (written > 0): %v", p, serr)
			}
		}
	})

	t.Run("complete_send_then_reply_eof_preserves_files", func(t *testing.T) {
		resetCheckpointTestHooks(t)
		sb := &Sandbox{ID: "sb-eof"}
		imgDir, snapDir := t.TempDir(), t.TempDir()

		var wg sync.WaitGroup
		sandboxConnectFn = func(*Sandbox) (*urpc.Client, error) {
			serverSock, clientSock, err := unet.SocketPair(false)
			if err != nil {
				return nil, err
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer serverSock.Close()
				r := serverSock.Reader(true)
				r.EnableFDs(128)
				first := make([]byte, 1)
				if _, err := r.ReadVec([][]byte{first}); err != nil {
					return
				}
				if fds, err := r.ExtractFDs(); err == nil {
					for _, fd := range fds {
						_ = unix.Close(fd)
					}
				}
				var req any
				_ = json.NewDecoder(io.MultiReader(bytes.NewReader(first), serverSock)).Decode(&req)
				// Close without sending any reply -> client sees reply EOF.
			}()
			return urpc.NewClient(clientSock), nil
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
		wg.Wait()
		if err == nil {
			t.Fatal("expected reply EOF error")
		}
		var notSent urpc.NotSentError
		if errors.As(err, &notSent) {
			t.Fatalf("reply EOF misclassified as NotSentError: %v", err)
		}
		for _, p := range []string{
			filepath.Join(imgDir, "checkpoint.img"),
			filepath.Join(snapDir, "filestore-0"),
			filepath.Join(snapDir, "filestores.json.tmp"),
		} {
			if _, serr := os.Lstat(p); serr != nil {
				t.Fatalf("file %s deleted after complete send + reply EOF: %v", p, serr)
			}
		}
	})
}

// TestCheckpointNestedFilestoresSubdirCompat verifies P1-1: ordinary
// non-extent sidecar checkpoints continue to accept sandboxd's documented
// D + D/filestores layout across both --leave-running (with pre-rename retry)
// and stopping (with --resume-publish), while rejecting extent nesting,
// non-"filestores" subdirectories, symlinked D/filestores, extra image-dir
// entries, and unrelated D/filestores directories when using disjoint dirs.
func TestCheckpointNestedFilestoresSubdirCompat(t *testing.T) {
	t.Run("ordinary_leave_running_save_and_pre_rename_retry", func(t *testing.T) {
		resetCheckpointTestHooks(t)
		imgDir := t.TempDir()
		snapDir := filepath.Join(imgDir, "filestores")
		if err := os.Mkdir(snapDir, 0700); err != nil {
			t.Fatal(err)
		}
		blockerPath := filepath.Join(snapDir, "filestores.json")
		var attempt int
		cm := &containerManager{
			checkpointFn: func(o *control.SaveOpts) error {
				attempt++
				if err := simulateSentrySaveFiles(o, attempt, false); err != nil {
					return err
				}
				if attempt == 1 {
					// Inject concurrent manifest collision before final rename.
					return os.WriteFile(blockerPath, []byte("preexisting-blocker"), 0600)
				}
				return nil
			},
		}
		sb := startFakeCheckpointControlServer(t, cm)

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
			t.Fatalf("attempt 1 Checkpoint(D, D/filestores) = %v, want os.ErrExist", err)
		}
		if b, rerr := os.ReadFile(blockerPath); rerr != nil || string(b) != "preexisting-blocker" {
			t.Fatalf("blocker altered: %q %v", b, rerr)
		}
		// imgDir must contain ONLY the intact "filestores" subdirectory.
		imgEntries, err := os.ReadDir(imgDir)
		if err != nil || len(imgEntries) != 1 || imgEntries[0].Name() != "filestores" {
			t.Fatalf("imgDir after failed attempt 1 = %v (%v), want only [filestores]", imgEntries, err)
		}
		// snapDir must contain ONLY the blocker.
		snapEntries, err := os.ReadDir(snapDir)
		if err != nil || len(snapEntries) != 1 || snapEntries[0].Name() != "filestores.json" {
			t.Fatalf("snapDir after failed attempt 1 = %v (%v), want only [filestores.json]", snapEntries, err)
		}

		// Remove blocker and retry in the EXACT same (D, D/filestores).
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
			t.Fatalf("attempt 2 same-dir retry in (D, D/filestores) failed: %v", err)
		}
		if _, serr := os.Stat(filepath.Join(snapDir, "filestores.json")); serr != nil {
			t.Fatalf("filestores.json missing after retry: %v", serr)
		}
		if _, serr := os.Stat(filepath.Join(imgDir, "checkpoint.img")); serr != nil {
			t.Fatalf("checkpoint.img missing after retry: %v", serr)
		}
	})

	t.Run("ordinary_stopping_save_and_resume_publish", func(t *testing.T) {
		// 1. Clean stopping save in (D, D/filestores).
		t.Run("clean_save", func(t *testing.T) {
			resetCheckpointTestHooks(t)
			cm := &containerManager{
				checkpointFn: func(o *control.SaveOpts) error {
					return simulateSentrySaveFiles(o, 1, false)
				},
			}
			sb := startFakeCheckpointControlServer(t, cm)
			imgDir := t.TempDir()
			snapDir := filepath.Join(imgDir, "filestores")
			if err := os.Mkdir(snapDir, 0700); err != nil {
				t.Fatal(err)
			}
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
				t.Fatalf("clean stopping Checkpoint(D, D/filestores) failed: %v", err)
			}
			if !sb.Checkpointed {
				t.Fatal("sb.Checkpointed not set")
			}
			if _, serr := os.Stat(filepath.Join(snapDir, "filestores.json")); serr != nil {
				t.Fatalf("filestores.json missing: %v", serr)
			}
			for _, rp := range []string{
				filepath.Join(imgDir, checkpoint.ImageResumePublishReceiptName),
				filepath.Join(snapDir, checkpoint.SnapshotResumePublishReceiptName),
			} {
				if _, serr := os.Lstat(rp); !errors.Is(serr, fs.ErrNotExist) {
					t.Fatalf("receipt %s not cleaned up: %v", rp, serr)
				}
			}
		})

		// 2. Stopping pre-rename EPERM in (D, D/filestores) -> ResumeCheckpointPublish.
		t.Run("pre_rename_fail_then_resume_publish", func(t *testing.T) {
			resetCheckpointTestHooks(t)
			cm := &containerManager{
				checkpointFn: func(o *control.SaveOpts) error {
					return simulateSentrySaveFiles(o, 1, false)
				},
			}
			sb := startFakeCheckpointControlServer(t, cm)
			imgDir := t.TempDir()
			snapDir := filepath.Join(imgDir, "filestores")
			if err := os.Mkdir(snapDir, 0700); err != nil {
				t.Fatal(err)
			}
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
			if sb.Checkpointed {
				t.Fatal("sb.Checkpointed set despite pre-rename EPERM")
			}

			// Undeclared checkpoint-namespace artifact in D must cause
			// ResumeCheckpointPublish to reject without creating filestores.json!
			publishFileAtFn = origRename
			undeclared := filepath.Join(imgDir, "memory-delta.json")
			if err := os.WriteFile(undeclared, []byte(`{"generation":"G1","main_logical_bytes":4096}`+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
			if published, rerr := ResumeCheckpointPublish(imgDir, CheckpointOpts{
				FilestoreSnapshotDir: snapDir,
				ExpectedSandboxID:    sb.ID,
				ExpectedContainerID:  "c",
			}); published || rerr == nil {
				t.Fatalf("ResumeCheckpointPublish accepted undeclared memory-delta.json alongside D/filestores: (%t, %v)", published, rerr)
			}
			if err := os.Remove(undeclared); err != nil {
				t.Fatal(err)
			}

			// Extent flag must reject D/filestores in ResumeCheckpointPublish!
			if published, rerr := ResumeCheckpointPublish(imgDir, CheckpointOpts{
				FilestoreSnapshotDir: snapDir,
				ExtentSnapshot:       true,
				ExpectedSandboxID:    sb.ID,
				ExpectedContainerID:  "c",
			}); published || rerr == nil || !strings.Contains(rerr.Error(), "disjoint") {
				t.Fatalf("ResumeCheckpointPublish(extent, D/filestores) = (%t, %v), want disjoint error", published, rerr)
			}

			// Valid ordinary ResumeCheckpointPublish in (D, D/filestores) succeeds!
			published, rerr := ResumeCheckpointPublish(imgDir, CheckpointOpts{
				FilestoreSnapshotDir: snapDir,
				ExpectedSandboxID:    sb.ID,
				ExpectedContainerID:  "c",
			})
			if !published || rerr != nil {
				t.Fatalf("ResumeCheckpointPublish(D, D/filestores) = (%t, %v), want (true, nil)", published, rerr)
			}
			if _, serr := os.Stat(filepath.Join(snapDir, "filestores.json")); serr != nil {
				t.Fatalf("filestores.json missing after resume-publish: %v", serr)
			}
			for _, rp := range []string{
				filepath.Join(imgDir, checkpoint.ImageResumePublishReceiptName),
				filepath.Join(snapDir, checkpoint.SnapshotResumePublishReceiptName),
			} {
				if _, serr := os.Lstat(rp); !errors.Is(serr, fs.ErrNotExist) {
					t.Fatalf("receipt %s not cleaned after resume-publish: %v", rp, serr)
				}
			}
		})
	})

	t.Run("negative_guards", func(t *testing.T) {
		t.Run("extent_mode_rejects_nested_filestores", func(t *testing.T) {
			resetCheckpointTestHooks(t)
			var rpcCalls atomic.Int32
			sb := startFakeCheckpointControlServer(t, &containerManager{
				checkpointFn: func(*control.SaveOpts) error { rpcCalls.Add(1); return nil },
			})
			imgDir := t.TempDir()
			snapDir := filepath.Join(imgDir, "filestores")
			if err := os.Mkdir(snapDir, 0700); err != nil {
				t.Fatal(err)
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
			if err == nil || !strings.Contains(err.Error(), "disjoint") {
				t.Fatalf("extent Checkpoint(D, D/filestores) = %v, want disjoint error", err)
			}
			if rpcCalls.Load() != 0 {
				t.Fatal("Sentry RPC called despite extent nested D/filestores")
			}
			if entries, rerr := os.ReadDir(snapDir); rerr != nil || len(entries) != 0 {
				t.Fatalf("snapDir left files behind: %v %v", entries, rerr)
			}
		})

		for _, rel := range []string{"snap", filepath.Join("filestores", "sub")} {
			t.Run("rejects_subdir_"+strings.ReplaceAll(rel, "/", "_"), func(t *testing.T) {
				resetCheckpointTestHooks(t)
				var rpcCalls atomic.Int32
				sb := startFakeCheckpointControlServer(t, &containerManager{
					checkpointFn: func(*control.SaveOpts) error { rpcCalls.Add(1); return nil },
				})
				imgDir := t.TempDir()
				snapDir := filepath.Join(imgDir, rel)
				if err := os.MkdirAll(snapDir, 0700); err != nil {
					t.Fatal(err)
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
				if err == nil || !strings.Contains(err.Error(), "disjoint") {
					t.Fatalf("Checkpoint(D, D/%s) = %v, want disjoint error", rel, err)
				}
				if rpcCalls.Load() != 0 {
					t.Fatalf("Sentry RPC called for D/%s", rel)
				}
				if entries, rerr := os.ReadDir(snapDir); rerr != nil || len(entries) != 0 {
					t.Fatalf("snapDir left files behind: %v %v", entries, rerr)
				}
				if published, rerr := ResumeCheckpointPublish(imgDir, CheckpointOpts{FilestoreSnapshotDir: snapDir}); published || rerr == nil {
					t.Fatalf("ResumeCheckpointPublish accepted D/%s: (%t, %v)", rel, published, rerr)
				}
			})
		}

		for _, resume := range []bool{false, true} {
			t.Run(fmt.Sprintf("rejects_symlink_filestores_subdir_resume=%t", resume), func(t *testing.T) {
				resetCheckpointTestHooks(t)
				var rpcCalls atomic.Int32
				sb := startFakeCheckpointControlServer(t, &containerManager{
					checkpointFn: func(*control.SaveOpts) error { rpcCalls.Add(1); return nil },
				})
				imgDir := t.TempDir()
				targetDir := t.TempDir()
				snapLink := filepath.Join(imgDir, "filestores")
				if err := os.Symlink(targetDir, snapLink); err != nil {
					t.Fatal(err)
				}
				fsFile, tmpFile := openTestSnapshotFiles(t, snapLink)
				err := sb.Checkpoint(&config.Config{}, "c", imgDir, CheckpointOpts{
					Compression:              "none",
					Resume:                   resume,
					SkipFilestorePages:       true,
					FilestoreSnapshotDir:     snapLink,
					FilestoreSnapshotTargets: []checkpoint.ResourceID{{ContainerName: "c", Path: "/"}},
					FilestoreSnapshotFiles:   []*os.File{fsFile},
					FilestoreSidecarFile:     tmpFile,
				})
				if err == nil {
					t.Fatalf("Checkpoint(resume=%t) accepted symlink D/filestores", resume)
				}
				if rpcCalls.Load() != 0 {
					t.Fatalf("Sentry RPC called for symlink D/filestores (resume=%t)", resume)
				}
				if entries, rerr := os.ReadDir(targetDir); rerr != nil || len(entries) != 0 {
					t.Fatalf("targetDir left files behind: %v %v", entries, rerr)
				}
				if published, rerr := ResumeCheckpointPublish(imgDir, CheckpointOpts{FilestoreSnapshotDir: snapLink}); published || rerr == nil {
					t.Fatalf("ResumeCheckpointPublish accepted symlink D/filestores: (%t, %v)", published, rerr)
				}
			})
		}

		t.Run("stopping_rejects_preexisting_checkpoint_artifact_alongside_filestores", func(t *testing.T) {
			resetCheckpointTestHooks(t)
			var rpcCalls atomic.Int32
			sb := startFakeCheckpointControlServer(t, &containerManager{
				checkpointFn: func(*control.SaveOpts) error { rpcCalls.Add(1); return nil },
			})
			imgDir := t.TempDir()
			snapDir := filepath.Join(imgDir, "filestores")
			if err := os.Mkdir(snapDir, 0700); err != nil {
				t.Fatal(err)
			}
			staleArtifact := filepath.Join(imgDir, "pages.img")
			if err := os.WriteFile(staleArtifact, []byte("stale-pages"), 0600); err != nil {
				t.Fatal(err)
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
			if !errors.Is(err, fs.ErrExist) {
				t.Fatalf("Checkpoint = %v, want fs.ErrExist", err)
			}
			if rpcCalls.Load() != 0 {
				t.Fatal("Sentry RPC called despite stale pages.img alongside D/filestores")
			}
			if b, rerr := os.ReadFile(staleArtifact); rerr != nil || string(b) != "stale-pages" {
				t.Fatalf("pages.img modified: %q %v", b, rerr)
			}
			if entries, rerr := os.ReadDir(snapDir); rerr != nil || len(entries) != 0 {
				t.Fatalf("snapDir left files behind: %v %v", entries, rerr)
			}
		})

		t.Run("disjoint_stopping_rejects_unrelated_filestores_subdir_in_image_dir", func(t *testing.T) {
			resetCheckpointTestHooks(t)
			var rpcCalls atomic.Int32
			sb := startFakeCheckpointControlServer(t, &containerManager{
				checkpointFn: func(*control.SaveOpts) error { rpcCalls.Add(1); return nil },
			})
			imgDir, snapDir := t.TempDir(), t.TempDir()
			if err := os.Mkdir(filepath.Join(imgDir, "filestores"), 0700); err != nil {
				t.Fatal(err)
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
			if !errors.Is(err, fs.ErrExist) {
				t.Fatalf("Checkpoint = %v, want fs.ErrExist for unrelated D/filestores when snapDir is disjoint", err)
			}
			if rpcCalls.Load() != 0 {
				t.Fatal("Sentry RPC called despite unrelated D/filestores subdir")
			}
		})
	})
}

// TestCheckpointRejectsSymlinkDotDotPathDivergence verifies P2-1: when a
// directory argument traverses a symlink followed by ".." so OS resolution
// (/data/images) diverges from lexical filepath.Clean (/work/images), both
// Sandbox.Checkpoint (before any RPC) and ResumeCheckpointPublish reject the
// path cleanly, preserve preexisting files, and remove attempt files.
func TestCheckpointRejectsSymlinkDotDotPathDivergence(t *testing.T) {
	setupDivergentTree := func(t *testing.T) (workImages, dataImages, workSnap, dataSnap, workAlias string) {
		t.Helper()
		base := t.TempDir()
		workImages = filepath.Join(base, "work", "images")
		dataImages = filepath.Join(base, "data", "images")
		dataSub := filepath.Join(base, "data", "sub")
		workSnap = filepath.Join(base, "work", "snap")
		dataSnap = filepath.Join(base, "data", "snap")
		for _, d := range []string{workImages, dataImages, dataSub, workSnap, dataSnap} {
			if err := os.MkdirAll(d, 0755); err != nil {
				t.Fatal(err)
			}
		}
		workAlias = filepath.Join(base, "work", "alias")
		if err := os.Symlink(dataSub, workAlias); err != nil {
			t.Fatal(err)
		}
		return workImages, dataImages, workSnap, dataSnap, workAlias
	}

	t.Run("stopping_checkpoint_divergent_image_path", func(t *testing.T) {
		resetCheckpointTestHooks(t)
		workImages, dataImages, workSnap, _, workAlias := setupDivergentTree(t)
		stray := filepath.Join(workImages, "unrelated.txt")
		if err := os.WriteFile(stray, []byte("keep-work-file"), 0600); err != nil {
			t.Fatal(err)
		}
		var rpcCalls atomic.Int32
		sb := startFakeCheckpointControlServer(t, &containerManager{
			checkpointFn: func(*control.SaveOpts) error { rpcCalls.Add(1); return nil },
		})
		fsFile, tmpFile := openTestSnapshotFiles(t, workSnap)
		// Raw OS resolution hits empty dataImages; lexical Clean hits workImages!
		divergentImg := workAlias + "/../images"
		err := sb.Checkpoint(&config.Config{}, "c", divergentImg, CheckpointOpts{
			Compression:              "none",
			Resume:                   false,
			SkipFilestorePages:       true,
			FilestoreSnapshotDir:     workSnap,
			FilestoreSnapshotTargets: []checkpoint.ResourceID{{ContainerName: "c", Path: "/"}},
			FilestoreSnapshotFiles:   []*os.File{fsFile},
			FilestoreSidecarFile:     tmpFile,
		})
		if err == nil || !strings.Contains(err.Error(), "resolves differently") {
			t.Fatalf("Checkpoint(divergent imagePath) = %v, want path-divergence error", err)
		}
		if rpcCalls.Load() != 0 {
			t.Fatalf("Sentry received %d RPC calls despite divergent imagePath, want 0", rpcCalls.Load())
		}
		if b, rerr := os.ReadFile(stray); rerr != nil || string(b) != "keep-work-file" {
			t.Fatalf("workImages/unrelated.txt modified: %q %v", b, rerr)
		}
		for _, dir := range []string{dataImages, workSnap} {
			if entries, rerr := os.ReadDir(dir); rerr != nil || len(entries) != 0 {
				t.Fatalf("dir %s left files behind: %v %v", dir, entries, rerr)
			}
		}
	})

	t.Run("stopping_checkpoint_divergent_snapshot_dir", func(t *testing.T) {
		resetCheckpointTestHooks(t)
		_, dataImages, workSnap, dataSnap, workAlias := setupDivergentTree(t)
		var rpcCalls atomic.Int32
		sb := startFakeCheckpointControlServer(t, &containerManager{
			checkpointFn: func(*control.SaveOpts) error { rpcCalls.Add(1); return nil },
		})
		fsFile, tmpFile := openTestSnapshotFiles(t, workSnap)
		divergentSnap := workAlias + "/../snap"
		err := sb.Checkpoint(&config.Config{}, "c", dataImages, CheckpointOpts{
			Compression:              "none",
			Resume:                   false,
			SkipFilestorePages:       true,
			FilestoreSnapshotDir:     divergentSnap,
			FilestoreSnapshotTargets: []checkpoint.ResourceID{{ContainerName: "c", Path: "/"}},
			FilestoreSnapshotFiles:   []*os.File{fsFile},
			FilestoreSidecarFile:     tmpFile,
		})
		if err == nil || !strings.Contains(err.Error(), "resolves differently") {
			t.Fatalf("Checkpoint(divergent snapshotDir) = %v, want path-divergence error", err)
		}
		if rpcCalls.Load() != 0 {
			t.Fatalf("Sentry received %d RPC calls despite divergent snapshotDir, want 0", rpcCalls.Load())
		}
		for _, dir := range []string{dataImages, workSnap, dataSnap} {
			if entries, rerr := os.ReadDir(dir); rerr != nil || len(entries) != 0 {
				t.Fatalf("dir %s left files behind: %v %v", dir, entries, rerr)
			}
		}
	})

	t.Run("resume_publish_rejects_divergent_paths", func(t *testing.T) {
		resetCheckpointTestHooks(t)
		workImages, _, workSnap, _, workAlias := setupDivergentTree(t)
		if err := os.WriteFile(filepath.Join(workImages, "checkpoint.img"), []byte("state"), 0600); err != nil {
			t.Fatal(err)
		}
		rawSidecar := []byte("{\"filestores\":null}\n")
		if err := os.WriteFile(filepath.Join(workSnap, "filestores.json.tmp"), rawSidecar, 0600); err != nil {
			t.Fatal(err)
		}
		writeTestReceipts(t, workImages, workSnap, &checkpoint.ResumePublishReceipt{
			Version:       checkpoint.ResumePublishReceiptVersion,
			CaptureID:     "cap-div",
			SandboxID:     "sb-div",
			ContainerID:   "c-div",
			ImageFiles:    map[string]int64{"checkpoint.img": 5},
			SnapshotFiles: map[string]int64{},
			SidecarBytes:  int64(len(rawSidecar)),
		})
		if published, err := ResumeCheckpointPublish(workAlias+"/../images", CheckpointOpts{
			FilestoreSnapshotDir: workSnap,
		}); published || err == nil || !strings.Contains(err.Error(), "resolves differently") {
			t.Fatalf("ResumeCheckpointPublish(divergent img) = (%t, %v), want path-divergence error", published, err)
		}
		if published, err := ResumeCheckpointPublish(workImages, CheckpointOpts{
			FilestoreSnapshotDir: workAlias + "/../snap",
		}); published || err == nil || !strings.Contains(err.Error(), "resolves differently") {
			t.Fatalf("ResumeCheckpointPublish(divergent snap) = (%t, %v), want path-divergence error", published, err)
		}
		if _, serr := os.Lstat(filepath.Join(workSnap, "filestores.json")); !errors.Is(serr, fs.ErrNotExist) {
			t.Fatalf("filestores.json created despite divergent path: %v", serr)
		}
	})
}
