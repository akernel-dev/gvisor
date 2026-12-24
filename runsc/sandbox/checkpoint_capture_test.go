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
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/sentry/checkpoint"
	"gvisor.dev/gvisor/pkg/sentry/control"
	"gvisor.dev/gvisor/pkg/urpc"
	"gvisor.dev/gvisor/runsc/boot"
	"gvisor.dev/gvisor/runsc/config"
)

func TestCheckpointCleansSnapshotBeforeRPC(t *testing.T) {
	for _, existing := range []string{"checkpoint.img", "memory-delta.json"} {
		t.Run(existing, func(t *testing.T) {
			image, dir := t.TempDir(), t.TempDir()
			blocker := filepath.Join(image, existing)
			if err := os.WriteFile(blocker, []byte("keep"), 0600); err != nil {
				t.Fatal(err)
			}
			create := func(name string) *os.File {
				f, err := os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
				if err != nil {
					t.Fatal(err)
				}
				return f
			}
			data, side := create("filestore-0"), create("filestores.json.tmp")
			opts := CheckpointOpts{
				Compression: "none", MemoryGeneration: "child", SkipFilestorePages: true,
				FilestoreSnapshotDir: dir, FilestoreSnapshotTargets: make([]checkpoint.ResourceID, 1),
				FilestoreSnapshotFiles: []*os.File{data}, FilestoreSidecarFile: side,
			}
			err := (&Sandbox{}).Checkpoint(&config.Config{MemoryDirtyTracking: "write-protect"}, "test", image, opts)
			if !errors.Is(err, os.ErrExist) {
				t.Fatalf("Checkpoint = %v, want file exists", err)
			}
			for _, f := range []*os.File{data, side} {
				if _, err := f.Stat(); !errors.Is(err, os.ErrClosed) {
					t.Errorf("descriptor %q still open: %v", f.Name(), err)
				}
				if _, err := os.Stat(f.Name()); !os.IsNotExist(err) {
					t.Errorf("left snapshot artifact %q: %v", f.Name(), err)
				}
			}
			if b, err := os.ReadFile(blocker); err != nil || string(b) != "keep" {
				t.Errorf("preexisting file modified: %q, %v", b, err)
			}
		})
	}
}

func TestExtentImageManifestWriteFailure(t *testing.T) {
	const childDir = "RUNSC_TEST_CAPTURE_DIR"
	if dir := os.Getenv(childDir); dir != "" {
		// Limit only the subprocess. The marker is created, but writing
		// the JSON fails after the first byte.
		signal.Ignore(syscall.SIGXFSZ)
		if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &syscall.Rlimit{Cur: 1, Max: 1}); err != nil {
			t.Fatal(err)
		}
		if err := writeExtentImageManifest(dir, dir, "partial", false, false); !errors.Is(err, syscall.EFBIG) {
			t.Fatalf("manifest write = %v, want EFBIG", err)
		}
		return
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "checkpoint.img"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestExtentImageManifestWriteFailure$")
	cmd.Env = append(os.Environ(), childDir+"="+dir)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("manifest writer: %v: %s", err, out)
	}
	if err := writeExtentImageManifest(dir, dir, "retry", false, false); err != nil {
		t.Fatalf("same-directory retry failed: %v", err)
	}
}

func TestExtentPublisher(t *testing.T) {
	s := &Sandbox{FlatFilestoreOrigin: true}
	opts := CheckpointOpts{ExtentSnapshot: true, ExtentPublisher: "standalone", SkipFilestorePages: true, FilestoreSnapshotDir: t.TempDir(), FilestoreSnapshotFiles: make([]*os.File, 1), FilestoreSnapshotTargets: []checkpoint.ResourceID{{Path: "/"}}}
	if err := s.validateExtentPublisher(opts); err != nil {
		t.Fatal(err)
	}
	if err := (&Sandbox{}).validateExtentPublisher(opts); err == nil {
		t.Fatal("accepted missing lazy origin")
	}
	for _, parent := range []string{"", "G0"} {
		opts.MemoryParent = parent
		opts.MemoryGeneration = "G1"
		opts.ExtentPublisher = "standalone"
		if err := s.validateExtentPublisher(opts); err == nil {
			t.Fatal("accepted tracked standalone capture")
		}
		opts.ExtentPublisher = "external"
		if err := (&Sandbox{}).validateExtentPublisher(opts); err != nil {
			t.Fatalf("sandboxd capture: %v", err)
		}
	}
}

func TestExtentImageManifest(t *testing.T) {
	for _, mode := range []string{"compressed", "split", "tracked-G0", "tracked-G1"} {
		external, tracked := mode != "compressed", strings.HasPrefix(mode, "tracked")
		t.Run(mode, func(t *testing.T) {
			image, snapshot := t.TempDir(), t.TempDir()
			names := []string{"checkpoint.img"}
			if external {
				names = append(names, "pages_meta.img", "pages.img")
			}
			if tracked {
				names = append(names, "memory-delta.json")
			}
			for _, name := range names {
				if err := os.WriteFile(filepath.Join(image, name), []byte(name), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if err := writeExtentImageManifest(snapshot, image, "capture-1", external, tracked); err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(filepath.Join(snapshot, "capture.json"))
			if err != nil {
				t.Fatal(err)
			}
			var manifest struct {
				ID      string            `json:"snapshot_id"`
				Digests map[string]string `json:"images"`
			}
			if err := json.Unmarshal(data, &manifest); err != nil {
				t.Fatal(err)
			}
			if manifest.ID != "capture-1" || len(manifest.Digests) != len(names) {
				t.Fatalf("unexpected manifest: %s", data)
			}
			for _, name := range names {
				if got, want := manifest.Digests[name], fmt.Sprintf("%x", sha256.Sum256([]byte(name))); got != want {
					t.Errorf("%s digest %q, want %q", name, got, want)
				}
			}
			if err := writeExtentImageManifest(snapshot, image, "capture-2", external, tracked); !errors.Is(err, os.ErrExist) {
				t.Errorf("overwrite capture: %v", err)
			}
		})
	}
}

func TestCheckpointLeaveRunningSameDirectoryRetryAfterPrePublishFailure(t *testing.T) {
	for _, tracked := range []bool{false, true} {
		for _, inject := range []string{"sidecar-sync", "capture-manifest", "rename-after-capture"} {
			name := fmt.Sprintf("tracked=%t/inject=%s", tracked, inject)
			t.Run(name, func(t *testing.T) {
				resetCheckpointTestHooks(t)
				// Only the host should sync the sidecar for a live checkpoint.
				t.Cleanup(checkpoint.SetPostCoreWriteHooksForTest(nil, nil, func(*os.File) error {
					return syscall.EIO
				}))
				var (
					mu          sync.Mutex
					attempt     int
					stagedGen   string
					committed   []string
					discarded   []string
					parentSeen  []string
					currentBase = "G0"
				)
				cm := &containerManager{
					checkpointFn: func(o *control.SaveOpts) error {
						mu.Lock()
						attempt++
						cur := attempt
						if tracked {
							if !o.DeferMemoryDeltaCommit {
								mu.Unlock()
								return fmt.Errorf("expected DeferMemoryDeltaCommit=true for leave-running tracked capture")
							}
							parentSeen = append(parentSeen, currentBase)
							stagedGen = o.MemoryGeneration
						}
						mu.Unlock()
						return simulateSentrySaveFiles(o, cur, true)
					},
					commitDeltaFn: func(args *boot.MemoryDeltaArgs) error {
						mu.Lock()
						defer mu.Unlock()
						if args.MemoryGeneration != stagedGen {
							return fmt.Errorf("commit mismatch: got %q staged %q", args.MemoryGeneration, stagedGen)
						}
						currentBase = stagedGen
						stagedGen = ""
						committed = append(committed, args.MemoryGeneration)
						return nil
					},
					discardDeltaFn: func(args *boot.MemoryDeltaArgs) error {
						mu.Lock()
						defer mu.Unlock()
						if args.MemoryGeneration != stagedGen {
							return fmt.Errorf("discard mismatch: got %q staged %q", args.MemoryGeneration, stagedGen)
						}
						stagedGen = ""
						discarded = append(discarded, args.MemoryGeneration)
						return nil
					},
				}

				sb := startFakeCheckpointControlServer(t, cm)
				imgDir := t.TempDir()
				snapDir := t.TempDir()
				keepImg := filepath.Join(imgDir, "unrelated.txt")
				keepSnap := filepath.Join(snapDir, "unrelated.txt")
				if err := os.WriteFile(keepImg, []byte("keep-img"), 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(keepSnap, []byte("keep-snap"), 0600); err != nil {
					t.Fatal(err)
				}

				failOnce := true
				var publishOrder string
				switch inject {
				case "sidecar-sync":
					orig := syncFilestoreSidecar
					syncFilestoreSidecar = func(f *os.File) error {
						publishOrder += "sync "
						if failOnce {
							failOnce = false
							return syscall.ENOSPC
						}
						return orig(f)
					}
					origPub := publishFileAtFn
					publishFileAtFn = func(dirFD int, oldName, newName, oldDisplay, newDisplay string) (bool, error) {
						if newName == "filestores.json" {
							publishOrder += "rename"
						}
						return origPub(dirFD, oldName, newName, oldDisplay, newDisplay)
					}
				case "capture-manifest":
					orig := writeExtentImageManifestAtFn
					writeExtentImageManifestAtFn = func(snapFD, imgFD int, sDir, iDir, id string, ext, trk bool) (bool, fileIdentityRef, error) {
						if failOnce {
							failOnce = false
							return false, fileIdentityRef{}, syscall.ENOSPC
						}
						return orig(snapFD, imgFD, sDir, iDir, id, ext, trk)
					}
				case "rename-after-capture":
					orig := publishFileAtFn
					publishFileAtFn = func(dirFD int, oldName, newName, oldDisplay, newDisplay string) (bool, error) {
						if newName == "filestores.json" && failOnce {
							failOnce = false
							return false, syscall.ENOSPC
						}
						return orig(dirFD, oldName, newName, oldDisplay, newDisplay)
					}
				}

				conf := &config.Config{MemoryDirtyTracking: "write-protect"}
				makeOpts := func() CheckpointOpts {
					fsFile, tmpFile := openTestSnapshotFiles(t, snapDir)
					opts := CheckpointOpts{
						Compression:              "none",
						Resume:                   true,
						SkipFilestorePages:       true,
						ExtentSnapshot:           true,
						FilestoreSnapshotDir:     snapDir,
						FilestoreSnapshotTargets: []checkpoint.ResourceID{{ContainerName: "c", Path: "/"}},
						FilestoreSnapshotFiles:   []*os.File{fsFile},
						FilestoreSidecarFile:     tmpFile,
					}
					if tracked {
						opts.MemoryGeneration = "G1"
						opts.MemoryParent = "G0"
					}
					return opts
				}

				// Attempt 1 fails before publish -> all attempt files cleaned, unrelated files kept.
				if err := sb.Checkpoint(conf, "c", imgDir, makeOpts()); err == nil {
					t.Fatalf("attempt 1 unexpectedly succeeded")
				} else if inject == "sidecar-sync" && (!errors.Is(err, syscall.ENOSPC) || publishOrder != "sync ") {
					t.Fatalf("attempt 1: err=%v, operations=%q, want host ENOSPC before rename", err, publishOrder)
				}
				if sb.Checkpointed {
					t.Fatal("Checkpointed set on failed attempt 1")
				}
				for _, entry := range []string{"checkpoint.img", "pages_meta.img", "pages.img", "memory-delta.json"} {
					if _, err := os.Lstat(filepath.Join(imgDir, entry)); !errors.Is(err, fs.ErrNotExist) {
						t.Errorf("attempt 1 left image file %s: %v", entry, err)
					}
				}
				for _, entry := range []string{"filestore-0", "filestores.json.tmp", "capture.json", "filestores.json"} {
					if _, err := os.Lstat(filepath.Join(snapDir, entry)); !errors.Is(err, fs.ErrNotExist) {
						t.Errorf("attempt 1 left snapshot file %s: %v", entry, err)
					}
				}
				if b, err := os.ReadFile(keepImg); err != nil || string(b) != "keep-img" {
					t.Fatalf("unrelated image file altered: %q %v", b, err)
				}
				if b, err := os.ReadFile(keepSnap); err != nil || string(b) != "keep-snap" {
					t.Fatalf("unrelated snapshot file altered: %q %v", b, err)
				}
				if tracked {
					mu.Lock()
					if len(discarded) != 1 || discarded[0] != "G1" || len(committed) != 0 || currentBase != "G0" {
						mu.Unlock()
						t.Fatalf("after failed attempt 1: discarded=%v committed=%v base=%q", discarded, committed, currentBase)
					}
					mu.Unlock()
				}

				// Attempt 2 retries in the exact same directories and succeeds.
				if err := sb.Checkpoint(conf, "c", imgDir, makeOpts()); err != nil {
					t.Fatalf("same-directory retry failed: %v", err)
				}
				if inject == "sidecar-sync" && publishOrder != "sync sync rename" {
					t.Fatalf("operations = %q, want sync sync rename", publishOrder)
				}
				if !sb.Checkpointed {
					t.Fatal("Checkpointed not set after retry succeeded")
				}
				assertCaptureJSONMatchesDisk(t, snapDir, imgDir, tracked)
				if b, err := os.ReadFile(filepath.Join(imgDir, "checkpoint.img")); err != nil || string(b) != "checkpoint-state-attempt-2" {
					t.Fatalf("retried checkpoint.img = %q, %v", b, err)
				}
				if b, err := os.ReadFile(filepath.Join(snapDir, "filestore-0")); err != nil || string(b) != "filestore-clone-attempt-2" {
					t.Fatalf("retried filestore-0 = %q, %v", b, err)
				}
				if tracked {
					mu.Lock()
					if len(committed) != 0 || currentBase != "G0" || stagedGen != "G1" {
						mu.Unlock()
						t.Fatal("private snapshot promoted the tracking epoch")
					}
					mu.Unlock()
					if err := sb.commitHead(&boot.CheckpointHead{Generation: "G1"}, "G0", false); err != nil {
						t.Fatal(err)
					}
					mu.Lock()
					if len(committed) != 1 || committed[0] != "G1" || currentBase != "G1" || len(parentSeen) != 2 || parentSeen[1] != "G0" {
						mu.Unlock()
						t.Fatalf("after retry: committed=%v base=%q parents=%v", committed, currentBase, parentSeen)
					}
					mu.Unlock()
				}
			})
		}
	}
}

func TestCheckpointStoppingPrePublishFailurePreservesFilesAndResumesPublish(t *testing.T) {
	for _, extent := range []bool{false, true} {
		injects := []string{"rename"}
		if extent {
			injects = append(injects, "capture-manifest")
		}
		for _, tracked := range []bool{false, true} {
			for _, inject := range injects {
				name := fmt.Sprintf("extent=%t/tracked=%t/inject=%s", extent, tracked, inject)
				t.Run(name, func(t *testing.T) {
					resetCheckpointTestHooks(t)
					cm := &containerManager{
						checkpointFn: func(o *control.SaveOpts) error {
							if o.Resume {
								return fmt.Errorf("expected Resume=false")
							}
							if o.DeferMemoryDeltaCommit {
								return fmt.Errorf("stopping capture must not set DeferMemoryDeltaCommit")
							}
							return simulateSentrySaveFiles(o, 1, extent)
						},
					}
					sb := startFakeCheckpointControlServer(t, cm)
					imgDir := t.TempDir()
					snapDir := t.TempDir()

					failOnce := true
					switch inject {
					case "capture-manifest":
						orig := writeExtentImageManifestAtFn
						writeExtentImageManifestAtFn = func(snapFD, imgFD int, sDir, iDir, id string, ext, trk bool) (bool, fileIdentityRef, error) {
							if failOnce {
								failOnce = false
								return false, fileIdentityRef{}, syscall.ENOSPC
							}
							return orig(snapFD, imgFD, sDir, iDir, id, ext, trk)
						}
					case "rename":
						orig := publishFileAtFn
						publishFileAtFn = func(dirFD int, oldName, newName, oldDisplay, newDisplay string) (bool, error) {
							if newName == "filestores.json" && failOnce {
								failOnce = false
								return false, syscall.ENOSPC
							}
							return orig(dirFD, oldName, newName, oldDisplay, newDisplay)
						}
					}

					fsFile, tmpFile := openTestSnapshotFiles(t, snapDir)
					opts := CheckpointOpts{
						Compression:              "none",
						Resume:                   false,
						SkipFilestorePages:       true,
						ExtentSnapshot:           extent,
						FilestoreSnapshotDir:     snapDir,
						FilestoreSnapshotTargets: []checkpoint.ResourceID{{ContainerName: "c", Path: "/"}},
						FilestoreSnapshotFiles:   []*os.File{fsFile},
						FilestoreSidecarFile:     tmpFile,
					}
					if tracked {
						opts.MemoryGeneration = "G1"
						opts.MemoryParent = "G0"
					}
					conf := &config.Config{MemoryDirtyTracking: "write-protect"}

					err := sb.Checkpoint(conf, "c", imgDir, opts)
					if err == nil {
						t.Fatal("expected pre-publish failure")
					}
					if !strings.Contains(err.Error(), "retry the stopping checkpoint") && !strings.Contains(err.Error(), "--resume-publish") {
						t.Fatalf("error missing --resume-publish hint: %v", err)
					}
					if sb.Checkpointed {
						t.Fatal("Checkpointed set before manifest published")
					}

					// Core files, complete filestores.json.tmp, and Sentry completion
					// receipts must be preserved, including any completed capture.json.
					for _, f := range []string{"checkpoint.img", "pages_meta.img", "pages.img", checkpoint.ImageResumePublishReceiptName} {
						if _, err := os.Stat(filepath.Join(imgDir, f)); err != nil {
							t.Fatalf("core image file %s deleted after stopping save: %v", f, err)
						}
					}
					if tracked {
						if _, err := os.Stat(filepath.Join(imgDir, "memory-delta.json")); err != nil {
							t.Fatalf("memory-delta.json deleted after stopping save: %v", err)
						}
					}
					for _, f := range []string{"filestore-0", "filestores.json.tmp", checkpoint.SnapshotResumePublishReceiptName} {
						if _, err := os.Stat(filepath.Join(snapDir, f)); err != nil {
							t.Fatalf("snapshot file %s deleted after stopping save: %v", f, err)
						}
					}
					if _, err := os.Lstat(filepath.Join(snapDir, "filestores.json")); !errors.Is(err, fs.ErrNotExist) {
						t.Fatalf("unexpected published manifest: %v", err)
					}
					if extent && inject == "rename" {
						if _, err := os.Stat(filepath.Join(snapDir, "capture.json")); err != nil {
							t.Fatal(err)
						}
					}

					// Resume publication purely host-side (no Sentry contact).
					published, err := ResumeCheckpointPublish(imgDir, CheckpointOpts{
						FilestoreSnapshotDir: snapDir,
						ExtentSnapshot:       extent,
						ExpectedSandboxID:    sb.ID,
						ExpectedContainerID:  "c",
					})
					if err != nil || !published {
						t.Fatalf("ResumeCheckpointPublish = (published=%t, err=%v), want (true, nil)", published, err)
					}
					if _, err := os.Stat(filepath.Join(snapDir, "filestores.json")); err != nil {
						t.Fatalf("filestores.json missing after resume-publish: %v", err)
					}
					for _, tmp := range []string{
						filepath.Join(snapDir, "filestores.json.tmp"),
						filepath.Join(imgDir, checkpoint.ImageResumePublishReceiptName),
						filepath.Join(snapDir, checkpoint.SnapshotResumePublishReceiptName),
					} {
						if _, err := os.Lstat(tmp); !errors.Is(err, fs.ErrNotExist) {
							t.Fatalf("temp file %s left behind after resume-publish: %v", tmp, err)
						}
					}
					if extent {
						assertCaptureJSONMatchesDisk(t, snapDir, imgDir, tracked)
					}
				})
			}
		}
	}
}

func TestCheckpointStoppingSidecarSyncFailureRemovesIncompleteTmpOnly(t *testing.T) {
	resetCheckpointTestHooks(t)
	cm := &containerManager{
		checkpointFn: func(o *control.SaveOpts) error {
			return simulateSentrySaveFiles(o, 1, false)
		},
	}
	sb := startFakeCheckpointControlServer(t, cm)
	imgDir := t.TempDir()
	snapDir := t.TempDir()

	syncFilestoreSidecar = func(*os.File) error {
		return syscall.ENOSPC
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
		t.Fatal("expected sidecar fsync error")
	}
	// Core capture files preserved; incomplete filestores.json.tmp and temp receipts removed.
	for _, f := range []string{"checkpoint.img", "pages_meta.img", "pages.img"} {
		if _, err := os.Stat(filepath.Join(imgDir, f)); err != nil {
			t.Fatalf("core image file %s deleted: %v", f, err)
		}
	}
	if _, err := os.Stat(filepath.Join(snapDir, "filestore-0")); err != nil {
		t.Fatalf("filestore-0 deleted: %v", err)
	}
	for _, p := range []string{
		filepath.Join(snapDir, "filestores.json.tmp"),
		filepath.Join(imgDir, checkpoint.ImageResumePublishReceiptName),
		filepath.Join(snapDir, checkpoint.SnapshotResumePublishReceiptName),
	} {
		if _, err := os.Lstat(p); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("incomplete %s was not removed: %v", p, err)
		}
	}
	if published, rerr := ResumeCheckpointPublish(imgDir, CheckpointOpts{FilestoreSnapshotDir: snapDir}); rerr == nil || published {
		t.Fatalf("ResumeCheckpointPublish succeeded without filestores.json.tmp/receipts: published=%t err=%v", published, rerr)
	}
}

func TestCheckpointStoppingRPCErrorHandling(t *testing.T) {
	t.Run("rpc_not_sent_cleans_up", func(t *testing.T) {
		resetCheckpointTestHooks(t)
		imgDir, snapDir := t.TempDir(), t.TempDir()
		sb := &Sandbox{ID: "sb"}
		checkpointCallFn = func(_ *Sandbox, _ string, _, _ any) error {
			return rpcNotSentError{err: errors.New("connect refused")}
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
			t.Fatal("expected connect error")
		}
		for _, p := range []string{
			filepath.Join(imgDir, "checkpoint.img"),
			filepath.Join(imgDir, checkpoint.ImageResumePublishReceiptName),
			filepath.Join(snapDir, "filestore-0"),
			filepath.Join(snapDir, "filestores.json.tmp"),
			filepath.Join(snapDir, checkpoint.SnapshotResumePublishReceiptName),
		} {
			if _, serr := os.Lstat(p); !errors.Is(serr, fs.ErrNotExist) {
				t.Errorf("empty file %s left behind on not-sent error: %v", p, serr)
			}
		}
	})

	t.Run("remote_error_cleans_up", func(t *testing.T) {
		resetCheckpointTestHooks(t)
		imgDir, snapDir := t.TempDir(), t.TempDir()
		sb := &Sandbox{ID: "sb"}
		checkpointCallFn = func(_ *Sandbox, _ string, arg, _ any) error {
			o := arg.(*control.SaveOpts)
			_ = simulateSentrySaveFiles(o, 1, false)
			return urpc.RemoteError{Message: "ENOSPC during state save"}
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
			t.Fatal("expected error")
		}
		for _, p := range []string{
			filepath.Join(imgDir, "checkpoint.img"),
			filepath.Join(imgDir, checkpoint.ImageResumePublishReceiptName),
			filepath.Join(snapDir, "filestore-0"),
			filepath.Join(snapDir, "filestores.json.tmp"),
			filepath.Join(snapDir, checkpoint.SnapshotResumePublishReceiptName),
		} {
			if _, serr := os.Lstat(p); !errors.Is(serr, fs.ErrNotExist) {
				t.Errorf("RemoteError left partial file %s: %v", p, serr)
			}
		}
	})

	// P1-1: When a stopping RPC fails with a non-RemoteError transport/EOF
	// error after sending, Sentry may have finished Save and called k.Kill()
	// asynchronously while still exiting (so a single IsRunning() probe would
	// return running=true or error). Host must NEVER delete captured files
	// based on a live-process probe; once the sandbox exits, --resume-publish
	// succeeds because Sentry wrote matching completion receipts.
	for _, caseName := range []string{"eof_while_sandbox_still_exiting", "eof_with_unprobed_pid_zero"} {
		t.Run(caseName, func(t *testing.T) {
			resetCheckpointTestHooks(t)
			imgDir, snapDir := t.TempDir(), t.TempDir()
			sb := &Sandbox{ID: "sb"}
			if caseName == "eof_while_sandbox_still_exiting" {
				// Use current live process PID so any IsRunning() probe would
				// observe the process still alive!
				sb.Pid.Store(os.Getpid())
			}
			checkpointCallFn = func(_ *Sandbox, _ string, arg, _ any) error {
				o := arg.(*control.SaveOpts)
				if err := simulateSentrySaveFiles(o, 1, false); err != nil {
					return err
				}
				return io.ErrUnexpectedEOF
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
				t.Fatal("expected transport EOF error")
			}
			// All captured files and completion receipts must be preserved!
			for _, p := range []string{
				filepath.Join(imgDir, "checkpoint.img"),
				filepath.Join(imgDir, checkpoint.ImageResumePublishReceiptName),
				filepath.Join(snapDir, "filestore-0"),
				filepath.Join(snapDir, "filestores.json.tmp"),
				filepath.Join(snapDir, checkpoint.SnapshotResumePublishReceiptName),
			} {
				if _, serr := os.Stat(p); serr != nil {
					t.Fatalf("unknown-outcome stopping EOF deleted %s: %v", p, serr)
				}
			}
			// Once the source exits, ResumeCheckpointPublish succeeds cleanly.
			published, rerr := ResumeCheckpointPublish(imgDir, CheckpointOpts{
				FilestoreSnapshotDir: snapDir,
				ExpectedSandboxID:    sb.ID,
				ExpectedContainerID:  "c",
			})
			if rerr != nil || !published {
				t.Fatalf("ResumeCheckpointPublish after dropped reply = (%t, %v), want (true, nil)", published, rerr)
			}
		})
	}

	// P1-1 + P1-2: If Sentry crashes mid-save leaving a header-only
	// checkpoint.img (even alongside a valid-looking filestores.json.tmp) with
	// NO completion receipts, host preserves the files on disk (P1-1) but
	// ResumeCheckpointPublish MUST reject publishing the unconfirmed capture (P1-2).
	t.Run("transport_eof_mid_save_header_only_preserves_but_rejects_resume_publish", func(t *testing.T) {
		resetCheckpointTestHooks(t)
		imgDir, snapDir := t.TempDir(), t.TempDir()
		sb := &Sandbox{ID: "sb"}
		checkpointCallFn = func(_ *Sandbox, _ string, arg, _ any) error {
			o := arg.(*control.SaveOpts)
			// Header-only state stream + filestore + valid sidecar, NO receipts.
			_, _ = o.Files[0].WriteString("statefile-header-only")
			fsFile := o.Files[o.FilestoreSnapshot[0].FDIndex]
			_, _ = fsFile.WriteString("filestore-bytes")
			_, _ = fsFile.Seek(0, io.SeekStart)
			fp, _ := checkpoint.FingerprintFile(fsFile)
			_ = checkpoint.WriteFilestoreSidecar(o.Files[o.FilestoreSidecarFDIndex], []checkpoint.FilestoreSidecarEntry{{
				File:              "filestore-0",
				ResourceContainer: "c",
				ResourcePath:      "/",
				SizeBytes:         uint64(len("filestore-bytes")),
				Fingerprint:       fp,
			}})
			return io.ErrUnexpectedEOF
		}
		fsFile, tmpFile := openTestSnapshotFiles(t, snapDir)
		err := sb.Checkpoint(&config.Config{}, "c", imgDir, CheckpointOpts{
			Compression:              "flate-best-speed",
			Resume:                   false,
			SkipFilestorePages:       true,
			FilestoreSnapshotDir:     snapDir,
			FilestoreSnapshotTargets: []checkpoint.ResourceID{{ContainerName: "c", Path: "/"}},
			FilestoreSnapshotFiles:   []*os.File{fsFile},
			FilestoreSidecarFile:     tmpFile,
		})
		if err == nil {
			t.Fatal("expected transport EOF error")
		}
		// Preserved on disk (unknown outcome), never published.
		if _, serr := os.Stat(filepath.Join(imgDir, "checkpoint.img")); serr != nil {
			t.Fatalf("checkpoint.img deleted on unknown EOF: %v", serr)
		}
		if _, serr := os.Stat(filepath.Join(snapDir, "filestore-0")); serr != nil {
			t.Fatalf("filestore-0 deleted on unknown EOF: %v", serr)
		}
		if published, rerr := ResumeCheckpointPublish(imgDir, CheckpointOpts{FilestoreSnapshotDir: snapDir}); rerr == nil || published {
			t.Fatalf("ResumeCheckpointPublish published unconfirmed header-only capture: published=%t err=%v", published, rerr)
		}
		if _, serr := os.Lstat(filepath.Join(snapDir, "filestores.json")); !errors.Is(serr, fs.ErrNotExist) {
			t.Fatalf("filestores.json created for unconfirmed capture: %v", serr)
		}
	})
}

func TestCheckpointPostPublishFailurePreservesVisibleGeneration(t *testing.T) {
	t.Run("leave_running_dir_sync_fail", func(t *testing.T) {
		resetCheckpointTestHooks(t)
		var (
			mu        sync.Mutex
			discarded []string
			committed []string
		)
		cm := &containerManager{
			checkpointFn: func(o *control.SaveOpts) error {
				return simulateSentrySaveFiles(o, 1, true)
			},
			commitDeltaFn: func(args *boot.MemoryDeltaArgs) error {
				mu.Lock()
				committed = append(committed, args.MemoryGeneration)
				mu.Unlock()
				return nil
			},
			discardDeltaFn: func(args *boot.MemoryDeltaArgs) error {
				mu.Lock()
				discarded = append(discarded, args.MemoryGeneration)
				mu.Unlock()
				return nil
			},
		}
		sb := startFakeCheckpointControlServer(t, cm)
		imgDir, snapDir := t.TempDir(), t.TempDir()
		syncDirFDFn = func(int, string) error { return syscall.EIO }

		fsFile, tmpFile := openTestSnapshotFiles(t, snapDir)
		err := sb.Checkpoint(&config.Config{MemoryDirtyTracking: "write-protect"}, "c", imgDir, CheckpointOpts{
			Compression:              "none",
			Resume:                   true,
			MemoryGeneration:         "G1",
			MemoryParent:             "G0",
			SkipFilestorePages:       true,
			ExtentSnapshot:           true,
			FilestoreSnapshotDir:     snapDir,
			FilestoreSnapshotTargets: []checkpoint.ResourceID{{ContainerName: "c", Path: "/"}},
			FilestoreSnapshotFiles:   []*os.File{fsFile},
			FilestoreSidecarFile:     tmpFile,
		})
		if !errors.Is(err, syscall.EIO) {
			t.Fatalf("Checkpoint = %v, want EIO", err)
		}
		if !sb.Checkpointed {
			t.Fatal("Checkpointed not set after visible publish")
		}
		assertCaptureJSONMatchesDisk(t, snapDir, imgDir, true)
		mu.Lock()
		gotDiscarded := append([]string(nil), discarded...)
		gotCommitted := append([]string(nil), committed...)
		mu.Unlock()
		if len(gotDiscarded) != 1 || gotDiscarded[0] != "G1" || len(gotCommitted) != 0 {
			t.Fatalf("after post-publish dir sync failure: discarded=%v committed=%v", gotDiscarded, gotCommitted)
		}
	})

	t.Run("stopping_dir_sync_fail", func(t *testing.T) {
		resetCheckpointTestHooks(t)
		cm := &containerManager{
			checkpointFn: func(o *control.SaveOpts) error {
				return simulateSentrySaveFiles(o, 1, true)
			},
		}
		sb := startFakeCheckpointControlServer(t, cm)
		imgDir, snapDir := t.TempDir(), t.TempDir()
		syncDirFDFn = func(int, string) error { return syscall.EIO }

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
		if !errors.Is(err, syscall.EIO) {
			t.Fatalf("Checkpoint = %v, want EIO", err)
		}
		if !sb.Checkpointed {
			t.Fatal("Checkpointed not set after visible publish")
		}
		assertCaptureJSONMatchesDisk(t, snapDir, imgDir, false)
	})

	t.Run("resume_publish_dir_sync_and_post_link_remove_fail", func(t *testing.T) {
		for _, mode := range []string{"dir-sync", "post-link-remove", "post-link-remove-and-dir-sync"} {
			t.Run(mode, func(t *testing.T) {
				resetCheckpointTestHooks(t)
				imgDir, snapDir := t.TempDir(), t.TempDir()
				if err := os.WriteFile(filepath.Join(imgDir, "checkpoint.img"), []byte("state"), 0600); err != nil {
					t.Fatal(err)
				}
				fsPath := filepath.Join(snapDir, "filestore-0")
				if err := os.WriteFile(fsPath, []byte("fs"), 0600); err != nil {
					t.Fatal(err)
				}
				f, err := os.Open(fsPath)
				if err != nil {
					t.Fatal(err)
				}
				fp, err := checkpoint.FingerprintFile(f)
				f.Close()
				if err != nil {
					t.Fatal(err)
				}
				tmpPath := filepath.Join(snapDir, "filestores.json.tmp")
				tmp, err := os.Create(tmpPath)
				if err != nil {
					t.Fatal(err)
				}
				err = checkpoint.WriteFilestoreSidecar(tmp, []checkpoint.FilestoreSidecarEntry{{
					File:              "filestore-0",
					ResourceContainer: "c",
					ResourcePath:      "/",
					SizeBytes:         2,
					Fingerprint:       fp,
					Delta: &checkpoint.FilestoreDelta{
						Frozen: &checkpoint.FrozenLayer{
							SnapshotID:      "SNAP-POST",
							BaseInode:       1,
							BaseFingerprint: fp,
							BaseSize:        2,
						},
					},
				}})
				tmp.Close()
				if err != nil {
					t.Fatal(err)
				}
				tmpInfo, err := os.Stat(tmpPath)
				if err != nil {
					t.Fatal(err)
				}
				writeTestReceipts(t, imgDir, snapDir, &checkpoint.ResumePublishReceipt{
					Version:         checkpoint.ResumePublishReceiptVersion,
					CaptureID:       "cap-post",
					SandboxID:       "sb",
					ContainerID:     "c",
					ExtentMode:      true,
					ExtentPublisher: "external",
					SnapshotID:      "SNAP-POST",
					ImageFiles:      map[string]int64{"checkpoint.img": 5},
					SnapshotFiles:   map[string]int64{"filestore-0": 2},
					SidecarBytes:    tmpInfo.Size(),
				})

				syncCalls := 0
				origSyncDir := syncDirFDFn
				origRenameat2 := renameat2AtNoReplace
				origUnlink := unlinkatAtFn
				switch mode {
				case "dir-sync":
					syncDirFDFn = func(int, string) error {
						syncCalls++
						return syscall.EIO
					}
				case "post-link-remove":
					renameat2AtNoReplace = func(dirFD int, oldName, newName string) error {
						if newName == "filestores.json" {
							return unix.ENOSYS
						}
						return origRenameat2(dirFD, oldName, newName)
					}
					unlinkatAtFn = func(dirFD int, name string) error {
						if name == "filestores.json.tmp" {
							return syscall.EPERM
						}
						return origUnlink(dirFD, name)
					}
					syncDirFDFn = func(dirFD int, dir string) error {
						syncCalls++
						return origSyncDir(dirFD, dir)
					}
				case "post-link-remove-and-dir-sync":
					renameat2AtNoReplace = func(dirFD int, oldName, newName string) error {
						if newName == "filestores.json" {
							return unix.ENOSYS
						}
						return origRenameat2(dirFD, oldName, newName)
					}
					unlinkatAtFn = func(dirFD int, name string) error {
						if name == "filestores.json.tmp" {
							return syscall.EPERM
						}
						return origUnlink(dirFD, name)
					}
					syncDirFDFn = func(int, string) error {
						syncCalls++
						return syscall.EIO
					}
				}

				published, err := ResumeCheckpointPublish(imgDir, CheckpointOpts{
					FilestoreSnapshotDir: snapDir,
					ExtentSnapshot:       true,
				})
				if !published || err == nil {
					t.Fatalf("ResumeCheckpointPublish = (published=%t, err=%v), want (true, non-nil)", published, err)
				}
				if syncCalls != 1 {
					t.Fatalf("syncFilestoreSnapshotDir calls = %d, want 1", syncCalls)
				}
				if mode == "post-link-remove-and-dir-sync" && (!errors.Is(err, syscall.EPERM) || !errors.Is(err, syscall.EIO)) {
					t.Fatalf("expected joined EPERM+EIO, got %v", err)
				}
				if _, serr := os.Stat(filepath.Join(snapDir, "filestores.json")); serr != nil {
					t.Fatalf("visible filestores.json removed on post-publish error: %v", serr)
				}
				if _, serr := os.Stat(filepath.Join(snapDir, "capture.json")); serr != nil {
					t.Fatalf("visible capture.json removed on post-publish error: %v", serr)
				}
			})
		}
	})
}

func TestCheckpointLeaveRunningCommitFailurePreservesDurableGeneration(t *testing.T) {
	resetCheckpointTestHooks(t)
	cm := &containerManager{
		checkpointFn: func(o *control.SaveOpts) error {
			return simulateSentrySaveFiles(o, 1, true)
		},
		commitDeltaFn: func(*boot.MemoryDeltaArgs) error {
			return errors.New("sandbox exited right after resume")
		},
	}
	sb := startFakeCheckpointControlServer(t, cm)
	imgDir, snapDir := t.TempDir(), t.TempDir()
	fsFile, tmpFile := openTestSnapshotFiles(t, snapDir)
	if err := sb.Checkpoint(&config.Config{MemoryDirtyTracking: "write-protect"}, "c", imgDir, CheckpointOpts{
		Compression:              "none",
		Resume:                   true,
		MemoryGeneration:         "G1",
		MemoryParent:             "G0",
		SkipFilestorePages:       true,
		ExtentSnapshot:           true,
		FilestoreSnapshotDir:     snapDir,
		FilestoreSnapshotTargets: []checkpoint.ResourceID{{ContainerName: "c", Path: "/"}},
		FilestoreSnapshotFiles:   []*os.File{fsFile},
		FilestoreSidecarFile:     tmpFile,
	}); err != nil {
		t.Fatalf("Checkpoint returned error after durable publish: %v", err)
	}
	if !sb.Checkpointed {
		t.Fatal("Checkpointed not set")
	}
	if err := sb.commitHead(&boot.CheckpointHead{Generation: "G1"}, "G0", false); err != nil {
		t.Fatal(err)
	}
	if err := sb.commitHead(&boot.CheckpointHead{Generation: "G1"}, "G0", true); err == nil {
		t.Fatal("lost reply must keep both retained candidates")
	}
	assertCaptureJSONMatchesDisk(t, snapDir, imgDir, true)
}

func TestCheckpointPreservesPreexistingManifestOnConflict(t *testing.T) {
	for _, resume := range []bool{false, true} {
		for _, conflict := range []string{"filestores.json", "capture.json"} {
			t.Run(fmt.Sprintf("resume=%t/%s", resume, conflict), func(t *testing.T) {
				resetCheckpointTestHooks(t)
				var (
					mu        sync.Mutex
					rpcCalled bool
				)
				cm := &containerManager{
					checkpointFn: func(*control.SaveOpts) error {
						mu.Lock()
						rpcCalled = true
						mu.Unlock()
						return nil
					},
				}
				sb := startFakeCheckpointControlServer(t, cm)
				imgDir, snapDir := t.TempDir(), t.TempDir()
				existingPath := filepath.Join(snapDir, conflict)
				if err := os.WriteFile(existingPath, []byte("preexisting-manifest"), 0600); err != nil {
					t.Fatal(err)
				}
				fsFile, tmpFile := openTestSnapshotFiles(t, snapDir)
				err := sb.Checkpoint(&config.Config{}, "c", imgDir, CheckpointOpts{
					Compression:              "none",
					Resume:                   resume,
					SkipFilestorePages:       true,
					ExtentSnapshot:           true,
					FilestoreSnapshotDir:     snapDir,
					FilestoreSnapshotTargets: []checkpoint.ResourceID{{ContainerName: "c", Path: "/"}},
					FilestoreSnapshotFiles:   []*os.File{fsFile},
					FilestoreSidecarFile:     tmpFile,
				})
				if !errors.Is(err, fs.ErrExist) {
					t.Fatalf("Checkpoint = %v, want fs.ErrExist", err)
				}
				mu.Lock()
				called := rpcCalled
				mu.Unlock()
				if called {
					t.Fatal("Sentry RPC called despite preexisting manifest")
				}
				if b, rerr := os.ReadFile(existingPath); rerr != nil || string(b) != "preexisting-manifest" {
					t.Fatalf("preexisting %s altered: %q %v", conflict, b, rerr)
				}
				for _, p := range []string{
					filepath.Join(imgDir, "checkpoint.img"),
					filepath.Join(snapDir, "filestore-0"),
					filepath.Join(snapDir, "filestores.json.tmp"),
				} {
					if _, serr := os.Lstat(p); !errors.Is(serr, fs.ErrNotExist) {
						t.Errorf("attempt file %s not cleaned: %v", p, serr)
					}
				}
			})
		}
	}
}
