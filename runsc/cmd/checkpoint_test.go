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

package cmd

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/google/subcommands"
	"gvisor.dev/gvisor/runsc/config"
	"gvisor.dev/gvisor/runsc/container"
	"gvisor.dev/gvisor/runsc/flag"
	"gvisor.dev/gvisor/runsc/sandbox"
)

func TestCheckpointResumePublishFlagValidation(t *testing.T) {
	parse := func(t *testing.T, args []string) (*Checkpoint, *flag.FlagSet) {
		t.Helper()
		c := &Checkpoint{}
		fs := flag.NewFlagSet("checkpoint", flag.ContinueOnError)
		c.SetFlags(fs)
		if err := fs.Parse(args); err != nil {
			t.Fatalf("Parse(%v): %v", args, err)
		}
		return c, fs
	}

	validCases := []struct {
		name string
		args []string
	}{
		{
			name: "ordinary",
			args: []string{"--resume-publish", "--image-path=/tmp/img", "--filestore-snapshot-dir=/tmp/snap"},
		},
		{
			name: "extent-snapshot",
			args: []string{"--resume-publish", "--image-path=/tmp/img", "--filestore-snapshot-dir=/tmp/snap", "--filestore-extent-snapshot"},
		},
		{
			name: "extent-with-skip-filestore-pages",
			args: []string{"--resume-publish", "--image-path=/tmp/img", "--filestore-snapshot-dir=/tmp/snap", "--filestore-extent-snapshot", "--skip-filestore-pages"},
		},
	}
	for _, tc := range validCases {
		t.Run("valid/"+tc.name, func(t *testing.T) {
			c, fs := parse(t, tc.args)
			if err := c.validateResumePublish(fs); err != nil {
				t.Fatalf("validateResumePublish(%v): %v", tc.args, err)
			}
		})
	}

	invalidCases := []struct {
		name string
		args []string
	}{
		{
			name: "missing-image-path",
			args: []string{"--resume-publish", "--filestore-snapshot-dir=/tmp/snap"},
		},
		{
			name: "missing-snapshot-dir",
			args: []string{"--resume-publish", "--image-path=/tmp/img"},
		},
		{
			name: "with-leave-running",
			args: []string{"--resume-publish", "--image-path=/tmp/img", "--filestore-snapshot-dir=/tmp/snap", "--leave-running"},
		},
		{
			name: "with-work-path",
			args: []string{"--resume-publish", "--image-path=/tmp/img", "--filestore-snapshot-dir=/tmp/snap", "--work-path=/tmp/work"},
		},
		{
			name: "with-direct",
			args: []string{"--resume-publish", "--image-path=/tmp/img", "--filestore-snapshot-dir=/tmp/snap", "--direct"},
		},
		{
			name: "with-compression",
			args: []string{"--resume-publish", "--image-path=/tmp/img", "--filestore-snapshot-dir=/tmp/snap", "--compression=none"},
		},
		{
			name: "with-exclude-committed-zero-pages",
			args: []string{"--resume-publish", "--image-path=/tmp/img", "--filestore-snapshot-dir=/tmp/snap", "--exclude-committed-zero-pages"},
		},
		{
			name: "with-memory-generation",
			args: []string{"--resume-publish", "--image-path=/tmp/img", "--filestore-snapshot-dir=/tmp/snap", "--memory-generation=G1"},
		},
		{
			name: "with-memory-parent",
			args: []string{"--resume-publish", "--image-path=/tmp/img", "--filestore-snapshot-dir=/tmp/snap", "--memory-parent=G0"},
		},
		{
			name: "with-skip-cold-pages",
			args: []string{"--resume-publish", "--image-path=/tmp/img", "--filestore-snapshot-dir=/tmp/snap", "--skip-cold-pages=false"},
		},
		{
			name: "with-extent-publisher",
			args: []string{"--resume-publish", "--image-path=/tmp/img", "--filestore-snapshot-dir=/tmp/snap", "--filestore-extent-publisher=standalone"},
		},
		{
			name: "with-cuda-checkpoint-path",
			args: []string{"--resume-publish", "--image-path=/tmp/img", "--filestore-snapshot-dir=/tmp/snap", "--cuda-checkpoint-path=/usr/bin/cuda-checkpoint"},
		},
		{
			name: "with-cuda-checkpoint-sequential",
			args: []string{"--resume-publish", "--image-path=/tmp/img", "--filestore-snapshot-dir=/tmp/snap", "--cuda-checkpoint-sequential"},
		},
		{
			name: "with-save-restore-exec-argv",
			args: []string{"--resume-publish", "--image-path=/tmp/img", "--filestore-snapshot-dir=/tmp/snap", "--save-restore-exec-argv=/bin/true"},
		},
		{
			name: "with-fs-checkpoint-paths",
			args: []string{"--resume-publish", "--image-path=/tmp/img", "--filestore-snapshot-dir=/tmp/snap", "--fs-checkpoint-paths=all-tmpfs"},
		},
	}
	for _, tc := range invalidCases {
		t.Run("invalid/"+tc.name, func(t *testing.T) {
			c, fs := parse(t, tc.args)
			if err := c.validateResumePublish(fs); err == nil {
				t.Fatalf("validateResumePublish(%v) succeeded, want error", tc.args)
			}
		})
	}
}

func writeResumePublishTestArtifacts(t *testing.T, imgDir, snapDir, cid string, createdAt, startTime time.Time) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(imgDir, "checkpoint.img"), []byte("state"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(snapDir, "filestore-0"), []byte("data"), 0600); err != nil {
		t.Fatal(err)
	}
	sidecar := fmt.Sprintf(`{"filestores":[{"file":"filestore-0","resource_container":%q,"resource_path":"/","size_bytes":4}]}`+"\n", cid)
	sidecarPath := filepath.Join(snapDir, "filestores.json.tmp")
	if err := os.WriteFile(sidecarPath, []byte(sidecar), 0600); err != nil {
		t.Fatal(err)
	}
	sidecarFI, err := os.Lstat(sidecarPath)
	if err != nil {
		t.Fatal(err)
	}
	sidecarSt := sidecarFI.Sys().(*syscall.Stat_t)
	sidecarSum := sha256.Sum256([]byte(sidecar))
	receipt := fmt.Sprintf(
		`{"version":2,"capture_id":"cap-%s","sandbox_id":%q,"container_id":%q,"container_created_at_unix_nano":%d,"sandbox_start_time_unix_nano":%d,"extent_mode":false,"image_files":{"checkpoint.img":5},"snapshot_files":{"filestore-0":4},"sidecar_bytes":%d,"sidecar_sha256":%q,"sidecar_dev":%d,"sidecar_ino":%d}`+"\n",
		cid, cid, cid, createdAt.UnixNano(), startTime.UnixNano(), len(sidecar), hex.EncodeToString(sidecarSum[:]), sidecarSt.Dev, sidecarSt.Ino,
	)
	if err := os.WriteFile(filepath.Join(imgDir, "checkpoint.resume-publish.tmp"), []byte(receipt), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(snapDir, "filestores.resume-publish.tmp"), []byte(receipt), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestCheckpointResumePublishFetchSpecThenExecute(t *testing.T) {
	rootDir := t.TempDir()
	imgDir := t.TempDir()
	snapDir := t.TempDir()

	const cid = "stopped-cid"
	createdAt := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	stateBytes, err := json.Marshal(&container.Container{
		ID:        cid,
		CreatedAt: createdAt,
		Status:    container.Stopped,
		Sandbox:   &sandbox.Sandbox{ID: cid, StartTime: createdAt},
		Saver: container.StateFile{
			RootDir: rootDir,
			ID:      container.FullID{SandboxID: cid, ContainerID: cid},
		},
	})
	if err != nil {
		t.Fatalf("Marshal container state: %v", err)
	}
	statePath := filepath.Join(rootDir, fmt.Sprintf("%s_sandbox:%s.state", cid, cid))
	if err := os.WriteFile(statePath, stateBytes, 0644); err != nil {
		t.Fatalf("WriteFile state: %v", err)
	}
	writeResumePublishTestArtifacts(t, imgDir, snapDir, cid, createdAt, createdAt)

	c := &Checkpoint{}
	fs := flag.NewFlagSet("checkpoint", flag.ContinueOnError)
	c.SetFlags(fs)
	if err := fs.Parse([]string{
		"--resume-publish",
		"--image-path=" + imgDir,
		"--filestore-snapshot-dir=" + snapDir,
		cid,
	}); err != nil {
		t.Fatalf("Parse: %v", err)
	}

	conf := &config.Config{RootDir: rootDir}
	// Mirror cli.Run: FetchSpec caches the loaded container before Execute runs.
	gotID, _, err := c.FetchSpec(conf, fs)
	if err != nil {
		t.Fatalf("FetchSpec: %v", err)
	}
	if gotID != cid {
		t.Fatalf("FetchSpec id = %q, want %q", gotID, cid)
	}
	if status := c.Execute(context.Background(), fs, conf); status != subcommands.ExitSuccess {
		t.Fatalf("Execute = %v, want ExitSuccess", status)
	}
	if _, err := os.Stat(filepath.Join(snapDir, "filestores.json")); err != nil {
		t.Fatalf("filestores.json missing after Execute: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(snapDir, "filestores.json.tmp")); !os.IsNotExist(err) {
		t.Fatalf("filestores.json.tmp still exists after Execute: %v", err)
	}
	for _, rp := range []string{
		filepath.Join(imgDir, "checkpoint.resume-publish.tmp"),
		filepath.Join(snapDir, "filestores.resume-publish.tmp"),
	} {
		if _, err := os.Lstat(rp); !os.IsNotExist(err) {
			t.Fatalf("completion receipt %s still exists after Execute: %v", rp, err)
		}
	}
	reloaded, err := container.Load(rootDir, container.FullID{ContainerID: cid}, container.LoadOpts{SkipCheck: true, ReadOnly: true})
	if err != nil {
		t.Fatalf("reload container: %v", err)
	}
	if reloaded.Sandbox == nil || !reloaded.Sandbox.Checkpointed {
		t.Fatalf("reloaded container Checkpointed = false, want true")
	}
}

func TestCheckpointResumePublishFetchSpecThenDeleteOrRecreate(t *testing.T) {
	t.Run("deleted_after_fetchspec", func(t *testing.T) {
		rootDir, imgDir, snapDir := t.TempDir(), t.TempDir(), t.TempDir()
		const cid = "del-cid"
		createdAt := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
		statePath := filepath.Join(rootDir, fmt.Sprintf("%s_sandbox:%s.state", cid, cid))
		stateBytes, err := json.Marshal(&container.Container{
			ID:        cid,
			CreatedAt: createdAt,
			Status:    container.Stopped,
			Sandbox:   &sandbox.Sandbox{ID: cid, StartTime: createdAt},
			Saver: container.StateFile{
				RootDir: rootDir,
				ID:      container.FullID{SandboxID: cid, ContainerID: cid},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(statePath, stateBytes, 0644); err != nil {
			t.Fatal(err)
		}
		writeResumePublishTestArtifacts(t, imgDir, snapDir, cid, createdAt, createdAt)

		c := &Checkpoint{}
		fs := flag.NewFlagSet("checkpoint", flag.ContinueOnError)
		c.SetFlags(fs)
		if err := fs.Parse([]string{"--resume-publish", "--image-path=" + imgDir, "--filestore-snapshot-dir=" + snapDir, cid}); err != nil {
			t.Fatal(err)
		}
		conf := &config.Config{RootDir: rootDir}
		if _, _, err := c.FetchSpec(conf, fs); err != nil {
			t.Fatalf("FetchSpec: %v", err)
		}
		// Delete state & lock files between FetchSpec and Execute.
		if err := os.Remove(statePath); err != nil {
			t.Fatal(err)
		}
		_ = os.Remove(filepath.Join(rootDir, fmt.Sprintf("%s_sandbox:%s.lock", cid, cid)))

		cont, err := c.loadContainer(conf, fs, c.loadOpts())
		if err != nil {
			t.Fatalf("loadContainer cached: %v", err)
		}
		if err := cont.ResumeCheckpointPublish(imgDir, sandbox.CheckpointOpts{FilestoreSnapshotDir: snapDir}); err == nil {
			t.Fatal("ResumeCheckpointPublish succeeded after state deleted between FetchSpec and Execute")
		}
		if _, err := os.Lstat(statePath); !os.IsNotExist(err) {
			t.Fatalf("deleted state file resurrected: %v", err)
		}
		if _, err := os.Lstat(filepath.Join(snapDir, "filestores.json")); !os.IsNotExist(err) {
			t.Fatalf("filestores.json published after container deleted: %v", err)
		}
	})

	t.Run("recreated_same_id_after_fetchspec", func(t *testing.T) {
		rootDir, imgDir, snapDir := t.TempDir(), t.TempDir(), t.TempDir()
		const cid = "rec-cid"
		t0 := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
		statePath := filepath.Join(rootDir, fmt.Sprintf("%s_sandbox:%s.state", cid, cid))
		oldBytes, err := json.Marshal(&container.Container{
			ID:        cid,
			CreatedAt: t0,
			Status:    container.Stopped,
			Sandbox:   &sandbox.Sandbox{ID: cid, StartTime: t0},
			Saver: container.StateFile{
				RootDir: rootDir,
				ID:      container.FullID{SandboxID: cid, ContainerID: cid},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(statePath, oldBytes, 0644); err != nil {
			t.Fatal(err)
		}
		writeResumePublishTestArtifacts(t, imgDir, snapDir, cid, t0, t0)

		c := &Checkpoint{}
		fs := flag.NewFlagSet("checkpoint", flag.ContinueOnError)
		c.SetFlags(fs)
		if err := fs.Parse([]string{"--resume-publish", "--image-path=" + imgDir, "--filestore-snapshot-dir=" + snapDir, cid}); err != nil {
			t.Fatal(err)
		}
		conf := &config.Config{RootDir: rootDir}
		if _, _, err := c.FetchSpec(conf, fs); err != nil {
			t.Fatalf("FetchSpec: %v", err)
		}

		// Replace state file with a recreated container having the same ID.
		t1 := t0.Add(10 * time.Second)
		newBytes, err := json.Marshal(&container.Container{
			ID:        cid,
			CreatedAt: t1,
			Status:    container.Running,
			Sandbox:   &sandbox.Sandbox{ID: cid, StartTime: t1},
			Saver: container.StateFile{
				RootDir: rootDir,
				ID:      container.FullID{SandboxID: cid, ContainerID: cid},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(statePath, newBytes, 0644); err != nil {
			t.Fatal(err)
		}

		cont, err := c.loadContainer(conf, fs, c.loadOpts())
		if err != nil {
			t.Fatalf("loadContainer cached: %v", err)
		}
		if err := cont.ResumeCheckpointPublish(imgDir, sandbox.CheckpointOpts{FilestoreSnapshotDir: snapDir}); err == nil {
			t.Fatal("ResumeCheckpointPublish succeeded after container recreated with same ID")
		}
		gotBytes, err := os.ReadFile(statePath)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(gotBytes, newBytes) {
			t.Fatal("recreated container state file overwritten by stale ResumeCheckpointPublish")
		}
		if _, err := os.Lstat(filepath.Join(snapDir, "filestores.json")); !os.IsNotExist(err) {
			t.Fatalf("filestores.json published for recreated container: %v", err)
		}
	})

	t.Run("recreated_and_stopped_same_id_before_fetchspec", func(t *testing.T) {
		rootDir, imgDir, snapDir := t.TempDir(), t.TempDir(), t.TempDir()
		const cid = "rec-stopped-cid"
		t0 := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
		t1 := t0.Add(45 * time.Second)
		statePath := filepath.Join(rootDir, fmt.Sprintf("%s_sandbox:%s.state", cid, cid))
		// Receipts belong to old instance A (t0); state on disk belongs to recreated
		// and already-stopped instance B (t1) before CLI even starts.
		writeResumePublishTestArtifacts(t, imgDir, snapDir, cid, t0, t0)
		bBytes, err := json.Marshal(&container.Container{
			ID:        cid,
			CreatedAt: t1,
			Status:    container.Stopped,
			Sandbox:   &sandbox.Sandbox{ID: cid, StartTime: t1},
			Saver: container.StateFile{
				RootDir: rootDir,
				ID:      container.FullID{SandboxID: cid, ContainerID: cid},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(statePath, bBytes, 0644); err != nil {
			t.Fatal(err)
		}

		c := &Checkpoint{}
		fs := flag.NewFlagSet("checkpoint", flag.ContinueOnError)
		c.SetFlags(fs)
		if err := fs.Parse([]string{"--resume-publish", "--image-path=" + imgDir, "--filestore-snapshot-dir=" + snapDir, cid}); err != nil {
			t.Fatal(err)
		}
		conf := &config.Config{RootDir: rootDir}
		if _, _, err := c.FetchSpec(conf, fs); err != nil {
			t.Fatalf("FetchSpec: %v", err)
		}
		cont, err := c.loadContainer(conf, fs, c.loadOpts())
		if err != nil {
			t.Fatalf("loadContainer: %v", err)
		}
		if err := cont.ResumeCheckpointPublish(imgDir, sandbox.CheckpointOpts{FilestoreSnapshotDir: snapDir}); err == nil {
			t.Fatal("ResumeCheckpointPublish unexpectedly succeeded on recreated stopped same-ID instance B")
		}
		gotBytes, err := os.ReadFile(statePath)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(gotBytes, bBytes) {
			t.Fatal("recreated stopped instance B state file modified")
		}
		if _, err := os.Lstat(filepath.Join(snapDir, "filestores.json")); !os.IsNotExist(err) {
			t.Fatalf("filestores.json published for recreated stopped instance B: %v", err)
		}
	})
}

func TestCheckpointRejectsDivergentDirPath(t *testing.T) {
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

	for _, tc := range []struct {
		name    string
		args    []string
		notMade string
	}{
		{
			name:    "divergent_image_path",
			args:    []string{"--image-path=" + dirA + "/link/../img", "cid-1"},
			notMade: filepath.Join(dirB, "img"),
		},
		{
			name:    "divergent_snapshot_dir",
			args:    []string{"--image-path=" + filepath.Join(dirA, "img"), "--skip-filestore-pages", "--filestore-snapshot-dir=" + dirA + "/link/../snap", "cid-1"},
			notMade: filepath.Join(dirB, "snap"),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &Checkpoint{}
			fs := flag.NewFlagSet("checkpoint", flag.ContinueOnError)
			c.SetFlags(fs)
			if err := fs.Parse(tc.args); err != nil {
				t.Fatalf("Parse: %v", err)
			}
			if err := c.validateConsistentPaths(); err == nil || !strings.Contains(err.Error(), "resolves differently") {
				t.Fatalf("validateConsistentPaths returned %v", err)
			}
			if _, err := os.Lstat(tc.notMade); !os.IsNotExist(err) {
				t.Fatalf("divergent path created %q: %v", tc.notMade, err)
			}
		})
	}
}
