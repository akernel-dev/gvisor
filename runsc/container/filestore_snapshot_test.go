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

package container

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"gvisor.dev/gvisor/pkg/sentry/checkpoint"
	"gvisor.dev/gvisor/runsc/boot"
	"gvisor.dev/gvisor/runsc/config"
	"gvisor.dev/gvisor/runsc/sandbox"
	"gvisor.dev/gvisor/runsc/specutils"
)

func TestAnonymousFilestoreParentMountNamespace(t *testing.T) {
	dir := t.TempDir()
	goferRoot := t.TempDir()
	goferDir := filepath.Join(goferRoot, dir)
	if err := os.MkdirAll(goferDir, 0700); err != nil {
		t.Fatal(err)
	}
	var overlay config.Overlay2
	if err := overlay.Set("root:dir=" + dir); err != nil {
		t.Fatal(err)
	}
	c := &Container{}
	for _, parent := range []bool{false, true} {
		f, err := c.createGoferFilestore(goferRoot, overlay,
			specutils.GoferMountConf{Lower: specutils.NoneLower, Upper: specutils.AnonOverlay},
			"/", "/", nil, nil, parent)
		if err != nil {
			t.Fatal(err)
		}
		wantDir := goferDir
		if parent {
			wantDir = dir
		}
		if filepath.Dir(f.Name()) != wantDir {
			t.Errorf("parent=%v: backing file %q, want directory %q", parent, f.Name(), wantDir)
		}
		if _, err := os.Stat(f.Name()); !os.IsNotExist(err) {
			t.Errorf("filestore must remain anonymous: stat=%v", err)
		}
		if _, err := f.WriteString("private writable state"); err != nil {
			t.Error(err)
		}
		f.Close()
	}
}

func TestFilestoreArtifactAdoption(t *testing.T) {
	for _, tc := range []struct {
		name        string
		saved       string
		artifact    string
		fingerprint string
		legacy      bool
		wantErr     string
	}{
		{name: "empty"},
		{name: "nonempty", saved: "contents", artifact: "contents"},
		{name: "truncated", saved: "contents", wantErr: "size"},
		{name: "unexpected_contents", artifact: "contents", wantErr: "size"},
		{name: "diverged", saved: "original", artifact: "modified", wantErr: "fingerprint mismatch"},
		{name: "short_fingerprint", saved: "contents", artifact: "contents", fingerprint: "x", wantErr: "fingerprint mismatch"},
		{name: "legacy_empty", legacy: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			artifactPath := filepath.Join(dir, "filestore-0")
			if err := os.WriteFile(artifactPath, []byte(tc.saved), 0600); err != nil {
				t.Fatal(err)
			}
			c := &Container{Spec: &specs.Spec{}}
			if !tc.legacy {
				f, err := os.Open(artifactPath)
				if err != nil {
					t.Fatal(err)
				}
				fp, err := checkpoint.FingerprintFile(f)
				f.Close()
				if err != nil {
					t.Fatal(err)
				}
				if tc.fingerprint != "" {
					fp = tc.fingerprint
				}
				rid := c.filestoreResourceID("/")
				sidecar, err := os.Create(filepath.Join(dir, filestoresSidecarName))
				if err != nil {
					t.Fatal(err)
				}
				err = checkpoint.WriteFilestoreSidecar(sidecar, []checkpoint.FilestoreSidecarEntry{{
					File:              "filestore-0",
					ResourceContainer: rid.ContainerName,
					ResourcePath:      rid.Path,
					SizeBytes:         uint64(len(tc.saved)),
					Fingerprint:       fp,
				}})
				sidecar.Close()
				if err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(artifactPath, []byte(tc.artifact), 0600); err != nil {
				t.Fatal(err)
			}
			// Consuming adoption exercises validation on filesystems without
			// reflink support. Clone-on-adopt uses the same validation.
			a, err := newFilestoreAdopter(&config.Config{FilestoreAdoptDir: dir}, c)
			if err != nil {
				t.Fatal(err)
			}
			f, err := a.adopt(c, "/")
			if f != nil {
				defer f.Close()
			}
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("adopt: got %v, want error containing %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("adopt: %v", err)
			}
			info, err := f.Stat()
			if err != nil {
				t.Fatal(err)
			}
			if got := info.Size(); got != int64(len(tc.artifact)) {
				t.Errorf("adopted file size = %d, want %d", got, len(tc.artifact))
			}
		})
	}
}

func TestAnonymousFilestoreMountConfig(t *testing.T) {
	for _, tc := range []struct {
		name, overlay      string
		anonymous, wantErr bool
	}{
		{"anonymous", "root:dir=/filestore", true, false},
		{"memory", "root:memory", true, true},
		{"self", "root:self", true, true},
		{"disabled", "none", true, true},
		{"legacy", "root:dir=/filestore", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := t.TempDir()
			annotations := map[string]string{
				boot.MountPrefix + "data.source": source,
				boot.MountPrefix + "data.type":   "tmpfs",
				boot.MountPrefix + "data.share":  "container",
			}
			if tc.anonymous {
				annotations[boot.MountPrefix+"data.filestore"] = "anonymous"
			}
			spec := &specs.Spec{
				Root:        &specs.Root{Path: source, Readonly: true},
				Mounts:      []specs.Mount{{Source: source, Destination: "/data", Type: "bind"}},
				Annotations: annotations,
			}
			hints, err := boot.NewPodMountHints(spec)
			if err != nil {
				t.Fatal(err)
			}
			var overlay config.Overlay2
			if err := overlay.Set(tc.overlay); err != nil {
				t.Fatal(err)
			}
			c := &Container{Spec: spec}
			err = c.initGoferConfs(overlay, hints, nil)
			if tc.wantErr {
				if err == nil || !strings.Contains(err.Error(), "requires overlay2 dir= medium") {
					t.Fatalf("got %v, want unsupported backing error", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(c.GoferMountConfs) != 2 {
				t.Fatalf("got %d mount configs, want 2", len(c.GoferMountConfs))
			}
			want := specutils.GoferMountConf{Lower: specutils.NoneLower, Upper: specutils.SelfOverlay}
			if tc.anonymous {
				want.Upper = specutils.AnonOverlay
			}
			if got := c.GoferMountConfs[1]; got != want {
				t.Fatalf("mount config = %+v, want %+v", got, want)
			}
		})
	}
}

func TestContainerResumeCheckpointPublish(t *testing.T) {
	setupArtifacts := func(t *testing.T, sbID, cid string, createdAt, startTime time.Time) (string, string) {
		t.Helper()
		imgDir := t.TempDir()
		snapDir := t.TempDir()
		stateBytes := []byte("state-bytes")
		if err := os.WriteFile(filepath.Join(imgDir, "checkpoint.img"), stateBytes, 0600); err != nil {
			t.Fatal(err)
		}
		fsBytes := []byte("filestore-bytes")
		fsPath := filepath.Join(snapDir, "filestore-0")
		if err := os.WriteFile(fsPath, fsBytes, 0600); err != nil {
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
			ResourceContainer: "__no_name_0",
			ResourcePath:      "/",
			SizeBytes:         uint64(len(fsBytes)),
			Fingerprint:       fp,
		}})
		tmp.Close()
		if err != nil {
			t.Fatal(err)
		}
		tmpFI, err := os.Lstat(tmpPath)
		if err != nil {
			t.Fatal(err)
		}
		tmpSt := tmpFI.Sys().(*syscall.Stat_t)
		tmpBytes, err := os.ReadFile(tmpPath)
		if err != nil {
			t.Fatal(err)
		}
		tmpSum := sha256.Sum256(tmpBytes)
		var createdAtNano, startTimeNano int64
		if !createdAt.IsZero() {
			createdAtNano = createdAt.UnixNano()
		}
		if !startTime.IsZero() {
			startTimeNano = startTime.UnixNano()
		}
		receipt := &checkpoint.ResumePublishReceipt{
			Version:                    checkpoint.ResumePublishReceiptVersion,
			CaptureID:                  "cap-" + sbID + "-" + cid,
			SandboxID:                  sbID,
			ContainerID:                cid,
			ContainerCreatedAtUnixNano: createdAtNano,
			SandboxStartTimeUnixNano:   startTimeNano,
			ImageFiles:                 map[string]int64{"checkpoint.img": int64(len(stateBytes))},
			SnapshotFiles:              map[string]int64{"filestore-0": int64(len(fsBytes))},
			SidecarBytes:               int64(len(tmpBytes)),
			SidecarSHA256:              hex.EncodeToString(tmpSum[:]),
			SidecarDev:                 tmpSt.Dev,
			SidecarIno:                 tmpSt.Ino,
		}
		for _, rp := range []string{
			filepath.Join(imgDir, checkpoint.ImageResumePublishReceiptName),
			filepath.Join(snapDir, checkpoint.SnapshotResumePublishReceiptName),
		} {
			rf, err := os.Create(rp)
			if err != nil {
				t.Fatal(err)
			}
			err = checkpoint.WriteResumePublishReceipt(rf, receipt)
			rf.Close()
			if err != nil {
				t.Fatal(err)
			}
		}
		return imgDir, snapDir
	}

	t.Run("rejects_running_sandbox", func(t *testing.T) {
		t0 := time.Now().UTC().Truncate(time.Second)
		imgDir, snapDir := setupArtifacts(t, "sb-run", "cid-run", t0, t0)
		rootDir := t.TempDir()
		pid := os.Getpid()
		pidID, err := specutils.ProcessIdentity(pid)
		if err != nil {
			t.Fatalf("ProcessIdentity: %v", err)
		}
		sb := &sandbox.Sandbox{ID: "sb-run", StartTime: t0, PidIdentity: pidID}
		sb.Pid.Store(pid)
		c := &Container{
			Spec:       &specs.Spec{},
			ID:         "cid-run",
			CreatedAt:  t0,
			Status:     Running,
			Sandbox:    sb,
			allowWrite: true,
			Saver: StateFile{
				RootDir: rootDir,
				ID:      FullID{SandboxID: "sb-run", ContainerID: "cid-run"},
			},
		}
		if err := c.Saver.lock(); err != nil {
			t.Fatal(err)
		}
		if err := c.saveLocked(); err != nil {
			c.Saver.UnlockOrDie()
			t.Fatal(err)
		}
		c.Saver.UnlockOrDie()

		err = c.ResumeCheckpointPublish(imgDir, sandbox.CheckpointOpts{FilestoreSnapshotDir: snapDir})
		if err == nil || !strings.Contains(err.Error(), "still running") {
			t.Fatalf("ResumeCheckpointPublish on running sandbox = %v, want 'still running' error", err)
		}
		if _, err := os.Stat(filepath.Join(snapDir, "filestores.json")); !os.IsNotExist(err) {
			t.Fatalf("filestores.json created for running sandbox: %v", err)
		}
		if _, err := os.Stat(filepath.Join(snapDir, "filestores.json.tmp")); err != nil {
			t.Fatalf("filestores.json.tmp missing after rejection: %v", err)
		}
		if c.Sandbox.Checkpointed {
			t.Fatal("Checkpointed set on running sandbox")
		}
	})

	t.Run("publishes_stopped_container_and_marks_checkpointed", func(t *testing.T) {
		t0 := time.Now().UTC().Truncate(time.Second)
		imgDir, snapDir := setupArtifacts(t, "sb-stop", "cid-stop", t0, t0)
		rootDir := t.TempDir()
		sb := &sandbox.Sandbox{ID: "sb-stop", StartTime: t0}
		c := &Container{
			Spec:       &specs.Spec{},
			ID:         "cid-stop",
			CreatedAt:  t0,
			Status:     Stopped,
			Sandbox:    sb,
			allowWrite: true,
			Saver: StateFile{
				RootDir: rootDir,
				ID:      FullID{SandboxID: "sb-stop", ContainerID: "cid-stop"},
			},
		}
		if err := c.Saver.lock(); err != nil {
			t.Fatal(err)
		}
		if err := c.saveLocked(); err != nil {
			c.Saver.UnlockOrDie()
			t.Fatal(err)
		}
		c.Saver.UnlockOrDie()

		if err := c.ResumeCheckpointPublish(imgDir, sandbox.CheckpointOpts{FilestoreSnapshotDir: snapDir}); err != nil {
			t.Fatalf("ResumeCheckpointPublish: %v", err)
		}
		if _, err := os.Stat(filepath.Join(snapDir, "filestores.json")); err != nil {
			t.Fatalf("filestores.json not published: %v", err)
		}
		if _, err := os.Stat(filepath.Join(snapDir, "filestores.json.tmp")); !os.IsNotExist(err) {
			t.Fatalf("filestores.json.tmp left behind: %v", err)
		}
		for _, rp := range []string{
			filepath.Join(imgDir, checkpoint.ImageResumePublishReceiptName),
			filepath.Join(snapDir, checkpoint.SnapshotResumePublishReceiptName),
		} {
			if _, err := os.Lstat(rp); !os.IsNotExist(err) {
				t.Fatalf("completion receipt %s left behind after publish: %v", rp, err)
			}
		}
		if !c.Sandbox.Checkpointed {
			t.Fatal("c.Sandbox.Checkpointed = false, want true")
		}

		// Reload container state from disk to confirm Checkpointed persisted.
		reloaded, err := Load(rootDir, FullID{SandboxID: "sb-stop", ContainerID: "cid-stop"}, LoadOpts{Exact: true, SkipCheck: true})
		if err != nil {
			t.Fatalf("Load reloaded container: %v", err)
		}
		if !reloaded.Sandbox.Checkpointed || reloaded.Status != Stopped {
			t.Fatalf("reloaded state = (Checkpointed=%t, Status=%v), want (true, Stopped)", reloaded.Sandbox.Checkpointed, reloaded.Status)
		}
	})

	t.Run("rejects_deleted_container_after_load", func(t *testing.T) {
		t0 := time.Now().UTC().Truncate(time.Second)
		imgDir, snapDir := setupArtifacts(t, "sb-del", "cid-del", t0, t0)
		rootDir := t.TempDir()
		c := &Container{
			Spec:       &specs.Spec{},
			ID:         "cid-del",
			CreatedAt:  t0,
			Status:     Stopped,
			Sandbox:    &sandbox.Sandbox{ID: "sb-del", StartTime: t0},
			allowWrite: true,
			Saver: StateFile{
				RootDir: rootDir,
				ID:      FullID{SandboxID: "sb-del", ContainerID: "cid-del"},
			},
		}
		if err := c.Saver.lock(); err != nil {
			t.Fatal(err)
		}
		if err := c.saveLocked(); err != nil {
			c.Saver.UnlockOrDie()
			t.Fatal(err)
		}
		c.Saver.UnlockOrDie()

		// Simulate concurrent delete removing state and lock files before ResumeCheckpointPublish.
		if err := c.Saver.Destroy(); err != nil {
			t.Fatal(err)
		}
		if err := c.ResumeCheckpointPublish(imgDir, sandbox.CheckpointOpts{FilestoreSnapshotDir: snapDir}); err == nil {
			t.Fatal("ResumeCheckpointPublish succeeded after container delete")
		}
		if _, err := os.Lstat(c.Saver.statePath()); !os.IsNotExist(err) {
			t.Fatalf("deleted container state file resurrected: %v", err)
		}
		if _, err := os.Lstat(filepath.Join(snapDir, "filestores.json")); !os.IsNotExist(err) {
			t.Fatalf("filestores.json created after container delete: %v", err)
		}
	})

	t.Run("rejects_recreated_container_with_same_id", func(t *testing.T) {
		t0 := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
		imgDir, snapDir := setupArtifacts(t, "sb-rec", "cid-rec", t0, t0)
		rootDir := t.TempDir()
		oldCont := &Container{
			Spec:       &specs.Spec{},
			ID:         "cid-rec",
			CreatedAt:  t0,
			Status:     Stopped,
			Sandbox:    &sandbox.Sandbox{ID: "sb-rec", StartTime: t0},
			allowWrite: true,
			Saver: StateFile{
				RootDir: rootDir,
				ID:      FullID{SandboxID: "sb-rec", ContainerID: "cid-rec"},
			},
		}
		if err := oldCont.Saver.lock(); err != nil {
			t.Fatal(err)
		}
		if err := oldCont.saveLocked(); err != nil {
			oldCont.Saver.UnlockOrDie()
			t.Fatal(err)
		}
		oldCont.Saver.UnlockOrDie()

		// Simulate delete + recreate with the exact same FullID but newer instance.
		t1 := t0.Add(5 * time.Second)
		newCont := &Container{
			Spec:       &specs.Spec{},
			ID:         "cid-rec",
			CreatedAt:  t1,
			Status:     Running,
			Sandbox:    &sandbox.Sandbox{ID: "sb-rec", StartTime: t1},
			allowWrite: true,
			Saver: StateFile{
				RootDir: rootDir,
				ID:      FullID{SandboxID: "sb-rec", ContainerID: "cid-rec"},
			},
		}
		if err := newCont.Saver.lock(); err != nil {
			t.Fatal(err)
		}
		if err := newCont.saveLocked(); err != nil {
			newCont.Saver.UnlockOrDie()
			t.Fatal(err)
		}
		newCont.Saver.UnlockOrDie()
		wantStateBytes, err := os.ReadFile(newCont.Saver.statePath())
		if err != nil {
			t.Fatal(err)
		}

		if err := oldCont.ResumeCheckpointPublish(imgDir, sandbox.CheckpointOpts{FilestoreSnapshotDir: snapDir}); err == nil {
			t.Fatal("ResumeCheckpointPublish succeeded against replaced container instance")
		}
		gotStateBytes, err := os.ReadFile(newCont.Saver.statePath())
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(gotStateBytes, wantStateBytes) {
			t.Fatal("recreated container state file was modified by stale ResumeCheckpointPublish")
		}
		if _, err := os.Lstat(filepath.Join(snapDir, "filestores.json")); !os.IsNotExist(err) {
			t.Fatalf("filestores.json created for replaced container: %v", err)
		}
	})

	t.Run("rejects_recreated_and_stopped_same_id_before_command_start", func(t *testing.T) {
		// P2-3: Instance A captured at t0 was deleted, then instance B with the
		// exact same FullID was created at t1 and also stopped (retaining .state)
		// BEFORE ResumeCheckpointPublish was even invoked (so cached == fresh == B).
		// The receipt's bound timestamps must reject applying A's capture to B.
		t0 := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
		t1 := t0.Add(30 * time.Second)
		imgDir, snapDir := setupArtifacts(t, "sb-same", "cid-same", t0, t0)
		rootDir := t.TempDir()
		bCont := &Container{
			Spec:       &specs.Spec{},
			ID:         "cid-same",
			CreatedAt:  t1,
			Status:     Stopped,
			Sandbox:    &sandbox.Sandbox{ID: "sb-same", StartTime: t1},
			allowWrite: true,
			Saver: StateFile{
				RootDir: rootDir,
				ID:      FullID{SandboxID: "sb-same", ContainerID: "cid-same"},
			},
		}
		if err := bCont.Saver.lock(); err != nil {
			t.Fatal(err)
		}
		if err := bCont.saveLocked(); err != nil {
			bCont.Saver.UnlockOrDie()
			t.Fatal(err)
		}
		bCont.Saver.UnlockOrDie()
		wantStateBytes, err := os.ReadFile(bCont.Saver.statePath())
		if err != nil {
			t.Fatal(err)
		}

		if err := bCont.ResumeCheckpointPublish(imgDir, sandbox.CheckpointOpts{FilestoreSnapshotDir: snapDir}); err == nil {
			t.Fatal("ResumeCheckpointPublish succeeded on recreated stopped same-ID instance B using A's receipt")
		}
		gotStateBytes, err := os.ReadFile(bCont.Saver.statePath())
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(gotStateBytes, wantStateBytes) {
			t.Fatal("instance B state file was modified by A's receipt")
		}
		if _, err := os.Lstat(filepath.Join(snapDir, "filestores.json")); !os.IsNotExist(err) {
			t.Fatalf("filestores.json created for recreated stopped same-ID instance B: %v", err)
		}
	})

	t.Run("rejects_receipt_for_different_container", func(t *testing.T) {
		t0 := time.Now().UTC().Truncate(time.Second)
		imgDir, snapDir := setupArtifacts(t, "sb-other", "cid-other", t0, t0)
		rootDir := t.TempDir()
		c := &Container{
			Spec:       &specs.Spec{},
			ID:         "cid-mine",
			CreatedAt:  t0,
			Status:     Stopped,
			Sandbox:    &sandbox.Sandbox{ID: "sb-mine", StartTime: t0},
			allowWrite: true,
			Saver: StateFile{
				RootDir: rootDir,
				ID:      FullID{SandboxID: "sb-mine", ContainerID: "cid-mine"},
			},
		}
		if err := c.Saver.lock(); err != nil {
			t.Fatal(err)
		}
		if err := c.saveLocked(); err != nil {
			c.Saver.UnlockOrDie()
			t.Fatal(err)
		}
		c.Saver.UnlockOrDie()

		if err := c.ResumeCheckpointPublish(imgDir, sandbox.CheckpointOpts{FilestoreSnapshotDir: snapDir}); err == nil {
			t.Fatal("ResumeCheckpointPublish accepted receipt authored for a different container")
		}
		if _, err := os.Lstat(filepath.Join(snapDir, "filestores.json")); !os.IsNotExist(err) {
			t.Fatalf("filestores.json created despite mismatched container receipt: %v", err)
		}
	})
}

func TestContainerCheckpointInstanceLockAndSnapshotDir(t *testing.T) {
	saveState := func(t *testing.T, c *Container) {
		c.allowWrite = true
		t.Helper()
		if err := c.Saver.lock(); err != nil {
			t.Fatal(err)
		}
		if err := c.saveLocked(); err != nil {
			c.Saver.UnlockOrDie()
			t.Fatal(err)
		}
		c.Saver.UnlockOrDie()
	}

	t.Run("rejects_replaced_same_id_root_container", func(t *testing.T) {
		rootDir := t.TempDir()
		imgDir := t.TempDir()
		t0 := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
		oldCont := &Container{
			Spec:      &specs.Spec{},
			ID:        "cid-1",
			CreatedAt: t0,
			Status:    Running,
			Sandbox:   &sandbox.Sandbox{ID: "cid-1", StartTime: t0},
			Saver:     StateFile{RootDir: rootDir, ID: FullID{SandboxID: "cid-1", ContainerID: "cid-1"}},
		}
		saveState(t, oldCont)

		newCont := &Container{
			Spec:      &specs.Spec{},
			ID:        "cid-1",
			CreatedAt: t0.Add(10 * time.Second),
			Status:    Running,
			Sandbox:   &sandbox.Sandbox{ID: "cid-1", StartTime: t0.Add(10 * time.Second)},
			Saver:     StateFile{RootDir: rootDir, ID: FullID{SandboxID: "cid-1", ContainerID: "cid-1"}},
		}
		saveState(t, newCont)

		err := oldCont.Checkpoint(&config.Config{}, imgDir, sandbox.CheckpointOpts{})
		if err == nil || !strings.Contains(err.Error(), "createdAt changed") {
			t.Fatalf("Checkpoint(replaced root) = %v, want instance-changed error", err)
		}
		if entries, err := os.ReadDir(imgDir); err != nil || len(entries) != 0 {
			t.Fatalf("imgDir not clean after rejected Checkpoint: %v %v", entries, err)
		}
	})

	t.Run("rejects_stale_subcontainer_when_root_sandbox_replaced", func(t *testing.T) {
		rootDir := t.TempDir()
		imgDir := t.TempDir()
		t0 := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)

		// Save old subcontainer state (retaining old Sandbox StartTime t0),
		// while root sandbox state has been replaced with StartTime t0+20s.
		subCont := &Container{
			Spec:      &specs.Spec{},
			ID:        "sub-1",
			CreatedAt: t0,
			Status:    Running,
			Sandbox:   &sandbox.Sandbox{ID: "root-1", StartTime: t0},
			Saver:     StateFile{RootDir: rootDir, ID: FullID{SandboxID: "root-1", ContainerID: "sub-1"}},
		}
		saveState(t, subCont)

		newRoot := &Container{
			Spec:      &specs.Spec{},
			ID:        "root-1",
			CreatedAt: t0.Add(20 * time.Second),
			Status:    Running,
			Sandbox:   &sandbox.Sandbox{ID: "root-1", StartTime: t0.Add(20 * time.Second)},
			Saver:     StateFile{RootDir: rootDir, ID: FullID{SandboxID: "root-1", ContainerID: "root-1"}},
		}
		saveState(t, newRoot)

		err := subCont.Checkpoint(&config.Config{}, imgDir, sandbox.CheckpointOpts{})
		if err == nil || !strings.Contains(err.Error(), "sandbox instance changed") {
			t.Fatalf("Checkpoint(stale subcontainer vs replaced root) = %v, want sandbox-changed error", err)
		}
		if entries, err := os.ReadDir(imgDir); err != nil || len(entries) != 0 {
			t.Fatalf("imgDir not clean after rejected subcontainer Checkpoint: %v %v", entries, err)
		}
	})

	t.Run("search_only_ancestor_and_created_snap_dir_cleanup", func(t *testing.T) {
		base := t.TempDir()
		anc := filepath.Join(base, "search-only")
		parent := filepath.Join(anc, "parent")
		imgDir := filepath.Join(base, "img")
		if err := os.MkdirAll(parent, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(imgDir, 0755); err != nil {
			t.Fatal(err)
		}
		// Strip owner read bit (0111: search-only) so O_RDONLY on ancestor would fail
		// for non-root users while ordinary directory traversal succeeds.
		if err := os.Chmod(anc, 0111); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(anc, 0755) })

		snapDir := filepath.Join(parent, "snap-new")
		c := &Container{
			Spec:            &specs.Spec{},
			ID:              "cid-search",
			GoferMountConfs: []specutils.GoferMountConf{{}},
			Status:          Running,
			Sandbox:         &sandbox.Sandbox{ID: "cid-search"},
		}
		// Fails at Checkpoint connect (no server), but must successfully create
		// snapDir beneath the 0111 ancestor and remove the empty created leaf on error.
		err := c.Checkpoint(&config.Config{}, imgDir, sandbox.CheckpointOpts{
			SkipFilestorePages:   true,
			FilestoreSnapshotDir: snapDir,
		})
		if err == nil {
			t.Fatal("Checkpoint unexpectedly succeeded without sandbox server")
		}
		if strings.Contains(err.Error(), "permission denied") {
			t.Fatalf("Checkpoint failed on search-only 0111 ancestor: %v", err)
		}
		if _, statErr := os.Lstat(snapDir); !os.IsNotExist(statErr) {
			t.Fatalf("created empty snapDir not cleaned after failure: %v", statErr)
		}
	})
}

func TestContainerCheckpointReservedMarkerBeforeSnapshot(t *testing.T) {
	for _, kind := range []string{"file", "directory", "symlink", "prefix"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			snap := filepath.Join(dir, "filestores")
			opts := sandbox.CheckpointOpts{Compression: "none", SkipFilestorePages: true, FilestoreSnapshotDir: snap}
			marker := filepath.Join(dir, "memory-delta.json")
			var err error
			switch kind {
			case "file":
				err = os.WriteFile(marker, []byte("keep"), 0600)
			case "directory":
				err = os.Mkdir(marker, 0700)
			case "symlink":
				err = os.Symlink("missing", marker)
			case "prefix":
				opts.SplitFSCheckpointPaths = []string{"memory-delta.json/=/"}
			}
			if err != nil {
				t.Fatal(err)
			}
			epoch := time.Unix(123, 0)
			if err := os.Chtimes(dir, epoch, epoch); err != nil {
				t.Fatal(err)
			}
			c := &Container{ID: "c", Status: Running, Spec: &specs.Spec{}, Sandbox: &sandbox.Sandbox{ID: "c"}}
			if err := c.Checkpoint(&config.Config{}, dir, opts); err == nil || !strings.Contains(err.Error(), "memory-delta.json") {
				t.Fatalf("checkpoint returned %v", err)
			}
			if fi, err := os.Stat(dir); err != nil || !fi.ModTime().Equal(epoch) {
				t.Fatalf("capture modified image directory: %v", err)
			}
			if _, err := os.Lstat(snap); !os.IsNotExist(err) {
				t.Fatalf("snapshot path exists: %v", err)
			}
		})
	}
}
