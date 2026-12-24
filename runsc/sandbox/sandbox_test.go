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
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"
	controlserver "gvisor.dev/gvisor/pkg/control/server"
	"gvisor.dev/gvisor/pkg/sentry/checkpoint"
	"gvisor.dev/gvisor/pkg/sentry/control"
	"gvisor.dev/gvisor/pkg/sentry/state/checkpointfiles"
	"gvisor.dev/gvisor/pkg/unet"
	"gvisor.dev/gvisor/pkg/urpc"
	"gvisor.dev/gvisor/runsc/boot"
	"gvisor.dev/gvisor/runsc/cgroup"
	"gvisor.dev/gvisor/runsc/config"
	"gvisor.dev/gvisor/runsc/donation"
)

func TestSandboxProcessEnvStartupCPUHint(t *testing.T) {
	t.Setenv("GOMAXPROCS", "99")
	t.Setenv("RUNSC_HOST_SENTINEL", "must-not-reach-sentry")
	for _, unsafe := range []bool{false, true} {
		for _, cpus := range []int{0, 2, 112} {
			t.Run(fmt.Sprintf("unsafe=%t/cpus=%d", unsafe, cpus), func(t *testing.T) {
				conf := &config.Config{TestOnlyAllowRunAsCurrentUserWithoutChroot: unsafe}
				env := sandboxProcessEnv(conf, sandboxProcessEnvOptions{startupCPUs: cpus, sentryUsesCgo: true})
				values := make(map[string]string)
				for _, entry := range env {
					key, value, ok := strings.Cut(entry, "=")
					if ok {
						if _, exists := values[key]; exists {
							t.Fatalf("duplicate environment key %q", key)
						}
						values[key] = value
					}
				}
				if unsafe {
					if values["GOMAXPROCS"] != "99" || values["RUNSC_HOST_SENTINEL"] != "must-not-reach-sentry" {
						t.Fatal("unsafe test environment changed its scheduler setting or sentinel")
					}
				} else {
					if _, leaked := values["RUNSC_HOST_SENTINEL"]; leaked {
						t.Fatal("host environment leaked into Sentry")
					}
					want := ""
					if cpus > 0 {
						want = fmt.Sprint(cpus)
					}
					if values["GOMAXPROCS"] != want {
						t.Fatalf("startup GOMAXPROCS = %q, want %q", values["GOMAXPROCS"], want)
					}
				}
				if values["GLIBC_TUNABLES"] != "glibc.pthread.rseq=0" {
					t.Fatal("lost cgo rseq protection")
				}
			})
		}
	}
}

func TestSandboxProcessEnvStartupDebug(t *testing.T) {
	t.Setenv("GODEBUG", "gctrace=0")
	for _, tc := range []struct {
		platform string
		network  config.NetworkType
		want     string
	}{
		{"kvm", config.NetworkSandbox, "asyncpreemptoff=1"},
		{"slimvm", config.NetworkSandbox, "asyncpreemptoff=1"},
		{"systrap", config.NetworkPlugin, "cgocheck=0"},
		{"kvm", config.NetworkPlugin, "asyncpreemptoff=1,cgocheck=0"},
	} {
		t.Run(fmt.Sprintf("%s/%v", tc.platform, tc.network), func(t *testing.T) {
			conf := &config.Config{Platform: tc.platform, Network: tc.network}
			env := sandboxProcessEnv(conf, sandboxProcessEnvOptions{startupCPUs: 2})
			var debug, procs []string
			for _, entry := range env {
				key, val, _ := strings.Cut(entry, "=")
				switch key {
				case "GODEBUG":
					debug = append(debug, val)
				case "GOMAXPROCS":
					procs = append(procs, val)
				}
			}
			if len(debug) != 1 || debug[0] != tc.want || len(procs) != 1 || procs[0] != "2" {
				t.Fatalf("env = %q, want GODEBUG=%s and GOMAXPROCS=2", env, tc.want)
			}
		})
	}
}

func TestLocalRestoreBaselineRequiresSystrap(t *testing.T) {
	files := RestoreFiles{FilestoreBaseline: "base"}
	var opt boot.RestoreOpts
	err := (&Sandbox{}).setRestoreOptsForLocalCheckpointFiles(&config.Config{Platform: "ptrace"}, t.TempDir(), false, files, &opt)
	if err == nil || !strings.Contains(err.Error(), "requires systrap") {
		t.Errorf("restore with %+v: got %v, want systrap requirement before opening files", files, err)
	}
}

func TestGetGCSURIFromImagePath(t *testing.T) {
	tmpDir := t.TempDir()

	testCases := []struct {
		name      string
		content   string
		writeOpts bool
		want      string
	}{
		{
			name:      "missing file",
			writeOpts: false,
			want:      "",
		},
		{
			name:      "invalid json",
			content:   "not valid json",
			writeOpts: true,
			want:      "",
		},
		{
			name:      "empty bucket",
			content:   `{"bucket": ""}`,
			writeOpts: true,
			want:      "",
		},
		{
			name:      "bucket only",
			content:   `{"bucket": "my-test-bucket"}`,
			writeOpts: true,
			want:      "gs://my-test-bucket",
		},
		{
			name:      "bucket with object prefix",
			content:   `{"bucket": "my-test-bucket", "object_prefix": "snapshots/test/"}`,
			writeOpts: true,
			want:      "gs://my-test-bucket/snapshots/test/",
		},
		{
			name:      "bucket with leading slash in object prefix",
			content:   `{"bucket": "my-test-bucket", "object_prefix": "/snapshots/test/"}`,
			writeOpts: true,
			want:      "gs://my-test-bucket/snapshots/test/",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			subDir := filepath.Join(tmpDir, tc.name)
			if err := os.MkdirAll(subDir, 0755); err != nil {
				t.Fatalf("failed to create directory: %v", err)
			}
			if tc.writeOpts {
				optsPath := filepath.Join(subDir, checkpointGCSOptsFileName)
				if err := os.WriteFile(optsPath, []byte(tc.content), 0644); err != nil {
					t.Fatalf("failed to write %s: %v", optsPath, err)
				}
			}
			got := getGCSURIFromImagePath(subDir)
			if got != tc.want {
				t.Errorf("getGCSURIFromImagePath(%q) = %q, want %q", subDir, got, tc.want)
			}
		})
	}
}

type fakeCgroup struct {
	cgroup.Cgroup
	numCPU    int
	numCPUErr error
	cpuQuota  int64
	cpuPeriod int64
}

func (f *fakeCgroup) NumCPU() (int, error) {
	return f.numCPU, f.numCPUErr
}

func (f *fakeCgroup) CPUQuota() (int64, error) {
	return f.cpuQuota, nil
}

func (f *fakeCgroup) CPUPeriod() (int64, error) {
	return f.cpuPeriod, nil
}

func TestCalculateCPUNum(t *testing.T) {
	for _, tc := range []struct {
		name            string
		numCPU          int
		numCPUErr       error
		cpuQuota        int64
		cpuPeriod       int64
		cpuNumFromQuota bool
		want            int
	}{
		{
			name:      "cgroup NumCPU error fallback to runtime.NumCPU",
			numCPUErr: errors.New("cgroup cpuset read error"),
			want:      runtime.NumCPU(),
		},
		{
			name:   "cgroup NumCPU success",
			numCPU: 8,
			want:   8,
		},
		{
			name:            "cgroup NumCPU error fallback with quota limit",
			numCPUErr:       errors.New("cgroup cpuset read error"),
			cpuQuota:        400000,
			cpuPeriod:       100000,
			cpuNumFromQuota: true,
			want:            min(runtime.NumCPU(), 4),
		},
		{
			name:            "cgroup NumCPU error fallback with low quota minCPUs floor",
			numCPUErr:       errors.New("cgroup cpuset read error"),
			cpuQuota:        100000,
			cpuPeriod:       100000,
			cpuNumFromQuota: true,
			want:            min(runtime.NumCPU(), 2),
		},
		{
			name:            "cgroup NumCPU success with quota limit",
			numCPU:          16,
			cpuQuota:        400000,
			cpuPeriod:       100000,
			cpuNumFromQuota: true,
			want:            4,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cg := &fakeCgroup{
				numCPU:    tc.numCPU,
				numCPUErr: tc.numCPUErr,
				cpuQuota:  tc.cpuQuota,
				cpuPeriod: tc.cpuPeriod,
			}
			gotNum, gotQuota, gotPeriod, err := calculateCPUNum(cg, tc.cpuNumFromQuota)
			if err != nil {
				t.Fatalf("calculateCPUNum failed: %v", err)
			}
			if gotNum != tc.want {
				t.Errorf("calculateCPUNum() got cpuNum = %d, want %d", gotNum, tc.want)
			}
			if gotQuota != tc.cpuQuota {
				t.Errorf("calculateCPUNum() got cpuQuota = %d, want %d", gotQuota, tc.cpuQuota)
			}
			if gotPeriod != tc.cpuPeriod {
				t.Errorf("calculateCPUNum() got cpuPeriod = %d, want %d", gotPeriod, tc.cpuPeriod)
			}
		})
	}
}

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

func TestRestoreFilesDescriptorOrder(t *testing.T) {
	d := t.TempDir()
	paths := []string{"checkpoint.img", "pages_meta.img", "pages.img", "filestore-0"}
	for i := range paths {
		paths[i] = filepath.Join(d, paths[i])
		if err := os.WriteFile(paths[i], nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	files := RestoreFiles{FilestoreBaseline: paths[3]}
	var opt boot.RestoreOpts
	defer opt.Close()
	if err := (&Sandbox{}).setRestoreOptsForLocalCheckpointFiles(&config.Config{Platform: "systrap"}, d, false, files, &opt); err != nil {
		t.Fatal(err)
	}
	if !opt.HavePagesFile || !opt.FilestoreBaselineFile || len(opt.Files) != len(paths) {
		t.Fatalf("incorrect restore layout: %+v", opt)
	}
	for i, f := range opt.Files {
		if f.Name() != paths[i] {
			t.Errorf("FD %d = %s, want %s", i, f.Name(), paths[i])
		}
	}
}

func startFakeCheckpointControlServer(t *testing.T, cm *containerManager) *Sandbox {
	t.Helper()
	socketPath := filepath.Join(t.TempDir(), "control.sock")
	srv, err := controlserver.Create(socketPath)
	if err != nil {
		t.Fatalf("controlserver.Create: %v", err)
	}
	srv.Register(cm)
	if err := srv.StartServing(); err != nil {
		srv.Stop(0)
		t.Fatalf("StartServing: %v", err)
	}
	t.Cleanup(func() { srv.Stop(0) })
	return &Sandbox{
		ID:                "test-sandbox",
		ControlSocketPath: socketPath,
	}
}

func resetCheckpointTestHooks(t *testing.T) {
	t.Helper()
	origSync := syncFilestoreSidecar
	origConnect := sandboxConnectFn
	origManifest := writeExtentImageManifestAtFn
	origRenameat2 := renameat2AtNoReplace
	origLink := linkatAtFn
	origUnlink := unlinkatAtFn
	origPublish := publishFileAtFn
	origSyncDir := syncDirFDFn
	origUnlinkReceipt := unlinkReceiptAtFn
	origCall := checkpointCallFn
	t.Cleanup(func() {
		sandboxConnectFn = origConnect
		syncFilestoreSidecar = origSync
		writeExtentImageManifestAtFn = origManifest
		renameat2AtNoReplace = origRenameat2
		linkatAtFn = origLink
		unlinkatAtFn = origUnlink
		publishFileAtFn = origPublish
		syncDirFDFn = origSyncDir
		unlinkReceiptAtFn = origUnlinkReceipt
		checkpointCallFn = origCall
	})
}

func failPublishSidecarEPERM(dirFD int, oldName, newName, oldDisplay, newDisplay string) (bool, error) {
	if newName == "filestores.json" {
		return false, syscall.EPERM
	}
	return publishFileAtNoReplace(dirFD, oldName, newName, oldDisplay, newDisplay)
}

func writeTestReceipts(t *testing.T, imgDir, snapDir string, r *checkpoint.ResumePublishReceipt) {
	t.Helper()
	cp := *r
	if cp.SidecarSHA256 == "" || cp.SidecarIno == 0 {
		for _, name := range []string{"filestores.json.tmp", "filestores.json"} {
			p := filepath.Join(snapDir, name)
			fi, err := os.Lstat(p)
			if err != nil || !fi.Mode().IsRegular() {
				continue
			}
			data, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			sum := sha256.Sum256(data)
			if cp.SidecarSHA256 == "" {
				cp.SidecarSHA256 = hex.EncodeToString(sum[:])
			}
			if st, ok := fi.Sys().(*syscall.Stat_t); ok && cp.SidecarIno == 0 {
				cp.SidecarDev = st.Dev
				cp.SidecarIno = st.Ino
			}
			break
		}
	}
	for _, rp := range []string{
		filepath.Join(imgDir, checkpoint.ImageResumePublishReceiptName),
		filepath.Join(snapDir, checkpoint.SnapshotResumePublishReceiptName),
	} {
		f, err := os.OpenFile(rp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
		if err != nil {
			t.Fatal(err)
		}
		err = checkpoint.WriteResumePublishReceipt(f, &cp)
		_ = f.Close()
		if err != nil {
			t.Fatal(err)
		}
	}
}

func openTestSnapshotFiles(t *testing.T, snapDir string) (*os.File, *os.File) {
	t.Helper()
	fsFile, err := os.OpenFile(filepath.Join(snapDir, "filestore-0"), os.O_RDWR|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatalf("create filestore-0: %v", err)
	}
	tmpFile, err := os.OpenFile(filepath.Join(snapDir, "filestores.json.tmp"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		_ = fsFile.Close()
		t.Fatalf("create filestores.json.tmp: %v", err)
	}
	return fsFile, tmpFile
}

// simulateSentrySaveFiles writes realistic checkpoint, pages, optional
// memory-delta.json, filestore-0, filestores.json.tmp, and (when requested for
// stopping captures) completion receipt payloads into the donated FilePayload FDs.
func simulateSentrySaveFiles(o *control.SaveOpts, attempt int, extent bool) error {
	stateData := fmt.Sprintf("checkpoint-state-attempt-%d", attempt)
	if _, err := o.Files[0].WriteString(stateData); err != nil {
		return err
	}
	if o.HavePagesFile {
		metaData := fmt.Sprintf("pages-meta-attempt-%d", attempt)
		if _, err := o.Files[1].WriteString(metaData); err != nil {
			return err
		}
		pagesData := bytes.Repeat([]byte{byte('0' + attempt)}, checkpointPageSize)
		if _, err := o.Files[2].Write(pagesData); err != nil {
			return err
		}
	}
	if o.MemoryGeneration != "" {
		deltaIdx := len(o.Files) - 1
		deltaJSON := fmt.Sprintf(`{"generation":%q,"parent":%q,"main_logical_bytes":4096}`, o.MemoryGeneration, o.MemoryParent) + "\n"
		if _, err := o.Files[deltaIdx].WriteString(deltaJSON); err != nil {
			return err
		}
	}
	var entries []checkpoint.FilestoreSidecarEntry
	if len(o.FilestoreSnapshot) > 0 {
		target := o.FilestoreSnapshot[0]
		fsData := fmt.Sprintf("filestore-clone-attempt-%d", attempt)
		fsFile := o.Files[target.FDIndex]
		if _, err := fsFile.WriteString(fsData); err != nil {
			return err
		}
		if _, err := fsFile.Seek(0, io.SeekStart); err != nil {
			return err
		}
		fp, err := checkpoint.FingerprintFile(fsFile)
		if err != nil {
			return err
		}
		entry := checkpoint.FilestoreSidecarEntry{
			File:              target.Name,
			ResourceContainer: target.ResourceID.ContainerName,
			ResourcePath:      target.ResourceID.Path,
			SizeBytes:         uint64(len(fsData)),
			Fingerprint:       fp,
		}
		if extent {
			entry.Delta = &checkpoint.FilestoreDelta{
				Frozen: &checkpoint.FrozenLayer{
					SnapshotID:      target.SnapshotID,
					BaseInode:       1,
					BaseFingerprint: fp,
					BaseSize:        int64(len(fsData)),
				},
			}
		}
		entries = append(entries, entry)
	}
	if o.FilestoreSidecarFDIndex > 0 {
		var target *checkpoint.ResumePublishTarget
		if o.ResumePublish != nil {
			imgDup, err := unix.Dup(int(o.Files[o.ResumePublish.ImageReceiptFDIndex].Fd()))
			if err != nil {
				return err
			}
			snapDup, err := unix.Dup(int(o.Files[o.ResumePublish.SnapshotReceiptFDIndex].Fd()))
			if err != nil {
				_ = unix.Close(imgDup)
				return err
			}
			imgStatFiles := map[string]*os.File{"checkpoint.img": o.Files[0]}
			if o.HavePagesFile {
				imgStatFiles["pages_meta.img"] = o.Files[1]
				imgStatFiles["pages.img"] = o.Files[2]
			}
			if o.MemoryGeneration != "" {
				imgStatFiles["memory-delta.json"] = o.Files[len(o.Files)-1]
			}
			snapStatFiles := make(map[string]*os.File, len(o.FilestoreSnapshot))
			for _, st := range o.FilestoreSnapshot {
				snapStatFiles[st.Name] = o.Files[st.FDIndex]
			}
			target = &checkpoint.ResumePublishTarget{
				CaptureID:                  o.ResumePublish.CaptureID,
				SandboxID:                  o.ResumePublish.SandboxID,
				ContainerID:                o.ResumePublish.ContainerID,
				ContainerCreatedAtUnixNano: o.ResumePublish.ContainerCreatedAtUnixNano,
				SandboxStartTimeUnixNano:   o.ResumePublish.SandboxStartTimeUnixNano,
				ExtentMode:                 o.ResumePublish.ExtentMode,
				ExtentPublisher:            o.ResumePublish.ExtentPublisher,
				SnapshotID:                 o.ResumePublish.SnapshotID,
				ImageReceipt:               os.NewFile(uintptr(imgDup), "img-receipt"),
				SnapshotReceipt:            os.NewFile(uintptr(snapDup), "snap-receipt"),
				ImageStatFiles:             imgStatFiles,
				SnapshotStatFiles:          snapStatFiles,
			}
			defer func() {
				if target.ImageReceipt != nil {
					_ = target.ImageReceipt.Close()
				}
				if target.SnapshotReceipt != nil {
					_ = target.SnapshotReceipt.Close()
				}
			}()
		}
		if err := checkpoint.WritePostCoreFilestoreMetadata(o.Files[o.FilestoreSidecarFDIndex], entries, target); err != nil {
			return err
		}
	}
	return nil
}

func assertCaptureJSONMatchesDisk(t *testing.T, snapDir, imgDir string, wantTracked bool) string {
	t.Helper()
	scBytes, err := os.ReadFile(filepath.Join(snapDir, "filestores.json"))
	if err != nil {
		t.Fatalf("read filestores.json: %v", err)
	}
	var sc checkpoint.FilestoreSidecar
	if err := json.Unmarshal(scBytes, &sc); err != nil {
		t.Fatalf("unmarshal filestores.json: %v", err)
	}
	if len(sc.Filestores) != 1 || sc.Filestores[0].Delta == nil || sc.Filestores[0].Delta.Frozen == nil {
		t.Fatalf("unexpected filestores.json: %s", scBytes)
	}
	wantID := sc.Filestores[0].Delta.Frozen.SnapshotID

	capBytes, err := os.ReadFile(filepath.Join(snapDir, "capture.json"))
	if err != nil {
		t.Fatalf("read capture.json: %v", err)
	}
	var capManifest struct {
		SnapshotID string            `json:"snapshot_id"`
		Images     map[string]string `json:"images"`
	}
	if err := json.Unmarshal(capBytes, &capManifest); err != nil {
		t.Fatalf("unmarshal capture.json: %v", err)
	}
	if capManifest.SnapshotID != wantID {
		t.Fatalf("capture.json snapshot_id = %q, filestores.json = %q", capManifest.SnapshotID, wantID)
	}
	wantNames := []string{"checkpoint.img", "pages_meta.img", "pages.img"}
	if wantTracked {
		wantNames = append(wantNames, "memory-delta.json")
	}
	if len(capManifest.Images) != len(wantNames) {
		t.Fatalf("capture.json image keys = %v, want %v", capManifest.Images, wantNames)
	}
	for _, name := range wantNames {
		data, err := os.ReadFile(filepath.Join(imgDir, name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		got := fmt.Sprintf("%x", sha256.Sum256(data))
		if capManifest.Images[name] != got {
			t.Fatalf("capture.json digest[%s] = %q, disk = %q", name, capManifest.Images[name], got)
		}
	}
	return wantID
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

func TestResumeCheckpointPublishValidation(t *testing.T) {
	setupValid := func(t *testing.T, extent bool, deltaJSON string, pagesBytes []byte) (string, string, *checkpoint.ResumePublishReceipt) {
		t.Helper()
		imgDir, snapDir := t.TempDir(), t.TempDir()
		if err := os.WriteFile(filepath.Join(imgDir, "checkpoint.img"), []byte("state"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(imgDir, "pages_meta.img"), []byte("meta"), 0600); err != nil {
			t.Fatal(err)
		}
		if pagesBytes == nil {
			pagesBytes = bytes.Repeat([]byte{'P'}, checkpointPageSize)
		}
		if err := os.WriteFile(filepath.Join(imgDir, "pages.img"), pagesBytes, 0600); err != nil {
			t.Fatal(err)
		}
		imageFiles := map[string]int64{
			"checkpoint.img": 5,
			"pages_meta.img": 4,
			"pages.img":      int64(len(pagesBytes)),
		}
		if deltaJSON != "" {
			if err := os.WriteFile(filepath.Join(imgDir, "memory-delta.json"), []byte(deltaJSON), 0600); err != nil {
				t.Fatal(err)
			}
			imageFiles["memory-delta.json"] = int64(len(deltaJSON))
		}
		fsPath := filepath.Join(snapDir, "filestore-0")
		if err := os.WriteFile(fsPath, []byte("fsdata"), 0600); err != nil {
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
		entry := checkpoint.FilestoreSidecarEntry{
			File:              "filestore-0",
			ResourceContainer: "c",
			ResourcePath:      "/",
			SizeBytes:         6,
			Fingerprint:       fp,
		}
		var snapID string
		if extent {
			snapID = "SNAP-VALID"
			entry.Delta = &checkpoint.FilestoreDelta{
				Frozen: &checkpoint.FrozenLayer{
					SnapshotID:      snapID,
					BaseInode:       1,
					BaseFingerprint: fp,
					BaseSize:        6,
				},
			}
		}
		tmpPath := filepath.Join(snapDir, "filestores.json.tmp")
		tmp, err := os.Create(tmpPath)
		if err != nil {
			t.Fatal(err)
		}
		if err := checkpoint.WriteFilestoreSidecar(tmp, []checkpoint.FilestoreSidecarEntry{entry}); err != nil {
			tmp.Close()
			t.Fatal(err)
		}
		tmp.Close()
		tmpInfo, err := os.Stat(tmpPath)
		if err != nil {
			t.Fatal(err)
		}
		extentPub := ""
		if extent {
			extentPub = "external"
		}
		receipt := &checkpoint.ResumePublishReceipt{
			Version:                    checkpoint.ResumePublishReceiptVersion,
			CaptureID:                  "cap-valid",
			SandboxID:                  "sb-valid",
			ContainerID:                "c-valid",
			ContainerCreatedAtUnixNano: 1700000000111222333,
			SandboxStartTimeUnixNano:   1700000000444555666,
			ExtentMode:                 extent,
			ExtentPublisher:            extentPub,
			SnapshotID:                 snapID,
			ImageFiles:                 imageFiles,
			SnapshotFiles:              map[string]int64{"filestore-0": 6},
			SidecarBytes:               tmpInfo.Size(),
		}
		writeTestReceipts(t, imgDir, snapDir, receipt)
		return imgDir, snapDir, receipt
	}

	cases := []struct {
		name      string
		extent    bool
		deltaJSON string
		pages     []byte
		mutate    func(t *testing.T, imgDir, snapDir string, r *checkpoint.ResumePublishReceipt)
	}{
		{
			name: "missing_image_receipt",
			mutate: func(t *testing.T, imgDir, _ string, _ *checkpoint.ResumePublishReceipt) {
				_ = os.Remove(filepath.Join(imgDir, checkpoint.ImageResumePublishReceiptName))
			},
		},
		{
			name: "missing_snapshot_receipt",
			mutate: func(t *testing.T, _, snapDir string, _ *checkpoint.ResumePublishReceipt) {
				_ = os.Remove(filepath.Join(snapDir, checkpoint.SnapshotResumePublishReceiptName))
			},
		},
		{
			name: "empty_receipt",
			mutate: func(t *testing.T, imgDir, snapDir string, _ *checkpoint.ResumePublishReceipt) {
				_ = os.WriteFile(filepath.Join(imgDir, checkpoint.ImageResumePublishReceiptName), nil, 0600)
				_ = os.WriteFile(filepath.Join(snapDir, checkpoint.SnapshotResumePublishReceiptName), nil, 0600)
			},
		},
		{
			name: "cross_paired_captures",
			mutate: func(t *testing.T, _, snapDir string, r *checkpoint.ResumePublishReceipt) {
				other := *r
				other.CaptureID = "cap-other-capture"
				f, err := os.Create(filepath.Join(snapDir, checkpoint.SnapshotResumePublishReceiptName))
				if err != nil {
					t.Fatal(err)
				}
				_ = checkpoint.WriteResumePublishReceipt(f, &other)
				f.Close()
			},
		},
		{
			name: "missing_split_pages_pair_vs_receipt",
			mutate: func(t *testing.T, imgDir, _ string, _ *checkpoint.ResumePublishReceipt) {
				_ = os.Remove(filepath.Join(imgDir, "pages_meta.img"))
				_ = os.Remove(filepath.Join(imgDir, "pages.img"))
			},
		},
		{
			name:      "missing_expected_memory_delta",
			deltaJSON: `{"generation":"G1","main_logical_bytes":4096}` + "\n",
			mutate: func(t *testing.T, imgDir, _ string, _ *checkpoint.ResumePublishReceipt) {
				_ = os.Remove(filepath.Join(imgDir, "memory-delta.json"))
			},
		},
		{
			name: "truncated_checkpoint_img_vs_receipt",
			mutate: func(t *testing.T, imgDir, _ string, _ *checkpoint.ResumePublishReceipt) {
				_ = os.WriteFile(filepath.Join(imgDir, "checkpoint.img"), []byte("stat"), 0600)
			},
		},
		{
			name: "extra_unexpected_checkpoint_artifact_memory_delta",
			mutate: func(t *testing.T, imgDir, _ string, _ *checkpoint.ResumePublishReceipt) {
				_ = os.WriteFile(filepath.Join(imgDir, "memory-delta.json"), []byte(`{"generation":"G1","main_logical_bytes":4096}`+"\n"), 0600)
			},
		},
		{
			name: "extra_unexpected_checkpoint_artifact_capture_json",
			mutate: func(t *testing.T, imgDir, _ string, _ *checkpoint.ResumePublishReceipt) {
				_ = os.WriteFile(filepath.Join(imgDir, "capture.json"), []byte(`{}`), 0600)
			},
		},
		{
			name: "extra_unexpected_checkpoint_artifact_filestores_dir_disjoint",
			mutate: func(t *testing.T, imgDir, _ string, _ *checkpoint.ResumePublishReceipt) {
				if err := os.Mkdir(filepath.Join(imgDir, "filestores"), 0700); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "missing_tmp",
			mutate: func(t *testing.T, _, snapDir string, _ *checkpoint.ResumePublishReceipt) {
				_ = os.Remove(filepath.Join(snapDir, "filestores.json.tmp"))
			},
		},
		{
			name: "empty_tmp",
			mutate: func(t *testing.T, _, snapDir string, _ *checkpoint.ResumePublishReceipt) {
				_ = os.WriteFile(filepath.Join(snapDir, "filestores.json.tmp"), nil, 0600)
			},
		},
		{
			name: "truncated_json",
			mutate: func(t *testing.T, imgDir, snapDir string, r *checkpoint.ResumePublishReceipt) {
				raw := []byte(`{"filestores":[`)
				_ = os.WriteFile(filepath.Join(snapDir, "filestores.json.tmp"), raw, 0600)
				r.SidecarBytes = int64(len(raw))
				writeTestReceipts(t, imgDir, snapDir, r)
			},
		},
		{
			name: "trailing_json_garbage",
			mutate: func(t *testing.T, imgDir, snapDir string, r *checkpoint.ResumePublishReceipt) {
				b, _ := os.ReadFile(filepath.Join(snapDir, "filestores.json.tmp"))
				b = append(b, []byte(`{"extra":1}`)...)
				_ = os.WriteFile(filepath.Join(snapDir, "filestores.json.tmp"), b, 0600)
				r.SidecarBytes = int64(len(b))
				writeTestReceipts(t, imgDir, snapDir, r)
			},
		},
		{
			name: "duplicate_top_level_filestores_key",
			mutate: func(t *testing.T, imgDir, snapDir string, r *checkpoint.ResumePublishReceipt) {
				raw := []byte(`{"filestores":[{"file":"filestore-0","resource_container":"c","resource_path":"/","size_bytes":6}],"filestores":[]}`)
				_ = os.WriteFile(filepath.Join(snapDir, "filestores.json.tmp"), raw, 0600)
				r.SidecarBytes = int64(len(raw))
				r.SnapshotFiles = map[string]int64{}
				writeTestReceipts(t, imgDir, snapDir, r)
			},
		},
		{
			name: "unknown_top_level_field",
			mutate: func(t *testing.T, imgDir, snapDir string, r *checkpoint.ResumePublishReceipt) {
				raw := []byte(`{"filestores":[],"bogus":1}`)
				_ = os.WriteFile(filepath.Join(snapDir, "filestores.json.tmp"), raw, 0600)
				r.SidecarBytes = int64(len(raw))
				r.SnapshotFiles = map[string]int64{}
				writeTestReceipts(t, imgDir, snapDir, r)
			},
		},
		{
			name: "symlink_tmp",
			mutate: func(t *testing.T, _, snapDir string, _ *checkpoint.ResumePublishReceipt) {
				realTmp := filepath.Join(snapDir, "real.tmp")
				_ = os.Rename(filepath.Join(snapDir, "filestores.json.tmp"), realTmp)
				if err := os.Symlink(realTmp, filepath.Join(snapDir, "filestores.json.tmp")); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "path_traversal_artifact",
			mutate: func(t *testing.T, imgDir, snapDir string, r *checkpoint.ResumePublishReceipt) {
				raw := []byte(`{"filestores":[{"file":"../escape","resource_container":"c","resource_path":"/","size_bytes":1}]}`)
				_ = os.WriteFile(filepath.Join(snapDir, "filestores.json.tmp"), raw, 0600)
				r.SidecarBytes = int64(len(raw))
				r.SnapshotFiles = map[string]int64{"../escape": 1}
				writeTestReceipts(t, imgDir, snapDir, r)
			},
		},
		{
			name: "reserved_artifact_name_filestores_tmp",
			mutate: func(t *testing.T, imgDir, snapDir string, r *checkpoint.ResumePublishReceipt) {
				raw := []byte(`{"filestores":[{"file":"filestores.json.tmp","resource_container":"c","resource_path":"/","size_bytes":100}]}`)
				_ = os.WriteFile(filepath.Join(snapDir, "filestores.json.tmp"), raw, 0600)
				r.SidecarBytes = int64(len(raw))
				r.SnapshotFiles = map[string]int64{"filestores.json.tmp": int64(len(raw))}
				writeTestReceipts(t, imgDir, snapDir, r)
			},
		},
		{
			name: "empty_legacy_delta_bypass",
			mutate: func(t *testing.T, imgDir, snapDir string, r *checkpoint.ResumePublishReceipt) {
				raw := []byte(`{"filestores":[{"file":"filestore-0","resource_container":"c","resource_path":"/","size_bytes":6,"delta":{}}]}`)
				_ = os.WriteFile(filepath.Join(snapDir, "filestores.json.tmp"), raw, 0600)
				r.SidecarBytes = int64(len(raw))
				writeTestReceipts(t, imgDir, snapDir, r)
			},
		},
		{
			name:   "frozen_filestore_truncated_zero_bytes",
			extent: true,
			mutate: func(t *testing.T, imgDir, snapDir string, r *checkpoint.ResumePublishReceipt) {
				_ = os.WriteFile(filepath.Join(snapDir, "filestore-0"), nil, 0600)
				r.SnapshotFiles["filestore-0"] = 0
				writeTestReceipts(t, imgDir, snapDir, r)
			},
		},
		{
			name: "symlink_artifact",
			mutate: func(t *testing.T, _, snapDir string, _ *checkpoint.ResumePublishReceipt) {
				realFS := filepath.Join(snapDir, "real-fs")
				_ = os.Rename(filepath.Join(snapDir, "filestore-0"), realFS)
				if err := os.Symlink(realFS, filepath.Join(snapDir, "filestore-0")); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "missing_artifact",
			mutate: func(t *testing.T, _, snapDir string, _ *checkpoint.ResumePublishReceipt) {
				_ = os.Remove(filepath.Join(snapDir, "filestore-0"))
			},
		},
		{
			name: "artifact_fingerprint_mismatch",
			mutate: func(t *testing.T, _, snapDir string, _ *checkpoint.ResumePublishReceipt) {
				_ = os.WriteFile(filepath.Join(snapDir, "filestore-0"), []byte("XXXXXX"), 0600)
			},
		},
		{
			name: "missing_checkpoint_img",
			mutate: func(t *testing.T, imgDir, _ string, _ *checkpoint.ResumePublishReceipt) {
				_ = os.Remove(filepath.Join(imgDir, "checkpoint.img"))
			},
		},
		{
			name: "zero_byte_checkpoint_img",
			mutate: func(t *testing.T, imgDir, snapDir string, r *checkpoint.ResumePublishReceipt) {
				_ = os.WriteFile(filepath.Join(imgDir, "checkpoint.img"), nil, 0600)
				r.ImageFiles["checkpoint.img"] = 0
				writeTestReceipts(t, imgDir, snapDir, r)
			},
		},
		{
			name: "symlink_checkpoint_img",
			mutate: func(t *testing.T, imgDir, _ string, _ *checkpoint.ResumePublishReceipt) {
				realImg := filepath.Join(imgDir, "real.img")
				_ = os.Rename(filepath.Join(imgDir, "checkpoint.img"), realImg)
				if err := os.Symlink(realImg, filepath.Join(imgDir, "checkpoint.img")); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "pages_meta_without_pages",
			mutate: func(t *testing.T, imgDir, _ string, _ *checkpoint.ResumePublishReceipt) {
				_ = os.Remove(filepath.Join(imgDir, "pages.img"))
			},
		},
		{
			name: "pages_without_pages_meta",
			mutate: func(t *testing.T, imgDir, _ string, _ *checkpoint.ResumePublishReceipt) {
				_ = os.Remove(filepath.Join(imgDir, "pages_meta.img"))
			},
		},
		{
			name:      "corrupt_memory_delta_empty_generation",
			deltaJSON: `{"generation":"","main_logical_bytes":4096}` + "\n",
			mutate:    func(t *testing.T, _, _ string, _ *checkpoint.ResumePublishReceipt) {},
		},
		{
			name:      "corrupt_memory_delta_missing_main_logical_bytes",
			deltaJSON: `{"generation":"G1"}` + "\n",
			mutate:    func(t *testing.T, _, _ string, _ *checkpoint.ResumePublishReceipt) {},
		},
		{
			name:      "corrupt_memory_delta_inherited_without_parent",
			deltaJSON: `{"generation":"G1","main_logical_bytes":4096,"inherited":[{"out_logical_off":0,"parent_pages_off":0,"length":4096}]}` + "\n",
			mutate:    func(t *testing.T, _, _ string, _ *checkpoint.ResumePublishReceipt) {},
		},
		{
			name:      "corrupt_memory_delta_unaligned_range",
			deltaJSON: `{"generation":"G2","parent":"G1","main_logical_bytes":8192,"inherited":[{"out_logical_off":100,"parent_pages_off":0,"length":4096}]}` + "\n",
			mutate:    func(t *testing.T, _, _ string, _ *checkpoint.ResumePublishReceipt) {},
		},
		{
			name:      "corrupt_memory_delta_overlapping_ranges",
			deltaJSON: `{"generation":"G2","parent":"G1","main_logical_bytes":8192,"inherited":[{"out_logical_off":0,"parent_pages_off":0,"length":8192},{"out_logical_off":4096,"parent_pages_off":4096,"length":4096}]}` + "\n",
			mutate:    func(t *testing.T, _, _ string, _ *checkpoint.ResumePublishReceipt) {},
		},
		{
			name:      "corrupt_memory_delta_out_of_bounds",
			deltaJSON: `{"generation":"G2","parent":"G1","main_logical_bytes":4096,"inherited":[{"out_logical_off":4096,"parent_pages_off":0,"length":4096}]}` + "\n",
			mutate:    func(t *testing.T, _, _ string, _ *checkpoint.ResumePublishReceipt) {},
		},
		{
			name:      "corrupt_memory_delta_insufficient_packed_pages",
			deltaJSON: `{"generation":"G2","parent":"G1","main_logical_bytes":12288,"inherited":[{"out_logical_off":0,"parent_pages_off":0,"length":4096}]}` + "\n",
			pages:     bytes.Repeat([]byte{'P'}, 4096), // needs 8192 packed bytes
			mutate:    func(t *testing.T, _, _ string, _ *checkpoint.ResumePublishReceipt) {},
		},
		{
			name: "preexisting_filestores_json",
			mutate: func(t *testing.T, _, snapDir string, _ *checkpoint.ResumePublishReceipt) {
				_ = os.WriteFile(filepath.Join(snapDir, "filestores.json"), []byte("existing-manifest"), 0600)
			},
		},
		{
			name:   "preexisting_capture_json",
			extent: true,
			mutate: func(t *testing.T, _, snapDir string, _ *checkpoint.ResumePublishReceipt) {
				_ = os.WriteFile(filepath.Join(snapDir, "capture.json"), []byte("existing-capture"), 0600)
			},
		},
		{
			name:   "extent_flag_without_frozen_sidecar",
			extent: false,
			mutate: func(t *testing.T, _, _ string, _ *checkpoint.ResumePublishReceipt) {},
		},
		{
			name:   "frozen_sidecar_without_extent_flag",
			extent: true,
			mutate: func(t *testing.T, _, _ string, _ *checkpoint.ResumePublishReceipt) {},
		},
		{
			name: "gcs_checkpoint_dir",
			mutate: func(t *testing.T, imgDir, _ string, _ *checkpoint.ResumePublishReceipt) {
				_ = os.WriteFile(filepath.Join(imgDir, checkpointGCSOptsFileName), []byte("{}"), 0600)
			},
		},
		{
			name: "receipts_not_byte_identical_extra_newline",
			mutate: func(t *testing.T, _, snapDir string, _ *checkpoint.ResumePublishReceipt) {
				p := filepath.Join(snapDir, checkpoint.SnapshotResumePublishReceiptName)
				b, err := os.ReadFile(p)
				if err != nil {
					t.Fatal(err)
				}
				_ = os.WriteFile(p, append(b, '\n'), 0600)
			},
		},
		{
			name: "receipts_not_byte_identical_key_order",
			mutate: func(t *testing.T, _, snapDir string, r *checkpoint.ResumePublishReceipt) {
				raw := fmt.Sprintf(
					`{"sidecar_bytes":%d,"version":2,"capture_id":%q,"sandbox_id":%q,"container_id":%q,"container_created_at_unix_nano":%d,"sandbox_start_time_unix_nano":%d,"extent_mode":false,"image_files":{"checkpoint.img":%d,"pages_meta.img":%d,"pages.img":%d},"snapshot_files":{"filestore-0":6},"sidecar_sha256":%q,"sidecar_dev":%d,"sidecar_ino":%d}`+"\n",
					r.SidecarBytes, r.CaptureID, r.SandboxID, r.ContainerID, r.ContainerCreatedAtUnixNano, r.SandboxStartTimeUnixNano,
					r.ImageFiles["checkpoint.img"], r.ImageFiles["pages_meta.img"], r.ImageFiles["pages.img"], r.SidecarSHA256, r.SidecarDev, r.SidecarIno,
				)
				_ = os.WriteFile(filepath.Join(snapDir, checkpoint.SnapshotResumePublishReceiptName), []byte(raw), 0600)
			},
		},
		{
			name: "receipt_missing_required_snapshot_files_key",
			mutate: func(t *testing.T, imgDir, snapDir string, r *checkpoint.ResumePublishReceipt) {
				raw := fmt.Sprintf(
					`{"version":2,"capture_id":%q,"sandbox_id":%q,"container_id":%q,"container_created_at_unix_nano":%d,"sandbox_start_time_unix_nano":%d,"extent_mode":false,"image_files":{"checkpoint.img":%d,"pages_meta.img":%d,"pages.img":%d},"sidecar_bytes":%d,"sidecar_sha256":%q,"sidecar_dev":%d,"sidecar_ino":%d}`+"\n",
					r.CaptureID, r.SandboxID, r.ContainerID, r.ContainerCreatedAtUnixNano, r.SandboxStartTimeUnixNano,
					r.ImageFiles["checkpoint.img"], r.ImageFiles["pages_meta.img"], r.ImageFiles["pages.img"], r.SidecarBytes, r.SidecarSHA256, r.SidecarDev, r.SidecarIno,
				)
				_ = os.WriteFile(filepath.Join(imgDir, checkpoint.ImageResumePublishReceiptName), []byte(raw), 0600)
				_ = os.WriteFile(filepath.Join(snapDir, checkpoint.SnapshotResumePublishReceiptName), []byte(raw), 0600)
			},
		},
		{
			name: "receipt_null_snapshot_files",
			mutate: func(t *testing.T, imgDir, snapDir string, r *checkpoint.ResumePublishReceipt) {
				raw := fmt.Sprintf(
					`{"version":2,"capture_id":%q,"sandbox_id":%q,"container_id":%q,"container_created_at_unix_nano":%d,"sandbox_start_time_unix_nano":%d,"extent_mode":false,"image_files":{"checkpoint.img":%d,"pages_meta.img":%d,"pages.img":%d},"snapshot_files":null,"sidecar_bytes":%d,"sidecar_sha256":%q,"sidecar_dev":%d,"sidecar_ino":%d}`+"\n",
					r.CaptureID, r.SandboxID, r.ContainerID, r.ContainerCreatedAtUnixNano, r.SandboxStartTimeUnixNano,
					r.ImageFiles["checkpoint.img"], r.ImageFiles["pages_meta.img"], r.ImageFiles["pages.img"], r.SidecarBytes, r.SidecarSHA256, r.SidecarDev, r.SidecarIno,
				)
				_ = os.WriteFile(filepath.Join(imgDir, checkpoint.ImageResumePublishReceiptName), []byte(raw), 0600)
				_ = os.WriteFile(filepath.Join(snapDir, checkpoint.SnapshotResumePublishReceiptName), []byte(raw), 0600)
			},
		},
		{
			name: "receipt_wrong_case_key_Version",
			mutate: func(t *testing.T, imgDir, snapDir string, _ *checkpoint.ResumePublishReceipt) {
				p1 := filepath.Join(imgDir, checkpoint.ImageResumePublishReceiptName)
				b, err := os.ReadFile(p1)
				if err != nil {
					t.Fatal(err)
				}
				bad := bytes.Replace(b, []byte(`"version"`), []byte(`"Version"`), 1)
				_ = os.WriteFile(p1, bad, 0600)
				_ = os.WriteFile(filepath.Join(snapDir, checkpoint.SnapshotResumePublishReceiptName), bad, 0600)
			},
		},
		{
			name: "sidecar_wrong_case_key_Filestores",
			mutate: func(t *testing.T, _, snapDir string, _ *checkpoint.ResumePublishReceipt) {
				p := filepath.Join(snapDir, "filestores.json.tmp")
				b, err := os.ReadFile(p)
				if err != nil {
					t.Fatal(err)
				}
				bad := bytes.Replace(b, []byte(`"filestores"`), []byte(`"Filestores"`), 1)
				_ = os.WriteFile(p, bad, 0600)
			},
		},
		{
			name:      "memory_delta_wrong_case_key_Generation",
			deltaJSON: `{"Generation":"G1","main_logical_bytes":4096}` + "\n",
			mutate:    func(t *testing.T, _, _ string, _ *checkpoint.ResumePublishReceipt) {},
		},
		{
			name: "unexpected_extra_filestore_artifact_in_snapshot_dir",
			mutate: func(t *testing.T, _, snapDir string, _ *checkpoint.ResumePublishReceipt) {
				_ = os.WriteFile(filepath.Join(snapDir, "filestore-99"), []byte("extra-data"), 0600)
			},
		},
		{
			name: "fifo_filestore_artifact",
			mutate: func(t *testing.T, _, snapDir string, _ *checkpoint.ResumePublishReceipt) {
				p := filepath.Join(snapDir, "filestore-0")
				_ = os.Remove(p)
				if err := unix.Mkfifo(p, 0600); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name:   "mismatched_container_created_at_timestamp",
			mutate: func(t *testing.T, _, _ string, _ *checkpoint.ResumePublishReceipt) {},
		},
		{
			name:   "mismatched_sandbox_start_time_timestamp",
			mutate: func(t *testing.T, _, _ string, _ *checkpoint.ResumePublishReceipt) {},
		},
		{
			name:   "invalid_extent_publisher_bogus",
			extent: true,
			mutate: func(t *testing.T, imgDir, snapDir string, r *checkpoint.ResumePublishReceipt) {
				bad := *r
				bad.ExtentPublisher = "bogus"
				writeTestReceipts(t, imgDir, snapDir, &bad)
			},
		},
		{
			name:   "non_extent_with_extent_publisher_standalone",
			extent: false,
			mutate: func(t *testing.T, imgDir, snapDir string, r *checkpoint.ResumePublishReceipt) {
				bad := *r
				bad.ExtentPublisher = "standalone"
				writeTestReceipts(t, imgDir, snapDir, &bad)
			},
		},
		{
			name:   "non_extent_with_extent_publisher_external",
			extent: false,
			mutate: func(t *testing.T, imgDir, snapDir string, r *checkpoint.ResumePublishReceipt) {
				bad := *r
				bad.ExtentPublisher = "external"
				writeTestReceipts(t, imgDir, snapDir, &bad)
			},
		},
		{
			name:   "receipt_null_extent_publisher",
			extent: true,
			mutate: func(t *testing.T, imgDir, snapDir string, _ *checkpoint.ResumePublishReceipt) {
				p1 := filepath.Join(imgDir, checkpoint.ImageResumePublishReceiptName)
				b, err := os.ReadFile(p1)
				if err != nil {
					t.Fatal(err)
				}
				bad := bytes.Replace(b, []byte(`"extent_publisher":"external"`), []byte(`"extent_publisher":null`), 1)
				if bytes.Equal(b, bad) {
					t.Fatal("failed to replace extent_publisher in receipt")
				}
				_ = os.WriteFile(p1, bad, 0600)
				_ = os.WriteFile(filepath.Join(snapDir, checkpoint.SnapshotResumePublishReceiptName), bad, 0600)
			},
		},
		{
			name:   "receipt_wrong_case_key_Extent_Publisher",
			extent: true,
			mutate: func(t *testing.T, imgDir, snapDir string, _ *checkpoint.ResumePublishReceipt) {
				p1 := filepath.Join(imgDir, checkpoint.ImageResumePublishReceiptName)
				b, err := os.ReadFile(p1)
				if err != nil {
					t.Fatal(err)
				}
				bad := bytes.Replace(b, []byte(`"extent_publisher"`), []byte(`"Extent_Publisher"`), 1)
				if bytes.Equal(b, bad) {
					t.Fatal("failed to replace extent_publisher key case in receipt")
				}
				_ = os.WriteFile(p1, bad, 0600)
				_ = os.WriteFile(filepath.Join(snapDir, checkpoint.SnapshotResumePublishReceiptName), bad, 0600)
			},
		},
		{
			name:      "standalone_extent_with_memory_delta",
			extent:    true,
			deltaJSON: `{"generation":"G1","main_logical_bytes":4096}` + "\n",
			mutate: func(t *testing.T, imgDir, snapDir string, r *checkpoint.ResumePublishReceipt) {
				bad := *r
				bad.ExtentPublisher = "standalone"
				writeTestReceipts(t, imgDir, snapDir, &bad)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resetCheckpointTestHooks(t)
			imgDir, snapDir, receipt := setupValid(t, tc.extent, tc.deltaJSON, tc.pages)
			tc.mutate(t, imgDir, snapDir, receipt)
			optExtent := tc.extent
			switch tc.name {
			case "extent_flag_without_frozen_sidecar":
				optExtent = true
			case "frozen_sidecar_without_extent_flag":
				optExtent = false
			}
			opts := CheckpointOpts{
				FilestoreSnapshotDir:       snapDir,
				ExtentSnapshot:             optExtent,
				ExpectedSandboxID:          "sb-valid",
				ExpectedContainerID:        "c-valid",
				ExpectedContainerCreatedAt: time.Unix(0, receipt.ContainerCreatedAtUnixNano),
				ExpectedSandboxStartTime:   time.Unix(0, receipt.SandboxStartTimeUnixNano),
			}
			switch tc.name {
			case "mismatched_container_created_at_timestamp":
				opts.ExpectedContainerCreatedAt = opts.ExpectedContainerCreatedAt.Add(time.Second)
			case "mismatched_sandbox_start_time_timestamp":
				opts.ExpectedSandboxStartTime = opts.ExpectedSandboxStartTime.Add(time.Second)
			}
			published, err := ResumeCheckpointPublish(imgDir, opts)
			if err == nil || published {
				t.Fatalf("ResumeCheckpointPublish(%s) = (published=%t, err=%v), want (false, non-nil)", tc.name, published, err)
			}
			if tc.name == "unexpected_extra_filestore_artifact_in_snapshot_dir" {
				if b, rerr := os.ReadFile(filepath.Join(snapDir, "filestore-99")); rerr != nil || string(b) != "extra-data" {
					t.Fatalf("unexpected filestore-99 was deleted or modified: %q %v", b, rerr)
				}
			}
			if tc.name == "preexisting_filestores_json" {
				if b, rerr := os.ReadFile(filepath.Join(snapDir, "filestores.json")); rerr != nil || string(b) != "existing-manifest" {
					t.Fatalf("preexisting filestores.json overwritten: %q %v", b, rerr)
				}
			}
			if tc.name == "preexisting_capture_json" {
				if b, rerr := os.ReadFile(filepath.Join(snapDir, "capture.json")); rerr != nil || string(b) != "existing-capture" {
					t.Fatalf("preexisting capture.json overwritten: %q %v", b, rerr)
				}
			}
		})
	}

	t.Run("rejects_symlink_directories", func(t *testing.T) {
		resetCheckpointTestHooks(t)
		imgDir, snapDir, _ := setupValid(t, false, "", nil)
		linkDir := t.TempDir()
		imgLink := filepath.Join(linkDir, "img-link")
		snapLink := filepath.Join(linkDir, "snap-link")
		if err := os.Symlink(imgDir, imgLink); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(snapDir, snapLink); err != nil {
			t.Fatal(err)
		}
		if published, err := ResumeCheckpointPublish(imgLink, CheckpointOpts{FilestoreSnapshotDir: snapDir}); err == nil || published {
			t.Fatalf("ResumeCheckpointPublish accepted symlink image dir: (%t, %v)", published, err)
		}
		if published, err := ResumeCheckpointPublish(imgDir, CheckpointOpts{FilestoreSnapshotDir: snapLink}); err == nil || published {
			t.Fatalf("ResumeCheckpointPublish accepted symlink snapshot dir: (%t, %v)", published, err)
		}
	})

	t.Run("rejects_overlapping_directories", func(t *testing.T) {
		resetCheckpointTestHooks(t)
		baseDir := t.TempDir()
		nestedSnap := filepath.Join(baseDir, "snap")
		if err := os.Mkdir(nestedSnap, 0755); err != nil {
			t.Fatal(err)
		}
		if published, err := ResumeCheckpointPublish(baseDir, CheckpointOpts{FilestoreSnapshotDir: nestedSnap}); err == nil || published {
			t.Fatalf("ResumeCheckpointPublish accepted nested snapshot dir: (%t, %v)", published, err)
		}
		if published, err := ResumeCheckpointPublish(baseDir, CheckpointOpts{FilestoreSnapshotDir: baseDir}); err == nil || published {
			t.Fatalf("ResumeCheckpointPublish accepted equal directories: (%t, %v)", published, err)
		}
	})

	t.Run("positive_zero_mount_null_filestores", func(t *testing.T) {
		resetCheckpointTestHooks(t)
		imgDir, snapDir := t.TempDir(), t.TempDir()
		if err := os.WriteFile(filepath.Join(imgDir, "checkpoint.img"), []byte("state"), 0600); err != nil {
			t.Fatal(err)
		}
		tmpPath := filepath.Join(snapDir, "filestores.json.tmp")
		raw := []byte("{\"filestores\":null}\n")
		if err := os.WriteFile(tmpPath, raw, 0600); err != nil {
			t.Fatal(err)
		}
		writeTestReceipts(t, imgDir, snapDir, &checkpoint.ResumePublishReceipt{
			Version:       checkpoint.ResumePublishReceiptVersion,
			CaptureID:     "cap-zero",
			SandboxID:     "sb-zero",
			ContainerID:   "c-zero",
			ImageFiles:    map[string]int64{"checkpoint.img": 5},
			SnapshotFiles: map[string]int64{},
			SidecarBytes:  int64(len(raw)),
		})
		published, err := ResumeCheckpointPublish(imgDir, CheckpointOpts{
			FilestoreSnapshotDir: snapDir,
			ExpectedSandboxID:    "sb-zero",
			ExpectedContainerID:  "c-zero",
		})
		if err != nil || !published {
			t.Fatalf("ResumeCheckpointPublish(zero-mount null) = (%t, %v), want (true, nil)", published, err)
		}
		if b, rerr := os.ReadFile(filepath.Join(snapDir, "filestores.json")); rerr != nil || string(b) != string(raw) {
			t.Fatalf("published zero-mount manifest = %q, %v", b, rerr)
		}
	})

	t.Run("zero_mount_missing_and_null_snapshot_files_schema_errors", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			receiptJSON string
			wantErr     string
		}{
			{
				name:        "missing_snapshot_files_key",
				receiptJSON: `{"version":2,"capture_id":"cap-zero","sandbox_id":"sb-zero","container_id":"c-zero","container_created_at_unix_nano":0,"sandbox_start_time_unix_nano":0,"extent_mode":false,"image_files":{"checkpoint.img":5},"sidecar_bytes":20,"sidecar_sha256":"0000000000000000000000000000000000000000000000000000000000000000","sidecar_dev":1,"sidecar_ino":1}` + "\n",
				wantErr:     `missing required JSON key "snapshot_files"`,
			},
			{
				name:        "null_snapshot_files",
				receiptJSON: `{"version":2,"capture_id":"cap-zero","sandbox_id":"sb-zero","container_id":"c-zero","container_created_at_unix_nano":0,"sandbox_start_time_unix_nano":0,"extent_mode":false,"image_files":{"checkpoint.img":5},"snapshot_files":null,"sidecar_bytes":20,"sidecar_sha256":"0000000000000000000000000000000000000000000000000000000000000000","sidecar_dev":1,"sidecar_ino":1}` + "\n",
				wantErr:     `field "snapshot_files": unexpected JSON null`,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				resetCheckpointTestHooks(t)
				imgDir, snapDir := t.TempDir(), t.TempDir()
				if err := os.WriteFile(filepath.Join(imgDir, "checkpoint.img"), []byte("state"), 0600); err != nil {
					t.Fatal(err)
				}
				rawSidecar := []byte("{\"filestores\":null}\n")
				if len(rawSidecar) != 20 {
					t.Fatalf("unexpected rawSidecar length %d", len(rawSidecar))
				}
				if err := os.WriteFile(filepath.Join(snapDir, "filestores.json.tmp"), rawSidecar, 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(imgDir, checkpoint.ImageResumePublishReceiptName), []byte(tc.receiptJSON), 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(snapDir, checkpoint.SnapshotResumePublishReceiptName), []byte(tc.receiptJSON), 0600); err != nil {
					t.Fatal(err)
				}
				published, err := ResumeCheckpointPublish(imgDir, CheckpointOpts{
					FilestoreSnapshotDir: snapDir,
					ExpectedSandboxID:    "sb-zero",
					ExpectedContainerID:  "c-zero",
				})
				if published || err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("ResumeCheckpointPublish(%s) = (%t, %v), want (false, containing %q)", tc.name, published, err, tc.wantErr)
				}
				if _, serr := os.Lstat(filepath.Join(snapDir, "filestores.json")); !errors.Is(serr, fs.ErrNotExist) {
					t.Fatalf("filestores.json created despite schema error: %v", serr)
				}
			})
		}
	})

	t.Run("positive_fully_inherited_zero_byte_pages_img", func(t *testing.T) {
		resetCheckpointTestHooks(t)
		deltaJSON := `{"generation":"G2","parent":"G1","main_logical_bytes":4096,"inherited":[{"out_logical_off":0,"parent_pages_off":0,"length":4096}]}` + "\n"
		imgDir, snapDir, _ := setupValid(t, true, deltaJSON, []byte{})
		published, err := ResumeCheckpointPublish(imgDir, CheckpointOpts{
			FilestoreSnapshotDir: snapDir,
			ExtentSnapshot:       true,
			ExpectedSandboxID:    "sb-valid",
			ExpectedContainerID:  "c-valid",
		})
		if err != nil || !published {
			t.Fatalf("ResumeCheckpointPublish(100%% inherited 0-byte pages.img) = (%t, %v), want (true, nil)", published, err)
		}
		assertCaptureJSONMatchesDisk(t, snapDir, imgDir, true)
	})
}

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
// non-extent reflink checkpoints continue to accept sandboxd's documented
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

func TestResumePublishHardExitSubprocess(t *testing.T) {
	if stage := os.Getenv("RUNSC_TEST_HARD_EXIT_STAGE"); stage != "" {
		imgDir := os.Getenv("RUNSC_TEST_IMG_DIR")
		snapDir := os.Getenv("RUNSC_TEST_SNAP_DIR")
		standalone := os.Getenv("RUNSC_TEST_STANDALONE") == "1"
		extent := os.Getenv("RUNSC_TEST_EXTENT") != "0"

		sb := startFakeCheckpointControlServer(t, &containerManager{
			checkpointFn: func(o *control.SaveOpts) error {
				return simulateSentrySaveFiles(o, 1, extent)
			},
		})
		sb.ID = "sb-hard-exit"
		sb.FlatFilestoreOrigin = standalone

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
		if standalone {
			opts.ExtentPublisher = "standalone"
		}
		_ = sb.Checkpoint(&config.Config{}, "c", imgDir, opts)
		os.Exit(99)
	}

	for _, tc := range []struct {
		name       string
		stage      string
		extent     bool
		standalone bool
	}{
		{name: "extent_before_rename", stage: "before-rename", extent: true},
		{name: "extent_post_link_before_unlink", stage: "post-link-before-unlink", extent: true},
		{name: "extent_after_rename_before_sync", stage: "after-rename-before-sync", extent: true},
		{name: "extent_between_receipt_unlinks", stage: "between-receipt-unlinks", extent: true},
		{name: "standalone_before_rename", stage: "before-rename", extent: true, standalone: true},
		{name: "standalone_after_rename_before_sync", stage: "after-rename-before-sync", extent: true, standalone: true},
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
			if tc.standalone {
				env = append(env, "RUNSC_TEST_STANDALONE=1")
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
				ExtentSnapshot:       tc.extent,
				ExpectedSandboxID:    "sb-hard-exit",
				ExpectedContainerID:  "c",
			})
			if !published || rerr != nil {
				t.Fatalf("ResumeCheckpointPublish(%s) = (%t, %v), want (true, nil)", tc.name, published, rerr)
			}
			if _, serr := os.Stat(filepath.Join(snapDir, "filestores.json")); serr != nil {
				t.Fatalf("filestores.json missing after resume: %v", serr)
			}
			for _, gone := range []string{
				filepath.Join(snapDir, "filestores.json.tmp"),
				filepath.Join(snapDir, "capture.json.tmp"),
				filepath.Join(snapDir, checkpoint.SnapshotResumePublishReceiptName),
				filepath.Join(imgDir, checkpoint.ImageResumePublishReceiptName),
			} {
				if _, serr := os.Lstat(gone); !errors.Is(serr, fs.ErrNotExist) {
					t.Fatalf("stray temp/receipt %s left after resume: %v", gone, serr)
				}
			}
			if tc.extent {
				assertCaptureJSONMatchesDisk(t, snapDir, imgDir, false)
			}
			if tc.standalone {
				// Match standalone publisher's strict exact-image-fileset contract.
				entries, err := os.ReadDir(imgDir)
				if err != nil {
					t.Fatal(err)
				}
				got := make(map[string]bool, len(entries))
				for _, e := range entries {
					got[e.Name()] = true
				}
				for _, want := range []string{"checkpoint.img", "pages_meta.img", "pages.img"} {
					if !got[want] {
						t.Fatalf("missing %q in standalone imgDir %v", want, got)
					}
				}
				if len(got) != 3 {
					t.Fatalf("unexpected entries in standalone imgDir: %v", got)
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
		fsFile, tmpFile := openTestSnapshotFiles(t, snapDir)
		err := sb.Checkpoint(&config.Config{}, "c", imgDir, CheckpointOpts{
			Compression:              "none",
			Resume:                   false,
			SkipFilestorePages:       true,
			ExtentSnapshot:           extent,
			FilestoreSnapshotDir:     snapDir,
			FilestoreSnapshotTargets: []checkpoint.ResourceID{{ContainerName: "c", Path: "/"}},
			FilestoreSnapshotFiles:   []*os.File{fsFile},
			FilestoreSidecarFile:     tmpFile,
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
					ExtentSnapshot:       extent,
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
			ExtentSnapshot:       true,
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
				fsFile, tmpFile := openTestSnapshotFiles(t, snapDir)
				err := sb.Checkpoint(&config.Config{}, "c", imgDir, CheckpointOpts{
					Compression:              "none",
					Resume:                   false,
					SkipFilestorePages:       true,
					ExtentSnapshot:           false,
					FilestoreSnapshotDir:     snapDir,
					FilestoreSnapshotTargets: []checkpoint.ResourceID{{ContainerName: "c", Path: "/"}},
					FilestoreSnapshotFiles:   []*os.File{fsFile},
					FilestoreSidecarFile:     tmpFile,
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

				fsFile, tmpFile := openTestSnapshotFiles(t, snapDir)
				err := sb.Checkpoint(&config.Config{}, "c", imgDir, CheckpointOpts{
					Compression:              "none",
					Resume:                   leaveRunning,
					SkipFilestorePages:       true,
					ExtentSnapshot:           true,
					FilestoreSnapshotDir:     snapDir,
					FilestoreSnapshotTargets: []checkpoint.ResourceID{{ContainerName: "c", Path: "/"}},
					FilestoreSnapshotFiles:   []*os.File{fsFile},
					FilestoreSidecarFile:     tmpFile,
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
					fs2, tmp2 := openTestSnapshotFiles(t, snapDir)
					if err := sb.Checkpoint(&config.Config{}, "c", imgDir, CheckpointOpts{
						Compression:              "none",
						Resume:                   true,
						SkipFilestorePages:       true,
						ExtentSnapshot:           true,
						FilestoreSnapshotDir:     snapDir,
						FilestoreSnapshotTargets: []checkpoint.ResourceID{{ContainerName: "c", Path: "/"}},
						FilestoreSnapshotFiles:   []*os.File{fs2},
						FilestoreSidecarFile:     tmp2,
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
						ExtentSnapshot:       true,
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
				{Compression: "none", MemoryGeneration: "G1", Resume: true},
				{Compression: "none", SplitFSCheckpointPaths: []string{"fs/=/"}},
			} {
				if err := sb.Checkpoint(&config.Config{MemoryDirtyTracking: "write-protect"}, "c", dir, opts); !errors.Is(err, fs.ErrExist) || called {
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
	for _, prefix := range []string{"memory-delta.json/", "memory-delta.json", "memory-delta-backup/"} {
		called = false
		dir := t.TempDir()
		opts := CheckpointOpts{Compression: "none", SplitFSCheckpointPaths: []string{prefix + "=/"}}
		err := sb.Checkpoint(&config.Config{}, "c", dir, opts)
		if err == nil || called != (prefix != "memory-delta.json/") {
			t.Fatalf("prefix %q returned %v, RPC called %t", prefix, err, called)
		}
		if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
			t.Fatalf("prefix %q left %v, %v", prefix, entries, err)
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
