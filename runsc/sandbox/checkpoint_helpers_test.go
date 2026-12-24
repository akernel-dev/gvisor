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
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
	controlserver "gvisor.dev/gvisor/pkg/control/server"
	"gvisor.dev/gvisor/pkg/sentry/checkpoint"
	"gvisor.dev/gvisor/pkg/sentry/control"
)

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
