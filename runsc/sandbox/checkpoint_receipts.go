// Copyright 2018 The gVisor Authors.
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
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"

	"gvisor.dev/gvisor/pkg/sentry/checkpoint"
	"gvisor.dev/gvisor/pkg/sentry/state/checkpointfiles"
)

func readOptionalCompletionReceiptAt(dirFD int, displayPath, name string) ([]byte, *checkpoint.ResumePublishReceipt, fileIdentityRef, error) {
	f, fi, err := openRegularAtNoFollow(dirFD, name, displayPath)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil, fileIdentityRef{}, nil
		}
		return nil, nil, fileIdentityRef{}, err
	}
	defer f.Close()
	dev, ino, err := fileIdentity(f)
	if err != nil {
		return nil, nil, fileIdentityRef{}, fmt.Errorf("stating completion receipt %q: %w", displayPath, err)
	}
	if fi.Size() == 0 {
		return nil, nil, fileIdentityRef{}, fmt.Errorf("completion receipt %q is empty", displayPath)
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return nil, nil, fileIdentityRef{}, fmt.Errorf("reading completion receipt %q: %w", displayPath, err)
	}
	var hdr struct {
		Version int `json:"version"`
	}
	if json.Unmarshal(data, &hdr) == nil && hdr.Version == 1 {
		return nil, nil, fileIdentityRef{}, fmt.Errorf("completion receipt %q uses legacy version 1, which is no longer supported (requires version %d with sidecar_sha256, sidecar_dev, and sidecar_ino)", displayPath, checkpoint.ResumePublishReceiptVersion)
	}
	var r checkpoint.ResumePublishReceipt
	if err := decodeStrictJSONWithSchema(data, resumePublishReceiptSchema, &r); err != nil {
		return nil, nil, fileIdentityRef{}, fmt.Errorf("parsing completion receipt %q: %w", displayPath, err)
	}
	return data, &r, fileIdentityRef{dev: dev, ino: ino, ok: true}, nil
}

func validateCompletionReceipt(r *checkpoint.ResumePublishReceipt, opts CheckpointOpts) error {
	if r.Version != checkpoint.ResumePublishReceiptVersion {
		return fmt.Errorf("unsupported completion receipt version %d (want %d)", r.Version, checkpoint.ResumePublishReceiptVersion)
	}
	if r.CaptureID == "" || r.SandboxID == "" || r.ContainerID == "" {
		return fmt.Errorf("completion receipt missing required capture/sandbox/container identity")
	}
	if opts.ExpectedSandboxID != "" && r.SandboxID != opts.ExpectedSandboxID {
		return fmt.Errorf("completion receipt sandbox %q does not match container sandbox %q", r.SandboxID, opts.ExpectedSandboxID)
	}
	if opts.ExpectedContainerID != "" && r.ContainerID != opts.ExpectedContainerID {
		return fmt.Errorf("completion receipt container %q does not match container %q", r.ContainerID, opts.ExpectedContainerID)
	}
	if !opts.ExpectedContainerCreatedAt.IsZero() && r.ContainerCreatedAtUnixNano != opts.ExpectedContainerCreatedAt.UnixNano() {
		return fmt.Errorf("completion receipt container creation timestamp (%d) does not match container %q (%d)", r.ContainerCreatedAtUnixNano, opts.ExpectedContainerID, opts.ExpectedContainerCreatedAt.UnixNano())
	}
	if !opts.ExpectedSandboxStartTime.IsZero() && r.SandboxStartTimeUnixNano != opts.ExpectedSandboxStartTime.UnixNano() {
		return fmt.Errorf("completion receipt sandbox start timestamp (%d) does not match sandbox %q (%d)", r.SandboxStartTimeUnixNano, opts.ExpectedSandboxID, opts.ExpectedSandboxStartTime.UnixNano())
	}
	if r.ExtentMode != opts.ExtentSnapshot {
		if r.ExtentMode {
			return fmt.Errorf("capture %q is an extent snapshot; extent recovery required", r.CaptureID)
		}
		return fmt.Errorf("capture %q is not an extent snapshot; unexpected extent recovery", r.CaptureID)
	}
	if r.ExtentMode && r.SnapshotID == "" {
		return fmt.Errorf("extent completion receipt %q is missing snapshot_id", r.CaptureID)
	}
	if !r.ExtentMode && r.SnapshotID != "" {
		return fmt.Errorf("non-extent completion receipt %q must not specify snapshot_id", r.CaptureID)
	}
	switch r.ExtentPublisher {
	case "", "external", "standalone":
	default:
		return fmt.Errorf("completion receipt %q has invalid extent_publisher %q", r.CaptureID, r.ExtentPublisher)
	}
	if !r.ExtentMode && r.ExtentPublisher != "" {
		return fmt.Errorf("non-extent completion receipt %q must not specify extent_publisher", r.CaptureID)
	}
	if r.SidecarBytes <= 0 {
		return fmt.Errorf("completion receipt %q has invalid sidecar_bytes %d", r.CaptureID, r.SidecarBytes)
	}
	if !isLowerHexSHA256(r.SidecarSHA256) {
		return fmt.Errorf("completion receipt %q has invalid sidecar_sha256 %q", r.CaptureID, r.SidecarSHA256)
	}
	if r.SidecarIno == 0 {
		return fmt.Errorf("completion receipt %q has invalid sidecar_ino %d", r.CaptureID, r.SidecarIno)
	}
	stateSize, hasState := r.ImageFiles[checkpointfiles.StateFileName]
	if !hasState || stateSize <= 0 {
		return fmt.Errorf("completion receipt %q has invalid %s size", r.CaptureID, checkpointfiles.StateFileName)
	}
	metaSize, hasMeta := r.ImageFiles[checkpointfiles.PagesMetadataFileName]
	pagesSize, hasPages := r.ImageFiles[checkpointfiles.PagesFileName]
	deltaSize, hasDelta := r.ImageFiles["memory-delta.json"]
	wantCount := 1
	if hasMeta || hasPages {
		if !hasMeta || !hasPages || metaSize <= 0 || pagesSize < 0 {
			return fmt.Errorf("completion receipt %q has invalid split pages set", r.CaptureID)
		}
		wantCount += 2
	}
	if hasDelta {
		if !hasMeta || !hasPages || deltaSize <= 0 {
			return fmt.Errorf("completion receipt %q has invalid memory-delta.json entry", r.CaptureID)
		}
		if r.ExtentPublisher == "standalone" {
			return fmt.Errorf("standalone extent completion receipt %q must not include memory-delta.json", r.CaptureID)
		}
		wantCount++
	}
	if len(r.ImageFiles) != wantCount {
		return fmt.Errorf("completion receipt %q contains unexpected image files", r.CaptureID)
	}
	return nil
}

// cleanupCompletionReceipts removes stopping-capture completion receipts after
// filestores.json is durable. It unlinks the snapshot receipt first and stops
// immediately on any non-ENOENT error so the image receipt stays intact inside
// imagePath for idempotent --resume-publish retries.
func cleanupCompletionReceipts(snapDirFD int, snapshotDir string, snapID fileIdentityRef, imgDirFD int, imagePath string, imgID fileIdentityRef) error {
	if snapID.ok {
		snapPath := filepath.Join(snapshotDir, checkpoint.SnapshotResumePublishReceiptName)
		if err := unlinkReceiptAtFn(snapDirFD, checkpoint.SnapshotResumePublishReceiptName, snapPath, snapID.dev, snapID.ino); err != nil {
			return err
		}
	}
	if imgID.ok {
		imgPath := filepath.Join(imagePath, checkpoint.ImageResumePublishReceiptName)
		if err := unlinkReceiptAtFn(imgDirFD, checkpoint.ImageResumePublishReceiptName, imgPath, imgID.dev, imgID.ino); err != nil {
			return err
		}
	}
	return nil
}

func removeStaleRegularAtNoFollow(dirFD int, name, displayPath string) error {
	var st unix.Stat_t
	if err := unix.Fstatat(dirFD, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return &os.PathError{Op: "lstat", Path: displayPath, Err: err}
	}
	if (st.Mode & unix.S_IFMT) != unix.S_IFREG {
		return fmt.Errorf("%q is not a regular file", displayPath)
	}
	return unlinkIfSameIdentityAt(dirFD, name, displayPath, st.Dev, st.Ino)
}

func validateExistingCaptureManifestAt(snapDirFD int, capturePath, wantSnapshotID string, wantDigests map[string]string) error {
	f, fi, err := openRegularAtNoFollow(snapDirFD, "capture.json", capturePath)
	if err != nil {
		return fmt.Errorf("validating existing extent capture manifest %q: %w", capturePath, err)
	}
	defer f.Close()
	if fi.Size() == 0 {
		return fmt.Errorf("existing extent capture manifest %q is empty", capturePath)
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return fmt.Errorf("reading existing extent capture manifest %q: %w", capturePath, err)
	}
	var got struct {
		SnapshotID string            `json:"snapshot_id"`
		Images     map[string]string `json:"images"`
	}
	if err := decodeStrictJSONWithSchema(data, captureManifestSchema, &got); err != nil {
		return fmt.Errorf("parsing existing extent capture manifest %q: %w", capturePath, err)
	}
	if got.SnapshotID != wantSnapshotID {
		return fmt.Errorf("existing extent capture manifest %q snapshot_id %q does not match %q: %w", capturePath, got.SnapshotID, wantSnapshotID, fs.ErrExist)
	}
	if len(got.Images) != len(wantDigests) {
		return fmt.Errorf("existing extent capture manifest %q image set differs from capture: %w", capturePath, fs.ErrExist)
	}
	for k, v := range wantDigests {
		if got.Images[k] != v {
			return fmt.Errorf("existing extent capture manifest %q digest for %q does not match capture: %w", capturePath, k, fs.ErrExist)
		}
	}
	return nil
}

func checkNoUnexpectedFilestoreArtifacts(snapDirFD int, snapshotDir string, declared map[string]int64) error {
	dupFD, err := unix.Dup(snapDirFD)
	if err != nil {
		return fmt.Errorf("duplicating snapshot directory FD for %q: %w", snapshotDir, err)
	}
	dirFile := os.NewFile(uintptr(dupFD), snapshotDir)
	entries, err := dirFile.ReadDir(-1)
	_ = dirFile.Close()
	if err != nil {
		return fmt.Errorf("reading snapshot directory %q: %w", snapshotDir, err)
	}
	for _, entry := range entries {
		name := entry.Name()
		if checkpoint.IsValidFilestoreArtifactName(name) {
			if _, ok := declared[name]; !ok {
				return fmt.Errorf("snapshot directory %q contains unexpected filestore artifact %q not listed in sidecar/receipt", snapshotDir, name)
			}
		}
	}
	return nil
}

func validateFilestoreExtents(extents []checkpoint.FilestoreExtent, sizeBytes uint64) error {
	var prevEnd uint64
	for _, r := range extents {
		if r.Offset < 0 || r.Length <= 0 {
			return fmt.Errorf("invalid filestore extent [%d, +%d)", r.Offset, r.Length)
		}
		off := uint64(r.Offset)
		length := uint64(r.Length)
		if off < prevEnd || off > sizeBytes || length > sizeBytes-off {
			return fmt.Errorf("out-of-bounds or overlapping filestore extent [%d, +%d) for size %d", r.Offset, r.Length, sizeBytes)
		}
		prevEnd = off + length
	}
	return nil
}

func validateFilestoreSidecarFromFile(snapDirFD int, snapshotDir string, tmpFile *os.File, tmpPath string, extentSnapshot bool, receipt *checkpoint.ResumePublishReceipt) (*checkpoint.FilestoreSidecar, error) {
	if _, err := tmpFile.Seek(0, io.SeekStart); err != nil {
		return nil, fmt.Errorf("seeking filestore sidecar temp file %q: %w", tmpPath, err)
	}
	data, err := io.ReadAll(tmpFile)
	if err != nil {
		return nil, fmt.Errorf("reading filestore sidecar temp file %q: %w", tmpPath, err)
	}
	if len(data) == 0 {
		return nil, fmt.Errorf("filestore sidecar temp file %q is empty", tmpPath)
	}
	sidecarSum := sha256.Sum256(data)
	if got := hex.EncodeToString(sidecarSum[:]); got != receipt.SidecarSHA256 {
		return nil, fmt.Errorf("filestore sidecar %q sha256 %s does not match completion receipt %s", tmpPath, got, receipt.SidecarSHA256)
	}

	var sc checkpoint.FilestoreSidecar
	if err := decodeStrictJSONWithSchema(data, filestoreSidecarSchema, &sc); err != nil {
		return nil, fmt.Errorf("decoding filestore sidecar temp file %q: %w", tmpPath, err)
	}

	if len(sc.Filestores) != len(receipt.SnapshotFiles) {
		return nil, fmt.Errorf("filestore sidecar %q has %d entries, completion receipt expects %d", tmpPath, len(sc.Filestores), len(receipt.SnapshotFiles))
	}
	if err := checkNoUnexpectedFilestoreArtifacts(snapDirFD, snapshotDir, receipt.SnapshotFiles); err != nil {
		return nil, err
	}

	seenFiles := make(map[string]struct{}, len(sc.Filestores))
	seenResources := make(map[checkpoint.ResourceID]struct{}, len(sc.Filestores))
	hasFrozenExtent := false
	for i := range sc.Filestores {
		e := &sc.Filestores[i]
		if !checkpoint.IsValidFilestoreArtifactName(e.File) {
			return nil, fmt.Errorf("invalid filestore artifact name %q in %q", e.File, tmpPath)
		}
		if _, dup := seenFiles[e.File]; dup {
			return nil, fmt.Errorf("duplicate filestore artifact %q in %q", e.File, tmpPath)
		}
		seenFiles[e.File] = struct{}{}
		rid := checkpoint.ResourceID{ContainerName: e.ResourceContainer, Path: e.ResourcePath}
		if _, dup := seenResources[rid]; dup {
			return nil, fmt.Errorf("duplicate filestore resource %+v in %q", rid, tmpPath)
		}
		seenResources[rid] = struct{}{}

		wantReceiptSize, ok := receipt.SnapshotFiles[e.File]
		if !ok {
			return nil, fmt.Errorf("filestore artifact %q in %q is not listed in completion receipt", e.File, tmpPath)
		}
		artPath := filepath.Join(snapshotDir, e.File)
		artFile, afi, err := openRegularAtNoFollow(snapDirFD, e.File, artPath)
		if err != nil {
			return nil, fmt.Errorf("invalid filestore artifact %q referenced by %q: %w", artPath, tmpPath, err)
		}
		if afi.Size() != wantReceiptSize {
			_ = artFile.Close()
			return nil, fmt.Errorf("filestore artifact %q size %d does not match completion receipt %d", artPath, afi.Size(), wantReceiptSize)
		}
		if uint64(afi.Size()) != e.SizeBytes {
			_ = artFile.Close()
			return nil, fmt.Errorf("filestore artifact %q size %d does not match sidecar %d", artPath, afi.Size(), e.SizeBytes)
		}
		switch {
		case e.Delta == nil:
			if e.Fingerprint != "" {
				fp, fpErr := checkpoint.FingerprintFile(artFile)
				_ = artFile.Close()
				if fpErr != nil {
					return nil, fmt.Errorf("fingerprinting filestore artifact %q: %w", artPath, fpErr)
				}
				if fp != e.Fingerprint {
					return nil, fmt.Errorf("filestore artifact %q fingerprint %.16s does not match sidecar %.16s", artPath, fp, e.Fingerprint)
				}
			} else {
				_ = artFile.Close()
			}
		case e.Delta.Frozen != nil:
			_ = artFile.Close()
			hasFrozenExtent = true
			if e.File != "filestore-0" {
				return nil, fmt.Errorf("frozen extent entry %q in %q must use filestore-0", e.File, tmpPath)
			}
			if e.Delta.Frozen.SnapshotID == "" {
				return nil, fmt.Errorf("frozen extent entry %q in %q is missing snapshot_id", e.File, tmpPath)
			}
			if e.Delta.Frozen.BaseSize < 0 || e.Delta.Frozen.BaseFingerprint == "" {
				return nil, fmt.Errorf("frozen extent entry %q in %q is missing valid base identity", e.File, tmpPath)
			}
			if len(e.Delta.Extents) != 0 || e.Delta.BaseFingerprint != "" || e.Delta.BaseSize != 0 {
				return nil, fmt.Errorf("frozen extent entry %q in %q mixes legacy delta fields", e.File, tmpPath)
			}
			if err := validateFilestoreExtents(e.Delta.Frozen.LocalRanges, e.SizeBytes); err != nil {
				return nil, fmt.Errorf("frozen extent entry %q in %q: %w", e.File, tmpPath, err)
			}
		default:
			// Legacy classified delta: require non-empty baseline identity and valid extents.
			_ = artFile.Close()
			if e.Delta.BaseSize < 0 || e.Delta.BaseFingerprint == "" {
				return nil, fmt.Errorf("legacy delta entry %q in %q is missing valid base identity", e.File, tmpPath)
			}
			if err := validateFilestoreExtents(e.Delta.Extents, e.SizeBytes); err != nil {
				return nil, fmt.Errorf("legacy delta entry %q in %q: %w", e.File, tmpPath, err)
			}
		}
	}

	if extentSnapshot {
		if len(sc.Filestores) != 1 || sc.Filestores[0].ResourcePath != "/" {
			return nil, fmt.Errorf("extent snapshot resume-publish requires exactly one root filestore entry in %q", tmpPath)
		}
		if sc.Filestores[0].Delta == nil || sc.Filestores[0].Delta.Frozen == nil || sc.Filestores[0].Delta.Frozen.SnapshotID == "" {
			return nil, fmt.Errorf("filestore sidecar %q does not contain a frozen extent snapshot_id", tmpPath)
		}
		if sc.Filestores[0].Delta.Frozen.SnapshotID != receipt.SnapshotID {
			return nil, fmt.Errorf("filestore sidecar snapshot_id %q does not match completion receipt %q", sc.Filestores[0].Delta.Frozen.SnapshotID, receipt.SnapshotID)
		}
	} else if hasFrozenExtent {
		return nil, fmt.Errorf("filestore sidecar %q describes an extent snapshot; extent recovery required", tmpPath)
	}
	return &sc, nil
}

func openAndValidateCheckpointImageFiles(imgDirFD int, imagePath string, snapDirFD int, allowNestedFilestores, strictImageDir bool, receipt *checkpoint.ResumePublishReceipt) (map[string]*os.File, func(), error) {
	dupFD, err := unix.Dup(imgDirFD)
	if err != nil {
		return nil, nil, fmt.Errorf("duplicating image directory FD for %q: %w", imagePath, err)
	}
	dirFile := os.NewFile(uintptr(dupFD), imagePath)
	entries, err := dirFile.ReadDir(-1)
	_ = dirFile.Close()
	if err != nil {
		return nil, nil, fmt.Errorf("reading image directory %q: %w", imagePath, err)
	}
	sawReceipt := false
	sawNestedFilestores := false
	seenImageFiles := 0
	for _, entry := range entries {
		name := entry.Name()
		if name == checkpoint.ImageResumePublishReceiptName {
			sawReceipt = true
			continue
		}
		if !strictImageDir && allowNestedFilestores && name == nestedFilestoreSubdirName {
			same, err := sameDirEntryAtNoFollow(imgDirFD, name, snapDirFD)
			if err != nil {
				return nil, nil, fmt.Errorf("verifying nested %q directory in %q: %w", name, imagePath, err)
			}
			if !same {
				return nil, nil, fmt.Errorf("unexpected %q entry in image directory %q does not match filestore snapshot directory", name, imagePath)
			}
			hasFSManifest, err := directSubdirHasFSCheckpointManifest(imgDirFD, entry, allowNestedFilestores, snapDirFD)
			if err != nil {
				return nil, nil, fmt.Errorf("checking nested %q directory in %q for %s: %w", name, imagePath, checkpointfiles.FSCheckpointManifestFileName, err)
			}
			if hasFSManifest {
				return nil, nil, fmt.Errorf("unexpected filesystem checkpoint manifest %q in image directory %q", filepath.Join(name, checkpointfiles.FSCheckpointManifestFileName), imagePath)
			}
			sawNestedFilestores = true
			continue
		}
		if _, ok := receipt.ImageFiles[name]; ok {
			seenImageFiles++
			continue
		}
		if strictImageDir {
			return nil, nil, fmt.Errorf("unexpected extra entry %q in image directory %q for standalone extent publication", name, imagePath)
		}
		if isCheckpointImageArtifactName(name) {
			return nil, nil, fmt.Errorf("unexpected checkpoint artifact %q in image directory %q", name, imagePath)
		}
		hasFSManifest, err := directSubdirHasFSCheckpointManifest(imgDirFD, entry, false, -1)
		if err != nil {
			return nil, nil, fmt.Errorf("checking subdirectory %q in %q for %s: %w", name, imagePath, checkpointfiles.FSCheckpointManifestFileName, err)
		}
		if hasFSManifest {
			return nil, nil, fmt.Errorf("unexpected filesystem checkpoint manifest %q in image directory %q", filepath.Join(name, checkpointfiles.FSCheckpointManifestFileName), imagePath)
		}
	}
	if !sawReceipt {
		return nil, nil, fmt.Errorf("image completion receipt %q missing from %q", checkpoint.ImageResumePublishReceiptName, imagePath)
	}
	if allowNestedFilestores && !sawNestedFilestores {
		return nil, nil, fmt.Errorf("expected nested %q directory missing from image directory %q", nestedFilestoreSubdirName, imagePath)
	}
	if seenImageFiles != len(receipt.ImageFiles) {
		return nil, nil, fmt.Errorf("image directory %q contains %d of %d receipt-declared checkpoint image files", imagePath, seenImageFiles, len(receipt.ImageFiles))
	}

	pinned := make(map[string]*os.File, len(receipt.ImageFiles))
	closeAll := func() {
		for _, f := range pinned {
			_ = f.Close()
		}
	}
	for name, wantSize := range receipt.ImageFiles {
		fullPath := filepath.Join(imagePath, name)
		f, fi, err := openRegularAtNoFollow(imgDirFD, name, fullPath)
		if err != nil {
			closeAll()
			return nil, nil, fmt.Errorf("opening checkpoint image artifact %q: %w", fullPath, err)
		}
		pinned[name] = f
		if fi.Size() != wantSize {
			closeAll()
			return nil, nil, fmt.Errorf("checkpoint image artifact %q size %d does not match completion receipt %d", fullPath, fi.Size(), wantSize)
		}
	}
	if deltaFile, ok := pinned["memory-delta.json"]; ok {
		pagesSize, hasPages := receipt.ImageFiles[checkpointfiles.PagesFileName]
		if !hasPages {
			closeAll()
			return nil, nil, fmt.Errorf("memory-delta.json in %q requires split pages files", imagePath)
		}
		if err := new(pageDelta).readFrom(deltaFile, filepath.Join(imagePath, "memory-delta.json"), pagesSize); err != nil {
			closeAll()
			return nil, nil, err
		}
	}
	return pinned, closeAll, nil
}

// readFrom decodes the exact bytes checked by the strict schema. The
// schema requires all offsets, length and main_logical_bytes and forbids
// null scalars, so zero-valued offsets are unambiguous.
func (delta *pageDelta) readFrom(f *os.File, deltaPath string, pagesSize int64) error {
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return fmt.Errorf("seeking memory delta file %q: %w", deltaPath, err)
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return fmt.Errorf("reading memory delta file %q: %w", deltaPath, err)
	}
	if len(data) == 0 {
		return fmt.Errorf("memory delta file %q is empty", deltaPath)
	}
	if err := decodeStrictJSONWithSchema(data, memoryDeltaSchema, delta); err != nil {
		return fmt.Errorf("parsing memory delta file %q: %w", deltaPath, err)
	}
	if delta.Generation == "" {
		return fmt.Errorf("memory delta file %q is missing generation", deltaPath)
	}
	if delta.Parent != "" && delta.Parent == delta.Generation {
		return fmt.Errorf("memory delta file %q parent matches generation %q", deltaPath, delta.Generation)
	}
	mainBytes := delta.Main
	if mainBytes < 0 || mainBytes%checkpointPageSize != 0 {
		return fmt.Errorf("memory delta file %q has invalid main_logical_bytes %d", deltaPath, mainBytes)
	}
	if pagesSize < 0 || pagesSize%checkpointPageSize != 0 {
		return fmt.Errorf("pages.img size %d is not page-aligned for tracked memory delta %q", pagesSize, deltaPath)
	}
	var captured, logical int64
	for _, r := range delta.Runs {
		if delta.Parent == "" {
			return fmt.Errorf("memory delta file %q has inherited runs without a parent generation", deltaPath)
		}
		out, old, length := r.Out, r.Old, r.Size
		if out < logical || old < 0 || length <= 0 ||
			out%checkpointPageSize != 0 || old%checkpointPageSize != 0 || length%checkpointPageSize != 0 ||
			out > mainBytes || length > mainBytes-out {
			return fmt.Errorf("memory delta file %q has invalid inherited range (out=%d old=%d len=%d main=%d)", deltaPath, out, old, length, mainBytes)
		}
		gap := out - logical
		captured += gap
		logical = out + length
	}
	if pagesSize < captured || (pagesSize-captured) < (mainBytes-logical) {
		return fmt.Errorf("truncated tracked memory capture for %q: pages.img has %d bytes, need at least %d", deltaPath, pagesSize, captured+(mainBytes-logical))
	}
	return nil
}

func hashPinnedCheckpointImages(pinned map[string]*os.File, wantSizes map[string]int64) (map[string]string, error) {
	digests := make(map[string]string, len(pinned))
	for name, f := range pinned {
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return nil, err
		}
		hash := sha256.New()
		n, err := io.Copy(hash, f)
		if err != nil {
			return nil, err
		}
		if want, ok := wantSizes[name]; ok && n != want {
			return nil, fmt.Errorf("image artifact %q hashed %d bytes, completion receipt expects %d", name, n, want)
		}
		digests[name] = fmt.Sprintf("%x", hash.Sum(nil))
	}
	return digests, nil
}
