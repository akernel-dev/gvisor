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
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"

	"golang.org/x/sys/unix"

	"gvisor.dev/gvisor/pkg/cleanup"
	"gvisor.dev/gvisor/pkg/sentry/checkpoint"
)

// ResumeCheckpointPublish completes host-side filestore manifest publication
// for an already-stopped checkpoint capture whose Sentry-authored completion
// receipts, core files, and complete filestores.json(.tmp) were preserved
// across a pre-publish failure, transport error, or hard process exit.
//
// Boundary contract: the caller exclusively owns both imagePath and
// FilestoreSnapshotDir (and all reserved artifact names within them) across
// initial capture and every retry, with no concurrent writers, directory
// moves, or remounts. It does not contact any sandbox and returns
// published=true as soon as filestores.json is externally visible on disk.
func ResumeCheckpointPublish(imagePath string, opts CheckpointOpts) (published bool, retErr error) {
	if imagePath == "" {
		return false, fmt.Errorf("--image-path must be provided for --resume-publish")
	}
	if opts.FilestoreSnapshotDir == "" {
		return false, fmt.Errorf("--filestore-snapshot-dir must be provided for --resume-publish")
	}
	if !filepath.IsAbs(opts.FilestoreSnapshotDir) {
		return false, fmt.Errorf("--filestore-snapshot-dir %q must be an absolute path", opts.FilestoreSnapshotDir)
	}

	cleanImgPath, err := ValidateConsistentDirPath(imagePath)
	if err != nil {
		return false, fmt.Errorf("checking image directory %q: %w", imagePath, err)
	}
	cleanSnapDir, err := ValidateConsistentDirPath(opts.FilestoreSnapshotDir)
	if err != nil {
		return false, fmt.Errorf("checking filestore snapshot directory %q: %w", opts.FilestoreSnapshotDir, err)
	}
	imagePath = cleanImgPath
	opts.FilestoreSnapshotDir = cleanSnapDir

	nestedFilestores, imgDirFD, snapDirFD, err := validateCheckpointDirLayout(imagePath, opts.FilestoreSnapshotDir, opts.ExtentSnapshot, true)
	if err != nil {
		return false, err
	}
	defer unix.Close(imgDirFD)
	defer unix.Close(snapDirFD)

	if exists, err := existsAtNoFollow(imgDirFD, checkpointGCSOptsFileName); err != nil {
		return false, fmt.Errorf("checking %q: %w", checkpointGCSOptsFileName, err)
	} else if exists {
		return false, fmt.Errorf("--resume-publish is not supported for GCS checkpoint directories")
	}

	imgReceiptPath := filepath.Join(imagePath, checkpoint.ImageResumePublishReceiptName)
	snapReceiptPath := filepath.Join(opts.FilestoreSnapshotDir, checkpoint.SnapshotResumePublishReceiptName)
	imgReceiptRaw, imgReceipt, imgReceiptID, err := readOptionalCompletionReceiptAt(imgDirFD, imgReceiptPath, checkpoint.ImageResumePublishReceiptName)
	if err != nil {
		return false, fmt.Errorf("validating image completion receipt: %w", err)
	}
	snapReceiptRaw, snapReceipt, snapReceiptID, err := readOptionalCompletionReceiptAt(snapDirFD, snapReceiptPath, checkpoint.SnapshotResumePublishReceiptName)
	if err != nil {
		return false, fmt.Errorf("validating snapshot completion receipt: %w", err)
	}
	if imgReceipt == nil {
		if snapReceipt != nil {
			return false, fmt.Errorf("image completion receipt %q is missing; refusing single-snapshot-receipt recovery", imgReceiptPath)
		}
		return false, fmt.Errorf("completion receipts missing from %q and %q: %w", imagePath, opts.FilestoreSnapshotDir, fs.ErrNotExist)
	}
	if opts.automatic && snapReceipt == nil {
		return false, fmt.Errorf("missing private snapshot completion receipt")
	}
	if snapReceipt != nil && !bytes.Equal(imgReceiptRaw, snapReceiptRaw) {
		return false, fmt.Errorf("image and snapshot completion receipts are not byte-identical")
	}

	finalPath := filepath.Join(opts.FilestoreSnapshotDir, "filestores.json")
	tmpPath := filepath.Join(opts.FilestoreSnapshotDir, "filestores.json.tmp")
	var finalSt, tmpSt unix.Stat_t
	finalErr := unix.Fstatat(snapDirFD, "filestores.json", &finalSt, unix.AT_SYMLINK_NOFOLLOW)
	if finalErr != nil && !errors.Is(finalErr, unix.ENOENT) {
		return false, fmt.Errorf("checking existing filestore snapshot manifest %q: %w", finalPath, finalErr)
	}
	finalExists := finalErr == nil
	tmpErr := unix.Fstatat(snapDirFD, "filestores.json.tmp", &tmpSt, unix.AT_SYMLINK_NOFOLLOW)
	if tmpErr != nil && !errors.Is(tmpErr, unix.ENOENT) {
		return false, fmt.Errorf("checking existing filestore snapshot temp manifest %q: %w", tmpPath, tmpErr)
	}
	tmpExists := tmpErr == nil

	// Minimal legal resume state table:
	//   1. (!finalExists && tmpExists): require byte-identical dual receipts.
	//   2. (finalExists && !tmpExists): allow dual receipts or imgReceipt-only.
	//   3. (finalExists && tmpExists):  require dual receipts AND same-inode regular hard-link alias.
	staleHardlinkTmp := false
	switch {
	case !finalExists && tmpExists:
		if snapReceipt == nil {
			return false, fmt.Errorf("snapshot completion receipt %q is required before filestores.json is published", snapReceiptPath)
		}
	case finalExists && !tmpExists:
		// Dual receipts or imgReceipt-only (post-snap-receipt-unlink crash).
	case finalExists && tmpExists:
		if snapReceipt == nil {
			return false, fmt.Errorf("cannot recover coexisting filestores.json and filestores.json.tmp without both completion receipts")
		}
		if (finalSt.Mode&unix.S_IFMT) != unix.S_IFREG || (tmpSt.Mode&unix.S_IFMT) != unix.S_IFREG ||
			finalSt.Dev != tmpSt.Dev || finalSt.Ino != tmpSt.Ino {
			return false, fmt.Errorf("filestores.json %q and filestores.json.tmp %q are distinct files: %w", finalPath, tmpPath, fs.ErrExist)
		}
		staleHardlinkTmp = true
	default:
		return false, fmt.Errorf("neither %q nor %q exists: %w", finalPath, tmpPath, fs.ErrNotExist)
	}

	if err := validateCompletionReceipt(imgReceipt, opts); err != nil {
		return false, err
	}

	// Open and validate the sidecar file (filestores.json.tmp pre-publish,
	// filestores.json post-publish), verifying size, (dev, ino), SHA-256, and schema.
	sidecarName, sidecarPath := "filestores.json.tmp", tmpPath
	if finalExists {
		sidecarName, sidecarPath = "filestores.json", finalPath
	}
	sidecarFile, sidecarStat, err := openRegularAtNoFollow(snapDirFD, sidecarName, sidecarPath)
	if err != nil {
		return false, fmt.Errorf("invalid filestore sidecar %q: %w", sidecarPath, err)
	}
	closeSidecar := cleanup.Make(func() { _ = sidecarFile.Close() })
	defer closeSidecar.Clean()
	if sidecarStat.Size() != imgReceipt.SidecarBytes {
		return false, fmt.Errorf("filestore sidecar %q size %d does not match completion receipt %d", sidecarPath, sidecarStat.Size(), imgReceipt.SidecarBytes)
	}
	sidecarDev, sidecarIno, err := fileIdentity(sidecarFile)
	if err != nil {
		return false, fmt.Errorf("stating filestore sidecar %q: %w", sidecarPath, err)
	}
	if sidecarDev != imgReceipt.SidecarDev || sidecarIno != imgReceipt.SidecarIno {
		return false, fmt.Errorf("filestore sidecar %q identity (%d:%d) does not match completion receipt (%d:%d)", sidecarPath, sidecarDev, sidecarIno, imgReceipt.SidecarDev, imgReceipt.SidecarIno)
	}
	sidecar, err := validateFilestoreSidecarFromFile(snapDirFD, opts.FilestoreSnapshotDir, sidecarFile, sidecarPath, opts.ExtentSnapshot, imgReceipt)
	if err != nil {
		return false, err
	}

	// Open and pin all expected image artifacts via imgDirFD and verify exact
	// file set, sizes, and local memory-delta invariants.
	pinnedImages, closeImages, err := openAndValidateCheckpointImageFiles(imgDirFD, imagePath, snapDirFD, nestedFilestores, opts.automatic, imgReceipt)
	if err != nil {
		return false, err
	}
	defer closeImages()

	capturePath := filepath.Join(opts.FilestoreSnapshotDir, "capture.json")
	captureTmpPath := filepath.Join(opts.FilestoreSnapshotDir, "capture.json.tmp")
	if !opts.ExtentSnapshot {
		if exists, err := existsAtNoFollow(snapDirFD, "capture.json"); err != nil {
			return false, fmt.Errorf("checking %q: %w", capturePath, err)
		} else if exists {
			return false, fmt.Errorf("unexpected extent capture manifest %q for non-extent capture: %w", capturePath, fs.ErrExist)
		}
		if exists, err := existsAtNoFollow(snapDirFD, "capture.json.tmp"); err != nil {
			return false, fmt.Errorf("checking %q: %w", captureTmpPath, err)
		} else if exists {
			return false, fmt.Errorf("unexpected extent capture temp manifest %q for non-extent capture: %w", captureTmpPath, fs.ErrExist)
		}
	} else {
		snapshotID := sidecar.Filestores[0].Delta.Frozen.SnapshotID
		digests, err := hashPinnedCheckpointImages(pinnedImages, imgReceipt.ImageFiles)
		if err != nil {
			return false, fmt.Errorf("hashing checkpoint image files: %w", err)
		}
		// Perform all read-only conflict checks on capture.json BEFORE removing
		// any stale capture.json.tmp so conflicts leave the directory untouched.
		captureExists, err := existsAtNoFollow(snapDirFD, "capture.json")
		if err != nil {
			return false, fmt.Errorf("checking existing extent capture manifest %q: %w", capturePath, err)
		}
		if captureExists {
			if err := validateExistingCaptureManifestAt(snapDirFD, capturePath, snapshotID, digests); err != nil {
				return false, err
			}
		} else if finalExists {
			return false, fmt.Errorf("filestores.json %q already exists without valid extent capture manifest %q", finalPath, capturePath)
		}
		if err := removeStaleRegularAtNoFollow(snapDirFD, "capture.json.tmp", captureTmpPath); err != nil {
			return false, fmt.Errorf("cleaning stale capture temp manifest %q: %w", captureTmpPath, err)
		}
		if !captureExists {
			if _, _, err := writeExtentImageManifestFromDigestsAt(snapDirFD, opts.FilestoreSnapshotDir, snapshotID, digests); err != nil {
				return false, fmt.Errorf("binding process image to filestore snapshot: %w", err)
			}
		}
	}

	var pubErr error
	if !finalExists {
		if err := syncFilestoreSidecar(sidecarFile); err != nil {
			return false, fmt.Errorf("failed to fsync filestores.json.tmp: %w", err)
		}
		closeSidecar.Release()
		if err := sidecarFile.Close(); err != nil {
			return false, fmt.Errorf("failed to close filestores.json.tmp: %w", err)
		}
		published, pubErr = publishFileAtFn(snapDirFD, "filestores.json.tmp", "filestores.json", tmpPath, finalPath)
		if !published {
			return false, fmt.Errorf("failed to rename filestores.json into place: %w", pubErr)
		}
	} else {
		closeSidecar.Release()
		_ = sidecarFile.Close()
		published = true
		if staleHardlinkTmp {
			if err := unlinkIfSameIdentityAt(snapDirFD, "filestores.json.tmp", tmpPath, sidecarDev, sidecarIno); err != nil {
				pubErr = errors.Join(pubErr, fmt.Errorf("removing stale hard-linked %q: %w", tmpPath, err))
			}
		}
	}

	// filestores.json is now externally visible; always fsync the snapshot
	// directory and preserve completion receipts if temp cleanup or fsync fails.
	if err := syncDirFDFn(snapDirFD, opts.FilestoreSnapshotDir); err != nil {
		pubErr = errors.Join(pubErr, err)
	}
	if pubErr != nil {
		return true, pubErr
	}
	if err := syncDirFD(imgDirFD, imagePath); err != nil {
		return true, err
	}
	if opts.automatic {
		// Multiple replays must verify the same evidence until the whole
		// image is durable and its private recovery directory is removed.
		return true, nil
	}
	if err := cleanupCompletionReceipts(snapDirFD, opts.FilestoreSnapshotDir, snapReceiptID, imgDirFD, imagePath, imgReceiptID); err != nil {
		return true, err
	}
	return true, nil
}
