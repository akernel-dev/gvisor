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
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"

	"golang.org/x/sys/unix"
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

	dirs := captureDirs{image: imgDirFD, snapshot: snapDirFD}
	imgReceipt, err := dirs.readReceipts(imagePath, opts)
	if err != nil {
		return false, err
	}

	// The final name wins only if a coexisting temporary name is its
	// hard link. Only a public final name with no temp permits one receipt.
	finalPath := filepath.Join(cleanSnapDir, "filestores.json")
	tmpPath := filepath.Join(cleanSnapDir, "filestores.json.tmp")
	sidecarFile, sidecarStat, err := openRegularAtNoFollow(snapDirFD, "filestores.json", finalPath)
	finalExists := err == nil
	if errors.Is(err, fs.ErrNotExist) {
		sidecarFile, sidecarStat, err = openRegularAtNoFollow(snapDirFD, "filestores.json.tmp", tmpPath)
	}
	if err != nil {
		return false, fmt.Errorf("opening filestore sidecar: %w", err)
	}
	defer func() {
		if sidecarFile != nil {
			_ = sidecarFile.Close()
		}
	}()
	sidecarPath := sidecarFile.Name()
	id := identityOf(sidecarStat)
	staleHardlinkTmp := false
	if finalExists {
		var tmp unix.Stat_t
		err := unix.Fstatat(snapDirFD, "filestores.json.tmp", &tmp, unix.AT_SYMLINK_NOFOLLOW)
		if err == nil {
			if tmp.Mode&unix.S_IFMT != unix.S_IFREG || tmp.Dev != id.dev || tmp.Ino != id.ino {
				return false, fmt.Errorf("%q and %q are distinct files: %w", finalPath, tmpPath, fs.ErrExist)
			}
			staleHardlinkTmp = true
		} else if !errors.Is(err, unix.ENOENT) {
			return false, fmt.Errorf("checking %q: %w", tmpPath, err)
		}
	}
	if !dirs.snapReceipt.ok && (opts.automatic || !finalExists || staleHardlinkTmp) {
		return false, fmt.Errorf("missing snapshot completion receipt for %q", sidecarPath)
	}
	if sidecarStat.Size() != imgReceipt.SidecarBytes {
		return false, fmt.Errorf("filestore sidecar %q size %d does not match completion receipt %d", sidecarPath, sidecarStat.Size(), imgReceipt.SidecarBytes)
	}
	if id.dev != imgReceipt.SidecarDev || id.ino != imgReceipt.SidecarIno {
		return false, fmt.Errorf("filestore sidecar %q identity does not match completion receipt", sidecarPath)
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
		for _, name := range []string{"capture.json", "capture.json.tmp"} {
			if err := rejectMarkerAt(snapDirFD, name); err != nil {
				return false, fmt.Errorf("unexpected extent manifest in %q: %w", cleanSnapDir, err)
			}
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

	if !finalExists {
		if err := syncFilestoreSidecar(sidecarFile); err != nil {
			return false, fmt.Errorf("failed to fsync filestores.json.tmp: %w", err)
		}
		if err := sidecarFile.Close(); err != nil {
			return false, fmt.Errorf("failed to close filestores.json.tmp: %w", err)
		}
		sidecarFile = nil
		return dirs.installSidecar(imagePath, &opts)
	}
	var pubErr error
	if staleHardlinkTmp {
		pubErr = unlinkIfSameIdentityAt(snapDirFD, "filestores.json.tmp", tmpPath, id.dev, id.ino)
	}
	return true, dirs.finishSidecar(imagePath, &opts, pubErr)
}
