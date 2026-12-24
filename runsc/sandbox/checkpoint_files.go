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
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"

	"gvisor.dev/gvisor/pkg/cleanup"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/sentry/control"
	"gvisor.dev/gvisor/pkg/sentry/fscheckpoint"
	"gvisor.dev/gvisor/pkg/sentry/state/checkpointfiles"
	"gvisor.dev/gvisor/pkg/state/statefile"
	"gvisor.dev/gvisor/pkg/urpc"
	"gvisor.dev/gvisor/runsc/config"
)

// Test hooks for injecting host-side publication and RPC failures around manifest publish.
var (
	sandboxConnectFn             = func(s *Sandbox) (*urpc.Client, error) { return s.sandboxConnect() }
	syncFilestoreSidecar         = func(f *os.File) error { return f.Sync() }
	writeExtentImageManifestAtFn = writeExtentImageManifestAt
	renameat2AtNoReplace         = func(dirFD int, oldName, newName string) error {
		return unix.Renameat2(dirFD, oldName, dirFD, newName, unix.RENAME_NOREPLACE)
	}
	linkatAtFn = func(dirFD int, oldName, newName string) error {
		return unix.Linkat(dirFD, oldName, dirFD, newName, 0)
	}
	unlinkatAtFn = func(dirFD int, name string) error {
		return unix.Unlinkat(dirFD, name, 0)
	}
	publishFileAtFn   = publishFileAtNoReplace
	syncDirFDFn       = syncDirFD
	unlinkReceiptAtFn = unlinkIfSameIdentityAt
	checkpointCallFn  = func(s *Sandbox, method string, arg, result any) error {
		return s.callWithSendStatus(method, arg, result)
	}
)

// publishFileAtNoReplace atomically exposes oldName at newName within dirFD
// without replacing an existing newName. It returns published=true as soon as
// newName has become externally visible (including when the hard-link fallback
// succeeds but unlinking oldName subsequently fails).
func publishFileAtNoReplace(dirFD int, oldName, newName, oldDisplay, newDisplay string) (bool, error) {
	err := renameat2AtNoReplace(dirFD, oldName, newName)
	if err == nil {
		return true, nil
	}
	if !errors.Is(err, unix.ENOSYS) && !errors.Is(err, unix.EINVAL) && !errors.Is(err, unix.EOPNOTSUPP) {
		return false, &os.LinkError{Op: "rename", Old: oldDisplay, New: newDisplay, Err: err}
	}
	if linkErr := linkatAtFn(dirFD, oldName, newName); linkErr != nil {
		return false, &os.LinkError{Op: "link", Old: oldDisplay, New: newDisplay, Err: linkErr}
	}
	if rmErr := unlinkatAtFn(dirFD, oldName); rmErr != nil && !errors.Is(rmErr, unix.ENOENT) && !errors.Is(rmErr, fs.ErrNotExist) {
		return true, fmt.Errorf("published %q via hard link, but failed to remove temp %q: %w", newDisplay, oldDisplay, rmErr)
	}
	return true, nil
}

func syncDirFD(dirFD int, displayDir string) error {
	if err := unix.Fsync(dirFD); err != nil {
		return fmt.Errorf("failed to fsync directory %q: %w", displayDir, err)
	}
	return nil
}

// validateExtentPublisher distinguishes the standalone flat-image tool from
// external consumers (including sandboxd) that compose tracked generations.
func (s *Sandbox) validateExtentPublisher(opts CheckpointOpts) error {
	switch opts.ExtentPublisher {
	case "", "external":
	case "standalone":
		if !opts.ExtentSnapshot || !s.FlatFilestoreOrigin {
			return fmt.Errorf("standalone extent publication requires an extent capture and a lazy flat filestore origin")
		}
		if opts.MemoryGeneration != "" || opts.MemoryParent != "" {
			return fmt.Errorf("standalone extent publication requires a complete process image without memory tracking metadata")
		}
	default:
		return fmt.Errorf("unknown filestore extent publisher %q", opts.ExtentPublisher)
	}
	if opts.ExtentSnapshot && (opts.FilestoreSnapshotDir == "" || !opts.SkipFilestorePages || len(opts.FilestoreSnapshotFiles) != 1 || len(opts.FilestoreSnapshotTargets) != 1 || opts.FilestoreSnapshotTargets[0].Path != "/" || len(opts.SplitFSCheckpointPaths) != 0) {
		return fmt.Errorf("extent publication requires one root filestore snapshot and a local process image")
	}
	return nil
}

// writeExtentImageManifestAt hashes the captured process image files via
// imgDirFD and atomically publishes capture.json in snapDirFD via
// capture.json.tmp + Sync + Close + publishFileAtFn.
func writeExtentImageManifestAt(snapDirFD, imgDirFD int, snapshotDir, imageDir, id string, externalPages, tracked bool) (bool, fileIdentityRef, error) {
	names := []string{checkpointfiles.StateFileName}
	if externalPages {
		names = append(names, checkpointfiles.PagesMetadataFileName, checkpointfiles.PagesFileName)
	}
	if tracked {
		names = append(names, "memory-delta.json")
	}
	digests := make(map[string]string, len(names))
	for _, name := range names {
		f, _, err := openRegularAtNoFollow(imgDirFD, name, filepath.Join(imageDir, name))
		if err != nil {
			return false, fileIdentityRef{}, err
		}
		hash := sha256.New()
		_, err = io.Copy(hash, f)
		_ = f.Close()
		if err != nil {
			return false, fileIdentityRef{}, err
		}
		digests[name] = fmt.Sprintf("%x", hash.Sum(nil))
	}
	return writeExtentImageManifestFromDigestsAt(snapDirFD, snapshotDir, id, digests)
}

func writeExtentImageManifestFromDigestsAt(snapDirFD int, snapshotDir, id string, digests map[string]string) (published bool, captureID fileIdentityRef, retErr error) {
	tmpPath := filepath.Join(snapshotDir, "capture.json.tmp")
	capturePath := filepath.Join(snapshotDir, "capture.json")
	marker, tmpID, err := createCheckpointFileAt(snapDirFD, "capture.json.tmp", tmpPath, unix.O_WRONLY, 0600)
	if err != nil {
		return false, fileIdentityRef{}, err
	}
	removeTmp := cleanup.Make(func() {
		if rmErr := unlinkIfSameIdentityAt(snapDirFD, "capture.json.tmp", tmpPath, tmpID.dev, tmpID.ino); rmErr != nil {
			retErr = errors.Join(retErr, rmErr)
		}
	})
	defer removeTmp.Clean()
	closeMarker := cleanup.Make(func() { retErr = errors.Join(retErr, marker.Close()) })
	defer closeMarker.Clean()
	if err := json.NewEncoder(marker).Encode(struct {
		SnapshotID string            `json:"snapshot_id"`
		Images     map[string]string `json:"images"`
	}{id, digests}); err != nil {
		return false, fileIdentityRef{}, err
	}
	if err := marker.Sync(); err != nil {
		return false, fileIdentityRef{}, err
	}
	closeMarker.Release()
	if err := marker.Close(); err != nil {
		return false, fileIdentityRef{}, err
	}
	published, pubErr := publishFileAtFn(snapDirFD, "capture.json.tmp", "capture.json", tmpPath, capturePath)
	if !published {
		return false, fileIdentityRef{}, pubErr
	}
	removeTmp.Release()
	return true, tmpID, pubErr
}

type trackedUncommittedFile struct {
	inSubdir   bool
	name       string
	displayRel string
	dev        uint64
	ino        uint64
}

type localUncommittedArtifacts struct {
	dirFD              int
	ownsDirFD          bool
	displayDir         string
	files              []trackedUncommittedFile
	splitSubdirFD      int
	splitSubdirName    string
	createdSplitSubdir bool
	splitSubdirDev     uint64
	splitSubdirIno     uint64
}

func (u *localUncommittedArtifacts) create(name string, flags int, mode uint32, inSubdir bool) (*os.File, error) {
	dirFD, rel := u.dirFD, name
	if inSubdir {
		dirFD, rel = u.splitSubdirFD, filepath.Join(u.splitSubdirName, name)
	}
	f, id, err := createCheckpointFileAt(dirFD, name, filepath.Join(u.displayDir, rel), flags, mode)
	if err != nil {
		return nil, err
	}
	u.files = append(u.files, trackedUncommittedFile{
		inSubdir: inSubdir, name: name, displayRel: rel, dev: id.dev, ino: id.ino,
	})
	return f, nil
}

func (u *localUncommittedArtifacts) release() {
	if u == nil {
		return
	}
	u.files = nil
	u.splitSubdirName = ""
	u.createdSplitSubdir = false
	u.splitSubdirDev = 0
	u.splitSubdirIno = 0
}

func (u *localUncommittedArtifacts) close() {
	if u == nil {
		return
	}
	if u.splitSubdirFD >= 0 {
		_ = unix.Close(u.splitSubdirFD)
		u.splitSubdirFD = -1
	}
	if u.ownsDirFD && u.dirFD >= 0 {
		_ = unix.Close(u.dirFD)
	}
	u.dirFD = -1
	u.ownsDirFD = false
}

func (u *localUncommittedArtifacts) cleanup() error {
	if u == nil || u.dirFD < 0 {
		return nil
	}
	var retErr error
	// Remove in reverse order so checkpoint.img is removed last.
	for i := len(u.files) - 1; i >= 0; i-- {
		f := u.files[i]
		parentFD := u.dirFD
		if f.inSubdir {
			parentFD = u.splitSubdirFD
		}
		displayPath := filepath.Join(u.displayDir, f.displayRel)
		if parentFD < 0 {
			retErr = errors.Join(retErr, fmt.Errorf("refusing to remove %q without pinned directory FD", displayPath))
			continue
		}
		if err := unlinkIfSameIdentityAt(parentFD, f.name, displayPath, f.dev, f.ino); err != nil {
			retErr = errors.Join(retErr, err)
		}
	}
	if u.createdSplitSubdir && u.splitSubdirName != "" {
		subDisplay := filepath.Join(u.displayDir, u.splitSubdirName)
		var st unix.Stat_t
		if err := unix.Fstatat(u.dirFD, u.splitSubdirName, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			if !errors.Is(err, unix.ENOENT) {
				retErr = errors.Join(retErr, &os.PathError{Op: "lstat", Path: subDisplay, Err: err})
			}
		} else if (st.Mode&unix.S_IFMT) != unix.S_IFDIR || st.Dev != u.splitSubdirDev || st.Ino != u.splitSubdirIno {
			retErr = errors.Join(retErr, fmt.Errorf("refusing to remove %q: directory identity changed", subDisplay))
		} else if err := unix.Unlinkat(u.dirFD, u.splitSubdirName, unix.AT_REMOVEDIR); err != nil && !errors.Is(err, unix.ENOENT) {
			retErr = errors.Join(retErr, &os.PathError{Op: "remove", Path: subDisplay, Err: err})
		}
	}
	u.release()
	return retErr
}

func (s *Sandbox) setCheckpointOptsFiles(conf *config.Config, imagePath string, pinnedImgDirFD int, opts CheckpointOpts, bundles []fscheckpoint.Bundle, opt *control.SaveOpts) (*localUncommittedArtifacts, error) {
	if pinnedImgDirFD >= 0 {
		if exists, err := existsAtNoFollow(pinnedImgDirFD, checkpointGCSOptsFileName); err != nil {
			return nil, fmt.Errorf("checking %q: %w", checkpointGCSOptsFileName, err)
		} else if !exists {
			return setCheckpointOptsFilesForLocalCheckpoint(conf, imagePath, pinnedImgDirFD, opts, bundles, opt)
		}
	}
	clientSockFile, err := s.maybeStartCheckpointGoferAndGetSocket(conf, s.CgroupJSON.Cgroup, imagePath, "-allow-checkpoint-writes")
	if err != nil {
		return nil, err
	}
	if clientSockFile == nil {
		return setCheckpointOptsFilesForLocalCheckpoint(conf, imagePath, pinnedImgDirFD, opts, bundles, opt)
	}
	log.Infof("Saving to GCS via checkpoint gofer")
	opt.FilePayload.Files = append(opt.FilePayload.Files, clientSockFile)
	opt.UseCheckpointGofer = true
	opt.HavePagesFile = opts.Compression == statefile.CompressionLevelNone
	return nil, nil
}

// CheckLocalCapture checks the reserved marker before the container prepares
// snapshot files or creates a nested filestores directory.
func CheckLocalCapture(imagePath string, paths []string) error {
	bundles, err := fscheckpoint.ParseBundles(paths)
	if err != nil {
		return err
	}
	return checkLocalCaptureAt(unix.AT_FDCWD, filepath.Join(imagePath, "memory-delta.json"), bundles)
}

// A bare filename prefix gains an underscore. A directory prefix would
// occupy the marker itself and make the resulting image unrestorable.
func checkLocalCaptureAt(dirFD int, marker string, bundles []fscheckpoint.Bundle) error {
	for _, b := range bundles {
		if b.Prefix == "memory-delta.json/" {
			return fmt.Errorf("split filesystem checkpoint prefix %q conflicts with reserved memory-delta.json", b.Prefix)
		}
	}
	fd, err := unix.Openat(dirFD, marker, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err == nil {
		_ = unix.Close(fd)
		err = fs.ErrExist
	}
	return &os.PathError{Op: "check reserved marker", Path: marker, Err: err}
}

func setCheckpointOptsFilesForLocalCheckpoint(conf *config.Config, imagePath string, pinnedImgDirFD int, opts CheckpointOpts, bundles []fscheckpoint.Bundle, opt *control.SaveOpts) (_ *localUncommittedArtifacts, retErr error) {
	dirFD := pinnedImgDirFD
	ownsDirFD := false
	if dirFD < 0 {
		cleanImgPath, err := ValidateConsistentDirPath(imagePath)
		if err != nil {
			return nil, fmt.Errorf("checking checkpoint image directory %q: %w", imagePath, err)
		}
		imagePath = cleanImgPath
		dirFD, err = unix.Open(imagePath, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if err != nil {
			return nil, fmt.Errorf("opening checkpoint image directory %q: %w", imagePath, err)
		}
		ownsDirFD = true
	}
	artifacts := &localUncommittedArtifacts{
		dirFD:         dirFD,
		ownsDirFD:     ownsDirFD,
		displayDir:    imagePath,
		splitSubdirFD: -1,
	}
	closeOnErr := cleanup.Make(func() {
		for _, f := range opt.FilePayload.Files {
			retErr = errors.Join(retErr, f.Close())
		}
		opt.FilePayload.Files = nil
		retErr = errors.Join(retErr, artifacts.cleanup())
		artifacts.close()
	})
	defer closeOnErr.Clean()

	files, err := createSaveFilesAt(artifacts, opts.Direct, opts.Compression, bundles)
	if err != nil {
		return nil, err
	}
	opt.FilePayload.Files = files
	opt.HavePagesFile = len(files) > 1

	if len(bundles) > 0 {
		fsFiles, err := openFSCheckpointLocalFilesAt(artifacts, bundles[0].Prefix, os.O_CREATE|os.O_EXCL|os.O_RDWR, opts.Direct)
		if err != nil {
			return nil, fmt.Errorf("creating fs checkpoint files: %w", err)
		}
		opt.FilePayload.Files = append(opt.FilePayload.Files, fsFiles...)
	}

	closeOnErr.Release()
	return artifacts, nil
}

// createSaveFiles creates the files used by checkpoint to save the state. They are returned in
// the following order: sentry state, page metadata, page file. This is the same order expected by
// RPCs and argument passing to the sandbox.
func createSaveFiles(path string, direct bool, compression statefile.CompressionLevel) ([]*os.File, error) {
	cleanPath, err := ValidateConsistentDirPath(path)
	if err != nil {
		return nil, fmt.Errorf("checking checkpoint image directory %q: %w", path, err)
	}
	dirFD, err := unix.Open(cleanPath, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("opening checkpoint image directory %q: %w", cleanPath, err)
	}
	artifacts := &localUncommittedArtifacts{
		dirFD:         dirFD,
		ownsDirFD:     true,
		displayDir:    cleanPath,
		splitSubdirFD: -1,
	}
	defer artifacts.close()
	files, err := createSaveFilesAt(artifacts, direct, compression, nil)
	if err != nil {
		return nil, errors.Join(err, artifacts.cleanup())
	}
	artifacts.release()
	return files, nil
}

func createSaveFilesAt(artifacts *localUncommittedArtifacts, direct bool, compression statefile.CompressionLevel, bundles []fscheckpoint.Bundle) (_ []*os.File, retErr error) {
	if err := checkLocalCaptureAt(artifacts.dirFD, "memory-delta.json", bundles); err != nil {
		return nil, err
	}
	var files []*os.File
	clean := cleanup.Make(func() {
		for _, f := range files {
			retErr = errors.Join(retErr, f.Close())
		}
	})
	defer clean.Clean()

	openAt := func(name string, flags int) (*os.File, error) {
		return artifacts.create(name, flags, 0644, false)
	}

	f, err := openAt(checkpointfiles.StateFileName, os.O_CREATE|os.O_EXCL|os.O_RDWR)
	if err != nil {
		return nil, fmt.Errorf("creating checkpoint state file %q: %w", filepath.Join(artifacts.displayDir, checkpointfiles.StateFileName), err)
	}
	files = append(files, f)

	if compression == statefile.CompressionLevelNone {
		f, err = openAt(checkpointfiles.PagesMetadataFileName, os.O_CREATE|os.O_EXCL|os.O_RDWR)
		if err != nil {
			return nil, fmt.Errorf("creating checkpoint pages metadata file %q: %w", filepath.Join(artifacts.displayDir, checkpointfiles.PagesMetadataFileName), err)
		}
		files = append(files, f)

		pagesWriteFlags := os.O_CREATE | os.O_EXCL | os.O_RDWR
		if direct {
			pagesWriteFlags |= syscall.O_DIRECT
		}
		f, err = openAt(checkpointfiles.PagesFileName, pagesWriteFlags)
		if err != nil {
			return nil, fmt.Errorf("creating checkpoint pages file %q: %w", filepath.Join(artifacts.displayDir, checkpointfiles.PagesFileName), err)
		}
		files = append(files, f)
	}

	clean.Release()
	return files, nil
}
