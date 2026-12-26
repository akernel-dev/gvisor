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

func validateExtentCapture(opts CheckpointOpts) error {
	if opts.extentSnapshot && (opts.FilestoreSnapshotDir == "" || !opts.SkipFilestorePages || len(opts.FilestoreSnapshotTargets) != 1 || opts.FilestoreSnapshotTargets[0].Path != "/" || len(opts.SplitFSCheckpointPaths) != 0) {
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
	dirFD      int
	name, path string
	id         fileIdentityRef
}

type localUncommittedArtifacts struct {
	dirFD           int
	ownsDirFD       bool
	displayDir      string
	files           []trackedUncommittedFile
	splitSubdirFD   int
	splitSubdirName string
	splitSubdirDev  uint64
	splitSubdirIno  uint64
}

func localFiles(path string, pinned int) (*localUncommittedArtifacts, error) {
	u := &localUncommittedArtifacts{dirFD: pinned, displayDir: path, splitSubdirFD: -1}
	if pinned < 0 {
		fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if err != nil {
			return nil, fmt.Errorf("opening checkpoint image directory %q: %w", path, err)
		}
		u.dirFD, u.ownsDirFD = fd, true
	}
	return u, nil
}

func (u *localUncommittedArtifacts) create(name string, flags int, mode uint32) (*os.File, error) {
	return u.createAt(u.dirFD, name, filepath.Join(u.displayDir, name), flags, mode)
}

// createAt records ownership before returning a file for donation to the
// Sentry. Rollback uses the pinned parent and original inode for every file.
func (u *localUncommittedArtifacts) createAt(dirFD int, name, path string, flags int, mode uint32) (*os.File, error) {
	f, id, err := createCheckpointFileAt(dirFD, name, path, flags, mode)
	if err != nil {
		return nil, err
	}
	u.files = append(u.files, trackedUncommittedFile{dirFD, name, path, id})
	return f, nil
}

func (u *localUncommittedArtifacts) release() {
	if u == nil {
		return
	}
	u.files = nil
	u.splitSubdirName = ""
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
		if err := unlinkIfSameIdentityAt(f.dirFD, f.name, f.path, f.id.dev, f.id.ino); err != nil {
			retErr = errors.Join(retErr, err)
		}
	}
	if u.splitSubdirName != "" {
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

// prepareImage chooses the destination before any files are created.
// A pinned directory already passed the local-only checks in preflight.
func (s *Sandbox) prepareImage(conf *config.Config, path string, pinned int, opt *control.SaveOpts) (*localUncommittedArtifacts, error) {
	if pinned < 0 && len(opt.SplitFSCheckpointPaths) == 0 {
		sock, err := s.maybeStartCheckpointGoferAndGetSocket(conf, s.CgroupJSON.Cgroup, path, "-allow-checkpoint-writes")
		if err != nil {
			return nil, err
		}
		if sock != nil {
			log.Infof("Saving to GCS via checkpoint gofer")
			opt.Files = append(opt.Files, sock)
			opt.UseCheckpointGofer = true
			return nil, nil
		}
	}
	return localFiles(path, pinned)
}

// CheckLocalCapture checks the reserved marker before the container prepares
// snapshot files or creates a nested filestores directory.
func CheckLocalCapture(imagePath string, paths []string) error {
	bundles, err := fscheckpoint.ParseBundles(paths)
	if err != nil {
		return err
	}
	return checkLocalCaptureAt(unix.AT_FDCWD, imagePath, bundles)
}

func checkLocalCaptureAt(dirFD int, dir string, bundles []fscheckpoint.Bundle) error {
	return checkReservedNamesAt(dirFD, dir, bundles, "memory-delta.json", automaticDir)
}

// A bare filename prefix gains an underscore. A directory prefix would
// occupy the marker itself and make the resulting image unrestorable.
func checkReservedNamesAt(dirFD int, dir string, bundles []fscheckpoint.Bundle, names ...string) error {
	for _, name := range names {
		for _, b := range bundles {
			if b.Prefix == name+"/" {
				return fmt.Errorf("split filesystem checkpoint prefix %q conflicts with reserved %s", b.Prefix, name)
			}
		}
		if err := rejectMarkerAt(dirFD, filepath.Join(dir, name)); err != nil {
			return err
		}
	}
	return nil
}

// A symlink, including a dangling one, also occupies a reserved name.
func rejectMarkerAt(dirFD int, name string) error {
	exists, err := existsAtNoFollow(dirFD, name)
	if err == nil && !exists {
		return nil
	}
	if err == nil {
		err = fs.ErrExist
	}
	return &os.PathError{Op: "check reserved marker", Path: name, Err: err}
}

// createSaveFiles also serves autosave and restore-time snapshots.
func createSaveFiles(path string, direct bool, compression statefile.CompressionLevel) ([]*os.File, error) {
	path, err := ValidateConsistentDirPath(path)
	if err != nil {
		return nil, err
	}
	files, err := localFiles(path, -1)
	if err != nil {
		return nil, err
	}
	defer files.close()
	opt := control.SaveOpts{HavePagesFile: compression == statefile.CompressionLevelNone}
	if err := files.addImage(&opt, direct, nil); err != nil {
		opt.FilePayload.Close()
		return nil, errors.Join(err, files.cleanup())
	}
	return opt.Files, nil
}

// addImage appends in RPC order. The caller owns every appended FD, even
// on error, and rolls back the corresponding names with the whole capture.
func (u *localUncommittedArtifacts) addImage(opt *control.SaveOpts, direct bool, pages *os.File) error {
	if opt.UseCheckpointGofer {
		return nil
	}
	bundles := opt.SplitFSCheckpointPaths
	if err := checkLocalCaptureAt(u.dirFD, "", bundles); err != nil {
		return err
	}
	names := []string{checkpointfiles.StateFileName}
	if opt.HavePagesFile {
		names = append(names, checkpointfiles.PagesMetadataFileName, checkpointfiles.PagesFileName)
	} else {
		// Restore infers a split image from the presence of pages metadata.
		// A compressed save creates neither file, so O_EXCL cannot catch a
		// stale pair or a conflicting split-FS directory before stopping.
		if err := checkReservedNamesAt(u.dirFD, "", bundles, checkpointfiles.PagesMetadataFileName, checkpointfiles.PagesFileName); err != nil {
			return err
		}
	}
	for _, name := range names {
		if name == checkpointfiles.PagesFileName && pages != nil {
			// The caller retains its descriptor until the composer finishes.
			fd, err := unix.FcntlInt(pages.Fd(), unix.F_DUPFD_CLOEXEC, 0)
			if err != nil {
				return err
			}
			opt.Files = append(opt.Files, os.NewFile(uintptr(fd), name))
			continue
		}
		flags := unix.O_RDWR
		if direct && name == checkpointfiles.PagesFileName {
			flags |= unix.O_DIRECT
		}
		f, err := u.create(name, flags, 0644)
		if err != nil {
			return fmt.Errorf("creating checkpoint file %q: %w", name, err)
		}
		opt.Files = append(opt.Files, f)
	}
	if len(bundles) != 0 {
		files, err := openFSCheckpointLocalFilesAt(u, bundles[0].Prefix, os.O_CREATE|os.O_EXCL|os.O_RDWR, direct)
		if err != nil {
			return fmt.Errorf("creating fs checkpoint files: %w", err)
		}
		opt.Files = append(opt.Files, files...)
	}
	return nil
}
