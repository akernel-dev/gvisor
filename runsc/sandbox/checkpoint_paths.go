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
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"

	"gvisor.dev/gvisor/pkg/sentry/checkpoint"
	"gvisor.dev/gvisor/pkg/sentry/state/checkpointfiles"
)

const (
	checkpointPageSize        = 4096
	nestedFilestoreSubdirName = "filestores"
)

func trimTrailingSlashes(p string) string {
	for len(p) > 1 && p[len(p)-1] == filepath.Separator {
		p = p[:len(p)-1]
	}
	return p
}

func splitRawParent(p string) (parent, base string, ok bool) {
	p = trimTrailingSlashes(p)
	if p == "" || p == "/" {
		return "", "", false
	}
	idx := strings.LastIndexByte(p, filepath.Separator)
	if idx < 0 {
		return ".", p, true
	}
	base = p[idx+1:]
	if idx == 0 {
		return "/", base, true
	}
	return trimTrailingSlashes(p[:idx]), base, true
}

// ValidateConsistentDirPath rejects directory paths where OS symlink/..
// traversal resolves to a different directory object than lexical
// filepath.Clean (e.g. /work/alias/../images when alias -> /data/sub).
// It also works before MkdirAll creates missing trailing directory components
// by verifying that the deepest existing ancestor resolves identically.
func ValidateConsistentDirPath(raw string) (string, error) {
	if raw == "" {
		return "", fmt.Errorf("directory path is empty")
	}
	rawNoSlash := trimTrailingSlashes(raw)
	cleaned := filepath.Clean(raw)
	if rawNoSlash == cleaned {
		return cleaned, nil
	}
	curRaw, curClean := rawNoSlash, cleaned
	for {
		if curRaw == curClean {
			return cleaned, nil
		}
		rawInfo, err := os.Lstat(curRaw)
		if err == nil {
			cleanInfo, cerr := os.Lstat(curClean)
			if cerr != nil {
				return "", fmt.Errorf("path %q resolves differently from cleaned path %q: %w", raw, cleaned, cerr)
			}
			if !os.SameFile(rawInfo, cleanInfo) {
				return "", fmt.Errorf("path %q resolves differently from cleaned path %q; pass a canonical path without symlink/.. traversal", raw, cleaned)
			}
			return cleaned, nil
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return "", fmt.Errorf("path %q (cleaned %q): %w", raw, cleaned, err)
		}
		rawParent, rawBase, ok1 := splitRawParent(curRaw)
		cleanParent, cleanBase, ok2 := splitRawParent(curClean)
		if !ok1 || !ok2 || rawBase != cleanBase || rawBase == "." || rawBase == ".." {
			return "", fmt.Errorf("path %q resolves differently from cleaned path %q: %w", raw, cleaned, err)
		}
		curRaw, curClean = rawParent, cleanParent
	}
}

type fileIdentityRef struct {
	dev uint64
	ino uint64
	ok  bool
}

var checkpointFstat = unix.Fstat

// createCheckpointFileAt never hands an untracked file to the caller. If the
// first stat fails, retry once while the FD is open solely to establish
// ownership for rollback. Never unlink a name whose identity is unknown.
func createCheckpointFileAt(dirFD int, name, displayPath string, flags int, mode uint32) (*os.File, fileIdentityRef, error) {
	raw, err := unix.Openat(dirFD, name, flags|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, mode)
	if err != nil {
		return nil, fileIdentityRef{}, &os.PathError{Op: "open", Path: displayPath, Err: err}
	}
	f := os.NewFile(uintptr(raw), displayPath)
	var st unix.Stat_t
	if err := checkpointFstat(raw, &st); err != nil {
		cause := &os.PathError{Op: "fstat", Path: displayPath, Err: err}
		if retryErr := checkpointFstat(raw, &st); retryErr != nil {
			return nil, fileIdentityRef{}, errors.Join(cause, fmt.Errorf("leaving %q in place: unable to verify ownership: %w", displayPath, retryErr), f.Close())
		}
		return nil, fileIdentityRef{}, errors.Join(cause, unlinkIfSameIdentityAt(dirFD, name, displayPath, st.Dev, st.Ino), f.Close())
	}
	return f, fileIdentityRef{dev: st.Dev, ino: st.Ino, ok: true}, nil
}

func fileIdentity(f *os.File) (uint64, uint64, error) {
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil {
		return 0, 0, err
	}
	return st.Dev, st.Ino, nil
}

func unlinkIfSameIdentityAt(dirFD int, name, displayPath string, wantDev, wantIno uint64) error {
	var st unix.Stat_t
	if err := unix.Fstatat(dirFD, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return &os.PathError{Op: "lstat", Path: displayPath, Err: err}
	}
	if st.Dev != wantDev || st.Ino != wantIno {
		return fmt.Errorf("refusing to remove %q: file identity changed", displayPath)
	}
	if err := unix.Unlinkat(dirFD, name, 0); err != nil && !errors.Is(err, unix.ENOENT) {
		return &os.PathError{Op: "remove", Path: displayPath, Err: err}
	}
	return nil
}

func openDirNoFollow(dirPath string) (int, error) {
	clean, err := ValidateConsistentDirPath(dirPath)
	if err != nil {
		return -1, err
	}
	fd, err := unix.Open(clean, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, &os.PathError{Op: "open", Path: dirPath, Err: err}
	}
	return fd, nil
}

// OpenPinnedCheckpointDirs validates imagePath and snapshotDir consistency and
// directory layout, then returns caller-owned directory handles passed through
// prepareFilestoreSnapshotAt and Sandbox.Checkpoint.
func OpenPinnedCheckpointDirs(imagePath, snapshotDir string, extentSnapshot, requireNoFollow bool) (*os.File, *os.File, error) {
	cleanImg, err := ValidateConsistentDirPath(imagePath)
	if err != nil {
		return nil, nil, fmt.Errorf("checking image directory %q: %w", imagePath, err)
	}
	cleanSnap, err := ValidateConsistentDirPath(snapshotDir)
	if err != nil {
		return nil, nil, fmt.Errorf("checking filestore snapshot directory %q: %w", snapshotDir, err)
	}
	_, imgFD, snapFD, err := validateCheckpointDirLayout(cleanImg, cleanSnap, extentSnapshot, requireNoFollow)
	if err != nil {
		return nil, nil, err
	}
	return os.NewFile(uintptr(imgFD), cleanImg), os.NewFile(uintptr(snapFD), cleanSnap), nil
}

func sameDirEntryAtNoFollow(parentDirFD int, name string, targetDirFD int) (bool, error) {
	var childSt, targetSt unix.Stat_t
	if err := unix.Fstatat(parentDirFD, name, &childSt, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return false, err
	}
	if (childSt.Mode & unix.S_IFMT) != unix.S_IFDIR {
		return false, nil
	}
	if err := unix.Fstat(targetDirFD, &targetSt); err != nil {
		return false, err
	}
	return childSt.Dev == targetSt.Dev && childSt.Ino == targetSt.Ino, nil
}

// validateCheckpointDirLayout opens the pair once. Either both descriptors
// are returned to the caller or both are closed. Only the exact direct child
// D/filestores is allowed to overlap, and only for a non-extent snapshot.
func validateCheckpointDirLayout(imagePath, snapshotDir string, extentSnapshot, requireNoFollow bool) (bool, int, int, error) {
	nested, err := checkpointLayout(imagePath, snapshotDir, extentSnapshot)
	if err != nil {
		return false, -1, -1, err
	}
	open := func(path string) (int, error) {
		if requireNoFollow || nested {
			return openDirNoFollow(path)
		}
		return unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	}
	img, err := open(imagePath)
	if err != nil {
		return false, -1, -1, fmt.Errorf("opening image directory %q: %w", imagePath, err)
	}
	snap, err := open(snapshotDir)
	if err != nil {
		_ = unix.Close(img)
		return false, -1, -1, fmt.Errorf("opening filestore snapshot directory %q: %w", snapshotDir, err)
	}
	actual, err := pinnedCheckpointLayout(img, snap, extentSnapshot)
	if err == nil && actual != nested {
		err = fmt.Errorf("checkpoint directories must be disjoint or use the verified direct child %q", nestedFilestoreSubdirName)
	}
	if err != nil {
		_ = unix.Close(img)
		_ = unix.Close(snap)
		return false, -1, -1, err
	}
	return nested, img, snap, nil
}

// Reuse the pinned pair during capture, including cleanup on error. Looking
// up the original names again could select a replacement directory.
func pinnedCheckpointLayout(img, snap int, extentSnapshot bool) (bool, error) {
	var a, b unix.Stat_t
	if err := unix.Fstat(img, &a); err != nil {
		return false, err
	}
	if err := unix.Fstat(snap, &b); err != nil {
		return false, err
	}
	if a.Mode&unix.S_IFMT != unix.S_IFDIR || b.Mode&unix.S_IFMT != unix.S_IFDIR {
		return false, fmt.Errorf("expected pinned checkpoint directories")
	}
	if a.Dev == b.Dev && a.Ino == b.Ino {
		return false, fmt.Errorf("image and filestore snapshot directories must be disjoint")
	}
	nested, err := sameDirEntryAtNoFollow(img, nestedFilestoreSubdirName, snap)
	if errors.Is(err, unix.ENOENT) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("verifying nested %q directory: %w", nestedFilestoreSubdirName, err)
	}
	if nested && extentSnapshot {
		return false, fmt.Errorf("extent snapshot directories must be disjoint")
	}
	return nested, nil
}

// isCheckpointImageArtifactName reports whether name belongs to the runsc
// checkpoint/restore artifact namespace in imagePath. Pre-RPC stopping checks
// and ResumeCheckpointPublish reject undeclared entries in this namespace
// while leaving unrelated caller-owned metadata files (such as runtime
// descriptors or lease hard links) untouched.
func isCheckpointImageArtifactName(name string) bool {
	switch name {
	case automaticDir, checkpointfiles.StateFileName,
		checkpointfiles.PagesMetadataFileName,
		checkpointfiles.PagesFileName,
		checkpointfiles.FSCheckpointDir,
		checkpointfiles.FSCheckpointManifestFileName,
		checkpointfiles.FSCheckpointMultiTarFileName,
		checkpointGCSOptsFileName,
		checkpoint.ImageResumePublishReceiptName,
		checkpoint.SnapshotResumePublishReceiptName,
		"memory-delta.json",
		"capture.json",
		"capture.json.tmp",
		"multi-container.img",
		"filestores.json",
		"filestores.json.tmp",
		nestedFilestoreSubdirName:
		return true
	}
	if checkpoint.IsValidFilestoreArtifactName(name) {
		return true
	}
	if strings.HasSuffix(name, "_"+checkpointfiles.FSCheckpointManifestFileName) ||
		strings.HasSuffix(name, "_"+checkpointfiles.FSCheckpointMultiTarFileName) ||
		strings.HasSuffix(name, "_"+checkpointfiles.PagesMetadataFileName) ||
		strings.HasSuffix(name, "_"+checkpointfiles.PagesFileName) {
		return true
	}
	return false
}

// directSubdirHasFSCheckpointManifest checks whether a real direct child
// directory of imgDirFD contains an fscheckpoint.pb manifest (mirroring
// discoverFSCheckpointPrefixes's 1-level direct-subdirectory probe without
// following directory symlinks or recursing deeper). When entry is the
// verified nested "filestores" directory, it reuses snapDirFD. Encapsulating
// unix.Openat and defer unix.Close in this helper ensures each child directory
// FD is closed before the caller advances to the next directory entry.
func directSubdirHasFSCheckpointManifest(imgDirFD int, entry os.DirEntry, allowNestedFilestores bool, snapDirFD int) (bool, error) {
	name := entry.Name()
	if allowNestedFilestores && name == nestedFilestoreSubdirName && snapDirFD >= 0 {
		return existsAtNoFollow(snapDirFD, checkpointfiles.FSCheckpointManifestFileName)
	}
	if !entry.IsDir() {
		return false, nil
	}
	subFD, err := unix.Openat(imgDirFD, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENOTDIR) || errors.Is(err, unix.ELOOP) {
			return false, nil
		}
		return false, err
	}
	defer unix.Close(subFD)
	return existsAtNoFollow(subFD, checkpointfiles.FSCheckpointManifestFileName)
}

func checkStoppingImageDirClean(imgDirFD int, imagePath string, snapDirFD int, allowNestedFilestores, strictEmpty bool) error {
	dupFD, err := unix.Dup(imgDirFD)
	if err != nil {
		return fmt.Errorf("duplicating image directory FD for %q: %w", imagePath, err)
	}
	dirFile := os.NewFile(uintptr(dupFD), imagePath)
	entries, err := dirFile.ReadDir(-1)
	_ = dirFile.Close()
	if err != nil {
		return fmt.Errorf("reading image directory %q: %w", imagePath, err)
	}
	for _, entry := range entries {
		name := entry.Name()
		if strictEmpty {
			return fmt.Errorf("image directory %q must be empty for private capture (found %q): %w", imagePath, name, fs.ErrExist)
		}
		if isCheckpointImageArtifactName(name) {
			if allowNestedFilestores && name == nestedFilestoreSubdirName {
				same, err := sameDirEntryAtNoFollow(imgDirFD, name, snapDirFD)
				if err != nil {
					return fmt.Errorf("verifying nested %q directory in %q: %w", name, imagePath, err)
				}
				if same {
					hasFSManifest, err := directSubdirHasFSCheckpointManifest(imgDirFD, entry, allowNestedFilestores, snapDirFD)
					if err != nil {
						return fmt.Errorf("checking nested %q directory in %q for %s: %w", name, imagePath, checkpointfiles.FSCheckpointManifestFileName, err)
					}
					if hasFSManifest {
						return fmt.Errorf("image directory %q contains preexisting filesystem checkpoint manifest %q: %w", imagePath, filepath.Join(name, checkpointfiles.FSCheckpointManifestFileName), fs.ErrExist)
					}
					continue
				}
			}
			return fmt.Errorf("image directory %q contains preexisting checkpoint artifact %q: %w", imagePath, name, fs.ErrExist)
		}
		hasFSManifest, err := directSubdirHasFSCheckpointManifest(imgDirFD, entry, false, -1)
		if err != nil {
			return fmt.Errorf("checking subdirectory %q in %q for %s: %w", name, imagePath, checkpointfiles.FSCheckpointManifestFileName, err)
		}
		if hasFSManifest {
			return fmt.Errorf("image directory %q contains preexisting filesystem checkpoint manifest %q: %w", imagePath, filepath.Join(name, checkpointfiles.FSCheckpointManifestFileName), fs.ErrExist)
		}
	}
	return nil
}

func existsAtNoFollow(dirFD int, name string) (bool, error) {
	var st unix.Stat_t
	err := unix.Fstatat(dirFD, name, &st, unix.AT_SYMLINK_NOFOLLOW)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, unix.ENOENT) {
		return false, nil
	}
	return false, err
}

func openRegularAtNoFollow(dirFD int, name, displayPath string) (*os.File, os.FileInfo, error) {
	rawFD, err := unix.Openat(dirFD, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, &os.PathError{Op: "open", Path: displayPath, Err: err}
	}
	f := os.NewFile(uintptr(rawFD), displayPath)
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	if !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, nil, fmt.Errorf("%q is not a regular file", displayPath)
	}
	return f, fi, nil
}

// checkpointLayout checks both lexical and resolved paths. An alias may
// neither hide an overlap nor turn an arbitrary subdirectory into filestores.
func checkpointLayout(image, snapshot string, extent bool) (bool, error) {
	resolve := func(p string) (string, string, error) {
		abs, err := filepath.Abs(p)
		if err != nil {
			return "", "", err
		}
		canonical, err := filepath.EvalSymlinks(abs)
		return abs, canonical, err
	}
	a, ca, err := resolve(image)
	if err != nil {
		return false, fmt.Errorf("resolve image directory %q: %w", image, err)
	}
	b, cb, err := resolve(snapshot)
	if err != nil {
		return false, fmt.Errorf("resolve filestore snapshot directory %q: %w", snapshot, err)
	}
	within := func(parent, child string) bool {
		rel, err := filepath.Rel(parent, child)
		return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
	}
	if !within(a, b) && !within(b, a) && !within(ca, cb) && !within(cb, ca) {
		return false, nil
	}
	if !extent && b == filepath.Join(a, nestedFilestoreSubdirName) && cb == filepath.Join(ca, nestedFilestoreSubdirName) {
		return true, nil
	}
	return false, fmt.Errorf("image path %q and --filestore-snapshot-dir %q must be disjoint directories", image, snapshot)
}
