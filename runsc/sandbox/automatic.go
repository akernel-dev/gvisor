// Copyright 2026 The gVisor Authors.
// SPDX-License-Identifier: Apache-2.0

package sandbox

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/sentry/state/checkpointfiles"
	"gvisor.dev/gvisor/pkg/state/statefile"
	"gvisor.dev/gvisor/runsc/boot"
	"gvisor.dev/gvisor/runsc/config"
)

const automaticDir = "runsc"

// ConfigureImage selects tracking before creating a new Sentry. A reserved
// directory without its commit marker is never interpreted as a flat image.
func ConfigureImage(conf *config.Config, path string) error {
	st, err := os.Lstat(filepath.Join(path, automaticDir))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !st.IsDir() {
		return fmt.Errorf("invalid runsc image directory")
	}
	conf.EnableAutomaticCheckpoints()
	return conf.Validate()
}

func openImageDir(path string) (*os.File, error) {
	raw, err := unix.Open(path, unix.O_DIRECTORY|unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(raw), path), nil
}

// A flat checkpoint and a committed incremental image must never compete
// for the same restore path. Ignore caller-owned metadata in the parent.
func checkIncrementalLayout(path string) error {
	return rejectMarkerAt(unix.AT_FDCWD, filepath.Join(path, checkpointfiles.StateFileName))
}

// Each file is opened relative to one pinned directory. No path is needed
// after Restore returns, even for delayed reads or a subsequent checkpoint.
func restoreImage(path, pins string, opt *boot.RestoreOpts) error {
	if err := checkIncrementalLayout(path); err != nil {
		return err
	}
	dir, err := openImageDir(filepath.Join(path, automaticDir))
	if err != nil {
		return err
	}
	defer dir.Close()
	for i, name := range []string{"manifest.json", "checkpoint.img", "pages_meta.img", "pages.img", "filestore-0"} {
		f, _, err := openRegularAtNoFollow(int(dir.Fd()), name, filepath.Join(dir.Name(), name))
		if i == 4 && errors.Is(err, os.ErrNotExist) {
			break
		}
		if err != nil {
			return fmt.Errorf("opening checkpoint %s: %w", name, err)
		}
		opt.Files = append(opt.Files, f)
	}
	if pins != "" {
		if err := retainFiles(filepath.Join(pins, "origin"), opt.Files[3:]); err != nil {
			return err
		}
	}
	opt.AutoHead = true
	opt.FilestoreBaselineFile = len(opt.Files) == 5
	return nil
}

// automaticCheckpoint runs under the existing root container state lock.
// Each invocation borrows the committed baseline directly from the Sentry.
func (s *Sandbox) automaticCheckpoint(conf *config.Config, cid, path string, opts CheckpointOpts, state *captureState) error {
	targets := opts.FilestoreSnapshotTargets
	if len(targets) > 1 || len(targets) == 1 && targets[0].Path != "/" {
		return fmt.Errorf("automatic checkpoint supports at most one root filestore")
	}
	if opts.FilestoreSnapshotDir != "" || opts.SkipFilestorePages || len(opts.SplitFSCheckpointPaths) > 0 || opts.Compression != statefile.CompressionLevelNone {
		return fmt.Errorf("automatic checkpoint requires an uncompressed image without external capture options")
	}
	if err := os.MkdirAll(path, 0700); err != nil {
		return err
	}
	if err := checkIncrementalLayout(path); err != nil {
		return err
	}
	final := filepath.Join(path, automaticDir)
	work := s.CheckpointRecovery
	if work == "" || !s.IsRootContainer(cid) {
		return fmt.Errorf("automatic checkpoint requires the sandbox root")
	}
	if opts.CopySources != "" && s.CheckpointPins != "" {
		return fmt.Errorf("--copy-sources and private checkpoint pins are mutually exclusive")
	}
	provider, err := parseSources(opts.CopySources)
	if err != nil {
		return err
	}
	var head boot.CheckpointHead
	defer head.Close()
	var originalInode uint64
	var receipts []sourceBinding
	var aliases map[*os.File]*os.File
	// The root state lock excludes other publishers. A killed online CLI
	// may have left scratch behind. The Sentry only holds open descriptors,
	// so unlink the old inodes and never truncate them in place.
	online := s.onlineCaptureDir()
	if err := os.RemoveAll(online); err != nil {
		return fmt.Errorf("clean previous online capture: %w", err)
	}
	intent, err := pendingStop(work)
	if err != nil {
		return err
	}
	if intent != nil && opts.Resume {
		return fmt.Errorf("stopping checkpoint pending")
	}
	if _, err := os.Lstat(final); err == nil {
		if intent != nil {
			if err := finishStoppedImage(path, work, intent.Generation, provider.VerifyDirFD); err != nil {
				return err
			}
			s.Checkpointed = true
			return nil
		}
		return fmt.Errorf("checkpoint destination already exists: %s", final)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	out, err := os.MkdirTemp(path, ".runsc-publish-")
	if err != nil {
		return err
	}
	defer func() {
		if out != "" {
			os.RemoveAll(out)
		}
	}()
	if intent == nil {
		if err := s.call(boot.ContMgrCheckpointHead, &struct{}{}, &head); err != nil {
			return fmt.Errorf("borrow checkpoint baseline: %w", err)
		}
		if err := head.Validate(); err != nil {
			return fmt.Errorf("validate checkpoint baseline: %w", err)
		}
		receipts, aliases, err = provider.bind(out, &head, nil)
		if err != nil {
			return err
		}
		for _, f := range aliases {
			defer f.Close()
		}
		if head.Generation != "" && head.Root != (len(targets) > 0) {
			return fmt.Errorf("checkpoint mounts changed")
		}
		if opts.Resume {
			work = online
		}
		if err := os.Mkdir(work, 0700); err != nil {
			return err
		}
	}
	state.retainStop = intent != nil
	defer func() {
		if !state.retainStop {
			if err := os.RemoveAll(work); err != nil {
				log.Warningf("cleanup checkpoint workspace %s: %v", work, err)
			}
		} else {
			log.Warningf("stopping checkpoint material retained at %s", work)
		}
	}()
	raw := filepath.Join(work, "capture")
	frozen := filepath.Join(work, "frozen")
	if intent != nil {
		if err := intent.bind(work, path, provider, &head); err != nil {
			return fmt.Errorf("reopen stopping checkpoint sources at %s: %w", work, err)
		}
		originalInode = intent.OriginInode
		opts.automatic = true
		opts.generation = intent.Generation
		opts.parent = intent.Parent
		opts.FilestoreSnapshotDir = frozen
		opts.extentSnapshot = originalInode != 0
		opts.ExpectedSandboxID = s.ID
		opts.ExpectedContainerID = cid
		opts.ExpectedContainerCreatedAt = opts.ContainerCreatedAt
		opts.ExpectedSandboxStartTime = s.StartTime
		if _, err := ResumeCheckpointPublish(raw, opts); err != nil {
			return fmt.Errorf("verify stopping checkpoint at %s: %w", work, err)
		}
	} else {
		if err := opts.openOnlinePages(s.CheckpointPageDir, head.Generation); err != nil {
			return err
		}
		if opts.onlinePages != nil {
			defer opts.onlinePages.Close()
		}
		if err := s.captureAutomatic(conf, cid, work, &opts, receipts, &head, state); err != nil {
			return err
		}
	}
	im := imageManifest{Version: 1, Generation: opts.generation}
	var next boot.CheckpointHead
	defer next.Close()
	if err := opts.assembleImage(out, raw, frozen, &head, &im, &next, originalInode, aliases, provider.VerifyDirFD); err != nil {
		return fmt.Errorf("compose checkpoint: %w", err)
	}
	if next.Root != (len(targets) != 0) || (next.Root && im.Root.ResourceContainer != targets[0].ContainerName) {
		return fmt.Errorf("frozen filestore does not match checkpoint mounts")
	}
	if opts.Resume && s.CheckpointPins != "" {
		pin := filepath.Join(s.CheckpointPins, "head-"+im.Generation)
		files := next.Files[:1]
		if next.Root {
			files = next.Files[:2]
		}
		if err := retainFiles(pin, files); err != nil {
			return err
		}
		defer func() {
			if state.pending != "" {
				os.RemoveAll(pin)
			}
		}()
	}
	if err := publishImage(out, final, &im, &next); err != nil {
		return err
	}
	out = ""
	*state = captureState{} // A lost commit reply must not discard this generation.
	s.Checkpointed = true
	if opts.Resume {
		if err := s.commitHead(&next, head.Generation, opts.CopySources != ""); err != nil {
			return err
		}
	}
	log.Infof("published checkpoint %s: %+v", im.Generation, im.Stats)
	return nil
}

// captureAutomatic prepares a private workspace for the shared Save RPC.
func (s *Sandbox) captureAutomatic(conf *config.Config, cid, work string, opts *CheckpointOpts, receipts []sourceBinding, head *boot.CheckpointHead, state *captureState) error {
	raw, frozen := filepath.Join(work, "capture"), filepath.Join(work, "frozen")
	for _, d := range []string{raw, frozen} {
		if err := os.Mkdir(d, 0700); err != nil {
			return err
		}
	}
	opts.automatic = true
	opts.generation = rand.Text()
	opts.parent = head.Generation
	opts.SkipFilestorePages = true
	opts.FilestoreSnapshotDir = frozen
	opts.extentSnapshot = head.Origin
	if !opts.Resume {
		opts.stopDir = work
		if err := prepareStop(work, head, opts.generation, receipts); err != nil {
			return err
		}
	}
	// The instance selected its policy at creation. A later CLI invocation
	// needs only the instance ID and destination.
	cfg := *conf
	cfg.EnableAutomaticCheckpoints()
	return s.capture(&cfg, cid, raw, *opts, state)
}

// publishImage is shared by fresh captures and stopping retries. Visibility
// precedes durability. Never promote an epoch on a failed parent-directory sync.
func publishImage(out, final string, im *imageManifest, next *boot.CheckpointHead) error {
	sum := sha256.New()
	if err := writeImageFile(out, "manifest.json", func(f *os.File) error { return json.NewEncoder(io.MultiWriter(f, sum)).Encode(im) }); err != nil {
		return err
	}
	next.Digest = fmt.Sprintf("%x", sum.Sum(nil))
	if err := syncImageDir(out); err != nil {
		return err
	}
	if err := os.Rename(out, final); err != nil {
		return err
	}
	if err := syncImageDir(filepath.Dir(final)); err != nil {
		return fmt.Errorf("checkpoint visible, directory sync incomplete: %w", err)
	}
	return nil
}

// commitHead is the only host-side promotion path. On a lost reply an
// external retention manager must protect both possible heads.
func (s *Sandbox) commitHead(next *boot.CheckpointHead, previous string, retained bool) error {
	if err := s.call(boot.ContMgrCommitCheckpointHead, next, nil); err != nil {
		if retained {
			return fmt.Errorf("published with unconfirmed baseline: %w", err)
		}
		// Already published. A lost reply is harmless. The next capture
		// asks the live Sentry which generation it actually committed.
		log.Warningf("checkpoint published, baseline commit unconfirmed: %v", err)
	} else if s.CheckpointPins != "" && previous != "" && filepath.Base(previous) == previous {
		if err := os.RemoveAll(filepath.Join(s.CheckpointPins, "head-"+previous)); err != nil {
			log.Warningf("release previous head: %v", err)
		}
	}
	return nil
}

func syncImageDir(path string) error {
	d, err := openImageDir(path)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// openOnlinePages keeps the optional scratch file private to this capture.
// A stopping save must always keep its named, recoverable page stream.
func (opts *CheckpointOpts) openOnlinePages(dir, parent string) error {
	if dir == "" || !opts.Resume || opts.Direct || parent == "" {
		return nil
	}
	fd, err := unix.Open(dir, unix.O_TMPFILE|unix.O_RDWR|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return fmt.Errorf("opening temporary checkpoint pages in %q: %w", dir, err)
	}
	opts.onlinePages = os.NewFile(uintptr(fd), "online-pages")
	return nil
}

func (opts *CheckpointOpts) assembleImage(out, raw, frozen string, head *boot.CheckpointHead, im *imageManifest, next *boot.CheckpointHead, originalInode uint64, aliases map[*os.File]*os.File, verifyDirFD int) error {
	c := imageCopier{verifyDirFD: verifyDirFD, sources: aliases, stats: &im.Stats, originalInode: originalInode}
	for name, size := range map[string]*int64{"checkpoint.img": &im.StateBytes, "pages_meta.img": &im.MetaBytes} {
		src, err := os.Open(filepath.Join(raw, name))
		if err != nil {
			return err
		}
		defer src.Close()
		st, err := src.Stat()
		if err != nil {
			return err
		}
		*size = st.Size()
		if err := writeImageFile(out, name, func(dst *os.File) error { return c.copyAt(dst, src, 0, 0, *size) }); err != nil {
			return err
		}
	}
	side, err := os.Open(filepath.Join(raw, "memory-delta.json"))
	if err != nil {
		return err
	}
	defer side.Close()
	// Anonymous streams have no directory entry to move into the image.
	packed := opts.onlinePages
	canMove := opts.Resume && packed == nil
	if packed == nil {
		packed, err = os.Open(filepath.Join(raw, "pages.img"))
		if err != nil {
			return err
		}
		defer packed.Close()
	}
	if err := c.pages(out, packed, side, head, im, canMove); err != nil {
		return err
	}
	sidecar := "filestores.json"
	if opts.Resume {
		sidecar += ".tmp"
	}
	rootSide, err := os.Open(filepath.Join(frozen, sidecar))
	if err != nil {
		return err
	}
	defer rootSide.Close()
	im.Root, err = readFrozen(rootSide)
	if err != nil {
		return err
	}
	paths := []string{filepath.Join(out, "pages.img")}
	if im.Root != nil {
		local, err := os.Open(filepath.Join(frozen, "filestore-0"))
		if err != nil {
			return err
		}
		defer local.Close()
		if err := writeImageFile(out, "filestore-0", func(dst *os.File) error { return c.root(dst, local, im.Root, head) }); err != nil {
			return err
		}
		paths = append(paths, filepath.Join(out, "filestore-0"), local.Name(), rootSide.Name())
		im.RootData = c.data
		next.Root = true
		next.Frozen = true
	}
	next.Generation = im.Generation
	next.MainBytes = im.MainBytes
	for _, p := range paths {
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		next.Files = append(next.Files, f)
	}
	return next.Validate()
}

// linkInput retains the open immutable inode, never a possibly reused public
// path. A descriptor borrowed from the Sentry need not even have a path.
// A nil identity means the caller must materialize its own copy.
func linkInput(src *os.File, dst string) (*sourceID, error) {
	var st unix.Stat_t
	if err := unix.Fstat(int(src.Fd()), &st); err != nil {
		return nil, err
	}
	if st.Nlink == 0 {
		return nil, nil
	}
	path := fmt.Sprintf("/proc/self/fd/%d", src.Fd())
	err := unix.Linkat(unix.AT_FDCWD, path, unix.AT_FDCWD, dst, unix.AT_SYMLINK_FOLLOW)
	runtime.KeepAlive(src)
	if err != nil {
		if unavailable(err) || err == unix.ENOENT || err == unix.EPERM || err == unix.EACCES || err == unix.EMLINK {
			return nil, nil
		}
		return nil, err
	}
	var linked unix.Stat_t
	if err := unix.Lstat(dst, &linked); err != nil {
		return nil, err
	}
	if linked.Mode&unix.S_IFMT != unix.S_IFREG || linked.Dev != st.Dev || linked.Ino != st.Ino || linked.Size != st.Size {
		return nil, fmt.Errorf("retained file changed: %s", dst)
	}
	return &sourceID{uint64(st.Dev), st.Ino, st.Size}, nil
}

// retainFiles keeps private names for lazy pages and the complete root. A
// provider that invalidates open descriptors on unlink requires names even
// after a successful restore. Retain the same inodes where possible.
func retainFiles(pin string, files []*os.File) (retErr error) {
	if err := os.Mkdir(pin, 0700); err != nil {
		return err
	}
	defer func() {
		if retErr != nil {
			os.RemoveAll(pin)
		}
	}()
	c := imageCopier{stats: &copyStats{}}
	for i, src := range files {
		name := filepath.Base(src.Name())
		dst := filepath.Join(pin, name)
		if id, err := linkInput(src, dst); err != nil {
			return err
		} else if id != nil {
			continue
		}
		info, err := src.Stat()
		if err != nil {
			return err
		}
		if err := writeImageFile(pin, name, func(f *os.File) error { return c.copyAt(f, src, 0, 0, info.Size()) }); err != nil {
			return err
		}
		private, err := os.Open(dst)
		if err != nil {
			return err
		}
		files[i] = private
		src.Close()
	}
	return nil
}
