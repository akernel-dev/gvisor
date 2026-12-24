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
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"golang.org/x/sys/unix"

	"gvisor.dev/gvisor/pkg/cleanup"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/sentry/checkpoint"
	"gvisor.dev/gvisor/pkg/sentry/control"
	"gvisor.dev/gvisor/pkg/sentry/fscheckpoint"
	"gvisor.dev/gvisor/pkg/sentry/state/checkpointfiles"
	"gvisor.dev/gvisor/pkg/state/statefile"
	"gvisor.dev/gvisor/pkg/urpc"
	"gvisor.dev/gvisor/runsc/boot"
	"gvisor.dev/gvisor/runsc/config"
)

// CheckpointOpts contains the options for checkpointing a sandbox.
type CheckpointOpts struct {
	// CopySources binds immutable publication aliases to the live automatic baseline.
	CopySources string
	// automatic delays epoch commit until the complete image is installed.
	automatic                      bool
	stopDir                        string // private intent to arm immediately before a stopping RPC
	MemoryGeneration, MemoryParent string
	SkipColdPages                  bool
	Compression                    statefile.CompressionLevel
	Resume                         bool
	Direct                         bool
	ExcludeCommittedZeroPages      bool
	CudaCheckpointPath             string
	CudaCheckpointSequential       bool

	// SkipFilestorePages causes private (disk-backed) MemoryFiles to save
	// only segment metadata; their backing host files (gofer filestore files)
	// must be captured out-of-band and adopted on restore.
	SkipFilestorePages bool

	// FilestoreSnapshotDir internalizes the filestore capture: inside the
	// checkpoint's freeze window, each private MemoryFile's backing file is
	// copied to FilestoreSnapshotFiles[i] (created by the container
	// process under this directory), and the filestores.json manifest is
	// written to FilestoreSidecarFile and renamed into place on success.
	// Requires SkipFilestorePages.
	ExtentSnapshot           bool
	FilestoreSnapshotDir     string
	FilestoreSnapshotTargets []checkpoint.ResourceID
	FilestoreSnapshotFiles   []*os.File
	FilestoreSidecarFile     *os.File
	snapshotIDs              map[*os.File]fileIdentityRef

	// PinnedImageDir and PinnedSnapshotDir, if non-nil, supply caller-owned
	// directory FDs opened once before artifact preparation so preparation,
	// pre-checks, core writes, publication, and failure rollback all share a
	// single pinned directory pair. Ownership remains with the caller.
	PinnedImageDir    *os.File
	PinnedSnapshotDir *os.File

	// ContainerCreatedAt, if non-zero during Checkpoint, is recorded in
	// stopping-capture completion receipts alongside Sandbox.StartTime to bind
	// the capture to a specific container/sandbox instance.
	ContainerCreatedAt time.Time

	// ExpectedSandboxID, ExpectedContainerID, ExpectedContainerCreatedAt, and
	// ExpectedSandboxStartTime, if non-zero during ResumeCheckpointPublish,
	// require the Sentry completion receipts to match the specified container
	// and sandbox instance identity.
	ExpectedSandboxID          string
	ExpectedContainerID        string
	ExpectedContainerCreatedAt time.Time
	ExpectedSandboxStartTime   time.Time

	// Save/restore exec options.
	SaveRestoreExecArgv        string
	SaveRestoreExecTimeout     time.Duration
	SaveRestoreExecContainerID string
	SplitFSCheckpointPaths     []string
}

// PrepareFilestoreSnapshot creates the targets and temporary sidecar in the
// pinned snapshot directory. Checkpoint takes ownership of the files and
// their identities on success.
func (o *CheckpointOpts) PrepareFilestoreSnapshot(targets []checkpoint.ResourceID) (retErr error) {
	if o.PinnedSnapshotDir == nil {
		return fmt.Errorf("missing pinned filestore snapshot directory")
	}
	dirFD := int(o.PinnedSnapshotDir.Fd())
	ids := make(map[*os.File]fileIdentityRef, len(targets)+1)
	defer func() {
		if retErr != nil {
			for f, id := range ids {
				retErr = errors.Join(retErr, f.Close(), unlinkIfSameIdentityAt(dirFD, filepath.Base(f.Name()), f.Name(), id.dev, id.ino))
			}
		}
	}()
	files := make([]*os.File, len(targets))
	for i := range targets {
		name := "filestore-" + strconv.Itoa(i)
		f, id, err := createCheckpointFileAt(dirFD, name, filepath.Join(o.FilestoreSnapshotDir, name), unix.O_RDWR, 0600)
		if err != nil {
			return fmt.Errorf("creating filestore snapshot artifact: %w", err)
		}
		files[i], ids[f] = f, id
	}
	const tmp = "filestores.json.tmp"
	sidecar, id, err := createCheckpointFileAt(dirFD, tmp, filepath.Join(o.FilestoreSnapshotDir, tmp), unix.O_WRONLY, 0600)
	if err != nil {
		return fmt.Errorf("creating filestore sidecar temp file: %w", err)
	}
	ids[sidecar] = id
	o.snapshotIDs = ids
	o.FilestoreSnapshotTargets = targets
	o.FilestoreSnapshotFiles = files
	o.FilestoreSidecarFile = sidecar
	return nil
}

// captureDirs holds the pinned directories and their completion receipts.
// A caller may donate the directory pair, but a partial pair is invalid.
type captureDirs struct {
	image, snapshot int
	owned           bool
	imageReceipt    fileIdentityRef
	snapReceipt     fileIdentityRef
}

func (d *captureDirs) close() {
	if d.owned {
		_ = unix.Close(d.image)
		_ = unix.Close(d.snapshot)
	}
}

// Checkpoint transfers one capture to the caller or publishes a full image.
// The caller owns both directories exclusively until all retries complete.
func (s *Sandbox) Checkpoint(conf *config.Config, cid string, imagePath string, opts CheckpointOpts) (retErr error) {
	log.Debugf("Checkpoint sandbox %q, imagePath %q, opts %+v", s.ID, imagePath, opts)

	// The container creates snapshot files with O_EXCL before calling us.
	// Keep cleanup armed across host-side publication for leave-running
	// captures (Resume=true) so pre-publish failures stay retryable in the
	// same directory. For stopping captures (Resume=false), once the Sentry
	// RPC succeeds and stops the source sandbox, preserve the captured files
	// so publication can be resumed via --resume-publish instead of losing
	// both the source and the capture.
	// Direct Sandbox callers may supply their own open files.
	var identityErr error
	snapshotIdentity := func(f *os.File) fileIdentityRef {
		if f == nil {
			return fileIdentityRef{}
		}
		if id, ok := opts.snapshotIDs[f]; ok {
			return id
		}
		dev, ino, err := fileIdentity(f)
		if err != nil {
			identityErr = errors.Join(identityErr, fmt.Errorf("stating snapshot file %q: %w", f.Name(), err))
			return fileIdentityRef{}
		}
		return fileIdentityRef{dev: dev, ino: ino, ok: true}
	}
	snapFileIDs := make([]fileIdentityRef, len(opts.FilestoreSnapshotFiles))
	for i, f := range opts.FilestoreSnapshotFiles {
		snapFileIDs[i] = snapshotIdentity(f)
	}
	sidecarID := snapshotIdentity(opts.FilestoreSidecarFile)

	dirs := captureDirs{image: -1, snapshot: -1}
	if opts.PinnedImageDir != nil {
		dirs.image = int(opts.PinnedImageDir.Fd())
	}
	if opts.PinnedSnapshotDir != nil {
		dirs.snapshot = int(opts.PinnedSnapshotDir.Fd())
	}
	defer dirs.close()
	snapshotInPayload := false
	removeSnapshotFile := func(f *os.File, id fileIdentityRef) {
		if !snapshotInPayload {
			retErr = errors.Join(retErr, f.Close())
		}
		if !id.ok {
			retErr = errors.Join(retErr, fmt.Errorf("refusing to remove %q without verified file identity", f.Name()))
			return
		}
		dirFD := dirs.snapshot
		if dirFD < 0 {
			fd, err := unix.Open(filepath.Dir(f.Name()), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
			if err != nil {
				retErr = errors.Join(retErr, err)
				return
			}
			defer unix.Close(fd)
			dirFD = fd
		}
		retErr = errors.Join(retErr, unlinkIfSameIdentityAt(dirFD, filepath.Base(f.Name()), f.Name(), id.dev, id.ino))
	}
	filestoreFilesCleanup := cleanup.Make(func() {
		for i, f := range opts.FilestoreSnapshotFiles {
			if f != nil {
				removeSnapshotFile(f, snapFileIDs[i])
			}
		}
	})
	defer filestoreFilesCleanup.Clean()
	sidecarTmpCleanup := cleanup.Make(func() {
		if opts.FilestoreSidecarFile != nil {
			removeSnapshotFile(opts.FilestoreSidecarFile, sidecarID)
		}
	})
	defer sidecarTmpCleanup.Clean()
	var receiptCleanup cleanup.Cleanup
	defer receiptCleanup.Clean()

	if identityErr != nil {
		return identityErr
	}
	if err := validateExtentCapture(opts); err != nil {
		return err
	}

	cleanImgPath, err := ValidateConsistentDirPath(imagePath)
	if err != nil {
		return fmt.Errorf("checking image directory %q: %w", imagePath, err)
	}
	imagePath = cleanImgPath

	bundles, err := fscheckpoint.ParseBundles(opts.SplitFSCheckpointPaths)
	if err != nil {
		return fmt.Errorf("parsing filesystem checkpoint paths: %w", err)
	}
	for i := range bundles {
		if bundles[i].Prefix == "" {
			bundles[i].Prefix = checkpointfiles.FSCheckpointDir
		}
	}

	if err := dirs.preflight(imagePath, &opts, len(bundles) != 0); err != nil {
		return err
	}
	opt := control.SaveOpts{
		Metadata:                       opts.Compression.ToMetadata(),
		AppMFExcludeCommittedZeroPages: opts.ExcludeCommittedZeroPages,
		PrivateMFExternalContent:       opts.SkipFilestorePages,
		Resume:                         opts.Resume,
		CudaCheckpointPath:             opts.CudaCheckpointPath,
		CudaCheckpointSequential:       opts.CudaCheckpointSequential,
		SplitFSCheckpointPaths:         bundles,
		ExecOpts: control.SaveRestoreExecOpts{
			Argv:        opts.SaveRestoreExecArgv,
			Timeout:     opts.SaveRestoreExecTimeout,
			ContainerID: opts.SaveRestoreExecContainerID,
		},
	}
	defer opt.FilePayload.Close()
	localArtifacts, err := s.setCheckpointOptsFiles(conf, imagePath, dirs.image, opts, bundles, &opt)
	if err != nil {
		return err
	}
	defer localArtifacts.close()
	defer func() {
		if retErr != nil {
			if rmErr := localArtifacts.cleanup(); rmErr != nil {
				retErr = errors.Join(retErr, rmErr)
			}
		}
	}()

	if opts.FilestoreSnapshotDir != "" {
		if !opts.SkipFilestorePages {
			return fmt.Errorf("--filestore-snapshot-dir requires --skip-filestore-pages")
		}
		if opt.UseCheckpointGofer {
			return fmt.Errorf("--filestore-snapshot-dir is not supported with the checkpoint gofer")
		}
		base := len(opt.FilePayload.Files)
		for i, dest := range opts.FilestoreSnapshotFiles {
			var snapshotID string
			if opts.ExtentSnapshot {
				snapshotID = rand.Text()
			}
			opt.FilestoreSnapshot = append(opt.FilestoreSnapshot, control.FilestoreSnapshotTarget{
				SnapshotID: snapshotID,
				Transient:  opts.automatic && opts.Resume,
				ResourceID: opts.FilestoreSnapshotTargets[i],
				Name:       fmt.Sprintf("filestore-%d", i),
				FDIndex:    base + i,
			})
			opt.FilePayload.Files = append(opt.FilePayload.Files, dest)
		}
		opt.FilestoreSidecarFDIndex = base + len(opts.FilestoreSnapshotFiles)
		opt.FilePayload.Files = append(opt.FilePayload.Files, opts.FilestoreSidecarFile)
		snapshotInPayload = true

		if !opts.Resume && len(bundles) == 0 {
			receiptCleanup.Add(func() {
				retErr = errors.Join(retErr, dirs.removeReceipts(imagePath, opts.FilestoreSnapshotDir))
			})
			if err := dirs.addReceipts(s, cid, imagePath, &opts, &opt); err != nil {
				return err
			}
		}
	}

	if opts.MemoryGeneration != "" {
		if conf.MemoryDirtyTracking != "write-protect" || opt.UseCheckpointGofer || !opt.HavePagesFile || opts.MemoryGeneration == opts.MemoryParent {
			return fmt.Errorf("tracked capture requires a new generation ID and local split pages")
		}
		side, err := localArtifacts.create("memory-delta.json", unix.O_WRONLY, 0600, false)
		if err != nil {
			return err
		}
		opt.MemoryGeneration = opts.MemoryGeneration
		opt.MemoryParent = opts.MemoryParent
		opt.SkipColdPages = opts.SkipColdPages
		opt.DeferMemoryDeltaCommit = opts.FilestoreSnapshotDir != "" && opts.Resume
		opt.FilePayload.Files = append(opt.FilePayload.Files, side)
	}
	if opts.stopDir != "" {
		if err := armStop(opts.stopDir); err != nil {
			return fmt.Errorf("arming stopping checkpoint: %w", err)
		}
	}
	var saveRes control.SaveResult
	if err := checkpointCallFn(s, boot.ContMgrCheckpoint, &opt, &saveRes); err != nil {
		if !opts.Resume {
			var (
				notSent   rpcNotSentError
				remoteErr urpc.RemoteError
			)
			if !errors.As(err, &notSent) && !errors.As(err, &remoteErr) {
				localArtifacts.release()
				filestoreFilesCleanup.Release()
				sidecarTmpCleanup.Release()
				receiptCleanup.Release()
				if opts.automatic {
					return fmt.Errorf("checkpointing container %q (outcome unknown, retry the stopping checkpoint after exit): %w", cid, err)
				}
				if opt.ResumePublish != nil {
					return fmt.Errorf("checkpointing container %q (stopping checkpoint RPC outcome unknown; captured files preserved on disk; run 'runsc checkpoint --resume-publish' only after container stops if completion receipts were written): %w", cid, err)
				}
				return fmt.Errorf("checkpointing container %q (stopping checkpoint RPC outcome unknown; captured files preserved on disk; --resume-publish is not supported for this capture mode): %w", cid, err)
			}
		}
		if opt.UseCheckpointGofer {
			if target := getGCSURIFromImagePath(imagePath); target != "" {
				return fmt.Errorf("checkpointing container %q to %s: %w", cid, target, err)
			}
		}
		return fmt.Errorf("checkpointing container %q: %w", cid, err)
	}
	if !opts.Resume && saveRes.CoreSaved && saveRes.PostSaveError != "" {
		localArtifacts.release()
		filestoreFilesCleanup.Release()
		if saveRes.SidecarWritten && opts.FilestoreSidecarFile != nil {
			if syncErr := syncFilestoreSidecar(opts.FilestoreSidecarFile); syncErr == nil {
				if closeErr := opts.FilestoreSidecarFile.Close(); closeErr == nil {
					sidecarTmpCleanup.Release()
				}
			}
		}
		return fmt.Errorf("checkpointing container %q (core checkpoint files completed and preserved on disk, but writing auxiliary publish metadata failed so --resume-publish is unavailable): %s", cid, saveRes.PostSaveError)
	}
	if opts.FilestoreSnapshotDir == "" {
		localArtifacts.release()
		s.Checkpointed = true
		return nil
	}

	var discardPending cleanup.Cleanup
	if opt.DeferMemoryDeltaCommit {
		gen := opt.MemoryGeneration
		discardPending.Add(func() {
			if err := checkpointCallFn(s, boot.ContMgrDiscardMemoryDelta, &boot.MemoryDeltaArgs{MemoryGeneration: gen}, nil); err != nil {
				log.Warningf("failed to discard staged dirty memory generation %q after publish failure: %v", gen, err)
			}
		})
	}
	defer discardPending.Clean()

	if !opts.Resume {
		localArtifacts.release()
		filestoreFilesCleanup.Release()
		// A successful stopping RPC with receipts means the Sentry synced
		// both receipts and the complete sidecar. Never unlink that evidence
		// on a later host sync or close error. Replay verifies it first.
		if opt.ResumePublish != nil {
			sidecarTmpCleanup.Release()
			receiptCleanup.Release()
		}
	}

	if err := opts.closeSidecar(opt.ResumePublish != nil); err != nil {
		return err
	}
	if opts.automatic && opts.Resume {
		localArtifacts.release()
		filestoreFilesCleanup.Release()
		sidecarTmpCleanup.Release()
		discardPending.Release()
		return nil
	}
	if !opts.Resume {
		sidecarTmpCleanup.Release()
	}

	published, pubErr := dirs.publishSidecar(imagePath, &opts, &opt)
	if !published {
		return pubErr
	}
	// The manifest became externally visible (via RENAME_NOREPLACE or hard
	// link); preserve all published artifacts even if temp-name cleanup,
	// post-publish directory fsync, receipt cleanup, or delta commit fails.
	localArtifacts.release()
	filestoreFilesCleanup.Release()
	sidecarTmpCleanup.Release()
	receiptCleanup.Release()
	if !opts.automatic {
		s.Checkpointed = true
	}

	if err := dirs.finishSidecar(imagePath, &opts, pubErr); err != nil {
		return err
	}
	discardPending.Release()
	return nil
}

// preflight rejects incompatible layouts and conflicts before creating the
// process image or contacting the Sentry.
func (dirs *captureDirs) preflight(imagePath string, opts *CheckpointOpts, split bool) error {
	if opts.FilestoreSnapshotDir != "" {
		cleanSnapDir, err := ValidateConsistentDirPath(opts.FilestoreSnapshotDir)
		if err != nil {
			return fmt.Errorf("checking filestore snapshot directory %q: %w", opts.FilestoreSnapshotDir, err)
		}
		opts.FilestoreSnapshotDir = cleanSnapDir

		var nestedFilestores bool
		switch {
		case dirs.image >= 0 && dirs.snapshot >= 0:
			nestedFilestores, err = pinnedCheckpointLayout(dirs.image, dirs.snapshot, opts.ExtentSnapshot)
		case dirs.image < 0 && dirs.snapshot < 0:
			requireNoFollow := !opts.Resume && !split
			nestedFilestores, dirs.image, dirs.snapshot, err = validateCheckpointDirLayout(imagePath, opts.FilestoreSnapshotDir, opts.ExtentSnapshot, requireNoFollow)
			dirs.owned = err == nil
		default:
			return fmt.Errorf("checkpoint directories must be pinned as a pair")
		}
		if err != nil {
			return err
		}

		for _, name := range []string{"filestores.json", "capture.json", "capture.json.tmp"} {
			if err := rejectMarkerAt(dirs.snapshot, name); err != nil {
				return fmt.Errorf("checking filestore snapshot %q: %w", opts.FilestoreSnapshotDir, err)
			}
		}
		if !opts.Resume && !split {
			// Verify snapshotDir contains no undeclared preexisting filestore-N
			// artifacts (only the filestore-0..N-1 files created for this attempt).
			declaredFilestores := make(map[string]int64, len(opts.FilestoreSnapshotFiles))
			for i := range opts.FilestoreSnapshotFiles {
				declaredFilestores[fmt.Sprintf("filestore-%d", i)] = 0
			}
			if err := checkNoUnexpectedFilestoreArtifacts(dirs.snapshot, opts.FilestoreSnapshotDir, declaredFilestores); err != nil {
				return err
			}
			if err := rejectMarkerAt(dirs.image, checkpoint.ImageResumePublishReceiptName); err != nil {
				return err
			}
			if err := rejectMarkerAt(dirs.snapshot, checkpoint.SnapshotResumePublishReceiptName); err != nil {
				return err
			}
		}
		if !opts.Resume || opts.automatic {
			if exists, err := existsAtNoFollow(dirs.image, checkpointGCSOptsFileName); err != nil {
				return fmt.Errorf("checking %q: %w", checkpointGCSOptsFileName, err)
			} else if exists {
				return fmt.Errorf("--filestore-snapshot-dir is not supported with the checkpoint gofer")
			}
			if err := checkStoppingImageDirClean(dirs.image, imagePath, dirs.snapshot, nestedFilestores, opts.automatic); err != nil {
				return err
			}
		}
	}

	if split {
		// Verify we are not using GCS/gofer.
		if dirs.image >= 0 {
			if exists, err := existsAtNoFollow(dirs.image, checkpointGCSOptsFileName); err != nil {
				return fmt.Errorf("checking %q: %w", checkpointGCSOptsFileName, err)
			} else if exists {
				return fmt.Errorf("split filesystem checkpoint is not supported with GCS/gofer")
			}
		} else if _, err := os.Stat(filepath.Join(imagePath, checkpointGCSOptsFileName)); err == nil {
			return fmt.Errorf("split filesystem checkpoint is not supported with GCS/gofer")
		}
	}
	return nil
}

// addReceipts transfers the file handles to the RPC payload immediately.
// The caller owns rollback of the names using the captured inode identities.
func (dirs *captureDirs) addReceipts(s *Sandbox, cid, imagePath string, opts *CheckpointOpts, opt *control.SaveOpts) error {
	addReceipt := func(dirFD int, dir, name string) (fileIdentityRef, error) {
		path := filepath.Join(dir, name)
		f, id, err := createCheckpointFileAt(dirFD, name, path, unix.O_WRONLY, 0600)
		if err != nil {
			return id, fmt.Errorf("creating checkpoint receipt %q: %w", path, err)
		}
		opt.FilePayload.Files = append(opt.FilePayload.Files, f)
		return id, nil
	}
	var err error
	imgReceiptIdx := len(opt.FilePayload.Files)
	dirs.imageReceipt, err = addReceipt(dirs.image, imagePath, checkpoint.ImageResumePublishReceiptName)
	if err != nil {
		return err
	}
	snapReceiptIdx := len(opt.FilePayload.Files)
	dirs.snapReceipt, err = addReceipt(dirs.snapshot, opts.FilestoreSnapshotDir, checkpoint.SnapshotResumePublishReceiptName)
	if err != nil {
		return err
	}

	var extentSnapshotID string
	if opts.ExtentSnapshot {
		extentSnapshotID = opt.FilestoreSnapshot[0].SnapshotID
	}
	var createdAtNano, startTimeNano int64
	if !opts.ContainerCreatedAt.IsZero() {
		createdAtNano = opts.ContainerCreatedAt.UnixNano()
	}
	if !s.StartTime.IsZero() {
		startTimeNano = s.StartTime.UnixNano()
	}
	opt.ResumePublish = &control.ResumePublishOpts{
		CaptureID:                  rand.Text(),
		SandboxID:                  s.ID,
		ContainerID:                cid,
		ContainerCreatedAtUnixNano: createdAtNano,
		SandboxStartTimeUnixNano:   startTimeNano,
		ExtentMode:                 opts.ExtentSnapshot,
		SnapshotID:                 extentSnapshotID,
		ImageReceiptFDIndex:        imgReceiptIdx,
		SnapshotReceiptFDIndex:     snapReceiptIdx,
	}
	return nil
}

func (opts *CheckpointOpts) closeSidecar(recoverable bool) error {
	// Sentry writes the sidecar manifest after closing all required checkpoint
	// writers. Keep a fallback empty-manifest write for zero filestore mounts
	// only if the donated sidecar is still empty.
	if len(opts.FilestoreSnapshotFiles) == 0 {
		if fi, serr := opts.FilestoreSidecarFile.Stat(); serr != nil {
			return fmt.Errorf("stating filestores.json.tmp: %w", serr)
		} else if fi.Size() == 0 {
			if err := checkpoint.WriteFilestoreSidecar(opts.FilestoreSidecarFile, nil); err != nil {
				if !opts.Resume {
					return fmt.Errorf("failed to write empty filestores.json (source container stopped; core checkpoint files preserved, filestore metadata incomplete): %w", err)
				}
				return fmt.Errorf("failed to write empty filestores.json: %w", err)
			}
		}
	}
	if opts.automatic && opts.Resume {
		// This private capture is consumed by assembleImage in this CLI.
		// It has no public sidecar or durable replay contract.
		if err := opts.FilestoreSidecarFile.Close(); err != nil {
			return fmt.Errorf("close private filestore manifest: %w", err)
		}
		return nil
	}
	if err := syncFilestoreSidecar(opts.FilestoreSidecarFile); err != nil {
		return opts.sidecarError("fsync", recoverable, err)
	}
	if err := opts.FilestoreSidecarFile.Close(); err != nil {
		return opts.sidecarError("close", recoverable, err)
	}
	return nil
}

func (o CheckpointOpts) sidecarError(op string, recoverable bool, err error) error {
	if !recoverable {
		return fmt.Errorf("failed to %s filestores.json.tmp: %w", op, err)
	}
	hint := "retry with --resume-publish"
	if o.automatic {
		hint = "retry the stopping checkpoint"
	}
	return fmt.Errorf("failed to %s filestores.json.tmp after stopping (capture retained, %s): %w", op, hint, err)
}

// publishSidecar owns the provisional capture binding until the sidecar
// becomes visible. A post-link cleanup error must not undo publication.
func (dirs *captureDirs) publishSidecar(imagePath string, opts *CheckpointOpts, opt *control.SaveOpts) (published bool, retErr error) {
	// Bind persistent frozen layers to the captured process image.
	if opts.ExtentSnapshot {
		capPublished, capID, err := writeExtentImageManifestAtFn(dirs.snapshot, dirs.image, opts.FilestoreSnapshotDir, imagePath, opt.FilestoreSnapshot[0].SnapshotID, opt.HavePagesFile, opt.MemoryGeneration != "")
		if capPublished && opts.Resume {
			defer func() {
				if !published {
					for _, name := range []string{"capture.json", "capture.json.tmp"} {
						path := filepath.Join(opts.FilestoreSnapshotDir, name)
						retErr = errors.Join(retErr, unlinkIfSameIdentityAt(dirs.snapshot, name, path, capID.dev, capID.ino))
					}
				}
			}()
		}
		if err != nil {
			if !opts.Resume {
				return false, fmt.Errorf("binding process image to filestore snapshot (source container stopped; captured files and filestores.json.tmp preserved; retry the stopping checkpoint): %w", err)
			}
			return false, fmt.Errorf("binding process image to filestore snapshot: %w", err)
		}
	}
	final := filepath.Join(opts.FilestoreSnapshotDir, "filestores.json")
	var pubErr error
	published, pubErr = publishFileAtFn(dirs.snapshot, "filestores.json.tmp", "filestores.json", opts.FilestoreSidecarFile.Name(), final)
	if !published {
		if !opts.Resume {
			if opt.ResumePublish != nil {
				hint := "runsc checkpoint --resume-publish"
				if opts.automatic {
					hint = "the original stopping checkpoint command"
				}
				return false, fmt.Errorf("failed to rename filestores.json into place (source container stopped; captured files and filestores.json.tmp preserved; retry with '%s'): %w", hint, pubErr)
			}
			return false, fmt.Errorf("failed to rename filestores.json into place (source container stopped; captured files and filestores.json.tmp preserved; --resume-publish is not supported with split filesystem checkpoints): %w", pubErr)
		}
		return false, fmt.Errorf("failed to rename filestores.json into place: %w", pubErr)
	}
	return true, pubErr
}
