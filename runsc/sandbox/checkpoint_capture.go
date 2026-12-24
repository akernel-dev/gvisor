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
	generation, parent string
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

	// The caller identifies mounts. Only Checkpoint opens, owns and
	// publishes their backing files and temporary manifest.
	extentSnapshot           bool
	FilestoreSnapshotDir     string
	FilestoreSnapshotTargets []checkpoint.ResourceID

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

// captureDirs owns the directory pair through publication or rollback.
// The RPC payload owns the open files. Only auxiliary metadata can be
// rolled back separately after a successful stopping save.
type captureDirs struct {
	image, snapshot int
	imageReceipt, snapReceipt, sidecarID fileIdentityRef
	sidecar *os.File
}

func (d *captureDirs) rollback(imagePath, snapshotDir string) error {
	err := d.removeReceipts(imagePath, snapshotDir)
	if id := d.sidecarID; id.ok {
		err = errors.Join(err, unlinkIfSameIdentityAt(d.snapshot, "filestores.json.tmp", d.sidecar.Name(), id.dev, id.ino))
	}
	return err
}

// captureState records what must survive an error at the RPC boundary.
// A staged live generation is discarded until publication is durable.
// A possibly stopped source requires the opposite action: keep the capture.
type captureState struct {
	pending string
	retainStop bool
}

// Checkpoint owns the generation from the Save RPC to durable publication.
// Both full and incremental saves use capture under the container lock.
func (s *Sandbox) Checkpoint(conf *config.Config, cid, imagePath string, opts CheckpointOpts) (retErr error) {
	path, err := ValidateConsistentDirPath(imagePath)
	if err != nil {
		return fmt.Errorf("checking image directory %q: %w", imagePath, err)
	}
	var state captureState
	defer func() {
		if retErr != nil && state.pending != "" {
			args := &boot.MemoryDeltaArgs{MemoryGeneration: state.pending}
			if err := checkpointCallFn(s, boot.ContMgrDiscardMemoryDelta, args, nil); err != nil {
				log.Warningf("discarding memory generation %q: %v", state.pending, err)
			}
		}
	}()
	if s.CheckpointWork != "" {
		return s.automaticCheckpoint(conf, cid, path, opts, &state)
	}
	return s.capture(conf, cid, path, opts, &state)
}

func (s *Sandbox) capture(conf *config.Config, cid, imagePath string, opts CheckpointOpts, state *captureState) (retErr error) {
	log.Debugf("Checkpoint sandbox %q, imagePath %q, opts %+v", s.ID, imagePath, opts)

	dirs := captureDirs{image: -1, snapshot: -1}
	defer func() {
		if dirs.image >= 0 {
			_ = unix.Close(dirs.image)
			_ = unix.Close(dirs.snapshot)
		}
	}()
	if err := validateExtentCapture(opts); err != nil {
		return err
	}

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
		HavePagesFile: opts.Compression == statefile.CompressionLevelNone,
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
	localArtifacts, err := s.prepareImage(conf, imagePath, dirs.image, &opt)
	if err != nil {
		return err
	}
	defer localArtifacts.close()
	// Once the source may have stopped, never undo its core capture.
	// A visible publication also survives errors in the final barriers.
	keep := false
	defer func() {
		if retErr != nil && !keep {
			retErr = errors.Join(retErr, dirs.rollback(imagePath, opts.FilestoreSnapshotDir), localArtifacts.cleanup())
		}
	}()

	if err := localArtifacts.addImage(&opt, opts.Direct); err != nil {
		return err
	}
	if opts.FilestoreSnapshotDir != "" {
		if err := dirs.addFilestores(localArtifacts, &opts, &opt); err != nil {
			return err
		}
		if !opts.Resume && len(bundles) == 0 {
			if err := dirs.addReceipts(s, cid, imagePath, &opts, &opt); err != nil {
				return err
			}
		}
	}

	if opts.generation != "" {
		if conf.MemoryDirtyTracking != "write-protect" || opt.UseCheckpointGofer || !opt.HavePagesFile || opts.generation == opts.parent {
			return fmt.Errorf("tracked capture requires a new generation ID and local split pages")
		}
		side, err := localArtifacts.create("memory-delta.json", unix.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		opt.MemoryGeneration = opts.generation
		opt.MemoryParent = opts.parent
		opt.SkipColdPages = opts.automatic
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
				keep, state.retainStop = true, true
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
	state.retainStop = !opts.Resume
	if opt.DeferMemoryDeltaCommit {
		state.pending = opt.MemoryGeneration
	}
	if !opts.Resume && saveRes.CoreSaved && saveRes.PostSaveError != "" {
		localArtifacts.release()
		if saveRes.SidecarWritten && dirs.sidecar != nil && syncFilestoreSidecar(dirs.sidecar) == nil && dirs.sidecar.Close() == nil {
			dirs.sidecarID = fileIdentityRef{}
		}
		return fmt.Errorf("checkpointing container %q (core checkpoint files completed and preserved on disk, but writing auxiliary publish metadata failed so --resume-publish is unavailable): %s", cid, saveRes.PostSaveError)
	}
	if opts.FilestoreSnapshotDir == "" {
		s.Checkpointed = true
		return nil
	}

	if !opts.Resume {
		localArtifacts.release()
		// Sentry has synced both receipts and the complete sidecar.
		keep = opt.ResumePublish != nil
	}

	if err := opts.closeSidecar(dirs.sidecar, opt.ResumePublish != nil); err != nil {
		return err
	}
	if opts.automatic && opts.Resume {
		return nil
	}
	published, pubErr := dirs.publishSidecar(imagePath, &opts, &opt)
	keep = !opts.Resume || published
	if published && !opts.automatic {
		s.Checkpointed = true
	}
	return pubErr
}

// preflight rejects incompatible layouts and conflicts before creating the
// process image or contacting the Sentry.
func (dirs *captureDirs) preflight(imagePath string, opts *CheckpointOpts, split bool) error {
	if opts.FilestoreSnapshotDir == "" {
		if split {
			if _, err := os.Stat(filepath.Join(imagePath, checkpointGCSOptsFileName)); err == nil {
				return fmt.Errorf("split filesystem checkpoint is not supported with GCS/gofer")
			} else if !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
		return nil
	}
	if !opts.SkipFilestorePages {
		return fmt.Errorf("--filestore-snapshot-dir requires --skip-filestore-pages")
	}
	dir, err := ValidateConsistentDirPath(opts.FilestoreSnapshotDir)
	if err != nil {
		return fmt.Errorf("checking filestore snapshot directory %q: %w", opts.FilestoreSnapshotDir, err)
	}
	opts.FilestoreSnapshotDir = dir
	var nested bool
	noFollow := opts.automatic || (!opts.Resume && !split)
	nested, dirs.image, dirs.snapshot, err = validateCheckpointDirLayout(imagePath, dir, opts.extentSnapshot, noFollow)
	if err != nil {
		return err
	}
	if exists, err := existsAtNoFollow(dirs.image, checkpointGCSOptsFileName); err != nil {
		return err
	} else if exists {
		return fmt.Errorf("--filestore-snapshot-dir is not supported with the checkpoint gofer")
	}
	for _, name := range []string{"filestores.json", "capture.json", "capture.json.tmp"} {
		if err := rejectMarkerAt(dirs.snapshot, name); err != nil {
			return fmt.Errorf("checking filestore snapshot %q: %w", dir, err)
		}
	}
	if !opts.Resume && !split {
		if err := checkNoUnexpectedFilestoreArtifacts(dirs.snapshot, dir, nil); err != nil {
			return err
		}
		if err := rejectMarkerAt(dirs.snapshot, checkpoint.SnapshotResumePublishReceiptName); err != nil {
			return err
		}
	}
	if !opts.Resume || opts.automatic {
		return checkImageDirectory(dirs.image, imagePath, dirs.snapshot, nested, opts.automatic, nil)
	}
	return nil
}

func (d *captureDirs) addFilestores(files *localUncommittedArtifacts, opts *CheckpointOpts, opt *control.SaveOpts) error {
	for i, target := range opts.FilestoreSnapshotTargets {
		name := "filestore-" + strconv.Itoa(i)
		f, err := files.createAt(d.snapshot, name, filepath.Join(opts.FilestoreSnapshotDir, name), unix.O_RDWR, 0600)
		if err != nil {
			return fmt.Errorf("creating filestore snapshot artifact: %w", err)
		}
		var id string
		if opts.extentSnapshot {
			id = rand.Text()
		}
		opt.FilestoreSnapshot = append(opt.FilestoreSnapshot, control.FilestoreSnapshotTarget{
			SnapshotID: id,
			Transient: opts.automatic && opts.Resume,
			ResourceID: target,
			Name: name,
			FDIndex: len(opt.Files),
		})
		opt.Files = append(opt.Files, f)
	}
	const tmp = "filestores.json.tmp"
	var err error
	d.sidecar, d.sidecarID, err = createCheckpointFileAt(d.snapshot, tmp, filepath.Join(opts.FilestoreSnapshotDir, tmp), unix.O_WRONLY, 0600)
	if err != nil {
		return fmt.Errorf("creating filestore sidecar temp file: %w", err)
	}
	opt.FilestoreSidecarFDIndex = len(opt.Files)
	opt.Files = append(opt.Files, d.sidecar)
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
	if opts.extentSnapshot {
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
		ExtentMode:                 opts.extentSnapshot,
		SnapshotID:                 extentSnapshotID,
		ImageReceiptFDIndex:        imgReceiptIdx,
		SnapshotReceiptFDIndex:     snapReceiptIdx,
	}
	return nil
}

func (opts *CheckpointOpts) closeSidecar(sidecar *os.File, recoverable bool) error {
	// Sentry writes the sidecar manifest after closing all required checkpoint
	// writers. Keep a fallback empty-manifest write for zero filestore mounts
	// only if the donated sidecar is still empty.
	if len(opts.FilestoreSnapshotTargets) == 0 {
		if fi, serr := sidecar.Stat(); serr != nil {
			return fmt.Errorf("stating filestores.json.tmp: %w", serr)
		} else if fi.Size() == 0 {
			if err := checkpoint.WriteFilestoreSidecar(sidecar, nil); err != nil {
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
		if err := sidecar.Close(); err != nil {
			return fmt.Errorf("close private filestore manifest: %w", err)
		}
		return nil
	}
	if err := syncFilestoreSidecar(sidecar); err != nil {
		return opts.sidecarError("fsync", recoverable, err)
	}
	if err := sidecar.Close(); err != nil {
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
	if opts.extentSnapshot {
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
	published, pubErr := dirs.installSidecar(imagePath, opts)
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

// installSidecar is the only transition from a completed temporary
// manifest to a visible capture, both on first publication and on retry.
func (d *captureDirs) installSidecar(imagePath string, opts *CheckpointOpts) (bool, error) {
	dir := opts.FilestoreSnapshotDir
	published, err := publishFileAtFn(d.snapshot, "filestores.json.tmp", "filestores.json", filepath.Join(dir, "filestores.json.tmp"), filepath.Join(dir, "filestores.json"))
	if !published {
		return false, err
	}
	return true, d.finishSidecar(imagePath, opts, err)
}
