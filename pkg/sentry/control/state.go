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

package control

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/cleanup"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/sentry/checkpoint"
	"gvisor.dev/gvisor/pkg/sentry/fdcollector"
	"gvisor.dev/gvisor/pkg/sentry/fscheckpoint"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/pipefs"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/limits"
	"gvisor.dev/gvisor/pkg/sentry/state"
	"gvisor.dev/gvisor/pkg/sentry/state/checkpointfiles"
	"gvisor.dev/gvisor/pkg/sentry/state/stateio"
	"gvisor.dev/gvisor/pkg/sentry/state/stateipc"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/sentry/watchdog"
	"gvisor.dev/gvisor/pkg/timing"
	"gvisor.dev/gvisor/pkg/unet"
	"gvisor.dev/gvisor/pkg/urpc"
)

// SaveRestoreExecMode is the mode for the save/restore binary.
type SaveRestoreExecMode string

const (
	// DefaultSaveRestoreExecTimeout is the default timeout for the save/restore
	// binary.
	DefaultSaveRestoreExecTimeout = 10 * time.Minute
	// SaveRestoreExecSave is the save mode for the save/restore exec.
	SaveRestoreExecSave SaveRestoreExecMode = "save"
	// SaveRestoreExecRestore is the restore mode for the save/restore exec.
	SaveRestoreExecRestore SaveRestoreExecMode = "restore"
	// SaveRestoreExecResume is the resume mode for the save/restore binary.
	SaveRestoreExecResume SaveRestoreExecMode = "resume"

	saveRestoreExecEnvVar = "GVISOR_SAVE_RESTORE_AUTO_EXEC_MODE"
)

// ErrInvalidFiles is returned when the urpc call to Save does not include an
// appropriate file payload (e.g. there is no output file!).
var ErrInvalidFiles = errors.New("exactly one file must be provided")

// State includes state-related functions.
type State struct {
	Kernel   *kernel.Kernel
	Watchdog *watchdog.Watchdog
}

// FilestoreSnapshotTarget identifies one filestore snapshot destination for
// the Save RPC's FilePayload.
type FilestoreSnapshotTarget struct {
	// AllowCopy permits in-freeze copying when clone is unavailable.
	AllowCopy  bool
	SnapshotID string                `json:"snapshot_id,omitempty"`
	ResourceID checkpoint.ResourceID `json:"resource_id"`
	// Name is the artifact file name the destination will get in the
	// snapshot directory (e.g. "filestore-0"); it is recorded in the
	// filestores.json sidecar.
	Name    string `json:"name"`
	FDIndex int    `json:"fd_index"`
}

// SaveOpts contains options for the Save RPC call.
type SaveOpts struct {
	MemoryGeneration, MemoryParent string
	SkipColdPages                  bool
	// DeferMemoryDeltaCommit stages the next DirtyTracker generation during
	// SaveTo instead of committing it immediately, awaiting host confirmation
	// after filestores.json publication completes. Valid only with Resume=true
	// and a non-empty MemoryGeneration on local checkpoint files.
	DeferMemoryDeltaCommit bool `json:"defer_memory_delta_commit,omitempty"`
	// Key is used to enable state integrity check.
	Key []byte `json:"key"`

	// Metadata is the set of metadata to prepend to the state file.
	Metadata map[string]string `json:"metadata"`

	// AppMFExcludeCommittedZeroPages is the value of
	// pgalloc.SaveOpts.ExcludeCommittedZeroPages for the application memory
	// file.
	AppMFExcludeCommittedZeroPages bool `json:"app_mf_exclude_committed_zero_pages"`

	// PrivateMFExternalContent is the value of
	// pgalloc.SaveOpts.ExternalContent for private (disk-backed) MemoryFiles.
	// If true, their page contents are not saved into the checkpoint; the
	// backing host files (gofer filestore files) must be captured out-of-band
	// and provided for adoption on restore.
	PrivateMFExternalContent bool `json:"private_mf_external_content"`

	// FilestoreSnapshot specifies in-freeze-window filestore snapshots: each
	// private MemoryFile matching a target's ResourceID is FICLONE'd to the
	// target's donated destination FD after the kernel pauses and before
	// memory-file metadata is serialized, so the snapshot and the saved
	// metadata describe the same instant (valid with Resume/leave-running).
	FilestoreSnapshot []FilestoreSnapshotTarget `json:"filestore_snapshot,omitempty"`

	// FilestoreSidecarFDIndex is the index into FilePayload.Files of the
	// donated file that receives the filestores.json artifact manifest
	// during the save window. Zero means absent (FD 0 is the state file).
	// A sidecar may be donated even when there are no filestore mounts.
	FilestoreSidecarFDIndex int `json:"filestore_sidecar_fd_index,omitempty"`

	// ResumePublish requests Sentry-authored completion receipts in both the
	// image directory and the filestore snapshot directory once every required
	// checkpoint writer has closed and filestores.json.tmp has been written.
	// Valid only for stopping local captures (Resume=false) with a filestore
	// sidecar and no split-FS bundles.
	ResumePublish *ResumePublishOpts `json:"resume_publish,omitempty"`

	// HavePagesFile indicates whether the pages file and its corresponding
	// metadata file is provided.
	HavePagesFile bool `json:"have_pages_file"`

	// FilePayload contains the following:
	// 1. checkpoint state file.
	// 2. optional checkpoint pages metadata file.
	// 3. optional checkpoint pages file.
	urpc.FilePayload

	// Resume indicates if the sandbox process should continue running
	// after checkpointing.
	Resume bool

	// ExecOpts contains options for executing a binary during save/restore.
	ExecOpts SaveRestoreExecOpts

	// If UseCheckpointGofer is true, the first and only file in FilePayload is
	// a Unix domain socket connected to a URPC server implementing
	// stateipc.AsyncFileServer and providing checkpoint files.
	UseCheckpointGofer bool `json:"use_checkpoint_gofer"`

	// CudaCheckpointPath is the path to the cuda-checkpoint binary.
	CudaCheckpointPath string `json:"cuda_checkpoint_path"`

	// CudaCheckpointSequential indicates whether cuda-checkpoint should be run
	// sequentially (rather than in parallel).
	CudaCheckpointSequential bool `json:"cuda_checkpoint_sequential"`

	// SplitFSCheckpointPaths lists the filesystem checkpoint bundles to save in
	// separate files. Filesystems not in any bundle are saved in the regular
	// checkpoint files. Use the path "all-tmpfs" to include all tmpfs mounts.
	SplitFSCheckpointPaths []fscheckpoint.Bundle `json:"split_fs_checkpoint_paths"`

	// RunscVersion is the runsc binary version.
	RunscVersion string `json:"runsc_version"`
}

// ResumePublishOpts specifies metadata and donated file descriptor indices
// for Sentry-authored completion receipts on stopping captures.
type ResumePublishOpts struct {
	CaptureID                  string `json:"capture_id"`
	SandboxID                  string `json:"sandbox_id"`
	ContainerID                string `json:"container_id"`
	ContainerCreatedAtUnixNano int64  `json:"container_created_at_unix_nano,omitempty"`
	SandboxStartTimeUnixNano   int64  `json:"sandbox_start_time_unix_nano,omitempty"`
	ExtentMode                 bool   `json:"extent_mode,omitempty"`
	ExtentPublisher            string `json:"extent_publisher,omitempty"`
	SnapshotID                 string `json:"snapshot_id,omitempty"`
	ImageReceiptFDIndex        int    `json:"image_receipt_fd_index"`
	SnapshotReceiptFDIndex     int    `json:"snapshot_receipt_fd_index"`
}

// SaveResult carries structured outcome metadata from containerManager.Checkpoint.
// When a stopping capture's core checkpoint files all completed and closed
// cleanly but writing auxiliary publication metadata (filestores.json.tmp or
// completion receipts) failed, Checkpoint returns a nil RPC error with
// CoreSaved=true and PostSaveError set so the host preserves the core capture
// instead of treating it as an incomplete RemoteError.
type SaveResult struct {
	CoreSaved      bool   `json:"core_saved,omitempty"`
	SidecarWritten bool   `json:"sidecar_written,omitempty"`
	PostSaveError  string `json:"post_save_error,omitempty"`
}

// SaveRestoreExecOpts contains options for executing a binary
// during save/restore.
type SaveRestoreExecOpts struct {
	// Argv is the argv of the save/restore binary split by spaces.
	// The first element is the path to the binary.
	Argv string

	// Timeout is the timeout for waiting for the save/restore binary.
	Timeout time.Duration

	// ContainerID is the ID of the container that the save/restore binary executes in.
	ContainerID string
}

// ConvertToStateSaveOpts converts a control.SaveOpts to a state.SaveOpts.
// state.SaveOpts.Close() must be called when the state.SaveOpts is no longer
// needed.
func ConvertToStateSaveOpts(o *SaveOpts) (*state.SaveOpts, error) {
	saveOpts := &state.SaveOpts{
		Key:                            o.Key,
		Metadata:                       o.Metadata,
		AppMFExcludeCommittedZeroPages: o.AppMFExcludeCommittedZeroPages,
		PrivateMFExternalContent:       o.PrivateMFExternalContent,
		Resume:                         o.Resume,
		DeferMemoryDeltaCommit:         o.DeferMemoryDeltaCommit,
		CudaCheckpointPath:             o.CudaCheckpointPath,
		CudaCheckpointSequential:       o.CudaCheckpointSequential,
	}
	if err := setSaveOpts(o, saveOpts); err != nil {
		return nil, errors.Join(err, saveOpts.Close())
	}
	return saveOpts, nil
}

func setSaveOpts(o *SaveOpts, saveOpts *state.SaveOpts) error {
	if o.DeferMemoryDeltaCommit {
		if o.UseCheckpointGofer {
			return fmt.Errorf("deferred memory delta commit is not supported with checkpoint gofer")
		}
		if o.MemoryGeneration == "" {
			return fmt.Errorf("deferred memory delta commit requires a memory generation")
		}
		if !o.Resume {
			return fmt.Errorf("deferred memory delta commit requires leave-running (Resume=true)")
		}
	}
	if o.ResumePublish != nil {
		if o.UseCheckpointGofer {
			return fmt.Errorf("resume-publish completion receipts are not supported with checkpoint gofer")
		}
		if o.Resume {
			return fmt.Errorf("resume-publish completion receipts require a stopping capture (Resume=false)")
		}
		if len(o.SplitFSCheckpointPaths) > 0 {
			return fmt.Errorf("resume-publish completion receipts are not supported with split filesystem checkpoint")
		}
		if o.ResumePublish.CaptureID == "" || o.ResumePublish.SandboxID == "" || o.ResumePublish.ContainerID == "" {
			return fmt.Errorf("resume-publish completion receipts require capture, sandbox, and container IDs")
		}
		if o.ResumePublish.ExtentMode && o.ResumePublish.SnapshotID == "" {
			return fmt.Errorf("extent resume-publish completion receipts require snapshot_id")
		}
		if !o.ResumePublish.ExtentMode && o.ResumePublish.SnapshotID != "" {
			return fmt.Errorf("non-extent resume-publish completion receipts must not set snapshot_id")
		}
		switch o.ResumePublish.ExtentPublisher {
		case "", "external", "standalone":
		default:
			return fmt.Errorf("invalid resume-publish extent_publisher %q", o.ResumePublish.ExtentPublisher)
		}
		if !o.ResumePublish.ExtentMode && o.ResumePublish.ExtentPublisher != "" {
			return fmt.Errorf("non-extent resume-publish completion receipts must not set extent_publisher")
		}
		if o.ResumePublish.ExtentPublisher == "standalone" && o.MemoryGeneration != "" {
			return fmt.Errorf("standalone extent resume-publish completion receipts cannot include memory tracking")
		}
	}
	// TODO(b/541219576): Support checkpoint gofer with split checkpoint.
	if len(o.SplitFSCheckpointPaths) > 0 && o.UseCheckpointGofer {
		return fmt.Errorf("split filesystem checkpoint is not supported with checkpoint gofer")
	}
	if o.UseCheckpointGofer {
		return setSaveOptsForCheckpointGofer(o, saveOpts)
	}
	return setSaveOptsForLocalCheckpointFiles(o, saveOpts)
}

func setSaveOptsForLocalCheckpointFiles(o *SaveOpts, saveOpts *state.SaveOpts) error {
	wantFiles := 1
	if o.HavePagesFile {
		wantFiles += 2
	}
	fsFilesStart := wantFiles
	if len(o.SplitFSCheckpointPaths) > 0 {
		// A filesystem checkpoint always comprises exactly 4 files:
		// manifest, multi-tar archive, pages metadata, and pages file.
		wantFiles += 4
	}
	// In-window filestore snapshot destinations and the sidecar manifest file.
	wantFiles += len(o.FilestoreSnapshot)
	haveFilestoreSidecar := o.FilestoreSidecarFDIndex != 0 || len(o.FilestoreSnapshot) > 0
	if haveFilestoreSidecar {
		wantFiles++ // sidecar
	}
	if o.ResumePublish != nil {
		if !haveFilestoreSidecar {
			return fmt.Errorf("resume-publish completion receipts require a filestore sidecar")
		}
		wantFiles += 2 // image receipt + snapshot receipt
	}
	if o.MemoryGeneration != "" {
		wantFiles++
	}
	if gotFiles := len(o.Files); gotFiles != wantFiles {
		return fmt.Errorf("got %d files, wanted %d", gotFiles, wantFiles)
	}
	for i, f := range o.Files {
		if f == nil {
			return fmt.Errorf("donated file at index %d is nil", i)
		}
	}
	if o.MemoryGeneration != "" && (!o.HavePagesFile || o.MemoryGeneration == o.MemoryParent) {
		return fmt.Errorf("invalid memory delta request")
	}

	// Validate every FD slot index, range, mutual exclusivity, snapshot target
	// metadata, and receipt/extent consistency BEFORE any dup or ReleaseFD call.
	usedSlots := make(map[int]string, wantFiles)
	claimSlot := func(idx int, label string) error {
		if idx < 0 || idx >= wantFiles {
			return fmt.Errorf("%s FD index %d out of range [0, %d)", label, idx, wantFiles)
		}
		if prev, dup := usedSlots[idx]; dup {
			return fmt.Errorf("%s FD index %d aliases %s", label, idx, prev)
		}
		usedSlots[idx] = label
		return nil
	}
	if err := claimSlot(0, "statefile"); err != nil {
		return err
	}
	if o.HavePagesFile {
		if err := claimSlot(1, "pages_metadata"); err != nil {
			return err
		}
		if err := claimSlot(2, "pages_file"); err != nil {
			return err
		}
	}
	if len(o.SplitFSCheckpointPaths) > 0 {
		for i, name := range []string{"split_fs_manifest", "split_fs_multitar", "split_fs_pages_metadata", "split_fs_pages_file"} {
			if err := claimSlot(fsFilesStart+i, name); err != nil {
				return err
			}
		}
	}
	if o.MemoryGeneration != "" {
		if err := claimSlot(wantFiles-1, "memory_delta"); err != nil {
			return err
		}
	}
	seenSnapNames := make(map[string]struct{}, len(o.FilestoreSnapshot))
	seenSnapResources := make(map[checkpoint.ResourceID]struct{}, len(o.FilestoreSnapshot))
	for i := range o.FilestoreSnapshot {
		t := &o.FilestoreSnapshot[i]
		if err := claimSlot(t.FDIndex, fmt.Sprintf("filestore snapshot %d", i)); err != nil {
			return err
		}
		if !checkpoint.IsValidFilestoreArtifactName(t.Name) {
			return fmt.Errorf("invalid filestore snapshot target name %q at index %d", t.Name, i)
		}
		if _, dup := seenSnapNames[t.Name]; dup {
			return fmt.Errorf("duplicate filestore snapshot target name %q", t.Name)
		}
		seenSnapNames[t.Name] = struct{}{}
		if _, dup := seenSnapResources[t.ResourceID]; dup {
			return fmt.Errorf("duplicate filestore snapshot resource %+v", t.ResourceID)
		}
		seenSnapResources[t.ResourceID] = struct{}{}
	}
	if haveFilestoreSidecar {
		if err := claimSlot(o.FilestoreSidecarFDIndex, "filestore sidecar"); err != nil {
			return err
		}
	}
	if o.ResumePublish != nil {
		rp := o.ResumePublish
		if err := claimSlot(rp.ImageReceiptFDIndex, "image completion receipt"); err != nil {
			return err
		}
		if err := claimSlot(rp.SnapshotReceiptFDIndex, "snapshot completion receipt"); err != nil {
			return err
		}
		if rp.ExtentMode {
			if len(o.FilestoreSnapshot) != 1 || o.FilestoreSnapshot[0].ResourceID.Path != "/" || o.FilestoreSnapshot[0].Name != "filestore-0" {
				return fmt.Errorf("extent resume-publish completion receipts require a single root filestore-0 snapshot target")
			}
			if o.FilestoreSnapshot[0].SnapshotID == "" || o.FilestoreSnapshot[0].SnapshotID != rp.SnapshotID {
				return fmt.Errorf("extent resume-publish snapshot_id %q does not match filestore target %q", rp.SnapshotID, o.FilestoreSnapshot[0].SnapshotID)
			}
		} else {
			for i := range o.FilestoreSnapshot {
				if o.FilestoreSnapshot[i].SnapshotID != "" {
					return fmt.Errorf("non-extent resume-publish completion receipts cannot target extent snapshot %q", o.FilestoreSnapshot[i].SnapshotID)
				}
			}
		}
	}
	if len(usedSlots) != wantFiles {
		return fmt.Errorf("checkpoint FD layout claimed %d slots, expected %d", len(usedSlots), wantFiles)
	}

	if o.ResumePublish != nil {
		rp := o.ResumePublish
		// Dup image FDs before ReleaseFD transfers ownership so Sentry can
		// fstat exact finalized byte lengths after every writer closes.
		dupStatFile := func(fdIdx int, name string) (*os.File, error) {
			dupFD, err := unix.Dup(int(o.Files[fdIdx].Fd()))
			if err != nil {
				return nil, fmt.Errorf("duplicating FD %d (%s) for completion receipt: %w", fdIdx, name, err)
			}
			return saveOpts.OwnFilestoreFile(os.NewFile(uintptr(dupFD), name)), nil
		}
		imageStatFiles := make(map[string]*os.File, 4)
		f, err := dupStatFile(0, checkpointfiles.StateFileName)
		if err != nil {
			return err
		}
		imageStatFiles[checkpointfiles.StateFileName] = f
		if o.HavePagesFile {
			f, err := dupStatFile(1, checkpointfiles.PagesMetadataFileName)
			if err != nil {
				return err
			}
			imageStatFiles[checkpointfiles.PagesMetadataFileName] = f
			f, err = dupStatFile(2, checkpointfiles.PagesFileName)
			if err != nil {
				return err
			}
			imageStatFiles[checkpointfiles.PagesFileName] = f
		}
		if o.MemoryGeneration != "" {
			f, err := dupStatFile(wantFiles-1, "memory-delta.json")
			if err != nil {
				return err
			}
			imageStatFiles["memory-delta.json"] = f
		}
		saveOpts.ResumePublish = &checkpoint.ResumePublishTarget{
			CaptureID:                  rp.CaptureID,
			SandboxID:                  rp.SandboxID,
			ContainerID:                rp.ContainerID,
			ContainerCreatedAtUnixNano: rp.ContainerCreatedAtUnixNano,
			SandboxStartTimeUnixNano:   rp.SandboxStartTimeUnixNano,
			ExtentMode:                 rp.ExtentMode,
			ExtentPublisher:            rp.ExtentPublisher,
			SnapshotID:                 rp.SnapshotID,
			ImageStatFiles:             imageStatFiles,
			SnapshotStatFiles:          make(map[string]*os.File, len(o.FilestoreSnapshot)),
		}
	}

	if o.MemoryGeneration != "" {
		fd, err := o.ReleaseFD(wantFiles - 1)
		if err != nil {
			return err
		}
		saveOpts.MemoryDelta = fd.ReleaseToFile("memory-delta")
		saveOpts.MemoryGeneration = o.MemoryGeneration
		saveOpts.MemoryParent = o.MemoryParent
		saveOpts.SkipColdPages = o.SkipColdPages
	}
	// Save to the first provided stream.
	stateFile, err := o.ReleaseFD(0)
	if err != nil {
		return err
	}
	// Setting saveOpts.Destination/PagesMetadata/PagesFile transfers ownership
	// of the created object to saveOpts, even if we return a non-nil error.
	saveOpts.Destination = stateFile
	if o.HavePagesFile {
		pagesMetadataFile, err := o.ReleaseFD(1)
		if err != nil {
			return err
		}
		// //pkg/state/wire writes one byte at a time; buffer writes to
		// pagesMetadataFile to avoid making one syscall per write. For the
		// state file, this buffering is handled by statefile.NewWriter() =>
		// compressio.Writer or compressio.NewSimpleWriter().
		saveOpts.PagesMetadata = stateio.NewBufioWriteCloser(pagesMetadataFile)

		pagesFileFD, err := unix.Dup(int(o.Files[2].Fd()))
		if err != nil {
			return err
		}
		saveOpts.PagesFile = stateio.NewPagesFileFDWriterDefault(int32(pagesFileFD))
	}
	if len(o.SplitFSCheckpointPaths) > 0 {
		saveOpts.FSSaveOpts = &kernel.FSSaveOpts{
			RunscVersion: o.RunscVersion,
			Paths:        o.SplitFSCheckpointPaths[0].Paths,
		}
		manifestFile, err := o.ReleaseFD(fsFilesStart)
		if err != nil {
			return err
		}
		saveOpts.FSSaveOpts.ManifestFile = stateio.NewBufioWriteCloser(manifestFile)
		multiTarFile, err := o.ReleaseFD(fsFilesStart + 1)
		if err != nil {
			return err
		}
		saveOpts.FSSaveOpts.MultiTarFile = stateio.NewBufioWriteCloser(multiTarFile)
		pagesMetadataFile, err := o.ReleaseFD(fsFilesStart + 2)
		if err != nil {
			return err
		}
		saveOpts.FSSaveOpts.PagesMetadataFile = stateio.NewBufioWriteCloser(pagesMetadataFile)
		pagesFileFD, err := unix.Dup(int(o.Files[fsFilesStart+3].Fd()))
		if err != nil {
			return err
		}
		saveOpts.FSSaveOpts.PagesFile = stateio.NewPagesFileFDWriterDefault(int32(pagesFileFD))
	}
	for i := range o.FilestoreSnapshot {
		t := &o.FilestoreSnapshot[i]
		dest, err := o.ReleaseFD(t.FDIndex)
		if err != nil {
			return err
		}
		destFile := saveOpts.OwnFilestoreFile(dest.ReleaseToFile("filestore snapshot dest"))
		saveOpts.FilestoreSnapshots = append(saveOpts.FilestoreSnapshots, checkpoint.FilestoreSnapshot{
			SnapshotID: t.SnapshotID,
			AllowCopy:  t.AllowCopy,
			Transient:  t.AllowCopy && o.Resume,
			ID:         t.ResourceID,
			Name:       t.Name,
			Dest:       destFile,
		})
		if saveOpts.ResumePublish != nil {
			saveOpts.ResumePublish.SnapshotStatFiles[t.Name] = destFile
		}
	}
	if haveFilestoreSidecar {
		sidecar, err := o.ReleaseFD(o.FilestoreSidecarFDIndex)
		if err != nil {
			return err
		}
		sidecarFile := saveOpts.OwnFilestoreFile(sidecar.ReleaseToFile("filestore sidecar"))
		saveOpts.FilestoreSidecar = sidecarFile
	}
	if o.ResumePublish != nil {
		imgReceipt, err := o.ReleaseFD(o.ResumePublish.ImageReceiptFDIndex)
		if err != nil {
			return err
		}
		saveOpts.ResumePublish.ImageReceipt = imgReceipt.ReleaseToFile("image completion receipt")
		snapReceipt, err := o.ReleaseFD(o.ResumePublish.SnapshotReceiptFDIndex)
		if err != nil {
			return err
		}
		saveOpts.ResumePublish.SnapshotReceipt = snapReceipt.ReleaseToFile("snapshot completion receipt")
	}
	return nil
}

func setSaveOptsForCheckpointGofer(o *SaveOpts, saveOpts *state.SaveOpts) error {
	if gotFiles := len(o.Files); gotFiles != 1 {
		return fmt.Errorf("got %d files, wanted 1", gotFiles)
	}
	clientFD, err := unix.Dup(int(o.Files[0].Fd()))
	if err != nil {
		return fmt.Errorf("failed to dup checkpoint gofer client FD: %w", err)
	}
	clientSock, err := unet.NewSocket(clientFD)
	if err != nil {
		unix.Close(clientFD)
		return fmt.Errorf("failed to create unet.Socket for checkpoint gofer client FD: %w", err)
	}
	afc, err := stateipc.NewAsyncFileClient(urpc.NewClient(clientSock))
	if err != nil {
		return fmt.Errorf("failed to create stateipc client: %w", err)
	}
	defer afc.DecRef()

	stateFileAsync, err := afc.OpenWrite(checkpointfiles.StateFileName)
	if err != nil {
		return fmt.Errorf("failed to open state file: %w", err)
	}
	// Setting saveOpts.Destination/PagesMetadata/PagesFile transfers ownership
	// of the created object to saveOpts, even if we return a non-nil error.
	saveOpts.Destination, err = stateio.NewBufWriter(stateFileAsync /* transfers ownership */, 8<<20 /* size = 8 MiB */)
	if err != nil {
		return fmt.Errorf("failed to buffer state file: %w", err)
	}
	if o.HavePagesFile {
		pagesMetadataAsync, err := afc.OpenWrite(checkpointfiles.PagesMetadataFileName)
		if err != nil {
			return fmt.Errorf("failed to open pages metadata file: %w", err)
		}
		saveOpts.PagesMetadata, err = stateio.NewBufWriter(pagesMetadataAsync /* transfers ownership */, 8<<20 /* size = 8 MiB */)
		if err != nil {
			return fmt.Errorf("failed to buffer pages metadata file: %w", err)
		}
		saveOpts.PagesFile, err = afc.OpenWrite(checkpointfiles.PagesFileName)
		if err != nil {
			return fmt.Errorf("failed to open pages file: %w", err)
		}
	}
	return nil
}

// Save saves the running system.
func (s *State) Save(o *SaveOpts, _ *struct{}) (err error) {
	if len(o.SplitFSCheckpointPaths) > 0 {
		defer func() {
			s.Kernel.SignalAllFSSaveWaiters(err)
		}()
	}

	saveOpts, err := ConvertToStateSaveOpts(o)
	if err != nil {
		return err
	}
	defer saveOpts.Close()

	return s.SaveWithOpts(saveOpts, &o.ExecOpts)
}

// SaveWithOpts saves the running system with the given options.
func (s *State) SaveWithOpts(saveOpts *state.SaveOpts, execOpts *SaveRestoreExecOpts) error {
	if err := preSave(s.Kernel, saveOpts, execOpts); err != nil {
		return err
	}
	// Save consumes MemoryDelta. Only a successful save with a deferred
	// writer stages a candidate. The loader serializes the entire operation
	// with commit and discard, including the post-resume hooks.
	var staged string
	if saveOpts.DeferMemoryDeltaCommit && saveOpts.MemoryDelta != nil {
		staged = saveOpts.MemoryGeneration
	}
	if err := saveOpts.Save(s.Kernel.SupervisorContext(), s.Kernel, s.Watchdog); err != nil {
		return err
	}
	if saveOpts.Resume {
		return s.finishResume(staged, PostResume(s.Kernel, nil))
	}
	return nil
}

func (s *State) finishResume(staged string, resumeErr error) error {
	if resumeErr != nil && staged != "" {
		return errors.Join(resumeErr, s.Kernel.MemoryFile().DiscardPendingMemoryDelta(staged))
	}
	return resumeErr
}

// preSave is called before saving the kernel.
func preSave(k *kernel.Kernel, o *state.SaveOpts, execOpts *SaveRestoreExecOpts) error {
	if err := k.PrepareSave(k.SupervisorContext(), &kernel.SaveOpts{
		MemoryDelta:                    o.MemoryDelta,
		MemoryGeneration:               o.MemoryGeneration,
		MemoryParent:                   o.MemoryParent,
		SkipColdPages:                  o.SkipColdPages,
		DeferMemoryDeltaCommit:         o.DeferMemoryDeltaCommit,
		AppMFExcludeCommittedZeroPages: o.AppMFExcludeCommittedZeroPages,
		PrivateMFExternalContent:       o.PrivateMFExternalContent,
		FilestoreSnapshots:             o.FilestoreSnapshots,
		FilestoreSidecar:               o.FilestoreSidecar,
		ResumePublish:                  o.ResumePublish,
		Resume:                         o.Resume,
	}, o.PagesMetadata != nil && o.PagesFile != nil, o.FSSaveOpts); err != nil {
		return err
	}

	if err := preSaveTPU(k); err != nil {
		return err
	}

	if execOpts.Argv != "" {
		argv := strings.Split(execOpts.Argv, " ")
		if err := ConfigureSaveRestoreExec(k, argv, execOpts.Timeout, execOpts.ContainerID); err != nil {
			return fmt.Errorf("failed to configure save/restore binary: %w", err)
		}
		if err := SaveRestoreExec(k, SaveRestoreExecSave); err != nil {
			return fmt.Errorf("failed to exec save/restore binary: %w", err)
		}
	}
	return preSaveCuda(k, o)
}

// PostResume is called after resuming the kernel.
//
// Precondition: The kernel should be running.
func PostResume(k *kernel.Kernel, timeline *timing.Timeline) error {
	if k.IsPaused() {
		// The kernel is still paused (double-pause can happen with Docker which
		// calls pause first and then checkpoint command). The final resume command
		// will invoke save/restore binary if necessary.
		return nil
	}
	if k.TaskSet().IsExiting() {
		// This can occur when kernel is saved with control.SaveOpts.Resume=false.
		// We can not invoke the save/restore binary on such a kernel.
		return nil
	}
	if err := SaveRestoreExec(k, SaveRestoreExecResume); err != nil {
		return fmt.Errorf("failed to wait for save/restore binary: %w", err)
	}

	if err := postResumeTPU(k); err != nil {
		return err
	}

	return postResumeCuda(k, timeline)
}

// PostRestore is called after restoring the kernel.
//
// Precondition: The kernel should be running.
func PostRestore(k *kernel.Kernel, timeline *timing.Timeline) error {
	if k.IsPaused() {
		// The kernel is still paused (double-pause can happen with Docker which
		// calls pause first and then checkpoint command). The final resume command
		// will invoke cuda-checkpoint if necessary.
		return nil
	}
	if k.TaskSet().IsExiting() {
		// This can occur when kernel is saved with control.SaveOpts.Resume=false.
		// We can not invoke cuda-checkpoint on such a kernel.
		return nil
	}
	if err := SaveRestoreExec(k, SaveRestoreExecRestore); err != nil {
		return fmt.Errorf("failed to wait for save/restore binary: %w", err)
	}

	if err := postRestoreTPU(k); err != nil {
		return err
	}

	return postRestoreCuda(k, timeline)
}

// SaveRestoreExec creates a new process that executes the save/restore
// binary specified by k.SaveRestoreExecConfig and waits for it to finish.
//
// Precondition: The kernel should be running; k.SetSaveRestoreExecConfig should
// be setup with an argv, otherwise this function is a no-op.
func SaveRestoreExec(k *kernel.Kernel, mode SaveRestoreExecMode) error {
	if k.SaveRestoreExecConfig == nil {
		return nil
	}

	leader := k.SaveRestoreExecConfig.LeaderTask
	argv := k.SaveRestoreExecConfig.Argv
	timeout := k.SaveRestoreExecConfig.Timeout
	sctx := k.SupervisorContext()
	contID := leader.ContainerID()
	mntns := leader.MountNamespace()
	if mntns == nil || !mntns.TryIncRef() {
		log.Warningf("PID %d in container %q has exited, skipping save/restore exec for it", leader.ThreadGroup().ID(), contID)
		return nil
	}
	root := mntns.Root(sctx)
	cu := cleanup.Make(func() {
		root.DecRef(sctx)
	})
	defer cu.Clean()
	ctx := vfs.WithRoot(sctx, root)
	cu.Add(func() {
		mntns.DecRef(ctx)
	})

	fdTable := k.NewFDTable()
	cu.Add(func() {
		fdTable.DecRef(sctx)
	})
	var execOut *fdcollector.Agent
	rfd, wfd, err := pipefs.NewConnectedPipeFDs(ctx, k.PipeMount(), 0 /* flags */)
	if err != nil {
		log.Warningf("Failed to create stdout/stderr pipe for %s: %v", argv[0], err)
	} else {
		if _, err := fdTable.NewFDAt(ctx, 1, wfd, kernel.FDFlags{}); err != nil {
			log.Warningf("Failed to make pipe stdout for %s: %v", argv[0], err)
		}
		if _, err := fdTable.NewFDAt(ctx, 2, wfd, kernel.FDFlags{}); err != nil {
			log.Warningf("Failed to make pipe stderr for %s: %v", argv[0], err)
		}
		wfd.DecRef(ctx)
		execOut = fdcollector.NewAgent(ctx, rfd, argv[0]) // transfers ownership of rfd
		cu.Add(execOut.Stop)
	}
	// TODO(b/419041893): Support running the save/restore binary with container
	// env vars without relying on the Saver().
	var envv []string
	if k.Saver() != nil {
		contName := k.ContainerName(contID)
		envv = k.Saver().SpecEnviron(contName)
	}

	proc := Proc{
		Kernel: k,
	}
	execArgs := ExecArgs{
		Filename:       argv[0],
		Argv:           argv,
		Envv:           append(envv, fmt.Sprintf("%s=%s", saveRestoreExecEnvVar, mode)),
		ContainerID:    contID,
		MountNamespace: mntns,
		PIDNamespace:   leader.PIDNamespace(),
		Limits:         limits.NewLimitSet(),
		FDTable:        fdTable,
	}
	tg, _, _, err := ExecAsync(&proc, &execArgs)
	if err != nil {
		return fmt.Errorf("failed to exec save/restore binary: %w", err)
	}

	waitC := make(chan struct{})
	go func() {
		tg.WaitExited()
		waitC <- struct{}{}
	}()
	select {
	case <-waitC:
		if tg.ExitStatus() != 0 {
			return fmt.Errorf("%v exited with non-zero status %d", argv[0], tg.ExitStatus())
		}
	case <-time.After(timeout):
		tg.SendSignal(&linux.SignalInfo{Signo: int32(linux.SIGKILL)})
		return fmt.Errorf("%s timed out after %v", argv[0], timeout)
	}
	log.Debugf("save/restore binary %s output: %s", argv[0], execOut.String())
	return nil
}

// ConfigureSaveRestoreExec sets the configuration for the save/restore binary.
// If containerID is empty, the global init process will be used for the
// save/restore binary's leader task.
//
// A previously stored configuration is replaced: a sandbox may be
// checkpointed repeatedly, and the configuration also survives in the kernel
// state across a restore. The leader task is always resolved anew, since a
// task stored by an earlier call may have exited.
func ConfigureSaveRestoreExec(k *kernel.Kernel, argv []string, timeout time.Duration, containerID string) error {
	leader, err := findContainerInitProcess(k, containerID)
	if err != nil {
		return err
	}
	k.SaveRestoreExecConfig = &kernel.SaveRestoreExecConfig{
		Argv:       argv,
		Timeout:    timeout,
		LeaderTask: leader,
	}
	return nil
}

// findContainerInitProcess finds the init process (root of execution) associated with
// the given containerID. If containerID is empty, the global init process is returned.
func findContainerInitProcess(k *kernel.Kernel, containerID string) (*kernel.Task, error) {
	if containerID == "" {
		init := k.GlobalInit()
		if init == nil {
			return nil, fmt.Errorf("sandbox has no global init process")
		}
		return init.Leader(), nil
	}
	// To find the init process of a container, we look for the process with no
	// parent (root of execution) that is not an exec process.
	for _, tg := range k.RootPIDNamespace().ThreadGroups() {
		if leader := tg.Leader(); leader.Parent() == nil && leader.Origin != kernel.OriginExec && leader.ContainerID() == containerID {
			return leader, nil
		}
	}
	return nil, fmt.Errorf("failed to find process associated with container %s", containerID)
}
