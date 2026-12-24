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

// Package state provides high-level state wrappers.
package state

import (
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/sentry/checkpoint"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/state/stateio"
	"gvisor.dev/gvisor/pkg/sentry/watchdog"
	"gvisor.dev/gvisor/pkg/state/statefile"
)

var previousMetadata map[string]string

const (
	// GvisorCPUUsageKey is the metadata key to store and retrieve CPU time usage
	// across save restore.
	GvisorCPUUsageKey = "gvisor_cpu_usage"
	// GvisorWallTimeKey is the metadata key to store and retrieve wall time
	// across save restore.
	GvisorWallTimeKey = "gvisor_wall_time"
)

// SaveOpts contains save-related options.
type SaveOpts struct {
	MemoryDelta                    io.WriteCloser
	MemoryGeneration, MemoryParent string
	SkipColdPages                  bool
	DeferMemoryDeltaCommit         bool
	// Destination is the save target.
	Destination io.Writer

	// PagesMetadata is the file into which MemoryFile metadata is stored if
	// PagesMetadata is non-nil. Otherwise this content is stored in Destination.
	PagesMetadata io.WriteCloser

	// PagesFile is the file in which all MemoryFile pages are stored if
	// PagesFile is non-nil. Otherwise this content is stored in Destination.
	PagesFile stateio.AsyncWriter

	// Key is used to enable state integrity check.
	Key []byte

	// Metadata is save metadata.
	Metadata map[string]string

	// AppMFExcludeCommittedZeroPages is the value of
	// pgalloc.SaveOpts.ExcludeCommittedZeroPages for the application memory
	// file.
	AppMFExcludeCommittedZeroPages bool

	// PrivateMFExternalContent is the value of
	// pgalloc.SaveOpts.ExternalContent for private (disk-backed) MemoryFiles.
	// If true, their page contents are not saved; the backing host files must
	// be captured out-of-band and adopted on restore.
	PrivateMFExternalContent bool

	// FilestoreSnapshots, if non-empty, requests in-window snapshots of the
	// private MemoryFiles: inside the save freeze window (after Pause, before
	// memory-file metadata serialization), each MemoryFile identified by ID
	// has its backing file copied to Dest. This makes the snapshot and the
	// saved metadata describe the same instant, so it is correct even with
	// Resume (leave-running). Name is the artifact file name recorded in the
	// sidecar. The type lives in pkg/sentry/checkpoint to avoid an import
	// cycle with pkg/sentry/kernel.
	FilestoreSnapshots []checkpoint.FilestoreSnapshot

	// FilestoreSidecar, if non-nil, receives a JSON manifest describing the
	// FilestoreSnapshots artifacts (names, resource IDs, sizes, sampled
	// fingerprints) written after all required checkpoint writers close.
	FilestoreSidecar io.Writer

	// ResumePublish, if non-nil, requests Sentry-authored completion receipts
	// in both directories after all required writers close and FilestoreSidecar
	// is written.
	ResumePublish *checkpoint.ResumePublishTarget

	// Only descriptors explicitly transferred by the control RPC are owned.
	filestoreFiles []*os.File

	// Resume indicates if the statefile is used for save-resume.
	Resume bool

	// Autosave indicates if the statefile is used for autosave.
	Autosave bool

	// StartTime stores the start time of the sandbox.
	StartTime time.Time

	// CudaCheckpointPath is the path to the cuda-checkpoint binary.
	CudaCheckpointPath string

	// CudaCheckpointSequential indicates whether cuda-checkpoint should be run
	// sequentially (rather than in parallel).
	CudaCheckpointSequential bool

	// FSSaveOpts contains options for filesystem checkpoint. If non-nil, we
	// should split filesystem to separate pages from the full checkpoint.
	FSSaveOpts *kernel.FSSaveOpts
}

// OwnFilestoreFile transfers a donated snapshot or sidecar file to opts.
func (opts *SaveOpts) OwnFilestoreFile(f *os.File) *os.File {
	opts.filestoreFiles = append(opts.filestoreFiles, f)
	return f
}

// Close releases resources owned by opts.
func (opts *SaveOpts) Close() error {
	var err error
	for _, f := range opts.filestoreFiles {
		err = errors.Join(err, f.Close())
	}
	opts.filestoreFiles = nil
	opts.FilestoreSnapshots = nil
	opts.FilestoreSidecar = nil
	if opts.ResumePublish != nil {
		if opts.ResumePublish.ImageReceipt != nil {
			err = errors.Join(err, opts.ResumePublish.ImageReceipt.Close())
			opts.ResumePublish.ImageReceipt = nil
		}
		if opts.ResumePublish.SnapshotReceipt != nil {
			err = errors.Join(err, opts.ResumePublish.SnapshotReceipt.Close())
			opts.ResumePublish.SnapshotReceipt = nil
		}
		opts.ResumePublish = nil
	}
	if opts.MemoryDelta != nil {
		err = errors.Join(err, opts.MemoryDelta.Close())
		opts.MemoryDelta = nil
	}
	if c, ok := opts.Destination.(io.Closer); ok {
		err = errors.Join(err, c.Close())
		opts.Destination = nil
	}
	if opts.PagesMetadata != nil {
		err = errors.Join(err, opts.PagesMetadata.Close())
		opts.PagesMetadata = nil
	}
	if opts.PagesFile != nil {
		err = errors.Join(err, opts.PagesFile.Close())
		opts.PagesFile = nil
	}
	if opts.FSSaveOpts != nil {
		err = errors.Join(err, opts.FSSaveOpts.Close())
	}
	return err
}

// Save saves the system state.
func (opts *SaveOpts) Save(ctx context.Context, k *kernel.Kernel, w *watchdog.Watchdog) error {
	t, err := CPUTime()
	if err != nil {
		log.Warningf("Error getting cpu time: %v", err)
	}
	log.Infof("Before save CPU usage: %s", t.String())

	// Get the current time before save to calculate wall time.
	var wt time.Duration
	curTime := time.Now()
	if opts.StartTime.IsZero() {
		log.Warningf("Cannot calculate wall time as start time is not available")
	} else {
		wt = curTime.Sub(opts.StartTime)
		log.Infof("Before save wall time: %s", wt.String())
	}

	log.Infof("Sandbox save started, pausing all tasks.")
	pauseStart := time.Now()
	k.Pause()
	k.ReceiveTaskStates()
	defer func() {
		k.Unpause()
		log.Infof("Tasks resumed after save. pause=%s generation=%q", time.Since(pauseStart), opts.MemoryGeneration)
	}()

	w.Stop()
	defer w.Start()

	// Supplement the metadata.
	if opts.Metadata == nil {
		opts.Metadata = make(map[string]string)
	}
	if previousMetadata != nil {
		// Update CPU time and wall time based on the previous runs.
		p, err := time.ParseDuration(previousMetadata[GvisorCPUUsageKey])
		if err != nil {
			log.Warningf("Error parsing previous runs' cpu time: %v", err)
		}
		t += p

		w, err := time.ParseDuration(previousMetadata[GvisorWallTimeKey])
		if err != nil {
			log.Warningf("Error parsing previous runs' wall time: %v", err)
		}
		wt += w
	}
	opts.Metadata[GvisorCPUUsageKey] = t.String()
	if wt != 0 {
		opts.Metadata[GvisorWallTimeKey] = wt.String()
	}
	addSaveMetadata(opts.Metadata)

	// A tracked stopping checkpoint still needs the live sandbox if any
	// capture writer fails. Serialize without removing NICs or disconnecting
	// sockets, as for an online save. Stop only after SaveTo has completed
	// all writers, including the receipts and final sidecar.
	tracked := opts.MemoryGeneration != ""

	// Open the statefile.
	wc, err := statefile.NewWriter(opts.Destination, opts.Key, opts.Metadata) // transfers ownership of opts.Destination to wc if err == nil
	if err != nil {
		err = fmt.Errorf("statefile.NewWriter failed: %w", err)
	} else {
		opts.Destination = nil
		// Save the kernel.
		err = k.SaveTo(ctx, wc, opts.PagesMetadata, opts.PagesFile, &kernel.SaveOpts{
			MemoryDelta: opts.MemoryDelta, MemoryGeneration: opts.MemoryGeneration, MemoryParent: opts.MemoryParent, SkipColdPages: opts.SkipColdPages,
			DeferMemoryDeltaCommit:         opts.DeferMemoryDeltaCommit,
			AppMFExcludeCommittedZeroPages: opts.AppMFExcludeCommittedZeroPages,
			PrivateMFExternalContent:       opts.PrivateMFExternalContent,
			FilestoreSnapshots:             opts.FilestoreSnapshots,
			FilestoreSidecar:               opts.FilestoreSidecar,
			ResumePublish:                  opts.ResumePublish,
			Resume:                         opts.Resume || tracked,
		}, opts.FSSaveOpts) // transfers ownership of wc, opts.PagesMetadata, opts.PagesFile, opts.FSSaveOpts
		opts.MemoryDelta = nil
		opts.PagesMetadata = nil
		opts.PagesFile = nil
		opts.FSSaveOpts = nil
	}

	t1, _ := CPUTime()
	log.Infof("Save CPU usage: %s", (t1 - t).String())
	if err == nil {
		log.Infof("Save succeeded: exiting...")
		k.SetSaveSuccess(opts.Autosave)
	} else if tracked {
		// A failed attempt is not the terminal save status of this kernel.
		log.Warningf("Incremental capture failed, resuming sandbox: %v", err)
	} else {
		log.Warningf("Save failed: exiting... %v", err)
		k.SetSaveError(err)
	}
	if opts.Resume || (tracked && err != nil) {
		k.BeforeResume(ctx)
	} else {
		// Kill the sandbox.
		k.Kill(linux.WaitStatusExit(0))
	}
	return err
}

// NewStatefileReader returns the statefile's metadata and a reader for it.
// The ownership of source is transferred to the returned reader.
//
// Callers that use the data must call Verify on the reader when they stop
// reading. See statefile.Reader.
func NewStatefileReader(source io.ReadCloser, key []byte) (statefile.Reader, map[string]string, error) {
	r, m, err := statefile.NewReader(source, key)
	if err != nil {
		return nil, nil, fmt.Errorf("statefile.NewReader failed: %w", err)
	}
	previousMetadata = m
	return r, m, nil
}
