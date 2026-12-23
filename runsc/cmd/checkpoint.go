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

package cmd

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/google/subcommands"
	specs "github.com/opencontainers/runtime-spec/specs-go"
	"gvisor.dev/gvisor/pkg/sentry/control"
	"gvisor.dev/gvisor/pkg/state/statefile"
	"gvisor.dev/gvisor/runsc/cmd/util"
	"gvisor.dev/gvisor/runsc/config"
	"gvisor.dev/gvisor/runsc/container"
	"gvisor.dev/gvisor/runsc/flag"
	"gvisor.dev/gvisor/runsc/sandbox"
)

// Checkpoint implements subcommands.Command for the "checkpoint" command.
type Checkpoint struct {
	containerLoader
	imagePath                 string
	leaveRunning              bool
	compression               CheckpointCompression
	excludeCommittedZeroPages bool
	skipFilestorePages        bool
	memoryGeneration          string
	copySources               string
	memoryParent              string
	skipColdPages             bool
	filestoreSnapshotDir      string
	extentSnapshot            bool
	extentPublisher           string
	resumePublish             bool
	cudaCheckpointPath        string
	cudaCheckpointSequential  bool
	saveRestoreExecArgv       string
	saveRestoreExecTimeout    time.Duration
	splitFSCheckpointPaths    pathVar
	workPath                  string

	// direct indicates whether O_DIRECT should be used for writing the
	// checkpoint pages file. It bypasses the kernel page cache. It is beneficial
	// if the checkpoint files are not expected to be read again on this host.
	// For example, if the checkpoint files will be stored on a network block
	// device, which will be detached after the checkpoint is done.
	direct bool
}

// Name implements subcommands.Command.Name.
func (*Checkpoint) Name() string {
	return "checkpoint"
}

// Synopsis implements subcommands.Command.Synopsis.
func (*Checkpoint) Synopsis() string {
	return "checkpoint current state of container (experimental)"
}

// Usage implements subcommands.Command.Usage.
func (*Checkpoint) Usage() string {
	return "checkpoint [flags] <container id> - save current state of container.\n"
}

// SetFlags implements subcommands.Command.SetFlags.
func (c *Checkpoint) SetFlags(f *flag.FlagSet) {
	f.StringVar(&c.imagePath, "image-path", "", "directory path to saved container image")
	f.BoolVar(&c.leaveRunning, "leave-running", false, "restart the container after checkpointing")
	f.Var(newCheckpointCompressionValue(statefile.CompressionLevelDefault, &c.compression), "compression", "compress checkpoint image on disk. Values: none|flate-best-speed.")
	f.BoolVar(&c.excludeCommittedZeroPages, "exclude-committed-zero-pages", false, "exclude committed zero-filled pages from checkpoint")
	f.StringVar(&c.copySources, "copy-sources", "", "JSON descriptor bindings from the immutable image provider (automatic checkpoints only)")
	f.StringVar(&c.memoryGeneration, "memory-generation", "", "capture a tracked split memory image with this unique generation ID")
	f.BoolVar(&c.skipColdPages, "skip-cold-pages", true, "during tracked capture, leave inherited pages on the parent without reading them")
	f.StringVar(&c.memoryParent, "memory-parent", "", "Generation ID of the last committed complete pages.img.")
	f.BoolVar(&c.skipFilestorePages, "skip-filestore-pages", false, "skip saving page contents of private (disk-backed) MemoryFiles; only segment metadata is saved and the backing host filestore files must be captured out-of-band and adopted on restore (experimental)")
	f.StringVar(&c.filestoreSnapshotDir, "filestore-snapshot-dir", "", "directory in which reflink (FICLONE) snapshots of the writable-layer filestores are written inside the checkpoint's freeze window, together with a filestores.json artifact manifest. Requires --skip-filestore-pages, a fresh (empty) directory, and a reflink-capable filesystem (e.g. XFS); valid with --leave-running (snapshots and metadata describe the same instant). Restores adopt the directory via --filestore-adopt-dir (experimental)")
	f.StringVar(&c.extentPublisher, "filestore-extent-publisher", "external", "extent consumer: external (e.g. sandboxd, supports tracked memory) or standalone (extent_publish.py, complete memory and flat origin only)")
	f.BoolVar(&c.extentSnapshot, "filestore-extent-snapshot", false, "capture local ownership ranges for asynchronous adjacent XFS snapshot comparison")
	f.BoolVar(&c.resumePublish, "resume-publish", false, "complete host-side filestore manifest publication for an already-stopped checkpoint capture without contacting the sandbox")
	f.BoolVar(&c.direct, "direct", false, "use O_DIRECT for writing checkpoint pages file")
	f.StringVar(&c.cudaCheckpointPath, "cuda-checkpoint-path", "", "path to the cuda-checkpoint binary in the container")
	f.BoolVar(&c.cudaCheckpointSequential, "cuda-checkpoint-sequential", false, "run cuda-checkpoint sequentially in the container")
	f.StringVar(&c.saveRestoreExecArgv, "save-restore-exec-argv", "", "argv (split by spaces) for a save/restore binary that's automatically executed in the sandbox before saving and after restoring. If the execution fails, the save/restore process will fail.")
	f.DurationVar(&c.saveRestoreExecTimeout, "save-restore-exec-timeout", control.DefaultSaveRestoreExecTimeout, "timeout for the binary pointed to by save-restore-exec-argv.")
	f.Var(&c.splitFSCheckpointPaths, "fs-checkpoint-paths", `[<prefix>=][<container>:]<path> target to include in the filesystem checkpoint (can be repeated). <prefix> defaults to "fs". The files are written to --image-path as <prefix>_*, or into a <prefix>/ subdirectory if <prefix> ends with "/". Paths containing "=" require an explicit prefix. For capturing all of tmpfs, the path should be "all-tmpfs".`)

	// Unimplemented flags necessary for compatibility with docker.
	f.StringVar(&c.workPath, "work-path", "", "ignored")
}

func (c *Checkpoint) loadOpts() container.LoadOpts {
	if c.resumePublish {
		return container.LoadOpts{SkipCheck: true}
	}
	return container.LoadOpts{ReadOnly: true}
}

func (c *Checkpoint) validateConsistentPaths() error {
	if c.imagePath != "" {
		cleanImgPath, err := sandbox.ValidateConsistentDirPath(c.imagePath)
		if err != nil {
			return fmt.Errorf("checking image directory %q: %w", c.imagePath, err)
		}
		c.imagePath = cleanImgPath
	}
	if c.filestoreSnapshotDir != "" {
		cleanSnapDir, err := sandbox.ValidateConsistentDirPath(c.filestoreSnapshotDir)
		if err != nil {
			return fmt.Errorf("checking filestore snapshot directory %q: %w", c.filestoreSnapshotDir, err)
		}
		c.filestoreSnapshotDir = cleanSnapDir
	}
	return nil
}

// FetchSpec implements util.SubCommand.FetchSpec.
func (c *Checkpoint) FetchSpec(conf *config.Config, f *flag.FlagSet) (string, *specs.Spec, error) {
	cont, err := c.loadContainer(conf, f, c.loadOpts())
	if err != nil {
		return "", nil, fmt.Errorf("loading container: %w", err)
	}
	return cont.ID, cont.Spec, nil
}

func (c *Checkpoint) validateResumePublish(f *flag.FlagSet) error {
	if c.imagePath == "" {
		return fmt.Errorf("--resume-publish requires --image-path")
	}
	if c.filestoreSnapshotDir == "" {
		return fmt.Errorf("--resume-publish requires --filestore-snapshot-dir")
	}
	if f != nil {
		var badFlag string
		f.Visit(func(fl *flag.Flag) {
			if badFlag != "" {
				return
			}
			switch fl.Name {
			case "resume-publish", "image-path", "filestore-snapshot-dir", "filestore-extent-snapshot", "skip-filestore-pages":
			default:
				badFlag = fl.Name
			}
		})
		if badFlag != "" {
			return fmt.Errorf("--resume-publish cannot be combined with --%s", badFlag)
		}
	}
	if c.leaveRunning {
		return fmt.Errorf("--resume-publish cannot be combined with --leave-running")
	}
	if c.workPath != "" {
		return fmt.Errorf("--resume-publish cannot be combined with --work-path")
	}
	if c.direct {
		return fmt.Errorf("--resume-publish cannot be combined with --direct")
	}
	if c.excludeCommittedZeroPages {
		return fmt.Errorf("--resume-publish cannot be combined with --exclude-committed-zero-pages")
	}
	if c.memoryGeneration != "" || c.memoryParent != "" {
		return fmt.Errorf("--resume-publish cannot be combined with --memory-generation or --memory-parent")
	}
	if c.cudaCheckpointPath != "" || c.cudaCheckpointSequential {
		return fmt.Errorf("--resume-publish cannot be combined with cuda-checkpoint flags")
	}
	if c.saveRestoreExecArgv != "" {
		return fmt.Errorf("--resume-publish cannot be combined with --save-restore-exec-argv")
	}
	if len(c.splitFSCheckpointPaths) > 0 {
		return fmt.Errorf("--resume-publish cannot be combined with --fs-checkpoint-paths")
	}
	return nil
}

// Execute implements subcommands.Command.Execute.
func (c *Checkpoint) Execute(_ context.Context, f *flag.FlagSet, args ...any) subcommands.ExitStatus {
	if f.NArg() != 1 {
		f.Usage()
		return subcommands.ExitUsageError
	}

	conf := args[0].(*config.Config)

	if c.resumePublish {
		if err := c.validateResumePublish(f); err != nil {
			util.Fatalf("%v", err)
		}
		if err := c.validateConsistentPaths(); err != nil {
			util.Fatalf("%v", err)
		}
		cont, err := c.loadContainer(conf, f, c.loadOpts())
		if err != nil {
			util.Fatalf("loading container: %v", err)
		}
		opts := sandbox.CheckpointOpts{
			ExtentSnapshot:       c.extentSnapshot,
			FilestoreSnapshotDir: c.filestoreSnapshotDir,
		}
		if err := cont.ResumeCheckpointPublish(c.imagePath, opts); err != nil {
			util.Fatalf("checkpoint resume-publish failed: %v", err)
		}
		return subcommands.ExitSuccess
	}

	if err := c.validateConsistentPaths(); err != nil {
		util.Fatalf("%v", err)
	}

	cont, err := c.loadContainer(conf, f, c.loadOpts())
	if err != nil {
		util.Fatalf("loading container: %v", err)
	}

	if c.imagePath == "" {
		util.Fatalf("image-path flag must be provided")
	}

	if err := os.MkdirAll(c.imagePath, 0755); err != nil {
		util.Fatalf("making directories at path provided: %v", err)
	}

	if c.extentSnapshot && (c.filestoreSnapshotDir == "" || !c.skipFilestorePages) {
		util.Fatalf("--filestore-extent-snapshot requires --filestore-snapshot-dir and --skip-filestore-pages")
	}
	opts := sandbox.CheckpointOpts{
		CopySources:      c.copySources,
		MemoryGeneration: c.memoryGeneration, MemoryParent: c.memoryParent, SkipColdPages: c.skipColdPages,
		ExtentSnapshot:             c.extentSnapshot,
		ExtentPublisher:            c.extentPublisher,
		Compression:                c.compression.Level(),
		Resume:                     c.leaveRunning,
		Direct:                     c.direct,
		ExcludeCommittedZeroPages:  c.excludeCommittedZeroPages,
		SkipFilestorePages:         c.skipFilestorePages,
		FilestoreSnapshotDir:       c.filestoreSnapshotDir,
		CudaCheckpointPath:         c.cudaCheckpointPath,
		CudaCheckpointSequential:   c.cudaCheckpointSequential,
		SaveRestoreExecArgv:        c.saveRestoreExecArgv,
		SaveRestoreExecTimeout:     c.saveRestoreExecTimeout,
		SaveRestoreExecContainerID: cont.ID,
		SplitFSCheckpointPaths:     []string(c.splitFSCheckpointPaths),
	}

	if err := cont.Checkpoint(conf, c.imagePath, opts); err != nil {
		util.Fatalf("checkpoint failed: %v", err)
	}

	return subcommands.ExitSuccess
}

// CheckpointCompression represents checkpoint image writer behavior. The
// default behavior is to compress because the default behavior used to be to
// always compress.
type CheckpointCompression statefile.CompressionLevel

func newCheckpointCompressionValue(val statefile.CompressionLevel, p *CheckpointCompression) *CheckpointCompression {
	*p = CheckpointCompression(val)
	return (*CheckpointCompression)(p)
}

// Set implements flag.Value.
func (g *CheckpointCompression) Set(v string) error {
	t, err := statefile.CompressionLevelFromString(v)
	if err != nil {
		return fmt.Errorf("invalid checkpoint compression type %q", v)
	}

	*g = CheckpointCompression(t)

	return nil
}

// Get implements flag.Getter.
func (g *CheckpointCompression) Get() any {
	return *g
}

// String implements flag.Value.
func (g CheckpointCompression) String() string {
	return string(g)
}

// Level returns corresponding statefile.CompressionLevel value.
func (g CheckpointCompression) Level() statefile.CompressionLevel {
	return statefile.CompressionLevel(g)
}
