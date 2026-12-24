// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package kernel

import (
	"fmt"
	"sort"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/sentry/checkpoint"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/tmpfs"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
)

// ValidateSave validates checkpoint options against the live kernel's dirty
// tracking state and mounted private filestores before state.SaveOpts.Save
// pauses or stops the sandbox. It is read-only and has no side effects.
func (k *Kernel) ValidateSave(ctx context.Context, opts *SaveOpts, havePagesFile bool, fsOpts *FSSaveOpts) error {
	return k.validateSave(ctx, opts, havePagesFile, fsOpts, false)
}

// PrepareSave validates the complete request before starting any writeback.
// An online first capture can have a large dirty upper. Flush the accumulated
// writes before pausing tasks so that FICLONE waits only for recent writes.
func (k *Kernel) PrepareSave(ctx context.Context, opts *SaveOpts, havePagesFile bool, fsOpts *FSSaveOpts) error {
	return k.validateSave(ctx, opts, havePagesFile, fsOpts, true)
}

func (k *Kernel) validateSave(ctx context.Context, opts *SaveOpts, havePagesFile bool, fsOpts *FSSaveOpts, prepare bool) error {
	if opts == nil {
		return nil
	}
	if opts.MemoryDelta != nil || opts.MemoryGeneration != "" {
		if !havePagesFile || k.mf == nil || !k.mf.DirtyTrackingEnabled() {
			return fmt.Errorf("memory delta requires tracked split pages")
		}
		if opts.MemoryGeneration == "" || opts.MemoryGeneration == opts.MemoryParent {
			return fmt.Errorf("invalid memory delta request")
		}
	} else if opts.SkipColdPages {
		return fmt.Errorf("cold passthrough requires split pages and an output mapping")
	}

	fss := k.vfs.GetFilesystems()
	defer func() {
		for _, fs := range fss {
			fs.DecRef(ctx)
		}
	}()
	privateMFs := make(map[checkpoint.ResourceID]*pgalloc.MemoryFile)
	for _, fs := range fss {
		mf := tmpfs.MemoryFileOf(fs)
		if mf == nil {
			continue
		}
		rid := mf.ResourceID()
		if !rid.Ok() {
			continue
		}
		if _, dup := privateMFs[rid]; dup {
			return fmt.Errorf("memory file for %q already exists in CtxMemoryFileMap", rid)
		}
		privateMFs[rid] = mf
	}

	targeted := make(map[checkpoint.ResourceID]checkpoint.FilestoreSnapshot, len(opts.FilestoreSnapshots))
	if len(opts.FilestoreSnapshots) > 0 || opts.FilestoreSidecar != nil {
		if !opts.PrivateMFExternalContent {
			return fmt.Errorf("filestore snapshots require --skip-filestore-pages")
		}
		for _, s := range opts.FilestoreSnapshots {
			if _, dup := targeted[s.ID]; dup {
				return fmt.Errorf("duplicate filestore snapshot target %+v", s.ID)
			}
			targeted[s.ID] = s
		}
		for rid := range privateMFs {
			if _, ok := targeted[rid]; !ok {
				return fmt.Errorf("filestore snapshot targets do not cover private memory file %+v (checkpoint would be unrestorable); the caller's mount enumeration is inconsistent with the sandbox's", rid)
			}
		}
		for _, s := range opts.FilestoreSnapshots {
			mf := privateMFs[s.ID]
			if mf == nil {
				return fmt.Errorf("filestore snapshot target %+v has no matching private memory file; the caller's mount enumeration is inconsistent with the sandbox's", s.ID)
			}
			if mf.File() == nil {
				return fmt.Errorf("snapshotting filestore %+v failed: MemoryFile %p has no backing file to snapshot", s.ID, mf)
			}
			if s.Dest == nil {
				return fmt.Errorf("snapshotting filestore %+v failed: nil destination file", s.ID)
			}
			var srcSt, dstSt unix.Stat_t
			if err := unix.Fstat(int(mf.File().Fd()), &srcSt); err != nil {
				return fmt.Errorf("snapshotting filestore %+v failed: stating backing file: %w", s.ID, err)
			}
			if err := unix.Fstat(int(s.Dest.Fd()), &dstSt); err != nil {
				return fmt.Errorf("snapshotting filestore %+v failed: stating snapshot destination: %w", s.ID, err)
			}
			if srcSt.Dev == dstSt.Dev && srcSt.Ino == dstSt.Ino {
				return fmt.Errorf("snapshot target aliases its live filestore")
			}
			if srcSt.Dev != dstSt.Dev && !s.AllowCopy {
				return fmt.Errorf("snapshotting filestore %+v failed: destination is on a different filesystem from backing file: %w", s.ID, unix.EXDEV)
			}
			if s.SnapshotID != "" && !mf.UsesLazyFilestore() {
				return fmt.Errorf("snapshotting filestore %+v failed: extent snapshot requires a lazy filestore origin", s.ID)
			}
		}
	}

	for rid, mf := range privateMFs {
		if mf.UsesLazyFilestore() {
			if !opts.PrivateMFExternalContent {
				return fmt.Errorf("lazy filestore checkpoint requires --skip-filestore-pages and --filestore-snapshot-dir")
			}
			if _, ok := targeted[rid]; !ok {
				return fmt.Errorf("lazy filestore checkpoint requires --skip-filestore-pages and --filestore-snapshot-dir")
			}
			if fsOpts != nil {
				return fmt.Errorf("lazy filestore checkpoint is not supported with split filesystem checkpoint")
			}
		}
		if opts.PrivateMFExternalContent && mf.File() == nil {
			return fmt.Errorf("MemoryFile %p has no backing file to fingerprint", mf)
		}
	}

	if fsOpts != nil {
		paths := fsOpts.Paths
		if len(paths) == 0 {
			paths = []checkpoint.ResourceID{{Path: "/"}}
		}
		pathsMap := make(map[checkpoint.ResourceID]struct{}, len(paths))
		for _, p := range paths {
			pathsMap[p] = struct{}{}
		}
		matched := false
		for rid := range privateMFs {
			if matchesPaths(rid, pathsMap, true /* isTmpfs */) {
				matched = true
				break
			}
		}
		if !matched {
			return fmt.Errorf("no checkpointable filesystems")
		}
	}
	if prepare && opts.Resume && opts.MemoryParent == "" {
		for _, s := range opts.FilestoreSnapshots {
			if s.AllowCopy {
				if err := privateMFs[s.ID].File().Sync(); err != nil {
					return fmt.Errorf("flushing live filestore: %w", err)
				}
			}
		}
	}
	return nil
}

// snapshotFilestores reflink-clones every private MemoryFile's backing file
// to its snapshot destination, recording the snapshot's exact size and
// sampled fingerprint both on the MemoryFile (so its ExternalContent save
// embeds snapshot-describing values) and in the returned sidecar entries.
//
// Precondition: the kernel is paused (this runs inside Kernel.SaveTo's
// quiesce window, after mfsToSave has been collected).
func (k *Kernel) snapshotFilestores(mfsToSave map[checkpoint.ResourceID]*pgalloc.MemoryFile, snapshots []checkpoint.FilestoreSnapshot) ([]checkpoint.FilestoreSidecarEntry, error) {
	// Every private MemoryFile must be snapshotted: the checkpoint does not
	// carry its contents, so a missed one would make the checkpoint
	// unrestorable. Fail loudly rather than produce a half-usable artifact.
	targeted := make(map[checkpoint.ResourceID]bool, len(snapshots))
	for _, s := range snapshots {
		targeted[s.ID] = true
	}
	for rid := range mfsToSave {
		if !targeted[rid] {
			return nil, fmt.Errorf("filestore snapshot targets do not cover private memory file %+v (checkpoint would be unrestorable); the caller's mount enumeration is inconsistent with the sandbox's", rid)
		}
	}
	entries := make([]checkpoint.FilestoreSidecarEntry, 0, len(snapshots))
	for _, s := range snapshots {
		mf := mfsToSave[s.ID]
		if mf == nil {
			return nil, fmt.Errorf("filestore snapshot target %+v has no matching private memory file; the caller's mount enumeration is inconsistent with the sandbox's", s.ID)
		}
		size, fp, delta, err := mf.SnapshotToFdWithFallback(s.Dest, s.SnapshotID, s.AllowCopy, s.Transient)
		if err != nil {
			return nil, fmt.Errorf("snapshotting filestore %+v failed: %w", s.ID, err)
		}
		entries = append(entries, checkpoint.FilestoreSidecarEntry{
			File:              s.Name,
			ResourceContainer: s.ID.ContainerName,
			ResourcePath:      s.ID.Path,
			SizeBytes:         size,
			ChunkCount:        uint64(mf.ChunkCount()),
			Fingerprint:       fp,
			Delta:             delta,
		})
	}
	// Deterministic output regardless of caller target order.
	sort.Slice(entries, func(i, j int) bool { return entries[i].File < entries[j].File })
	return entries, nil
}
