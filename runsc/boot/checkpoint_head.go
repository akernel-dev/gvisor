// Copyright 2026 The gVisor Authors.
// SPDX-License-Identifier: Apache-2.0

package boot

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/fd"
	"gvisor.dev/gvisor/pkg/sentry/checkpoint"
	"gvisor.dev/gvisor/pkg/urpc"
)

const (
	// ContMgrCheckpointHead returns the live sandbox's current baseline.
	ContMgrCheckpointHead = "containerManager.GetCheckpointHead"
	// ContMgrCommitCheckpointHead promotes a complete published image.
	ContMgrCommitCheckpointHead = "containerManager.CommitCheckpointHead"
)

// CheckpointHead is a bounded set of immutable references. Files are in order:
// pages, optionally complete root, optionally previous frozen upper and its
// ownership map, optionally the original read-only root used by lazy restore.
// The last file stays fixed even when the tracking generation advances.
type CheckpointHead struct {
	urpc.FilePayload
	Generation                             string
	Digest, OriginDigest, OriginGeneration string
	MainBytes                              int64
	Root, Frozen, Origin                   bool
	// OriginData identifies data in the immutable origin even if the
	// storage provider does not implement SEEK_HOLE.
	OriginData []checkpoint.FilestoreExtent
}

// Validate checks the descriptor contract on both sides of the control socket.
func (h *CheckpointHead) Validate() error {
	if h.Generation == "" {
		if len(h.Files) == 0 && !h.Root && !h.Frozen && !h.Origin && h.MainBytes == 0 {
			return nil
		}
		return fmt.Errorf("files without a checkpoint generation")
	}
	n := 1
	if h.Root {
		n++
	}
	if h.Frozen {
		n += 2
	}
	if h.Origin {
		n++
	}
	if (!h.Origin && len(h.OriginData) > 0) || len(h.OriginData) > MaxDataRanges {
		return fmt.Errorf("invalid origin map")
	}
	if len(h.Files) != n || (!h.Root && (h.Frozen || h.Origin)) || h.MainBytes < 0 || h.MainBytes%4096 != 0 {
		return fmt.Errorf("invalid checkpoint baseline descriptor layout")
	}
	for i, f := range h.Files {
		var st unix.Stat_t
		if err := unix.Fstat(int(f.Fd()), &st); err != nil {
			return err
		}
		flags, err := unix.FcntlInt(f.Fd(), unix.F_GETFL, 0)
		if err != nil {
			return err
		}
		if flags&unix.O_ACCMODE != unix.O_RDONLY || flags&unix.O_PATH != 0 || st.Mode&unix.S_IFMT != unix.S_IFREG ||
			(i == 0 && st.Size < h.MainBytes) {
			return fmt.Errorf("invalid read-only checkpoint descriptor %d", i)
		}
	}
	return nil
}

func (h *CheckpointHead) duplicate() error {
	files, err := fd.NewFromFiles(h.Files)
	if err != nil {
		return err
	}
	h.Files = fd.ReleaseToFiles(files, "checkpoint-baseline")
	return nil
}

// ReleaseAfterSend drops the duplicates made for this reply.
func (h *CheckpointHead) ReleaseAfterSend() { h.Close() }

// dropCheckpointHeadLocked releases only the loader's own references.
// Publishers already holding a duplicate remain independent.
//
// +checklocks:l.mu
func (l *Loader) dropCheckpointHeadLocked() {
	l.checkpointHead.Close()
	l.checkpointHead = CheckpointHead{}
}

// GetCheckpointHead gives a short-lived publisher its own file references.
func (cm *containerManager) GetCheckpointHead(_ *struct{}, out *CheckpointHead) error {
	l := cm.l
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.root.conf.IncrementalCheckpoints() {
		return fmt.Errorf("automatic checkpoints disabled")
	}
	if l.state == restoreFailed {
		return fmt.Errorf("checkpoint baseline unavailable after restore failure")
	}
	h := l.checkpointHead
	if err := h.duplicate(); err != nil {
		return err
	}
	*out = h
	return nil
}

// CommitCheckpointHead switches the epoch and file references together.
// All fallible descriptor work precedes promotion of the pending dirty set.
func (cm *containerManager) CommitCheckpointHead(in *CheckpointHead, _ *struct{}) error {
	if in == nil {
		return fmt.Errorf("missing checkpoint head")
	}
	// The caller owns the received payload. Only install our duplicates.
	h := *in
	l := cm.l
	l.saveMu.Lock()
	defer l.saveMu.Unlock()
	// A background failure must not clear the head between the active
	// state check and installation of the new generation.
	l.mu.Lock()
	defer l.mu.Unlock()
	mf, err := l.activeMemoryFileForDeltaLocked()
	if err != nil {
		return err
	}
	if !l.root.conf.IncrementalCheckpoints() || h.Generation == "" || h.Origin || h.Root != h.Frozen {
		return fmt.Errorf("invalid checkpoint baseline commit")
	}
	if err := h.Validate(); err != nil {
		return err
	}
	old := l.checkpointHead
	if old.Generation == h.Generation {
		if old.Digest != h.Digest || old.MainBytes != h.MainBytes || old.Root != h.Root {
			return fmt.Errorf("conflicting checkpoint replay")
		}
		return nil
	}
	if old.Origin {
		if !h.Root {
			return fmt.Errorf("missing lazy root")
		}
		h.Files = append(h.Files, old.Files[len(old.Files)-1])
		h.Origin = true
		h.OriginData = old.OriginData
		h.OriginGeneration, h.OriginDigest = old.OriginGeneration, old.OriginDigest
	}
	if err := h.duplicate(); err != nil {
		return err
	}
	if err := mf.CommitPendingMemoryDelta(h.Generation); err != nil {
		h.Close()
		return err
	}
	l.checkpointHead = h
	old.Close()
	return nil
}

// MaxDataRanges bounds the size of both the manifest and the control RPC.
// When the limit is reached the last run can conservatively cover holes.
const MaxDataRanges = 256

// ImageManifest describes one complete split stream. No paths, references to other
// generations or physical extent identities cross the publication boundary.
type ImageManifest struct {
	Version    int                               `json:"version"`
	Generation string                            `json:"generation"`
	MainBytes  int64                             `json:"main_logical_bytes"`
	PagesBytes int64                             `json:"pages_bytes"`
	StateBytes int64                             `json:"state_bytes"`
	MetaBytes  int64                             `json:"meta_bytes"`
	Root       *checkpoint.FilestoreSidecarEntry `json:"root,omitempty"`
	RootData   []checkpoint.FilestoreExtent      `json:"root_data"`
	Stats      CopyStats                         `json:"stats"`
}

// CopyStats counts logical bytes moved during composition.
type CopyStats struct {
	Moved int64 `json:"ram_moved,omitempty"`
	// RootShared and RootCompared partition the local bytes examined
	// for reuse. RootCompared counts a pair of reads once.
	RootShared    int64 `json:"root_shared,omitempty"`
	RootCompared  int64 `json:"root_compared,omitempty"`
	Captured      int64 `json:"ram_captured"`
	Inherited     int64 `json:"ram_inherited"`
	RootInherited int64 `json:"root_inherited"`

	RootWritten int64 `json:"root_written"`

	RangeCopied int64 `json:"range_copied"`
	Buffered    int64 `json:"buffered"`
}

// VerifyPublishedImage applies the restore checks before a stopped publisher
// forgets its only retry inputs. The two views may have different device and
// inode numbers. Match the manifest bytes and file sizes without reading
// pages or the root through the publication mount.
func (reader *RestoreOpts) VerifyPublishedImage(generation string, published *RestoreOpts) error {
	o := *reader // unpackImage consumes the manifest in the copy only.
	if err := o.unpackImage(); err != nil {
		return err
	}
	if generation == "" || o.MemoryGeneration != generation {
		return fmt.Errorf("unexpected published generation")
	}
	if reader == published {
		return nil
	}
	if len(reader.Files) != len(published.Files) {
		return fmt.Errorf("published checkpoint views have different members")
	}
	for i, f := range published.Files {
		want, err := reader.Files[i].Stat()
		if err != nil {
			return err
		}
		got, err := f.Stat()
		if err != nil {
			return err
		}
		if !got.Mode().IsRegular() || got.Size() != want.Size() {
			return fmt.Errorf("published checkpoint member %d differs between views", i)
		}
		if i == 0 {
			sum := sha256.New()
			if _, err := io.CopyN(sum, io.NewSectionReader(f, 0, got.Size()), got.Size()); err != nil {
				return err
			}
			if fmt.Sprintf("%x", sum.Sum(nil)) != o.imageDigest {
				return fmt.Errorf("published checkpoint manifest differs between views")
			}
		}
	}
	return nil
}

// unpackImage validates a complete image. The first file is the commit marker.
func (o *RestoreOpts) unpackImage() error {
	if o.HaveDeviceFile || o.SplitFSRestore || o.UseCheckpointGofer || o.MemoryGeneration != "" || (len(o.Files) != 4 && len(o.Files) != 5) {
		return fmt.Errorf("invalid automatic restore descriptors")
	}
	m := o.Files[0]
	st, err := m.Stat()
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() || st.Size() > 1<<20 {
		return fmt.Errorf("invalid checkpoint manifest file")
	}
	var im ImageManifest
	sum := sha256.New()
	dec := json.NewDecoder(io.TeeReader(io.NewSectionReader(m, 0, st.Size()), sum))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&im); err != nil {
		return err
	}
	if dec.Decode(new(any)) != io.EOF || im.Version != 1 || im.Generation == "" || im.MainBytes < 0 ||
		im.MainBytes%4096 != 0 || im.PagesBytes < im.MainBytes || im.PagesBytes%4096 != 0 || im.StateBytes <= 0 || im.MetaBytes <= 0 {
		return fmt.Errorf("invalid checkpoint manifest")
	}
	sizes := []int64{im.StateBytes, im.MetaBytes, im.PagesBytes}
	if im.Root != nil {
		if im.Root.File != "filestore-0" || im.Root.ResourcePath != "/" || im.Root.Delta != nil {
			return fmt.Errorf("invalid published filestore")
		}
		sizes = append(sizes, int64(im.Root.SizeBytes))
	}
	if len(o.Files) != 1+len(sizes) {
		return fmt.Errorf("checkpoint root descriptor mismatch")
	}
	for i, want := range sizes {
		fi, err := o.Files[i+1].Stat()
		if err != nil {
			return err
		}
		if !fi.Mode().IsRegular() || fi.Size() != want {
			return fmt.Errorf("invalid checkpoint file %d", i)
		}
	}
	if im.Root == nil && len(im.RootData) > 0 || len(im.RootData) > MaxDataRanges {
		return fmt.Errorf("unexpected root data ranges")
	}
	if im.Root != nil {
		if im.RootData == nil {
			return fmt.Errorf("missing root data map")
		}
		if err := checkpoint.ValidateFilestoreExtents(im.RootData, im.Root.SizeBytes); err != nil {
			return fmt.Errorf("invalid root data range: %w", err)
		}
		o.originData = im.RootData
		fp, err := checkpoint.FingerprintReaderAt(o.Files[4], sizes[3])
		if err != nil {
			return err
		}
		if fp != im.Root.Fingerprint {
			return fmt.Errorf("root filestore fingerprint mismatch")
		}
	}
	o.Files = o.Files[1:]
	o.FilestoreBaselineFile = im.Root != nil
	o.HavePagesFile = true
	o.imageDigest = fmt.Sprintf("%x", sum.Sum(nil))
	o.MemoryGeneration = im.Generation
	o.MainBytes = im.MainBytes
	return nil
}
