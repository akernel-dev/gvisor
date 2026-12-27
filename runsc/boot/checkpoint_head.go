// Copyright 2026 The gVisor Authors.
// SPDX-License-Identifier: Apache-2.0

package boot

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"path"
	"slices"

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

// MaxImageFilestores bounds the descriptor and metadata payload of one
// incremental image (root and up to sixteen private mount points).
const MaxImageFilestores = 17

// ValidateImageFilestores checks the mount identities before capture or restore.
func ValidateImageFilestores(ids []checkpoint.ResourceID) error {
	if len(ids) > MaxImageFilestores {
		return fmt.Errorf("too many incremental filestores: %d", len(ids))
	}
	for i, id := range ids {
		if id.ContainerName == "" || id.ContainerName != ids[0].ContainerName || !path.IsAbs(id.Path) || path.Clean(id.Path) != id.Path || (i == 0) != (id.Path == "/") || slices.Contains(ids[:i], id) {
			return fmt.Errorf("invalid or duplicate filestore resource %d: %v", i, id)
		}
	}
	return nil
}

// CheckpointHead owns pages, N published files, optionally N frozen local
// files and their shared sidecar, then optionally N lazy origins. Only the
// last group stays fixed when advancing to the next generation.
type CheckpointHead struct {
	urpc.FilePayload
	Generation                             string
	Digest, OriginDigest, OriginGeneration string
	MainBytes                              int64
	Filestores                             []checkpoint.ResourceID
	Frozen                                 bool
	// One data map per lazy origin. Empty files have non-nil empty maps.
	OriginData [][]checkpoint.FilestoreExtent
}

// Origins returns borrowed references in Filestores order.
func (h *CheckpointHead) Origins() []*os.File {
	return h.Files[len(h.Files)-len(h.OriginData):]
}

// Validate checks the descriptor contract on both sides of the control socket.
func (h *CheckpointHead) Validate() error {
	n := len(h.Filestores)
	if err := ValidateImageFilestores(h.Filestores); err != nil {
		return err
	}
	if h.Generation == "" {
		if len(h.Files) == 0 && n == 0 && !h.Frozen && len(h.OriginData) == 0 && h.MainBytes == 0 {
			return nil
		}
		return fmt.Errorf("files without a checkpoint generation")
	}
	want := 1 + n
	if h.Frozen {
		want += n + 1
	}
	if len(h.OriginData) > 0 {
		if len(h.OriginData) != n {
			return fmt.Errorf("invalid origin count")
		}
		want += n
	}
	if len(h.Files) != want || n == 0 && h.Frozen || h.MainBytes < 0 || h.MainBytes%4096 != 0 {
		return fmt.Errorf("invalid checkpoint baseline descriptor layout")
	}
	for i, f := range h.Files {
		var st unix.Stat_t
		if err := unix.Fstat(int(f.Fd()), &st); err != nil {
			return err
		}
		if first := len(h.Files) - len(h.OriginData); i >= first {
			data := h.OriginData[i-first]
			if data == nil || len(data) > MaxDataRanges || checkpoint.ValidateFilestoreExtents(data, uint64(st.Size)) != nil {
				return fmt.Errorf("invalid origin map for filestore %d", i-first)
			}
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
	if !l.root.conf.IncrementalCheckpoints() || h.Generation == "" || len(h.OriginData) != 0 || (len(h.Filestores) > 0) != h.Frozen {
		return fmt.Errorf("invalid checkpoint baseline commit")
	}
	if err := h.Validate(); err != nil {
		return err
	}
	old := l.checkpointHead
	if old.Generation != "" && !slices.Equal(old.Filestores, h.Filestores) {
		return fmt.Errorf("checkpoint filestore resources changed")
	}
	if old.Generation == h.Generation {
		if old.Digest != h.Digest || old.MainBytes != h.MainBytes {
			return fmt.Errorf("conflicting checkpoint replay")
		}
		return nil
	}
	if len(old.OriginData) > 0 {
		h.Files = append(h.Files, old.Origins()...)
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

// ImageVersion identifies the incremental manifest with a complete set
// of independently bound filestores. A v1 root must not become an empty set.
const ImageVersion = 2

// ImageFilestore describes the complete published bytes for one mount.
type ImageFilestore struct {
	checkpoint.FilestoreSidecarEntry
	Data      []checkpoint.FilestoreExtent `json:"data"`
	Inherited int64                        `json:"inherited"`
	Written   int64                        `json:"written"`
}

// ImageManifest describes one complete split stream. No physical paths,
// dependencies on other generations or per-node extent identities are stored.
type ImageManifest struct {
	Version    int              `json:"version"`
	Generation string           `json:"generation"`
	MainBytes  int64            `json:"main_logical_bytes"`
	PagesBytes int64            `json:"pages_bytes"`
	StateBytes int64            `json:"state_bytes"`
	MetaBytes  int64            `json:"meta_bytes"`
	Filestores []ImageFilestore `json:"filestores"`
	Stats      CopyStats        `json:"stats"`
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
func (reader *RestoreOpts) VerifyPublishedImage(generation string, targets []checkpoint.ResourceID, published *RestoreOpts) error {
	o := *reader // unpackImage consumes the manifest in the copy only.
	if err := o.unpackImage(); err != nil {
		return err
	}
	if generation == "" || o.memoryGeneration != generation {
		return fmt.Errorf("unexpected published generation")
	}
	if !slices.Equal(o.filestores, targets) {
		return fmt.Errorf("published filestore resources do not match checkpoint targets")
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
	if o.HaveDeviceFile || o.SplitFSRestore || o.UseCheckpointGofer || o.memoryGeneration != "" || (len(o.Files) < 4 || len(o.Files) > 4+MaxImageFilestores) {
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
	if dec.Decode(new(any)) != io.EOF || im.Version != ImageVersion || im.Generation == "" || im.MainBytes < 0 ||
		im.MainBytes%4096 != 0 || im.PagesBytes < im.MainBytes || im.PagesBytes%4096 != 0 || im.StateBytes <= 0 || im.MetaBytes <= 0 {
		return fmt.Errorf("invalid checkpoint manifest")
	}
	sizes := []int64{im.StateBytes, im.MetaBytes, im.PagesBytes}
	if len(im.Filestores)+4 != len(o.Files) {
		return fmt.Errorf("checkpoint filestore descriptor mismatch")
	}
	for i, e := range im.Filestores {
		if e.File != fmt.Sprintf("filestore-%d", i) || e.Delta != nil || e.SizeBytes > math.MaxInt64 || e.Data == nil || len(e.Data) > MaxDataRanges {
			return fmt.Errorf("invalid published filestore %d", i)
		}
		// Only the image slots have a canonical order. The OCI mounts may
		// arrive in any order and are matched by resource identity.
		if i > 0 && im.Filestores[i-1].ResourcePath >= e.ResourcePath {
			return fmt.Errorf("out-of-order filestore resource %d", i)
		}
		if err := checkpoint.ValidateFilestoreExtents(e.Data, e.SizeBytes); err != nil {
			return fmt.Errorf("invalid data map for %s: %w", e.File, err)
		}
		sizes = append(sizes, int64(e.SizeBytes))
		o.filestores = append(o.filestores, checkpoint.ResourceID{ContainerName: e.ResourceContainer, Path: e.ResourcePath})
		o.originData = append(o.originData, e.Data)
	}
	if err := ValidateImageFilestores(o.filestores); err != nil {
		return err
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
	for i, e := range im.Filestores {
		fp, err := checkpoint.FingerprintReaderAt(o.Files[4+i], int64(e.SizeBytes))
		if err != nil {
			return err
		}
		if fp != e.Fingerprint {
			return fmt.Errorf("filestore fingerprint mismatch for %s", e.ResourcePath)
		}
	}
	o.Files = o.Files[1:]
	o.FilestoreBaselineFile = len(im.Filestores) != 0
	o.HavePagesFile = true
	o.imageDigest = fmt.Sprintf("%x", sum.Sum(nil))
	o.memoryGeneration = im.Generation
	o.mainBytes = im.MainBytes
	return nil
}
