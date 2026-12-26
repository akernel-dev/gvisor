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

package checkpoint

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// PostCoreSaveError wraps an error writing auxiliary publication metadata
// (filestores.json.tmp or completion receipts) after every core checkpoint
// writer (statefile, pages, split-FS, filestore copies, memory-delta) has
// completed and closed cleanly.
type PostCoreSaveError struct {
	Err error
}

// Error implements error.Error.
func (e *PostCoreSaveError) Error() string {
	return e.Err.Error()
}

// Unwrap returns the underlying auxiliary-metadata error.
func (e *PostCoreSaveError) Unwrap() error {
	return e.Err
}

// IsValidFilestoreArtifactName accepts only generator-produced names
// "filestore-0", "filestore-1", ... rejecting reserved manifest names,
// traversal segments, leading zeros, and arbitrary filenames.
func IsValidFilestoreArtifactName(name string) bool {
	if !strings.HasPrefix(name, "filestore-") {
		return false
	}
	suffix := strings.TrimPrefix(name, "filestore-")
	if suffix == "" {
		return false
	}
	if len(suffix) > 1 && suffix[0] == '0' {
		return false
	}
	for i := 0; i < len(suffix); i++ {
		if suffix[i] < '0' || suffix[i] > '9' {
			return false
		}
	}
	return true
}

const (
	// ResumePublishReceiptVersion is the schema version for stopping-capture
	// completion receipts written by Sentry after closing all required writers.
	// Version 2 binds the sidecar via sidecar_sha256, sidecar_dev, and
	// sidecar_ino.
	ResumePublishReceiptVersion = 2

	// ImageResumePublishReceiptName is the temporary completion receipt stored
	// in the checkpoint image directory until manifest publication finishes.
	ImageResumePublishReceiptName = "checkpoint.resume-publish.tmp"

	// SnapshotResumePublishReceiptName is the temporary completion receipt
	// stored in the filestore snapshot directory until publication finishes.
	SnapshotResumePublishReceiptName = "filestores.resume-publish.tmp"
)

// ResumePublishReceipt binds a stopping checkpoint's image directory and
// filestore snapshot directory to the same completed Sentry save attempt.
// Sentry writes, fsyncs, and closes identical copies to both directories after
// closing every required checkpoint writer and immediately before writing and
// syncing filestores.json.tmp, so any receipt write, sync, or close failure
// leaves filestores.json.tmp empty on disk.
type ResumePublishReceipt struct {
	Version                    int              `json:"version"`
	CaptureID                  string           `json:"capture_id"`
	SandboxID                  string           `json:"sandbox_id"`
	ContainerID                string           `json:"container_id"`
	ContainerCreatedAtUnixNano int64            `json:"container_created_at_unix_nano"`
	SandboxStartTimeUnixNano   int64            `json:"sandbox_start_time_unix_nano"`
	ExtentMode                 bool             `json:"extent_mode"`
	SnapshotID                 string           `json:"snapshot_id,omitempty"`
	ImageFiles                 map[string]int64 `json:"image_files"`
	SnapshotFiles              map[string]int64 `json:"snapshot_files"`
	SidecarBytes               int64            `json:"sidecar_bytes"`
	SidecarSHA256              string           `json:"sidecar_sha256"`
	SidecarDev                 uint64           `json:"sidecar_dev"`
	SidecarIno                 uint64           `json:"sidecar_ino"`
}

// ResumePublishTarget holds the metadata and host file descriptors Sentry uses
// to emit matching completion receipts after closing all checkpoint writers.
type ResumePublishTarget struct {
	CaptureID                  string
	SandboxID                  string
	ContainerID                string
	ContainerCreatedAtUnixNano int64
	SandboxStartTimeUnixNano   int64
	ExtentMode                 bool
	SnapshotID                 string
	ImageReceipt               *os.File
	SnapshotReceipt            *os.File
	ImageStatFiles             map[string]*os.File
	SnapshotStatFiles          map[string]*os.File
}

// WriteResumePublishReceipt writes a single completion receipt JSON document.
func WriteResumePublishReceipt(w io.Writer, r *ResumePublishReceipt) error {
	data, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if _, err := w.Write(append(data, '\n')); err != nil {
		return err
	}
	return nil
}

var (
	syncReceiptFile  = func(f *os.File) error { return f.Sync() }
	closeReceiptFile = func(f *os.File) error { return f.Close() }
	syncSidecarFile  = func(f *os.File) error { return f.Sync() }
)

// SetPostCoreWriteHooksForTest overrides the receipt/sidecar fsync and close
// hooks for tests and returns a callback that restores the previous hooks.
// Nil callbacks leave the current hook unchanged.
func SetPostCoreWriteHooksForTest(
	syncReceipt func(*os.File) error,
	closeReceipt func(*os.File) error,
	syncSidecar func(*os.File) error,
) func() {
	origSyncReceipt := syncReceiptFile
	origCloseReceipt := closeReceiptFile
	origSyncSidecar := syncSidecarFile
	if syncReceipt != nil {
		syncReceiptFile = syncReceipt
	}
	if closeReceipt != nil {
		closeReceiptFile = closeReceipt
	}
	if syncSidecar != nil {
		syncSidecarFile = syncSidecar
	}
	return func() {
		syncReceiptFile = origSyncReceipt
		closeReceiptFile = origCloseReceipt
		syncSidecarFile = origSyncSidecar
	}
}

func isLowerHexSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// WriteResumePublishReceipts stats the finalized checkpoint image and filestore
// snapshot files, records the exact in-memory sidecarBytes length, SHA-256,
// and (sidecarDev, sidecarIno) identity, and writes, fsyncs, and closes
// byte-identical completion receipts in both directories. Callers must invoke
// this BEFORE writing filestores.json.tmp so any write, sync, or close failure
// leaves filestores.json.tmp empty on disk.
func WriteResumePublishReceipts(target *ResumePublishTarget, sidecarBytes int64, sidecarSHA256 string, sidecarDev, sidecarIno uint64) error {
	if target == nil {
		return nil
	}
	if target.ImageReceipt == nil || target.SnapshotReceipt == nil {
		return fmt.Errorf("incomplete resume-publish receipt target")
	}
	if sidecarBytes <= 0 {
		return fmt.Errorf("invalid sidecar_bytes %d for completion receipt", sidecarBytes)
	}
	if !isLowerHexSHA256(sidecarSHA256) {
		return fmt.Errorf("invalid sidecar_sha256 %q for completion receipt", sidecarSHA256)
	}
	if sidecarIno == 0 {
		return fmt.Errorf("invalid sidecar_ino %d for completion receipt", sidecarIno)
	}
	receipt := ResumePublishReceipt{
		Version:                    ResumePublishReceiptVersion,
		CaptureID:                  target.CaptureID,
		SandboxID:                  target.SandboxID,
		ContainerID:                target.ContainerID,
		ContainerCreatedAtUnixNano: target.ContainerCreatedAtUnixNano,
		SandboxStartTimeUnixNano:   target.SandboxStartTimeUnixNano,
		ExtentMode:                 target.ExtentMode,
		SnapshotID:                 target.SnapshotID,
		ImageFiles:                 make(map[string]int64, len(target.ImageStatFiles)),
		SnapshotFiles:              make(map[string]int64, len(target.SnapshotStatFiles)),
		SidecarBytes:               sidecarBytes,
		SidecarSHA256:              sidecarSHA256,
		SidecarDev:                 sidecarDev,
		SidecarIno:                 sidecarIno,
	}
	for name, f := range target.ImageStatFiles {
		fi, err := f.Stat()
		if err != nil {
			return fmt.Errorf("stating checkpoint image file %q for completion receipt: %w", name, err)
		}
		receipt.ImageFiles[name] = fi.Size()
	}
	for name, f := range target.SnapshotStatFiles {
		fi, err := f.Stat()
		if err != nil {
			return fmt.Errorf("stating filestore snapshot file %q for completion receipt: %w", name, err)
		}
		receipt.SnapshotFiles[name] = fi.Size()
	}

	writeOne := func(fp **os.File, label string) error {
		dst := *fp
		if err := WriteResumePublishReceipt(dst, &receipt); err != nil {
			return fmt.Errorf("writing %s completion receipt: %w", label, err)
		}
		if err := syncReceiptFile(dst); err != nil {
			return fmt.Errorf("fsyncing %s completion receipt: %w", label, err)
		}
		*fp = nil
		if err := closeReceiptFile(dst); err != nil {
			return fmt.Errorf("closing %s completion receipt: %w", label, err)
		}
		return nil
	}
	if err := writeOne(&target.ImageReceipt, "image"); err != nil {
		return err
	}
	if err := writeOne(&target.SnapshotReceipt, "snapshot"); err != nil {
		return err
	}
	return nil
}

// FilestoreSnapshot identifies a private MemoryFile (by ResourceID) and the
// destination host file its backing file is copied to
// during a state checkpoint's freeze window. Taking the snapshot inside the
// window makes the filestore snapshot and the saved memory-state metadata
// describe the same instant, which is what allows the combination to remain
// correct with leave-running checkpoints.
//
// It is defined here (rather than in pkg/sentry/state) so that both
// pkg/sentry/kernel and pkg/sentry/state can use it without an import cycle.
type FilestoreSnapshot struct {
	// Transient is set only for private online captures. The publisher
	// synchronizes the completed output before installing the new head.
	Transient bool
	// SnapshotID requests a frozen ownership map for adjacent-snapshot publication.
	SnapshotID string
	// ID identifies the private MemoryFile to snapshot.
	ID ResourceID
	// Name is the artifact file name the destination will get in the
	// snapshot directory (e.g. "filestore-0"); it is recorded in the
	// filestores.json sidecar manifest.
	Name string
	// Dest is the (pre-created, empty) destination file for the frozen
	// copy. It lives on the same filesystem as the snapshot directory.
	Dest *os.File
}

// FilestoreSidecarEntry is one entry of the filestores.json artifact manifest
// written next to in-window filestore snapshots (`runsc checkpoint
// --filestore-snapshot-dir`) and verified at adoption time (`runsc restore
// --filestore-adopt-dir`). It is defined here so that the writer (the sentry,
// inside the save freeze window) and the verifier (runsc/container, host-side,
// before the sandbox starts) share one schema.
type FilestoreSidecarEntry struct {
	// File is the artifact file name, relative to the snapshot/adopt dir.
	File string `json:"file"`
	// ResourceContainer and ResourcePath identify the mount this artifact
	// backs (ResourceID fields).
	ResourceContainer string `json:"resource_container"`
	ResourcePath      string `json:"resource_path"`
	// SizeBytes is the exact stat size of the artifact.
	SizeBytes uint64 `json:"size_bytes"`
	// ChunkCount is the number of pgalloc chunks in the filestore.
	ChunkCount uint64 `json:"chunk_count"`
	// Fingerprint is the sampled SHA-256 (FingerprintFile) of the artifact.
	Fingerprint string `json:"fingerprint"`
	// Delta describes an unpublished local snapshot. The size and
	// fingerprint above describe the complete artifact after composition.
	Delta *FilestoreDelta `json:"delta,omitempty"`
}

// FrozenLayer describes ownership at the instant of the frozen copy.
type FrozenLayer struct {
	SnapshotID      string `json:"snapshot_id"`
	BaseInode       uint64 `json:"base_inode"`
	BaseFingerprint string `json:"base_fingerprint"`
	BaseSize        int64  `json:"base_size"`
	// Every byte inside these ranges resolves through the local snapshot.
	// A hole there reads as zero. Outside the ranges, inherit up to BaseSize.
	LocalRanges []FilestoreExtent `json:"local_ranges"`
}

// FilestoreDelta records ownership of a private frozen layer. A complete
// image never contains this field.
type FilestoreDelta struct {
	Frozen *FrozenLayer `json:"frozen"`
}

// FilestoreExtent replaces a page-aligned range with local data or a hole.
type FilestoreExtent struct {
	Offset int64 `json:"offset"`
	Length int64 `json:"length"`
	Zero   bool  `json:"zero,omitempty"`
}

// FilestoreSidecar is the top-level filestores.json document.
type FilestoreSidecar struct {
	Filestores []FilestoreSidecarEntry `json:"filestores"`
}

// MarshalFilestoreSidecar serializes the filestores.json manifest (with
// trailing newline) in memory so callers can determine its exact byte length
// before performing any disk I/O.
func MarshalFilestoreSidecar(entries []FilestoreSidecarEntry) ([]byte, error) {
	data, err := json.Marshal(FilestoreSidecar{Filestores: entries})
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

// WriteFilestoreSidecar writes the filestores.json manifest to w.
func WriteFilestoreSidecar(w io.Writer, entries []FilestoreSidecarEntry) error {
	data, err := MarshalFilestoreSidecar(entries)
	if err != nil {
		return err
	}
	if _, err := w.Write(data); err != nil {
		return err
	}
	return nil
}

// WriteAndSyncFilestoreSidecar writes pre-marshalled filestores.json.tmp bytes
// to w and fsyncs w when it is an *os.File. On any write or sync failure, it
// performs a best-effort Truncate(0) + Sync so a failed sidecar write cannot
// appear complete to --resume-publish if the RPC reply is also lost.
func WriteAndSyncFilestoreSidecar(w io.Writer, data []byte) error {
	if _, err := w.Write(data); err != nil {
		if f, ok := w.(*os.File); ok {
			_ = f.Truncate(0)
			_ = syncSidecarFile(f)
		}
		return err
	}
	if f, ok := w.(*os.File); ok {
		if err := syncSidecarFile(f); err != nil {
			_ = f.Truncate(0)
			_ = syncSidecarFile(f)
			return err
		}
	}
	return nil
}

// WritePostCoreFilestoreMetadata writes post-core filestore publication
// metadata in strict commit order after all core checkpoint writers have
// completed:
//  1. Marshal filestores.json.tmp in memory to determine exact SidecarBytes.
//  2. If resumePublish != nil, write, fsync, and close both completion receipts
//     FIRST (before touching sidecar). Any receipt Write, Sync, or Close
//     failure leaves sidecar at 0 bytes on disk so --resume-publish
//     deterministically refuses publication even if the structured error reply
//     is also dropped via EOF.
//  3. Write the sidecar LAST. Only captures with completion receipts need a
//     durable sidecar here so --resume-publish can recover a lost RPC reply.
//
// An error at this point must preserve the completed core files.
func WritePostCoreFilestoreMetadata(sidecar io.Writer, entries []FilestoreSidecarEntry, resumePublish *ResumePublishTarget) error {
	if err := writeFilestoreMetadata(sidecar, entries, resumePublish); err != nil {
		return &PostCoreSaveError{Err: err}
	}
	return nil
}

func writeFilestoreMetadata(sidecar io.Writer, entries []FilestoreSidecarEntry, resumePublish *ResumePublishTarget) error {
	sidecarBytes, err := MarshalFilestoreSidecar(entries)
	if err != nil {
		return fmt.Errorf("failed to marshal filestores.json sidecar: %w", err)
	}
	if resumePublish != nil {
		sidecarFile, ok := sidecar.(*os.File)
		if !ok {
			return fmt.Errorf("filestores.json sidecar writer must be an *os.File when writing completion receipts")
		}
		fi, statErr := sidecarFile.Stat()
		if statErr != nil {
			return fmt.Errorf("stating filestores.json sidecar for completion receipt: %w", statErr)
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok || st.Ino == 0 {
			return fmt.Errorf("missing syscall.Stat_t identity for filestores.json sidecar")
		}
		sidecarSum := sha256.Sum256(sidecarBytes)
		if err := WriteResumePublishReceipts(resumePublish, int64(len(sidecarBytes)), hex.EncodeToString(sidecarSum[:]), st.Dev, st.Ino); err != nil {
			return fmt.Errorf("failed to write resume-publish completion receipts: %w", err)
		}
		err = WriteAndSyncFilestoreSidecar(sidecar, sidecarBytes)
	} else {
		// The host always syncs the sidecar before publishing it. Without
		// receipts (including --leave-running), keep that wait out of SaveTo.
		var n int
		n, err = sidecar.Write(sidecarBytes)
		if err == nil && n != len(sidecarBytes) {
			err = io.ErrShortWrite
		}
	}
	if err != nil {
		return fmt.Errorf("failed to write filestores.json sidecar: %w", err)
	}
	return nil
}

// fingerprintChunkSize is the amount of data sampled from each end of a file
// for FilestoreSidecarEntry.Fingerprint.
const fingerprintChunkSize = 4096

// FingerprintFile returns an O(1)-cost sampled fingerprint of file: the hex
// SHA-256 of the first and last fingerprintChunkSize bytes of the file. It is
// used to detect "same size, different contents" mistakes when a host file is
// used as externally-saved MemoryFile content (checkpoint metadata records the
// fingerprint at save time; adoption verifies it).
func FingerprintFile(file *os.File) (string, error) {
	fi, err := file.Stat()
	if err != nil {
		return "", err
	}
	return FingerprintReaderAt(file, fi.Size())
}

// FingerprintReaderAt fingerprints a logical file view using the filestore
// artifact sampling layout.
func FingerprintReaderAt(file io.ReaderAt, size int64) (string, error) {
	h := sha256.New()
	var buf [fingerprintChunkSize]byte
	readAt := func(off int64) error {
		n, err := file.ReadAt(buf[:], off)
		if err != nil && err != io.EOF {
			return err
		}
		h.Write(buf[:n])
		return nil
	}
	if size > 0 {
		if err := readAt(0); err != nil {
			return "", err
		}
		if size > fingerprintChunkSize {
			if err := readAt(size - fingerprintChunkSize); err != nil {
				return "", err
			}
		}
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// ValidateFilestoreExtents checks ordered, non-overlapping byte ranges.
// The caller defines whether a range records data or local ownership.
func ValidateFilestoreExtents(extents []FilestoreExtent, sizeBytes uint64) error {
	var prevEnd uint64
	for _, r := range extents {
		if r.Offset < 0 || r.Length <= 0 || r.Zero {
			return fmt.Errorf("invalid filestore extent [%d, +%d)", r.Offset, r.Length)
		}
		off := uint64(r.Offset)
		length := uint64(r.Length)
		if off < prevEnd || off > sizeBytes || length > sizeBytes-off {
			return fmt.Errorf("out-of-bounds or overlapping filestore extent [%d, +%d) for size %d", r.Offset, r.Length, sizeBytes)
		}
		prevEnd = off + length
	}
	return nil
}

// ForEachData walks [start,end) of a stable sparse inode, skipping only known
// holes. Callers use positioned I/O and a zero-initialized destination. When
// seek is unsupported the remaining interval is ordinary data.
func ForEachData(f *os.File, start, end int64, visit func(int64, int64) error) error {
	for start < end {
		data, err := unix.Seek(int(f.Fd()), start, unix.SEEK_DATA)
		switch err {
		case unix.ENXIO:
			return nil
		case unix.ENOSYS, unix.EINVAL, unix.EOPNOTSUPP:
			return visit(start, end)
		case nil:
		default:
			return err
		}
		if data >= end {
			return nil
		}
		if data < start {
			return fmt.Errorf("SEEK_DATA moved backwards")
		}
		hole, err := unix.Seek(int(f.Fd()), data, unix.SEEK_HOLE)
		switch err {
		case unix.ENOSYS, unix.EINVAL, unix.EOPNOTSUPP:
			return visit(data, end)
		case nil:
		default:
			return err
		}
		if hole <= data {
			return fmt.Errorf("SEEK_HOLE did not advance")
		}
		if err := visit(data, min(hole, end)); err != nil {
			return err
		}
		start = hole
	}
	return nil
}

// FreezePrivate freezes one quiescent, private backing file. A newly opened
// empty destination can take the entire sparse inode in one operation. Never
// clone only the upper when a full save must also materialize a lazy base.
// Range and buffered byte counts exclude whole-file clones.
func FreezePrivate(dst, src *os.File) (cloned bool, ranges, buffered int64, err error) {
	out, err := dst.Stat()
	if err != nil {
		return false, 0, 0, err
	}
	if out.Size() == 0 && out.Mode().IsRegular() {
		in, err := src.Stat()
		if err != nil {
			return false, 0, 0, err
		}
		if !in.Mode().IsRegular() || os.SameFile(in, out) {
			return false, 0, 0, fmt.Errorf("expected distinct regular files")
		}
		switch err := unix.IoctlFileClone(int(dst.Fd()), int(src.Fd())); err {
		case nil:
			return true, 0, 0, nil
		case unix.EXDEV, unix.ENOSYS, unix.EOPNOTSUPP, unix.EINVAL, unix.ENOTTY:
			// Reset the destination before the sparse fallback, including
			// any extents a failed clone may have installed.
		default:
			return false, 0, 0, err
		}
	}
	ranges, buffered, err = CopySparse(dst, src)
	return false, ranges, buffered, err
}

// CopySparse copies a stable source into a private file. The caller excludes
// writers until this returns. Holes in the source remain zero in the result.
// Counts cover data ranges only, irrespective of physical block allocation.
func CopySparse(dst, src *os.File) (ranges, buffered int64, err error) {
	return CopySparseOverlay(dst, src, nil, nil)
}

// CopySparseOverlay materializes a full file from a stable upper and an
// optional immutable base. A local hole is zero, even over nonzero base data.
// Outside local ranges only the base is visible, even if a failed write has
// left bytes in the upper. The upper's size determines the output size.
func CopySparseOverlay(dst, src, base *os.File, local []FilestoreExtent) (ranges, buffered int64, err error) {
	info, err := src.Stat()
	if err != nil {
		return 0, 0, err
	}
	out, err := dst.Stat()
	if err != nil {
		return 0, 0, err
	}
	if !info.Mode().IsRegular() || !out.Mode().IsRegular() || os.SameFile(info, out) {
		return 0, 0, fmt.Errorf("expected distinct regular files")
	}
	var baseSize int64
	if base != nil {
		st, err := base.Stat()
		if err != nil {
			return 0, 0, err
		}
		if !st.Mode().IsRegular() || os.SameFile(out, st) || os.SameFile(info, st) {
			return 0, 0, fmt.Errorf("expected distinct regular filestore base")
		}
		baseSize = min(st.Size(), info.Size())
	}
	if err := dst.Truncate(0); err != nil {
		return 0, 0, err
	}
	if err := dst.Truncate(info.Size()); err != nil {
		return 0, 0, err
	}
	var buf []byte
	copyRange := func(src *os.File, start, limit int64) error {
		return ForEachData(src, start, limit, func(off, end int64) error {
			for off < end && buf == nil {
				in, out := off, off
				n, err := unix.CopyFileRange(int(src.Fd()), &in, int(dst.Fd()), &out, int(min(end-off, 1<<30)), 0)
				switch err {
				case unix.EINTR:
					continue
				case nil:
					if n > 0 {
						off += int64(n)
						ranges += int64(n)
						continue
					}
				case unix.EXDEV, unix.ENOSYS, unix.EOPNOTSUPP, unix.EINVAL, unix.ENOTTY:
				default:
					return err
				}
				buf = make([]byte, 256<<10)
			}
			for off < end {
				chunk := buf[:min(int64(len(buf)), end-off)]
				if _, err := src.ReadAt(chunk, off); err != nil {
					return err
				}
				if _, err := dst.WriteAt(chunk, off); err != nil {
					return err
				}
				off += int64(len(chunk))
				buffered += int64(len(chunk))
			}
			return nil
		})
	}
	var pos int64
	for _, r := range local {
		if r.Offset < pos || r.Length <= 0 || r.Length > info.Size()-r.Offset || r.Zero {
			return ranges, buffered, fmt.Errorf("invalid local ownership range")
		}
		if r.Offset >= baseSize {
			break // Everything past the end of the base belongs to src.
		}
		if pos < r.Offset {
			if err := copyRange(base, pos, r.Offset); err != nil {
				return ranges, buffered, err
			}
		}
		pos = r.Offset + r.Length
		if err := copyRange(src, r.Offset, pos); err != nil {
			return ranges, buffered, err
		}
	}
	if pos < baseSize {
		if err := copyRange(base, pos, baseSize); err != nil {
			return ranges, buffered, err
		}
	}
	err = copyRange(src, max(pos, baseSize), info.Size())
	return ranges, buffered, err
}
