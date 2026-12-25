// Copyright 2026 The gVisor Authors.
// SPDX-License-Identifier: Apache-2.0

package sandbox

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/sentry/checkpoint"
	"gvisor.dev/gvisor/runsc/boot"
)

type imageManifest = boot.ImageManifest
type copyStats = boot.CopyStats

type imageCopier struct {
	verifyDirFD   int
	sources       map[*os.File]*os.File
	stats         *copyStats
	buf           []byte
	data          []checkpoint.FilestoreExtent
	originalInode uint64
}

// recordData receives monotonically increasing output ranges. A coarsened
// range may include holes, but can never omit data.
func (c *imageCopier) recordData(start, end int64) {
	if n := len(c.data); n > 0 {
		last := &c.data[n-1]
		if last.Offset+last.Length == start || n == boot.MaxDataRanges {
			last.Length = end - last.Offset
			return
		}
	}
	c.data = append(c.data, checkpoint.FilestoreExtent{Offset: start, Length: end - start})
}

func unavailable(err error) bool {
	return errors.Is(err, unix.EXDEV) || errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.ENOTTY) || errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EINVAL)
}

// copyAt is called only on distinct regular files with explicit offsets. A
// partial range copy can resume using buffered I/O at the first missing byte.
func (c *imageCopier) copyAt(dst, src *os.File, out, in, n int64) error {
	if alias := c.sources[src]; alias != nil {
		src = alias
	}
	if n == 0 {
		return nil
	}
	if in < 0 || out < 0 || n < 0 || in > math.MaxInt64-n || out > math.MaxInt64-n {
		return fmt.Errorf("invalid checkpoint range")
	}
	for n > 0 {
		read, write := in, out
		k, err := unix.CopyFileRange(int(src.Fd()), &read, int(dst.Fd()), &write, int(min(n, 1<<30)), 0)
		if err == unix.EINTR {
			continue
		}
		if err != nil && !unavailable(err) {
			return err
		}
		if k <= 0 {
			break
		}
		n -= int64(k)
		in += int64(k)
		out += int64(k)
		c.stats.RangeCopied += int64(k)
	}
	// Size fallback buffers for bulk transfers only when needed.
	if n > 0 && int64(len(c.buf)) < min(n, 4<<20) {
		c.buf = make([]byte, max(256<<10, min(n, 4<<20)))
	}
	for n > 0 {
		b := c.buf[:min(n, int64(len(c.buf)))]
		if _, err := src.ReadAt(b, in); err != nil {
			return err
		}
		if _, err := dst.WriteAt(b, out); err != nil {
			return err
		}
		k := int64(len(b))
		in += k
		out += k
		n -= k
		c.stats.Buffered += k
	}
	return nil
}

type pageDelta struct {
	Generation string `json:"generation"`
	Parent     string `json:"parent"`
	Main       int64  `json:"main_logical_bytes"`
	Runs       []struct {
		Out  int64 `json:"out_logical_off"`
		Old  int64 `json:"parent_pages_off"`
		Size int64 `json:"length"`
	} `json:"inherited"`
}

func (c *imageCopier) pages(out string, packed, side *os.File, head *boot.CheckpointHead, im *imageManifest, disposable bool) error {
	st, err := packed.Stat()
	if err != nil {
		return err
	}
	var d pageDelta
	if err := d.readFrom(side, side.Name(), st.Size()); err != nil {
		return err
	}
	if d.Generation != im.Generation || (d.Parent != "" && d.Parent != head.Generation) {
		return fmt.Errorf("memory capture generation mismatch")
	}
	im.MainBytes = d.Main
	c.stats.Captured = st.Size()
	for _, r := range d.Runs {
		if r.Old > head.MainBytes || r.Size > head.MainBytes-r.Old || len(head.Files) == 0 {
			return fmt.Errorf("inherited range outside checkpoint parent")
		}
		c.stats.Inherited += r.Size
	}
	if st.Size() > math.MaxInt64-c.stats.Inherited {
		return fmt.Errorf("checkpoint size overflow")
	}
	im.PagesBytes = st.Size() + c.stats.Inherited
	// With no inherited runs the private capture is already the complete
	// output, including the private tail. Moving its inode retains the page
	// cache. Never consume the replay inputs of a stopping checkpoint.
	if disposable && len(d.Runs) == 0 {
		moved, err := moveCapture(packed, st, filepath.Join(out, "pages.img"))
		if err != nil {
			return err
		}
		if moved {
			c.stats.Moved = st.Size()
			return nil
		}
	}
	return writeImageFile(out, "pages.img", func(dst *os.File) error {
		if err := dst.Truncate(im.PagesBytes); err != nil {
			return err
		}
		// Inherit first, before writing any new pages to the target.
		for _, r := range d.Runs {
			if err := c.copyAt(dst, head.Files[0], r.Out, r.Old, r.Size); err != nil {
				return err
			}
		}
		var in, out int64
		for _, r := range d.Runs {
			n := r.Out - out
			if err := c.copyAt(dst, packed, out, in, n); err != nil {
				return err
			}
			in += n
			out = r.Out + r.Size
		}
		// The trailing private MemoryFiles are packed after the main stream.
		return c.copyAt(dst, packed, out, in, st.Size()-in)
	})
}

// moveCapture consumes only a finished, private online scratch file.
// Keep exclusive creation and the same file sync as writeImageFile.
// A failed save discards this transaction and leaves the old head intact.
func moveCapture(src *os.File, st os.FileInfo, path string) (bool, error) {
	if !st.Mode().IsRegular() {
		return false, fmt.Errorf("expected regular packed stream")
	}
	err := unix.Renameat2(unix.AT_FDCWD, src.Name(), unix.AT_FDCWD, path, unix.RENAME_NOREPLACE)
	if unavailable(err) || errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	moved, err := os.Lstat(path)
	if err != nil {
		return false, err
	}
	if !os.SameFile(st, moved) || !moved.Mode().IsRegular() || moved.Size() != st.Size() {
		return false, fmt.Errorf("capture changed during move")
	}
	if moved.Mode().Perm() != 0600 {
		if err := src.Chmod(0600); err != nil {
			return false, err
		}
	}
	return true, src.Sync()
}

func readFrozen(side *os.File) (*checkpoint.FilestoreSidecarEntry, error) {
	var sc checkpoint.FilestoreSidecar
	if err := json.NewDecoder(io.NewSectionReader(side, 0, math.MaxInt64)).Decode(&sc); err != nil {
		return nil, err
	}
	if len(sc.Filestores) == 0 {
		return nil, nil
	}
	if len(sc.Filestores) != 1 {
		return nil, fmt.Errorf("expected a single root filestore")
	}
	e := &sc.Filestores[0]
	if e.ResourcePath != "/" || e.File != "filestore-0" || e.SizeBytes > math.MaxInt64 {
		return nil, fmt.Errorf("invalid frozen root")
	}
	return e, nil
}

// owned describes what must come from the local frozen inode. In particular,
// a hole in an owned range is a zero, not permission to inherit stale bytes.
func owned(e *checkpoint.FilestoreSidecarEntry, origin *os.File, originalInode uint64) ([]checkpoint.FilestoreExtent, error) {
	if origin == nil {
		if e.Delta != nil {
			return nil, fmt.Errorf("missing filestore origin")
		}
		return []checkpoint.FilestoreExtent{{Length: int64(e.SizeBytes)}}, nil
	}
	if e.Delta == nil || e.Delta.Frozen == nil {
		return nil, fmt.Errorf("missing frozen layer")
	}
	f := e.Delta.Frozen
	var st unix.Stat_t
	if err := unix.Fstat(int(origin.Fd()), &st); err != nil {
		return nil, err
	}
	fp, err := checkpoint.FingerprintReaderAt(origin, st.Size)
	if err != nil {
		return nil, err
	}
	if originalInode == 0 {
		originalInode = st.Ino
	}
	if f.SnapshotID == "" || f.BaseSize != st.Size || f.BaseInode != originalInode || f.BaseFingerprint != fp {
		return nil, fmt.Errorf("filestore origin mismatch")
	}
	if err := checkpoint.ValidateFilestoreExtents(f.LocalRanges, e.SizeBytes); err != nil {
		return nil, err
	}
	return f.LocalRanges, nil
}

func (c *imageCopier) root(dst, local *os.File, e *checkpoint.FilestoreSidecarEntry, head *boot.CheckpointHead) error {
	size := int64(e.SizeBytes)
	st, err := local.Stat()
	if err != nil {
		return err
	}
	if st.Size() != size {
		return fmt.Errorf("wrong frozen size")
	}
	return c.composeRoot(dst, local, e, head)
}

// rootBase selects a copy source for bytes whose logical value comes from
// the lazy origin. The previously published root has the same value only
// within its old size and outside its old upper, including owned holes.
type rootBase struct {
	origin, published *os.File
	size              int64
	owned             []checkpoint.FilestoreExtent
}

func previousRoot(head *boot.CheckpointHead) (rootBase, error) {
	var b rootBase
	if head.Origin {
		b.origin = head.Files[len(head.Files)-1]
	}
	if !head.Frozen {
		// First save after restore, or replay without the previous upper.
		return b, nil
	}
	prev, err := readFrozen(head.Files[3])
	if err != nil {
		return b, err
	}
	if prev == nil {
		return b, fmt.Errorf("missing previous root manifest")
	}
	b.published = head.Files[1]
	b.size = int64(prev.SizeBytes)
	b.owned, err = owned(prev, b.origin, 0)
	return b, err
}

// copyGap consumes ascending intervals. Prefer this sandbox's complete head
// over the shared origin, without changing the Sentry's lazy read descriptor.
func (b *rootBase) copyGap(c *imageCopier, dst *os.File, start, end int64) error {
	for start < end {
		src, limit := b.origin, end
		if start < b.size {
			src, limit = b.published, min(end, b.size)
			for len(b.owned) > 0 && b.owned[0].Offset+b.owned[0].Length <= start {
				b.owned = b.owned[1:]
			}
			if len(b.owned) > 0 {
				r := b.owned[0]
				if start < r.Offset {
					limit = min(limit, r.Offset)
				} else {
					src, limit = b.origin, min(limit, r.Offset+r.Length)
				}
			}
		}
		if err := c.copyAt(dst, src, start, start, limit-start); err != nil {
			return err
		}
		start = limit
	}
	return nil
}

func (c *imageCopier) composeRoot(dst, local *os.File, e *checkpoint.FilestoreSidecarEntry, head *boot.CheckpointHead) error {
	size := int64(e.SizeBytes)
	base, err := previousRoot(head)
	if err != nil {
		return err
	}
	ranges, err := owned(e, base.origin, c.originalInode)
	if err != nil {
		return err
	}
	// The gap and upper walks have independent cursors over the same map.
	previous := base.owned
	if err := dst.Truncate(size); err != nil {
		return err
	}
	// Start with a sparse file. Copy only gaps that still belong to the
	// immutable origin. Never read an inherited page through the guest.
	c.data = []checkpoint.FilestoreExtent{}
	remaining := head.OriginData
	var pos int64
	gap := func(end int64) error {
		for len(remaining) > 0 && remaining[0].Offset < end {
			r := remaining[0]
			lo, hi := max(pos, r.Offset), min(end, r.Offset+r.Length)
			if lo < hi {
				if err := base.copyGap(c, dst, lo, hi); err != nil {
					return err
				}
				c.recordData(lo, hi)
				c.stats.RootInherited += hi - lo
			}
			if r.Offset+r.Length > end {
				break
			}
			remaining = remaining[1:]
		}
		return nil
	}
	// Read local data in batches, classify at page granularity and send
	// contiguous spans from a single source as one range operation.
	var cur, old []byte
	var shared []frozenSpan
	if len(previous) > 0 {
		shared = sharedFrozen(local, head.Files[2])
	}
	for _, r := range ranges {
		if err := gap(r.Offset); err != nil {
			return err
		}
		pos = r.Offset + r.Length
		err := checkpoint.ForEachData(local, r.Offset, pos, func(off, end int64) error {
			c.recordData(off, end)
			start := off
			var source *os.File
			flush := func(limit int64) error {
				if source == nil {
					return nil
				}
				if source == local {
					c.stats.RootWritten += limit - start
				} else {
					c.stats.RootInherited += limit - start
				}
				return c.copyAt(dst, source, start, start, limit-start)
			}
			queue := func(src *os.File, at int64) error {
				if src != source {
					if err := flush(at); err != nil {
						return err
					}
					start, source = at, src
				}
				return nil
			}
			for off < end {
				for len(previous) > 0 && previous[0].Offset+previous[0].Length <= off {
					previous = previous[1:]
				}
				if len(previous) == 0 || previous[0].Offset > off {
					if err := queue(local, off); err != nil {
						return err
					}
					if len(previous) == 0 {
						break
					}
					off = previous[0].Offset
					continue
				}
				p := previous[0]
				// Limit the fast path to data owned by both generations.
				limit := min(end, p.Offset+p.Length)
				for len(shared) > 0 && shared[0].end <= off {
					shared = shared[1:]
				}
				if len(shared) > 0 {
					span := shared[0]
					if span.start <= off {
						if err := queue(head.Files[1], off); err != nil {
							return err
						}
						to := min(limit, span.end)
						c.stats.RootShared += to - off
						off = to
						continue
					}
					limit = min(limit, span.start)
				}
				if cur == nil {
					cur, old = make([]byte, 256<<10), make([]byte, 256<<10)
				}
				n := min(limit-off, int64(len(cur)))
				c.stats.RootCompared += n
				if _, err := local.ReadAt(cur[:n], off); err != nil {
					return err
				}
				if _, err := head.Files[2].ReadAt(old[:n], off); err != nil {
					return err
				}
				if bytes.Equal(cur[:n], old[:n]) {
					if err := queue(head.Files[1], off); err != nil {
						return err
					}
				} else {
					for i := int64(0); i < n; i += checkpointPageSize {
						next := min(i+checkpointPageSize, n)
						src := local
						if bytes.Equal(cur[i:next], old[i:next]) {
							src = head.Files[1]
						}
						if err := queue(src, off+i); err != nil {
							return err
						}
					}
				}
				off += n
			}
			return flush(end)
		})
		if err != nil {
			return err
		}
	}
	if err := gap(size); err != nil {
		return err
	}
	return c.verifyComposedRoot(dst, e)
}

func (c *imageCopier) verifyComposedRoot(dst *os.File, e *checkpoint.FilestoreSidecarEntry) error {
	if c.verifyDirFD != 0 {
		if err := dst.Sync(); err != nil {
			return err
		}
		name := filepath.Base(filepath.Dir(dst.Name()))
		dir, err := unix.Openat(c.verifyDirFD, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if err != nil {
			return err
		}
		defer unix.Close(dir)
		fd, err := unix.Openat(dir, "filestore-0", unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if err != nil {
			return err
		}
		view := os.NewFile(uintptr(fd), "filestore-0")
		defer view.Close()
		id, err := sourceIdentity(view)
		if err != nil || id.Size != int64(e.SizeBytes) {
			return fmt.Errorf("invalid verification file")
		}
		// The verifier reads only two fingerprint blocks from this fresh FD.
		// Avoid speculative reads of intervening immutable data.
		_ = unix.Fadvise(fd, 0, 0, unix.FADV_RANDOM)
		dst = view
	}
	fp, err := checkpoint.FingerprintFile(dst)
	if err != nil {
		return err
	}
	if fp != e.Fingerprint {
		return fmt.Errorf("composed root fingerprint mismatch")
	}
	e.Delta = nil
	return nil
}

// writeImageFile completes all output writers before directory publication.
func writeImageFile(dir, name string, write func(*os.File) error) error {
	f, err := os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	if err = write(f); err == nil {
		err = f.Sync()
	}
	return errors.Join(err, f.Close())
}
