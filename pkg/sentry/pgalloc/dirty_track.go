// Copyright 2026 The gVisor Authors.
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

package pgalloc

import (
	"os"
	"sort"

	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sync"
)

// ColdPassthroughRange maps unchanged output pages to their offsets in the
// parent's logical pages stream. Loaded clean pages can also be inherited.
// The publisher reuses the parent index entries without reading their data.
type ColdPassthroughRange struct {
	OutLogicalOff  uint64 `json:"out_logical_off"`
	ParentPagesOff uint64 `json:"parent_pages_off"`
	Length         uint64 `json:"length"`
}

// DirtyTrackingBackend identifies the host dirty-page tracking mechanism in use.
type DirtyTrackingBackend string

const (
	// DirtyBackendSentryWP uses Sentry software write-protect / fault tracking.
	// Works on Linux 5.10.x (including 1117 Alibaba Cloud Linux 5.10.134) where
	// neither shmem UFFD-WP (5.19+) nor PAGEMAP_SCAN (6.7+) is available.
	DirtyBackendSentryWP DirtyTrackingBackend = "sentry_wp"

	// DirtyBackendPagemapScan uses Linux 6.7+ PAGEMAP_SCAN ioctl on /proc/self/pagemap.
	DirtyBackendPagemapScan DirtyTrackingBackend = "pagemap_scan"
)

// ProbePagemapScan probes whether the host kernel supports Linux 6.7+
// PAGEMAP_SCAN ioctl on /proc/self/pagemap. On Linux 5.10.134 (1117 cluster),
// this safely returns false without failing or mutating process state.
func ProbePagemapScan() bool {
	f, err := os.Open("/proc/self/pagemap")
	if err != nil {
		return false
	}
	defer f.Close()
	return probePagemapScanIoctl(int(f.Fd()))
}

// SelectDirtyTrackingBackend picks the best supported dirty-page tracking
// backend for the current host kernel.
func SelectDirtyTrackingBackend() DirtyTrackingBackend {
	if ProbePagemapScan() {
		return DirtyBackendPagemapScan
	}
	return DirtyBackendSentryWP
}

// DirtyTracker tracks 4 KiB pages dirtied inside a MemoryFile since the last
// checkpoint window. When disabled, MarkDirty is a single atomic load.
type dirtyPageRun struct {
	start, end, parentOff uint64
}

// MemoryDelta describes the main MemoryFile contribution to a split pages
// stream. Non-inherited pages, including all private MF pages, are stored
// consecutively in the local pages file. Offsets are bytes in logical streams.
type MemoryDelta struct {
	Generation   string                 `json:"generation"`
	Parent       string                 `json:"parent,omitempty"`
	LogicalBytes uint64                 `json:"main_logical_bytes"`
	Inherited    []ColdPassthroughRange `json:"inherited,omitempty"`
	layout       []dirtyPageRun
	zeroLayout   []dirtyPageRun
}

type DirtyTracker struct {
	armed atomicbitops.Bool
	// Epoch metadata is only accessed while the guest is quiesced or before
	// restore starts the tasks. It is never serialized into the statefile.
	generation string
	layout     []dirtyPageRun
	zeroLayout []dirtyPageRun
	enabled    atomicbitops.Bool
	mu         sync.Mutex
	pages      map[uint64]struct{}
	retained   map[uint64]struct{}
}

// Enable turns on software dirty-page tracking for this MemoryFile.
func (d *DirtyTracker) Enable() {
	d.mu.Lock()
	if d.pages == nil {
		d.pages = make(map[uint64]struct{})
		d.retained = make(map[uint64]struct{})
	}
	d.enabled.Store(true)
	d.mu.Unlock()
}

// Enabled reports whether dirty-page tracking is active.
func (d *DirtyTracker) Enabled() bool {
	return d.enabled.Load()
}

// MarkDirty marks all page-aligned 4 KiB offsets overlapping fr as dirty.
func (d *DirtyTracker) MarkDirty(fr memmap.FileRange) {
	if !d.enabled.Load() || fr.Length() == 0 {
		return
	}
	start := hostarch.PageRoundDown(fr.Start)
	end := hostarch.MustPageRoundUp(fr.End)
	d.mu.Lock()
	if d.pages == nil {
		d.pages = make(map[uint64]struct{})
	}
	for off := start; off < end; off += hostarch.PageSize {
		d.pages[off] = struct{}{}
	}
	d.mu.Unlock()
}

// Reallocated forgets aliases to a previous allocation at these offsets.
// The new allocation (including its implicit zeroes) supersedes the parent.
func (d *DirtyTracker) Reallocated(fr memmap.FileRange) {
	if !d.enabled.Load() {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	for off := fr.Start; off < fr.End; off += hostarch.PageSize {
		delete(d.retained, off)
		d.pages[off] = struct{}{}
	}
}

// DirtyTrackingEnabled reports whether checkpoint write tracking is active.
func (f *MemoryFile) DirtyTrackingEnabled() bool { return f.dirty.Enabled() }

// MarkUntrackedWritable records an exported writable mapping or pin whose
// subsequent stores can bypass Sentry. Recopy it until the offset is recycled.
func (f *MemoryFile) MarkUntrackedWritable(fr memmap.FileRange) {
	d := &f.dirty
	if !d.enabled.Load() {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	for off := hostarch.PageRoundDown(fr.Start); off < fr.End; off += hostarch.PageSize {
		d.pages[off] = struct{}{}
		d.retained[off] = struct{}{}
	}
}

// IsDirty reports whether the 4 KiB page at pageOff is marked dirty.
func (d *DirtyTracker) IsDirty(pageOff uint64) bool {
	if !d.enabled.Load() {
		return true
	}
	d.mu.Lock()
	_, ok := d.pages[hostarch.PageRoundDown(pageOff)]
	d.mu.Unlock()
	return ok
}

// SnapshotAndReset returns the coalesced sorted dirty ranges since the previous
// reset and clears the dirty bitmap for the next checkpoint interval.
func (d *DirtyTracker) SnapshotAndReset() []memmap.FileRange {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.pages) == 0 {
		return nil
	}
	offs := make([]uint64, 0, len(d.pages))
	for off := range d.pages {
		offs = append(offs, off)
	}
	sort.Slice(offs, func(i, j int) bool { return offs[i] < offs[j] })
	ranges := make([]memmap.FileRange, 0, len(offs))
	for _, off := range offs {
		end := off + hostarch.PageSize
		if n := len(ranges); n > 0 && ranges[n-1].End == off {
			ranges[n-1].End = end
		} else {
			ranges = append(ranges, memmap.FileRange{Start: off, End: end})
		}
	}
	clear(d.pages)
	for off := range d.retained {
		d.pages[off] = struct{}{}
	}
	return ranges
}

// EnableDirtyTracking enables software dirty-page tracking on f.
func (f *MemoryFile) EnableDirtyTracking() {
	f.dirty.Enable()
}

// MarkDirty marks fr as dirty in f's dirty tracker (no-op if disabled).
func (f *MemoryFile) MarkDirty(fr memmap.FileRange) {
	f.dirty.MarkDirty(fr)
}

// SetRestoreGeneration binds the restore stream to its immutable generation.
// Call before starting the async loader.
func (f *MemoryFile) SetRestoreGeneration(id string) {
	f.dirty.generation = id
	f.dirty.armed.Store(id != "")
}

// CommitMemoryDelta starts the next tracking interval. The caller has waited
// for all local snapshot writes and revoked writable guest mappings.
func (f *MemoryFile) CommitMemoryDelta(delta *MemoryDelta) {
	f.dirty.armed.Store(true)
	f.dirty.generation = delta.Generation
	f.dirty.layout = delta.layout
	f.dirty.zeroLayout = delta.zeroLayout
	f.dirty.mu.Lock()
	clear(f.dirty.pages)
	for off := range f.dirty.retained {
		f.dirty.pages[off] = struct{}{}
	}
	f.dirty.mu.Unlock()
}

// inheritedRuns excludes every page touched (or potentially touched) since
// the parent, even if it has since been decommitted and reused.
func (d *DirtyTracker) inheritedRuns(delta *MemoryDelta) ([]dirtyPageRun, []dirtyPageRun) {
	if delta.Parent == "" || delta.Parent != d.generation {
		delta.Parent = ""
		return nil, nil
	}
	d.mu.Lock()
	offsets := make([]uint64, 0, len(d.pages))
	for off := range d.pages {
		offsets = append(offsets, off)
	}
	d.mu.Unlock()
	sort.Slice(offsets, func(i, j int) bool { return offsets[i] < offsets[j] })
	return excludeDirty(d.layout, offsets), excludeDirty(d.zeroLayout, offsets)
}

func excludeDirty(layout []dirtyPageRun, offsets []uint64) []dirtyPageRun {
	var result []dirtyPageRun
	for _, r := range layout {
		lo := r.start
		for len(offsets) > 0 && offsets[0] < r.end {
			off := offsets[0]
			offsets = offsets[1:]
			if off < lo {
				continue
			}
			if off > lo {
				result = append(result, dirtyPageRun{lo, off, r.parentOff + lo - r.start})
			}
			lo = off + hostarch.PageSize
		}
		if lo < r.end {
			result = append(result, dirtyPageRun{lo, r.end, r.parentOff + lo - r.start})
		}
	}
	return result
}

// SnapshotDirtyAndReset returns coalesced dirty ranges and resets the tracker.
func (f *MemoryFile) SnapshotDirtyAndReset() []memmap.FileRange {
	return f.dirty.SnapshotAndReset()
}

// DirtyWriteProtectionActive is false until a usable baseline exists.
func (f *MemoryFile) DirtyWriteProtectionActive() bool { return f.dirty.armed.Load() }
