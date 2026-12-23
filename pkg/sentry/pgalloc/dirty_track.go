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
	"fmt"
	"sort"

	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sync"
)

// ColdPassthroughRange maps unchanged output pages to their offsets in the
// parent's logical pages stream. Loaded clean pages can also be inherited.
// The publisher copies inherited byte ranges from the parent's complete pages.img.
type ColdPassthroughRange struct {
	OutLogicalOff  uint64 `json:"out_logical_off"`
	ParentPagesOff uint64 `json:"parent_pages_off"`
	Length         uint64 `json:"length"`
}

// DirtyTrackingBackend identifies the host dirty-page tracking mechanism in use.
type DirtyTrackingBackend string

// DirtyBackendSentryWP tracks writes through Sentry faults and writable aliases.
const DirtyBackendSentryWP DirtyTrackingBackend = "sentry_wp"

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

type pendingMemoryDelta struct {
	generation string
	layout     []dirtyPageRun
	zeroLayout []dirtyPageRun
	pages      map[uint64]struct{}
}

type DirtyTracker struct {
	armed atomicbitops.Bool
	// Epoch metadata is only accessed while the guest is quiesced, before
	// restore starts the tasks, or under mu during deferred checkpoint
	// commit/discard. It is never serialized into the statefile.
	generation              string
	lastCommittedGeneration string
	layout                  []dirtyPageRun
	zeroLayout              []dirtyPageRun
	enabled                 atomicbitops.Bool
	mu                      sync.Mutex
	pages                   map[uint64]struct{}
	retained                map[uint64]struct{}
	pending                 *pendingMemoryDelta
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
		if d.pending != nil {
			d.pending.pages[off] = struct{}{}
		}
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
	if d.pages == nil {
		d.pages = make(map[uint64]struct{})
	}
	for off := fr.Start; off < fr.End; off += hostarch.PageSize {
		delete(d.retained, off)
		d.pages[off] = struct{}{}
		if d.pending != nil {
			d.pending.pages[off] = struct{}{}
		}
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
	if d.pages == nil {
		d.pages = make(map[uint64]struct{})
	}
	if d.retained == nil {
		d.retained = make(map[uint64]struct{})
	}
	for off := hostarch.PageRoundDown(fr.Start); off < fr.End; off += hostarch.PageSize {
		d.pages[off] = struct{}{}
		d.retained[off] = struct{}{}
		if d.pending != nil {
			d.pending.pages[off] = struct{}{}
		}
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
	d := &f.dirty
	d.mu.Lock()
	d.generation = id
	d.lastCommittedGeneration = ""
	d.pending = nil
	d.armed.Store(id != "")
	d.mu.Unlock()
}

// CommitMemoryDelta starts the next tracking interval immediately. The caller
// has waited for all local snapshot writes and revoked writable guest mappings.
func (f *MemoryFile) CommitMemoryDelta(delta *MemoryDelta) {
	d := &f.dirty
	d.mu.Lock()
	d.armed.Store(true)
	d.generation = delta.Generation
	d.lastCommittedGeneration = ""
	d.layout = delta.layout
	d.zeroLayout = delta.zeroLayout
	d.pending = nil
	if d.pages == nil {
		d.pages = make(map[uint64]struct{})
	}
	clear(d.pages)
	for off := range d.retained {
		d.pages[off] = struct{}{}
	}
	d.mu.Unlock()
}

// StageMemoryDelta records a candidate next tracking interval while preserving
// the committed parent generation until host-side publication finishes. Writes
// arriving before CommitPendingMemoryDelta or DiscardPendingMemoryDelta are
// dual-tracked in both the committed parent and staged successor dirty sets.
func (f *MemoryFile) StageMemoryDelta(delta *MemoryDelta) {
	d := &f.dirty
	d.mu.Lock()
	pendingPages := make(map[uint64]struct{}, len(d.retained))
	for off := range d.retained {
		pendingPages[off] = struct{}{}
	}
	d.pending = &pendingMemoryDelta{
		generation: delta.Generation,
		layout:     delta.layout,
		zeroLayout: delta.zeroLayout,
		pages:      pendingPages,
	}
	d.lastCommittedGeneration = ""
	d.armed.Store(true)
	d.mu.Unlock()
}

// CommitPendingMemoryDelta promotes the staged tracking interval matching
// generation after host-side manifest publication becomes durable. Exact
// replays of the generation just promoted by CommitPendingMemoryDelta are
// idempotent until another generation is staged or committed; empty or
// mismatched generations return an error without mutating staged state.
func (f *MemoryFile) CommitPendingMemoryDelta(generation string) error {
	if generation == "" {
		return fmt.Errorf("memory generation must be non-empty")
	}
	d := &f.dirty
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.pending != nil {
		if d.pending.generation != generation {
			return fmt.Errorf("cannot commit memory generation %q: pending generation is %q", generation, d.pending.generation)
		}
		d.generation = d.pending.generation
		d.layout = d.pending.layout
		d.zeroLayout = d.pending.zeroLayout
		d.pages = d.pending.pages
		for off := range d.retained {
			d.pages[off] = struct{}{}
		}
		d.pending = nil
		d.lastCommittedGeneration = generation
		d.armed.Store(true)
		return nil
	}
	if d.lastCommittedGeneration == generation && d.generation == generation {
		return nil
	}
	return fmt.Errorf("cannot commit memory generation %q: no matching pending generation", generation)
}

// DiscardPendingMemoryDelta drops the staged tracking interval matching
// generation after a pre-publication failure, keeping the committed parent
// generation and all writes accumulated since it intact. Empty or mismatched
// generations return an error without mutating staged state.
func (f *MemoryFile) DiscardPendingMemoryDelta(generation string) error {
	if generation == "" {
		return fmt.Errorf("memory generation must be non-empty")
	}
	d := &f.dirty
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.pending == nil || d.pending.generation != generation {
		return fmt.Errorf("cannot discard memory generation %q: no matching pending generation", generation)
	}
	d.pending = nil
	d.armed.Store(d.generation != "")
	return nil
}

// inheritedRuns excludes every page touched (or potentially touched) since
// the parent, even if it has since been decommitted and reused. Any unfinalized
// staged delta from an interrupted publication attempt is dropped so the
// tracker remains anchored to the last committed generation.
func (d *DirtyTracker) inheritedRuns(delta *MemoryDelta) ([]dirtyPageRun, []dirtyPageRun) {
	d.mu.Lock()
	if d.pending != nil {
		d.pending = nil
		d.armed.Store(d.generation != "")
	}
	if delta.Parent == "" || delta.Parent != d.generation {
		d.mu.Unlock()
		delta.Parent = ""
		return nil, nil
	}
	layout := d.layout
	zeroLayout := d.zeroLayout
	offsets := make([]uint64, 0, len(d.pages))
	for off := range d.pages {
		offsets = append(offsets, off)
	}
	d.mu.Unlock()
	sort.Slice(offsets, func(i, j int) bool { return offsets[i] < offsets[j] })
	return excludeDirty(layout, offsets), excludeDirty(zeroLayout, offsets)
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
