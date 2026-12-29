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
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/usage"
)

// A cgroupCacheUser can translate evictable offsets to MemoryFile ranges
// and discard clean cache pages without performing writeback.
type cgroupCacheUser interface {
	EvictableMemoryUser
	EvictCgroupCache(ctx context.Context, ids map[uint32]struct{}, deficit func() uint64)
}

// ReclaimCgroupCache synchronously attempts to free clean cache pages charged
// to ids. deficit returns the remaining page-aligned shortfall. As with
// Evict, callers must hold no locks needed by cache users.
func (f *MemoryFile) ReclaimCgroupCache(ctx context.Context, ids map[uint32]struct{}, deficit func() uint64) {
	if len(ids) == 0 {
		return
	}
	// Snapshot users only. Their mappings and the ownership of individual
	// pages must be checked under the cache user's locks, outside f.mu.
	var users []cgroupCacheUser
	f.mu.Lock()
	for user, info := range f.evictable {
		if u, ok := user.(cgroupCacheUser); ok && !info.evicting && !info.ranges.IsEmpty() {
			users = append(users, u)
		}
	}
	f.mu.Unlock()
	for _, user := range users {
		if ctx.Err() != nil || deficit() == 0 {
			return
		}
		user.EvictCgroupCache(ctx, ids, deficit)
	}
}

// TakeCgroupCacheRange removes and returns the first evictable subrange of
// mr charged to ids. The caller must keep the page-aligned cache mapping
// from mr to fr stable until it has dropped the returned range. budget
// must be nonzero and page-aligned.
func (f *MemoryFile) TakeCgroupCacheRange(user EvictableMemoryUser, mr memmap.MappableRange, fr memmap.FileRange, ids map[uint32]struct{}, budget uint64) (memmap.MappableRange, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	info := f.evictable[user]
	if info == nil || info.evicting {
		return memmap.MappableRange{}, false
	}
	for e := info.ranges.LowerBoundSegment(mr.Start); e.Ok() && e.Start() < mr.End; e = e.NextSegment() {
		// Eviction is indexed by file offset, accounting by MemoryFile offset.
		sub := memmap.MappableRange(e.Range()).Intersect(mr)
		backing := memmap.FileRange{
			Start: fr.Start + (sub.Start - mr.Start),
			End:   fr.Start + (sub.End - mr.Start),
		}
		for seg := f.memAcct.LowerBoundSegment(backing.Start); seg.Ok() && seg.Start() < backing.End; seg = seg.NextSegment() {
			ma := seg.ValuePtr()
			if _, ok := ids[ma.memCgID]; !ok || ma.kind != usage.PageCache {
				continue
			}
			owned := seg.Range().Intersect(backing)
			owned.End = owned.Start + min(owned.Length(), budget)
			drop := memmap.MappableRange{
				Start: mr.Start + (owned.Start - fr.Start),
				End:   mr.Start + (owned.End - fr.Start),
			}
			info.ranges.RemoveRange(EvictableRange(drop))
			if info.ranges.IsEmpty() {
				delete(f.evictable, user)
			}
			return drop, true
		}
	}
	return memmap.MappableRange{}, false
}
