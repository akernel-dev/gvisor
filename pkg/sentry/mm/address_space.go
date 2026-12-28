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

package mm

import (
	"fmt"

	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/platform"
)

// AddressSpace returns the platform.AddressSpace bound to mm.
//
// Preconditions: mm.users != 0.
func (mm *MemoryManager) AddressSpace() platform.AddressSpace {
	return mm.as
}

// UserModifiedGS notifies the address space that the user has modified the GS
// register.
func (mm *MemoryManager) UserModifiedGS(ctx context.Context) error {
	as := mm.AddressSpace()
	if err := as.UserModifiedGS(ctx, mm); err != nil {
		return err
	}

	mm.activeMu.Lock()
	mm.gsInUse = true
	mm.activeMu.Unlock()
	return nil
}

// mapASLocked maps addresses in ar into mm.as.
//
// Preconditions:
//   - ar.Length() != 0.
//   - ar must be page-aligned.
//   - pseg == mm.pmas.LowerBoundSegment(ar.Start).
//
// +checklocksread:mm.activeMu
func (mm *MemoryManager) mapASLocked(ctx context.Context, pseg pmaIterator, ar hostarch.AddrRange, platformEffect memmap.MMapPlatformEffect) error {
	return mm.mapASForAccessLocked(ctx, pseg, ar, platformEffect, hostarch.NoAccess)
}

// parentMapper is supported by Systrap, which shares the Sentry FD table.
type parentMapper interface {
	MapReadOnlyParent(addr hostarch.Addr, fd int, off, length uint64) error
}

// mapASForAccessLocked distinguishes faults from speculative population.
// +checklocksread:mm.activeMu
func (mm *MemoryManager) mapASForAccessLocked(ctx context.Context, pseg pmaIterator, ar hostarch.AddrRange, platformEffect memmap.MMapPlatformEffect, access hostarch.AccessType) error {
	if platformEffect == memmap.PlatformEffectCommit && ar.Length() > (1<<30) {
		// FIXME(b/445932215, b/445939339): Don't precommit very large ranges
		// via platform.AddressSpace.MapFile() for now, since holding locks
		// while doing so causes problems.
		platformEffect = memmap.PlatformEffectPopulate
	}
	// Only map PMAs overlapping ar. Adjacent PMAs can have different
	// backing files, so decide how far to overmap each one separately.
	for pseg.Ok() && pseg.Start() < ar.End {
		pma := pseg.ValuePtr()
		pmaAR := pseg.Range()
		mf, _ := pma.file.(*pgalloc.MemoryFile)
		mapAR := hostarch.AddrRange{0, ^hostarch.Addr(hostarch.PageSize - 1)}
		if platformEffect != memmap.PlatformEffectDefault || (mf != nil && mf.UsesLazyFilestore()) {
			// Explicit population can incur resource costs. Lazy filestores
			// must fault on unrequested pages to populate local backing.
			mapAR = ar
		} else {
			unit := mm.p.MapUnit()
			if mf != nil {
				// MapFile awaits the entire range, even on a platform
				// that would normally map a larger window.
				if limit := mf.AsyncLoadMapUnit(); limit != 0 && (unit == 0 || limit < unit) {
					unit = limit
				}
			}
			if unit != 0 {
				mask := hostarch.Addr(unit - 1)
				mapAR.Start = ar.Start &^ mask
				// Keep the maximum end if rounding up overflows.
				if end := (ar.End + mask) &^ mask; end >= ar.End {
					mapAR.End = end
				}
			}
		}
		if checkInvariants && !mapAR.IsSupersetOf(ar) {
			panic(fmt.Sprintf("mapAR %#v is not a superset of ar %#v", mapAR, ar))
		}
		pmaMapAR := pmaAR.Intersect(mapAR)
		perms := pma.effectivePerms
		if pma.needCOW {
			perms.Write = false
		}
		if perms.Write && pma.file == mm.mf && mm.mf.DirtyWriteProtectionActive() {
			// An effective writable permission is not evidence of a write. A
			// read fault must leave the page protected, even after mprotect or
			// eager population. Never grant write to neighbouring clean pages.
			perms.Write = access.Write
			if perms.Write {
				pmaMapAR = pmaAR.Intersect(ar)
				mm.mf.MarkDirty(pseg.fileRangeOf(pmaMapAR))
			}
		}
		if pma.parentCOW && perms == hostarch.Read && platformEffect == memmap.PlatformEffectDefault {
			if mapper, ok := mm.as.(parentMapper); ok {
				fr := pseg.fileRangeOf(pmaMapAR)
				mapped, err := mm.mf.WithParentMapping(fr, func(fd int, off uint64) error {
					return mapper.MapReadOnlyParent(pmaMapAR.Start, fd, off, fr.Length())
				})
				if err != nil {
					return err
				}
				if mapped {
					if ctx.Killed() {
						return linuxerr.EINTR
					}
					pseg = pseg.NextSegment()
					continue
				}
			}
		}
		if perms.Any() { // MapFile precondition
			// If the length of the mapping exceeds singleMapThreshold, call
			// AddressSpace.MapFile() on singleMapThreshold-aligned chunks so
			// we can check ctx.Killed() reasonably frequently.
			const singleMapThreshold = 1 << 30
			if pmaMapAR.Length() <= singleMapThreshold {
				if err := mm.as.MapFile(pmaMapAR.Start, pma.file, pseg.fileRangeOf(pmaMapAR), perms, platformEffect == memmap.PlatformEffectCommit); err != nil {
					return err
				}
				if ctx.Killed() {
					return linuxerr.EINTR
				}
			} else {
				for windowStart := pmaMapAR.Start &^ (singleMapThreshold - 1); windowStart < pmaMapAR.End; windowStart += singleMapThreshold {
					windowAR := hostarch.AddrRange{windowStart, windowStart + singleMapThreshold}
					thisMapAR := pmaMapAR.Intersect(windowAR)
					if err := mm.as.MapFile(thisMapAR.Start, pma.file, pseg.fileRangeOf(thisMapAR), perms, platformEffect == memmap.PlatformEffectCommit); err != nil {
						return err
					}
					if ctx.Killed() {
						return linuxerr.EINTR
					}
				}
			}
		}
		pseg = pseg.NextSegment()
	}
	return nil
}

// unmapASLocked removes all AddressSpace mappings for addresses in ar.
//
// +checklocksread:mm.activeMu
func (mm *MemoryManager) unmapASLocked(ar hostarch.AddrRange) {
	if ar.Length() == 0 {
		return
	}
	if mm.as == nil {
		// Being called from mm.DecUsers() after AddressSpace release.
		return
	}
	// unmapASLocked doesn't require vmas or pmas to exist for ar, so it can be
	// passed ranges that include addresses that can't be mapped by the
	// application.
	ar = ar.Intersect(mm.applicationAddrRange())
	mm.as.Unmap(ar.Start, uint64(ar.Length()))
}
