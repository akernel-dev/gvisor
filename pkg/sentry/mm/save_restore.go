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
	goContext "context"
	"fmt"

	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/checkpoint"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/platform"
)

// InvalidateUnsavable invokes memmap.Mappable.InvalidateUnsavable on all
// Mappables mapped by mm.
//
// +checklocksexclude:mm.mappingMu
func (mm *MemoryManager) InvalidateUnsavable(ctx context.Context) error {
	mm.mappingMu.RLock()
	defer mm.mappingMu.RUnlock()
	for vseg := mm.vmas.FirstSegment(); vseg.Ok(); vseg = vseg.NextSegment() {
		if vma := vseg.ValuePtr(); vma.mappable != nil {
			if err := vma.mappable.InvalidateUnsavable(ctx); err != nil {
				return err
			}
		}
	}
	return nil
}

// ResetFilestoreMappings forces saved tmpfs translations to select the
// current generation. Preserve stable local storage for possible shared pins
// from older checkpoints, which never serialized a baseline File.
func (mm *MemoryManager) ResetFilestoreMappings() error {
	mm.activeMu.Lock()
	defer mm.activeMu.Unlock()
	for seg := mm.pmas.FirstSegment(); seg.Ok(); {
		p := seg.ValuePtr()
		mf, ok := p.file.(*pgalloc.MemoryFile)
		if !ok || !mf.UsesLazyFilestore() || p.private {
			seg = seg.NextSegment()
			continue
		}
		if mm.hasPinned {
			if _, err := mf.DataFD(seg.fileRange()); err != nil {
				return err
			}
		}
		ar := seg.Range()
		mm.invalidateLocked(ar, false, true)
		seg = mm.pmas.LowerBoundSegment(ar.End)
	}
	return nil
}

// ArmParentCOW is called after loading metadata, before tasks can run.
// Use the same protection as fork so that CopyOut, atomic operations,
// writable faults and even read pins must acquire private backing first.
// Exclude existing aliases and any potentially pinned address space.
func (mm *MemoryManager) ArmParentCOW() error {
	mm.activeMu.Lock()
	defer mm.activeMu.Unlock()
	if mm.hasPinned || !mm.mf.HasParentMapping() {
		return nil
	}
	// Test ownership per PMA, but invalidate adjacent mappings together.
	var pending hostarch.AddrRange
	for seg := mm.pmas.FirstSegment(); seg.Ok(); seg = seg.NextSegment() {
		p := seg.ValuePtr()
		if !p.private || p.file != mm.mf || !p.internalMappings.IsEmpty() || !mm.mf.HasUniqueRef(seg.fileRange()) {
			continue
		}
		if pending.End != seg.Start() {
			mm.unmapASLocked(pending)
			pending.Start = seg.Start()
		}
		pending.End = seg.End()
		p.needCOW = true
		p.parentCOW = true
		p.effectivePerms.Write = false
		p.maxPerms.Write = false
	}
	mm.unmapASLocked(pending)
	return nil
}

// WriteProtectForDirtyTracking invalidates writable AddressSpace PTEs for
// main-MemoryFile PMAs so the next guest write after a leave-running checkpoint
// traps into mm fault handling and marks the written page in MemoryFile.dirty.
// Works natively on Linux 5.10.x (including 5.10.134) without UFFD-WP or PAGEMAP_SCAN.
func (mm *MemoryManager) WriteProtectForDirtyTracking() error {
	mm.activeMu.Lock()
	defer mm.activeMu.Unlock()
	if mm.as == nil {
		return nil
	}
	// Adjacent PMAs can have different file offsets or other attributes
	// but still need the same PTE invalidation. Coalesce only touching
	// ranges, avoiding a separate Systrap syscall for each fragment.
	var pending hostarch.AddrRange
	for seg := mm.pmas.FirstSegment(); seg.Ok(); seg = seg.NextSegment() {
		p := seg.ValuePtr()
		if !p.effectivePerms.Write || p.file != mm.mf {
			continue
		}
		if pending.End != seg.Start() {
			if pending.Length() != 0 {
				mm.as.Unmap(pending.Start, uint64(pending.Length()))
			}
			pending.Start = seg.Start()
		}
		pending.End = seg.End()
	}
	if pending.Length() != 0 {
		mm.as.Unmap(pending.Start, uint64(pending.Length()))
	}
	return nil
}

type restoreOptsKey struct{}

// WithRestoreOpts supplies the destination's allocation policy to restored
// MemoryManagers. Existing mappings and saved page contents are unaffected.
func WithRestoreOpts(ctx context.Context, opts MemoryManagerOpts) context.Context {
	return context.WithValue(ctx, restoreOptsKey{}, opts)
}

// afterLoad is invoked by stateify.
func (mm *MemoryManager) afterLoad(ctx goContext.Context) {
	opts, ok := ctx.Value(restoreOptsKey{}).(MemoryManagerOpts)
	if !ok {
		opts = MemoryManagerOpts{FaultAllocAlignShift: hostarch.HugePageShift, FaultCopyAlignShift: hostarch.HugePageShift}
	}
	mm.setFaultAlignment(opts)
	mm.mf = pgalloc.MemoryFileFromContext(ctx)
	mm.haveASIO = mm.p.SupportsAddressSpaceIO()
	if mm.users.Load() != 0 {
		as, err := mm.p.NewAddressSpace(platform.AddressSpaceOptions{
			DisableSyscallPatching: mm.gsInUse,
		})
		if err != nil {
			panic(fmt.Sprintf("failed to create AddressSpace after restore: %v", err))
		}
		mm.as = as
	}
}

// afterLoad is invoked by stateify.
func (m *SpecialMappable) afterLoad(ctx goContext.Context) {
	m.mf = pgalloc.MemoryFileFromContext(ctx)
}

const (
	vmaRealPermsRead = 1 << iota
	vmaRealPermsWrite
	vmaRealPermsExecute
	vmaEffectivePermsRead
	vmaEffectivePermsWrite
	vmaEffectivePermsExecute
	vmaMaxPermsRead
	vmaMaxPermsWrite
	vmaMaxPermsExecute
	vmaPrivate
	vmaGrowsDown
	vmaIsStack
)

func (v *vma) saveRealPerms() int {
	var b int
	if v.realPerms.Read {
		b |= vmaRealPermsRead
	}
	if v.realPerms.Write {
		b |= vmaRealPermsWrite
	}
	if v.realPerms.Execute {
		b |= vmaRealPermsExecute
	}
	if v.effectivePerms.Read {
		b |= vmaEffectivePermsRead
	}
	if v.effectivePerms.Write {
		b |= vmaEffectivePermsWrite
	}
	if v.effectivePerms.Execute {
		b |= vmaEffectivePermsExecute
	}
	if v.maxPerms.Read {
		b |= vmaMaxPermsRead
	}
	if v.maxPerms.Write {
		b |= vmaMaxPermsWrite
	}
	if v.maxPerms.Execute {
		b |= vmaMaxPermsExecute
	}
	if v.private {
		b |= vmaPrivate
	}
	if v.growsDown {
		b |= vmaGrowsDown
	}
	if v.isStack {
		b |= vmaIsStack
	}
	return b
}

func (v *vma) loadRealPerms(_ goContext.Context, b int) {
	if b&vmaRealPermsRead > 0 {
		v.realPerms.Read = true
	}
	if b&vmaRealPermsWrite > 0 {
		v.realPerms.Write = true
	}
	if b&vmaRealPermsExecute > 0 {
		v.realPerms.Execute = true
	}
	if b&vmaEffectivePermsRead > 0 {
		v.effectivePerms.Read = true
	}
	if b&vmaEffectivePermsWrite > 0 {
		v.effectivePerms.Write = true
	}
	if b&vmaEffectivePermsExecute > 0 {
		v.effectivePerms.Execute = true
	}
	if b&vmaMaxPermsRead > 0 {
		v.maxPerms.Read = true
	}
	if b&vmaMaxPermsWrite > 0 {
		v.maxPerms.Write = true
	}
	if b&vmaMaxPermsExecute > 0 {
		v.maxPerms.Execute = true
	}
	if b&vmaPrivate > 0 {
		v.private = true
	}
	if b&vmaGrowsDown > 0 {
		v.growsDown = true
	}
	if b&vmaIsStack > 0 {
		v.isStack = true
	}
}

func (p *pma) saveFile() checkpoint.ResourceID {
	mf, ok := p.file.(*pgalloc.MemoryFile)
	if !ok {
		// InvalidateUnsavable should have caused all such pmas to be
		// invalidated.
		panic(fmt.Sprintf("Can't save pma with non-MemoryFile of type %T", p.file))
	}
	if !mf.IsSavable() {
		panic(fmt.Sprintf("Can't save pma because its MemoryFile is not savable: %v", mf))
	}
	return mf.ResourceID()
}

func (p *pma) loadFile(ctx goContext.Context, resourceID checkpoint.ResourceID) {
	if !resourceID.Ok() {
		p.file = pgalloc.MemoryFileFromContext(ctx)
		return
	}
	mfmap := pgalloc.MemoryFileMapFromContext(ctx)
	mf, ok := mfmap[resourceID]
	if !ok {
		panic(fmt.Sprintf("can't restore pma because its MemoryFile's resource ID %q was not found in CtxMemoryFileMap", resourceID))
	}
	p.file = mf
}
