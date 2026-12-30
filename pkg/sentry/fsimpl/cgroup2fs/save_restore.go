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

package cgroup2fs

import (
	goContext "context"
	"fmt"

	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
)

// Without OOM enforcement there is no saved memoryOOMState. Store the bit
// with its control file, keeping both legacy controller layouts unchanged.
//
// +stateify savable
type passiveOOMGroup struct {
	memoryOOMGroup
	enabled bool
}

func (g *passiveOOMGroup) beforeSave() { g.enabled = g.m.oomGroup.Load() }

func (g *passiveOOMGroup) afterLoad(goContext.Context) { g.m.oomGroup.Store(g.enabled) }

// PrepareSave implements vfs.FilesystemImplSaveRestoreExtension.PrepareSave.
func (*filesystem) PrepareSave(context.Context) error { return nil }

// BeforeResume implements vfs.FilesystemImplSaveRestoreExtension.BeforeResume.
func (*filesystem) BeforeResume(context.Context) {}

// CompleteRestore adds the missing file to directories saved before
// memory.oom.group was available with enforcement disabled.
func (fs *filesystem) CompleteRestore(ctx context.Context, _ vfs.CompleteRestoreOptions) error {
	if fs.accounting != nil {
		return nil
	}
	fs.treeMu.Lock()
	defer fs.treeMu.Unlock()
	var err error
	fs.root.Inode().(*cgroup).walkSubtreeLocked(func(c *cgroup) bool {
		m, ok := c.ctrls[kernel.Cgroup2Memory].(*memory) // +checklocksforce: fs.treeMu is locked
		if !ok || err != nil {
			return false
		}
		if inode, lookupErr := c.OrderedChildren.Lookup(ctx, "memory.oom.group"); lookupErr == nil {
			inode.DecRef(ctx)
		} else {
			def := m.oomGroupFile()
			err = c.OrderedChildren.Insert(def.name, fs.newInode(ctx, c.UID(), c.GID(), c, def))
		}
		return true
	})
	return err
}

// SaveMemoryState implements kernel.Cgroup2FS.SaveMemoryState. Include
// retired controllers with outstanding charges, even if the directory is gone.
func (fs *filesystem) SaveMemoryState() any {
	// Tasks are stopped. Finish publishing max events before serializing
	// the counters, event file sequences and inotify queues.
	fs.accounting.notifications.Wait()
	owners := fs.accounting.owners
	saved := make(map[*memory]*memoryOOMState, len(owners))
	for _, m := range owners {
		m.memoryOOMState.oomGroup.Store(m.oomGroup.Load())
		saved[m] = m.memoryOOMState
	}
	return saved
}

// RestoreMemoryState reconnects the live counters to the new backing file.
// Importing the MemoryFile metadata separately restores allocated statistics.
func (fs *filesystem) RestoreMemoryState(mf *pgalloc.MemoryFile, saved any) error {
	states, ok := saved.(map[*memory]*memoryOOMState)
	if !ok || len(states) == 0 {
		return fmt.Errorf("missing memory cgroup checkpoint state")
	}
	a := &memoryAccounting{owners: make(map[uint32]*memory, len(states))}
	for m, s := range states {
		if m == nil || s == nil || m.c.fs != fs || a.owners[m.id] != nil {
			return fmt.Errorf("invalid memory cgroup checkpoint owner")
		}
		m.memoryOOMState = s
		m.oomGroup.Store(s.oomGroup.Load())
		a.owners[m.id] = m
	}
	fs.accounting = a
	mf.SetMemoryCgroupAccounting(a)
	return nil
}

// saveClosestCtrls is called by stateify.
func (c *cgroup) saveClosestCtrls() *ctrlSet {
	return c.closestCtrls.Load()
}

// loadClosestCtrls is called by stateify.
func (c *cgroup) loadClosestCtrls(ctx goContext.Context, set *ctrlSet) {
	c.closestCtrls.Store(set)
}
