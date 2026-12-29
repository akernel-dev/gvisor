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
	"context"
	"fmt"

	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
)

// SaveMemoryState implements kernel.Cgroup2FS.SaveMemoryState. Include
// retired controllers with outstanding charges, even if the directory is gone.
func (fs *filesystem) SaveMemoryState() any {
	owners := fs.accounting.owners
	saved := make(map[*memory]*memoryOOMState, len(owners))
	for _, m := range owners {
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
func (c *cgroup) loadClosestCtrls(ctx context.Context, set *ctrlSet) {
	c.closestCtrls.Store(set)
}
