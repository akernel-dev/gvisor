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
	"cmp"

	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
)

type oomProcess struct {
	task *kernel.Task
	node *cgroup
	pid  kernel.ThreadID
	rss  uint64
	adj  int32
}

// score uses the failing controller's capacity in pages. Both page counts
// fit in int64 even after scaling by oom_score_adj (in [-1000, 1000]).
func (p *oomProcess) score(limit uint64) int64 {
	return max(1, int64(p.rss/hostarch.PageSize)+int64(limit/hostarch.PageSize)*int64(p.adj)/1000)
}

// Break ties deterministically, independent of task map iteration order.
func (p *oomProcess) outranks(best *oomProcess, limit uint64) bool {
	return best == nil || cmp.Or(
		cmp.Compare(p.score(limit), best.score(limit)),
		cmp.Compare(p.adj, best.adj),
		cmp.Compare(p.rss, best.rss),
		cmp.Compare(p.pid, best.pid),
	) > 0
}

// processes takes one live task per thread group. Do not take TaskSet or
// MM locks while holding tasksMu. A prior victim may still be releasing
// pages, in which case we defer selection until it drops its MM references.
func (m *memory) processes() ([]oomProcess, bool) {
	fs := m.c.fs
	fs.treeMu.RLock()
	defer fs.treeMu.RUnlock()
	fs.tasksMu.RLock()
	defer fs.tasksMu.RUnlock()
	var procs []oomProcess
	seen := make(map[*kernel.ThreadGroup]struct{})
	pending := false
	collect := func(c *cgroup) bool {
		for t := range c.tasks { // +checklocksforce: fs.tasksMu is locked
			tg := t.ThreadGroup()
			if t.OOMPending() {
				pending = true
				return false
			}
			if _, ok := seen[tg]; !ok && t.ExitState() == kernel.TaskExitNone {
				seen[tg] = struct{}{}
				procs = append(procs, oomProcess{task: t, node: c})
			}
		}
		return true
	}
	collect(m.c)
	m.c.walkSubtreeLocked(collect) // +checklocksforce: fs.treeMu is locked
	return procs, pending
}

func (m *memory) selectAndKill(ctx context.Context, leaf *memory, bytes uint64) {
	procs, pending := m.processes()
	if pending {
		return
	}
	limit := uint64(m.maxBytes.Load())
	var victim *oomProcess
	for i := range procs {
		p := &procs[i]
		p.pid = p.task.TGIDInRoot()
		p.adj = p.task.OOMScoreAdj()
		if p.pid <= 1 || p.adj == -1000 {
			continue
		}
		p.rss = p.task.OOMResidentSize()
		if p.rss != 0 && p.outranks(victim, limit) {
			victim = p
		}
	}
	m.deliver(ctx, leaf, bytes, limit, victim)
}

// oomGroupFor returns the highest marked ancestor up to and including m.
// A group outside the OOM domain can never expand the kill.
func (m *memory) oomGroupFor(owner *memory) *memory {
	var group *memory
	for p := owner; p != nil; p = p.parent {
		if p.oomGroup.Load() {
			group = p
		}
		if p == m {
			return group
		}
	}
	return nil
}

func (c *cgroup) memoryController() *memory {
	m, _ := c.closestCtrls.Load()[kernel.Cgroup2Memory].(*memory)
	return m
}

// beginOOM rechecks the failing charge after reclaim and victim selection.
// A fault may retry periodically while all processes are protected. Count
// this as a single OOM until memory is released or a victim becomes eligible.
func (m *memory) beginOOM(leaf *memory, bytes, limit uint64, hasVictim bool) bool {
	a := m.c.fs.accounting
	a.mu.Lock()
	defer a.mu.Unlock()
	if leaf.detached.Load() || leaf.limitedBy(bytes) != m || uint64(m.maxBytes.Load()) != limit {
		return false
	}
	if m.stalled && !hasVictim {
		return false
	}
	m.stalled = !hasVictim
	m.count(memoryOOM)
	return true
}

// deliver prevents migrations between the final membership check and
// SIGKILL. Re-enumerate the selected group to enforce memory.oom.group
// while preserving per-process OOM protection.
func (m *memory) deliver(ctx context.Context, leaf *memory, bytes, limit uint64, victim *oomProcess) {
	fs := m.c.fs
	fs.treeMu.RLock()
	defer fs.treeMu.RUnlock()
	fs.tasksMu.RLock()
	defer fs.tasksMu.RUnlock()

	if bytes != 0 {
		t := kernel.TaskFromContext(ctx)
		if t == nil || t.Cgroup2().MemoryCgroupID() != leaf.id {
			return
		}
	}
	if !m.beginOOM(leaf, bytes, limit, victim != nil) {
		return
	}
	defer m.notify(ctx)
	if victim == nil {
		return
	}
	if _, present := victim.node.tasks[victim.task]; !present || victim.task.OOMScoreAdj() != victim.adj { // +checklocksforce: fs.tasksMu is locked
		return
	}
	owner := victim.node.memoryController()
	if owner == nil || !victim.task.ThreadGroup().SendOOMKill() {
		return
	}
	owner.count(memoryOOMKill)
	if owner != m {
		owner.notify(ctx)
	}
	group := m.oomGroupFor(owner)
	if group == nil {
		return
	}
	group.count(memoryOOMGroupKill)
	if group != m && group != owner {
		group.notify(ctx)
	}
	kill := func(c *cgroup) bool {
		cg := c.memoryController()
		for t := range c.tasks { // +checklocksforce: fs.tasksMu is locked
			if t.ThreadGroup().SendOOMKill() {
				cg.count(memoryOOMKill)
				cg.notify(ctx)
			}
		}
		return true
	}
	kill(group.c)
	group.c.walkSubtreeLocked(kill) // +checklocksforce: fs.treeMu is locked
}
