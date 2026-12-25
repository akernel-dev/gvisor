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
	"slices"

	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
)

// OOMCandidate is a process in the constrained subtree. PID is in the
// sandbox root namespace and RSS is in bytes.
type OOMCandidate struct {
	PID kernel.ThreadID
	RSS uint64
}

// OOMPolicy may prefer another eligible candidate over the highest-scoring
// one at index zero. parents includes protected intermediates in the subtree.
// The caller retains responsibility for scope, protection, and signal delivery.
type OOMPolicy func(candidates []OOMCandidate, parents map[kernel.ThreadID]kernel.ThreadID, limit uint64) int

// SetOOMPolicy installs an optional ranking policy before starting tasks.
// It must also be installed on restore. The default is highest score first.
func SetOOMPolicy(k *kernel.Kernel, policy OOMPolicy) {
	fs := k.Cgroup2FS().(*filesystem)
	if a := fs.accounting; a != nil {
		a.policy = policy
	}
}

type oomProcess struct {
	OOMCandidate
	task  *kernel.Task
	node  *cgroup
	adj   int32
	score int64
}

// scoreOOM uses the failing controller's capacity, not host memory. Both
// byte counts fit in int64 after conversion to pages, even after scaling by
// oom_score_adj (in [-1000, 1000]).
func scoreOOM(rss, limit uint64, adj int32) int64 {
	return max(1, int64(rss/hostarch.PageSize)+int64(limit/hostarch.PageSize)*int64(adj)/1000)
}

func rankOOM(procs []oomProcess, parents map[kernel.ThreadID]kernel.ThreadID, limit uint64, policy OOMPolicy) *oomProcess {
	if len(procs) == 0 {
		return nil
	}
	for i := range procs {
		p := &procs[i]
		p.score = scoreOOM(p.RSS, limit, p.adj)
	}
	compare := func(a, b oomProcess) int {
		return cmp.Or(cmp.Compare(b.score, a.score), cmp.Compare(b.adj, a.adj), cmp.Compare(b.RSS, a.RSS), cmp.Compare(b.PID, a.PID))
	}
	if policy == nil {
		best := &procs[0]
		for i := 1; i < len(procs); i++ {
			if compare(procs[i], *best) < 0 {
				best = &procs[i]
			}
		}
		return best
	}
	slices.SortFunc(procs, compare)
	candidates := make([]OOMCandidate, len(procs))
	for i := range procs {
		candidates[i] = procs[i].OOMCandidate
	}
	if i := policy(candidates, parents, limit); i >= 0 && i < len(procs) {
		return &procs[i]
	}
	return &procs[0]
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
	a := m.c.fs.accounting
	var parents map[kernel.ThreadID]kernel.ThreadID
	if a.policy != nil {
		parents = make(map[kernel.ThreadID]kernel.ThreadID, len(procs))
	}
	eligible := procs[:0]
	for _, p := range procs {
		t := p.task
		p.PID = t.TGIDInRoot()
		if parents != nil {
			if parent := t.Parent(); parent != nil {
				parents[p.PID] = parent.TGIDInRoot()
			}
		}
		p.adj = t.OOMScoreAdj()
		if p.PID <= 1 || p.adj == -1000 {
			continue
		}
		p.RSS = t.OOMResidentSize()
		if p.RSS != 0 {
			eligible = append(eligible, p)
		}
	}
	limit := uint64(m.maxBytes.Load())
	victim := rankOOM(eligible, parents, limit, a.policy)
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

// deliver prevents migrations between the final membership check and
// SIGKILL. Re-enumerate group members so that the ranking policy cannot
// weaken memory.oom.group, or override per-process OOM protection.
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
	if !fs.accounting.stillLimited(leaf, m, bytes) || uint64(m.maxBytes.Load()) != limit {
		return
	}
	m.count(memoryOOM)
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
