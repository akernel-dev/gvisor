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

package boot

import (
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/cgroup2fs"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/runsc/config"
)

// setupOOMPolicy installs the runtime-only callback before guest tasks start.
// Function pointers aren't checkpointed, so restore must also install it.
func (l *Loader) setupOOMPolicy() {
	if l.root.conf.InSandboxOOMKiller == config.OOMKillerAgent {
		cgroup2fs.SetOOMPolicy(l.k, agentOOMPolicy)
	}
}

// agentOOMPolicy prefers eligible descendants over the processes supervising
// them. A parent that consumes at least half the constrained cgroup's budget
// stays in the normal ranking, so an idle child cannot shield a leaking parent.
// The Sentry has already restricted candidates to the OOM domain, excluded
// protected processes, and sorted by decreasing badness.
func agentOOMPolicy(candidates []cgroup2fs.OOMCandidate, parents map[kernel.ThreadID]kernel.ThreadID, limit uint64) int {
	if len(candidates) == 0 {
		return -1
	}
	// Walk through protected intermediate processes. Each ancestor is visited
	// once, which also bounds the walk for an inconsistent parent snapshot.
	hasCandidateDescendant := make(map[kernel.ThreadID]bool, len(candidates))
	for _, c := range candidates {
		for p := parents[c.PID]; p > 1 && !hasCandidateDescendant[p]; p = parents[p] {
			hasCandidateDescendant[p] = true
		}
	}
	for i, c := range candidates {
		if !hasCandidateDescendant[c.PID] || (limit != 0 && c.RSS >= limit/2) {
			return i
		}
	}
	// A cycle in the snapshot could mark every candidate as an ancestor.
	return 0
}
