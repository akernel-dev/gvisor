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
	"testing"

	"gvisor.dev/gvisor/pkg/sentry/fsimpl/cgroup2fs"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
)

func TestAgentOOMPolicy(t *testing.T) {
	// PID 3 is a protected supervisor. PID 5 has no eligible descendants.
	parents := map[kernel.ThreadID]kernel.ThreadID{2: 1, 3: 2, 4: 3, 5: 1, 6: 5}
	small := cgroup2fs.OOMCandidate{PID: 2, RSS: 49}
	half := cgroup2fs.OOMCandidate{PID: 2, RSS: 50}
	grandchild := cgroup2fs.OOMCandidate{PID: 4, RSS: 10}
	other := cgroup2fs.OOMCandidate{PID: 5, RSS: 30}
	for _, tc := range []struct {
		name       string
		candidates []cgroup2fs.OOMCandidate
		want       int
	}{
		{"empty", nil, -1},
		{"protected intermediate", []cgroup2fs.OOMCandidate{small, grandchild}, 1},
		{"half the limit", []cgroup2fs.OOMCandidate{half, grandchild}, 0},
		{"no eligible child", []cgroup2fs.OOMCandidate{other, grandchild}, 0},
		{"preserve score order", []cgroup2fs.OOMCandidate{small, other, grandchild}, 1},
		{"only protected parent", []cgroup2fs.OOMCandidate{grandchild}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := agentOOMPolicy(tc.candidates, parents, 100); got != tc.want {
				t.Fatalf("agentOOMPolicy() = %d, want %d", got, tc.want)
			}
		})
	}
}
