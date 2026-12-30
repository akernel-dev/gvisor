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
	"bytes"
	"fmt"
	"math"
	"strconv"
	"strings"

	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/usage"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/usermem"
)

// +stateify savable
type memory struct {
	c        *cgroup
	parent   *memory
	id       uint32
	detached atomicbitops.Bool

	// Saved only in the optional OOM checkpoint extension.
	*memoryOOMState `state:"nosave"`

	// maxBytes is the memory limit representing the memory.max limit.
	// +checkatomic
	maxBytes atomicbitops.Int64
	// highBytes is the memory limit representing the memory.high limit.
	// +checkatomic
	highBytes atomicbitops.Int64
	// Save memory.oom.group separately to keep pre-OOM checkpoints readable.
	// +checkatomic
	oomGroup atomicbitops.Bool `state:"nosave"`
}

// +stateify savable
type memoryOOMState struct {
	// charged covers live allocations in this subtree for limit enforcement.
	// memory.current reports usage statistics, including host file mappings.
	// Protected by memoryAccounting.mu.
	charged uint64
	// changed is shared by waiters on this limit. Protected by
	// memoryAccounting.mu. Task sleeps are interrupted before checkpoint.
	changed chan struct{} `state:"nosave"`
	// stalled coalesces repeated attempts to find a victim until a release
	// or limit change wakes waiters. Protected by memoryAccounting.mu.
	stalled bool `state:"nosave"`

	events, localEvents         [memoryEventCount]atomicbitops.Uint64
	eventsFile, localEventsFile *eventFile

	// Checkpoint copy for compatibility with OOM-enabled snapshots.
	oomGroup atomicbitops.Bool
}

// canEnter implements controller.canEnter.
func (m *memory) canEnter(ctx context.Context, t *kernel.Task) bool { return true }

// cancelEnter implements controller.cancelEnter.
func (m *memory) cancelEnter(ctx context.Context, t *kernel.Task) {}

// enter implements controller.enter.
func (m *memory) enter(ctx context.Context, t *kernel.Task) {
	t.SetMemCgID(m.id)
}

// exit implements controller.exit.
func (m *memory) exit(ctx context.Context, t *kernel.Task) {
	t.SetMemCgID(0)
}

// canAttach implements controller.canAttach.
func (m *memory) canAttach(ctx context.Context, actx *attachCtx) bool { return true }

// cancelAttach implements controller.cancelAttach.
func (m *memory) cancelAttach(ctx context.Context, actx *attachCtx) {}

// attach implements controller.attach.
func (m *memory) attach(ctx context.Context, actx *attachCtx) {
	for t := range actx.tasks {
		t.SetMemCgID(m.id)
	}
}

// interfaceFiles implements controller.interfaceFiles.
func (m *memory) interfaceFiles() []interfaceFile {
	files := []interfaceFile{
		{name: "memory.events", source: &memoryEvents{m: m}, perm: 0444},
		{name: "memory.current", source: &memoryCurrent{m: m}, perm: 0444},
		{name: "memory.max", source: &memoryMax{m: m}, perm: 0644},
		{name: "memory.high", source: &memoryHigh{m: m}, perm: 0644},
		m.oomGroupFile(),
	}
	if m.c.fs.accounting == nil {
		return files
	}
	files[0].isEvent = true
	files[0].onEventCreated = func(f *eventFile) { m.eventsFile = f }
	return append(files,
		interfaceFile{name: "memory.events.local", source: &memoryLocalEvents{m: m}, perm: 0444, isEvent: true, onEventCreated: func(f *eventFile) { m.localEventsFile = f }},
	)
}

func (m *memory) oomGroupFile() interfaceFile {
	var src vfs.WritableDynamicBytesSource = &memoryOOMGroup{m: m}
	if m.c.fs.accounting == nil {
		src = &passiveOOMGroup{memoryOOMGroup: memoryOOMGroup{m: m}}
	}
	return interfaceFile{name: "memory.oom.group", source: src, perm: 0644, nsDelegatable: true, ctrl: m}
}

// interfaceFileNames implements controller.interfaceFileNames.
func (m *memory) interfaceFileNames() []string {
	names := []string{"memory.events", "memory.current", "memory.max", "memory.high", "memory.oom.group"}
	if m.c.fs.accounting != nil {
		names = append(names, "memory.events.local")
	}
	return names
}

const (
	memoryMaxHit = iota
	memoryOOM
	memoryOOMKill
	memoryOOMGroupKill
	memoryEventCount
)

func (m *memory) count(event int) {
	m.localEvents[event].Add(1)
	for p := m; p != nil; p = p.parent {
		p.events[event].Add(1)
	}
}

// Notify outside allocator locks. Inotify may itself need memory.
func (m *memory) notify(ctx context.Context) {
	if m.localEventsFile != nil {
		m.localEventsFile.Notify(ctx)
	}
	for p := m; p != nil; p = p.parent {
		if p.eventsFile != nil {
			p.eventsFile.Notify(ctx)
		}
	}
}

// +stateify savable
type memoryEvents struct {
	m *memory
}

// Generate implements vfs.DynamicBytesSource.Generate.
func (me *memoryEvents) Generate(ctx context.Context, buf *bytes.Buffer) error {
	return me.m.generateEvents(buf, false)
}

// +stateify savable
type memoryLocalEvents struct {
	m *memory
}

// Generate implements vfs.DynamicBytesSource.Generate.
func (me *memoryLocalEvents) Generate(ctx context.Context, buf *bytes.Buffer) error {
	return me.m.generateEvents(buf, true)
}

func (m *memory) generateEvents(buf *bytes.Buffer, local bool) error {
	if m.memoryOOMState == nil {
		buf.WriteString("low 0\nhigh 0\nmax 0\noom 0\noom_kill 0\noom_group_kill 0\nsock_throttled 0\n")
		return nil
	}
	events := &m.events
	if local {
		events = &m.localEvents
	}
	fmt.Fprintf(buf, "low 0\nhigh 0\nmax %d\noom %d\noom_kill %d\noom_group_kill %d\nsock_throttled 0\n",
		events[memoryMaxHit].Load(), events[memoryOOM].Load(), events[memoryOOMKill].Load(), events[memoryOOMGroupKill].Load())
	return nil
}

// +stateify savable
type memoryCurrent struct {
	m *memory
}

// Collects all the memory cgroup ids under the given cgroup.
// +checklocksread:c.fs.treeMu
func collectMemCgIDs(c *cgroup, memCgIDs map[uint32]struct{}) {
	// Add ourselves.
	if mem := c.ctrls[kernel.Cgroup2Memory]; mem != nil {
		memCgIDs[mem.(*memory).id] = struct{}{}
	}
	// Add our children.
	for child := range c.children {
		collectMemCgIDs(child, memCgIDs) // +checklocksforce: c.fs.treeMu is locked
	}
}

// Returns the memory usage for all cgroup ids in memCgIDs.
func getUsage(k *kernel.Kernel, memCgIDs map[uint32]struct{}) uint64 {
	k.MemoryFile().UpdateUsage(memCgIDs)
	var totalBytes uint64
	for id := range memCgIDs {
		_, bytes := usage.MemoryAccounting.CopyPerCg(id)
		totalBytes += bytes
	}
	return totalBytes
}

// Generate implements vfs.DynamicBytesSource.Generate.
func (mc *memoryCurrent) Generate(ctx context.Context, buf *bytes.Buffer) error {
	k := kernel.KernelFromContext(ctx)

	memCgIDs := make(map[uint32]struct{})
	mc.m.c.fs.treeMu.RLock()
	collectMemCgIDs(mc.m.c, memCgIDs)
	mc.m.c.fs.treeMu.RUnlock()

	totalBytes := getUsage(k, memCgIDs)
	fmt.Fprintf(buf, "%d\n", totalBytes)
	return nil
}

// +stateify savable
type memoryMax struct {
	m *memory
}

// Generate implements vfs.DynamicBytesSource.Generate.
func (mm *memoryMax) Generate(ctx context.Context, buf *bytes.Buffer) error {
	val := mm.m.maxBytes.Load()
	if val == math.MaxInt64 {
		buf.WriteString("max\n")
	} else {
		fmt.Fprintf(buf, "%d\n", val)
	}
	return nil
}

// Write implements vfs.WritableDynamicBytesSource.Write.
func (mm *memoryMax) Write(ctx context.Context, fd *vfs.FileDescription, src usermem.IOSequence, offset int64) (int64, error) {
	if src.NumBytes() > 1024 {
		return 0, linuxerr.EINVAL
	}
	buf := make([]byte, src.NumBytes())
	if _, err := src.CopyIn(ctx, buf); err != nil {
		return 0, err
	}
	str := strings.TrimSpace(string(buf))
	val, err := parseMemoryLimit(str)
	if err != nil {
		return 0, linuxerr.EINVAL
	}
	if a := mm.m.c.fs.accounting; a != nil {
		a.setLimit(ctx, mm.m, val, fd)
	} else {
		mm.m.maxBytes.Store(val)
	}
	return int64(len(buf)), nil
}

// +stateify savable
type memoryHigh struct {
	m *memory
}

// Generate implements vfs.DynamicBytesSource.Generate.
func (mh *memoryHigh) Generate(ctx context.Context, buf *bytes.Buffer) error {
	val := mh.m.highBytes.Load()
	if val == math.MaxInt64 {
		buf.WriteString("max\n")
	} else {
		fmt.Fprintf(buf, "%d\n", val)
	}
	return nil
}

// Write implements vfs.WritableDynamicBytesSource.Write.
//
// Note: Although memory.high is writable and remembers the value, nothing is enforced.
func (mh *memoryHigh) Write(ctx context.Context, _ *vfs.FileDescription, src usermem.IOSequence, offset int64) (int64, error) {
	if src.NumBytes() > 1024 {
		return 0, linuxerr.EINVAL
	}
	buf := make([]byte, src.NumBytes())
	if _, err := src.CopyIn(ctx, buf); err != nil {
		return 0, err
	}
	str := strings.TrimSpace(string(buf))
	val, err := parseMemoryLimit(str)
	if err != nil {
		return 0, linuxerr.EINVAL
	}
	mh.m.highBytes.Store(val)
	return int64(len(buf)), nil
}

// +stateify savable
type memoryOOMGroup struct {
	m *memory
}

// Generate implements vfs.DynamicBytesSource.Generate.
func (mo *memoryOOMGroup) Generate(ctx context.Context, buf *bytes.Buffer) error {
	if mo.m.oomGroup.Load() {
		buf.WriteString("1\n")
	} else {
		buf.WriteString("0\n")
	}
	return nil
}

// Write implements vfs.WritableDynamicBytesSource.Write.
func (mo *memoryOOMGroup) Write(ctx context.Context, _ *vfs.FileDescription, src usermem.IOSequence, offset int64) (int64, error) {
	if src.NumBytes() > 1024 {
		return 0, linuxerr.EINVAL
	}
	buf := make([]byte, src.NumBytes())
	if _, err := src.CopyIn(ctx, buf); err != nil {
		return 0, err
	}
	str := strings.TrimSpace(string(buf))
	val, err := strconv.ParseInt(str, 10, 64)
	if err != nil || (val != 0 && val != 1) {
		return 0, linuxerr.EINVAL
	}
	mo.m.c.fs.treeMu.Lock()
	mo.m.oomGroup.Store(val == 1)
	mo.m.c.fs.treeMu.Unlock()
	return int64(len(buf)), nil
}

// detach implements controller.detach.
func (m *memory) detach() {
	m.detached.Store(true)
	if a := m.c.fs.accounting; a != nil {
		a.retire(m)
	}
}

// isActive implements controller.isActive.
func (m *memory) isActive() bool {
	return !m.detached.Load()
}

func parseMemoryLimit(str string) (int64, error) {
	if str == "max" {
		return math.MaxInt64, nil
	}
	if len(str) == 0 {
		return 0, fmt.Errorf("empty memory limit")
	}

	idx := -1
	for i := 0; i < len(str); i++ {
		c := str[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
			idx = i
			break
		}
	}

	var numStr, suffix string
	if idx == -1 {
		numStr = str
	} else {
		numStr = str[:idx]
		suffix = strings.ToLower(str[idx:])
	}

	val, err := strconv.ParseInt(numStr, 10, 64)
	if err != nil {
		return 0, err
	}
	if val < 0 {
		return 0, fmt.Errorf("negative memory limit: %d", val)
	}

	result := val
	if suffix != "" {
		var shift uint
		switch {
		case strings.HasPrefix(suffix, "k"):
			shift = 10
		case strings.HasPrefix(suffix, "m"):
			shift = 20
		case strings.HasPrefix(suffix, "g"):
			shift = 30
		case strings.HasPrefix(suffix, "t"):
			shift = 40
		case strings.HasPrefix(suffix, "p"):
			shift = 50
		case strings.HasPrefix(suffix, "e"):
			shift = 60
		default:
			return 0, fmt.Errorf("invalid suffix %q", suffix)
		}

		rem := suffix[1:]
		if rem != "" && rem != "b" && rem != "ib" {
			return 0, fmt.Errorf("invalid suffix configuration %q", suffix)
		}

		if val > (math.MaxInt64 >> shift) {
			return 0, fmt.Errorf("value overflowed")
		}
		result = val << shift
	}

	if result != math.MaxInt64 {
		result = result &^ int64(hostarch.PageSize-1)
	}
	return result, nil
}
