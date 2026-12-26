// Copyright 2026 The gVisor Authors.
// SPDX-License-Identifier: Apache-2.0

package sandbox

import (
	"math"
	"os"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Linux uapi/linux/fiemap.h.
const (
	fsIOCFiemap  = 0xc020660b
	fiemapSync   = 1
	extentLast   = 1
	extentShared = 0x2000
)

type frozenExtent struct {
	Logical, Physical, Length uint64
	_                         [2]uint64
	Flags                     uint32
	_                         [3]uint32
}

type nextExtent func() (frozenExtent, bool)

// Walk a frozen file one batch at a time. Sync the immutable inode only on
// the first query. A failed or malformed batch leaves the rest to comparison.
func frozenMap(f *os.File) nextExtent {
	var m struct {
		Start, Length                  uint64
		Flags, Mapped, Count, Reserved uint32
		Extents                        [512]frozenExtent
	}
	m.Flags, m.Count = fiemapSync, uint32(len(m.Extents))
	var index uint32
	return func() (frozenExtent, bool) {
		if index == m.Mapped {
			if index != 0 && m.Extents[index-1].Flags&extentLast != 0 {
				return frozenExtent{}, false
			}
			m.Length, m.Mapped = math.MaxUint64-m.Start, 0
			_, _, errno := unix.Syscall(unix.SYS_IOCTL, f.Fd(), fsIOCFiemap, uintptr(unsafe.Pointer(&m)))
			runtime.KeepAlive(f)
			if errno != 0 || m.Mapped == 0 || m.Mapped > uint32(len(m.Extents)) {
				return frozenExtent{}, false
			}
			index, m.Flags = 0, 0
		}
		e := m.Extents[index]
		if e.Length == 0 || e.Logical < m.Start || e.Length > math.MaxInt64 || e.Logical > math.MaxInt64-e.Length || e.Physical > math.MaxUint64-e.Length {
			return frozenExtent{}, false
		}
		index++
		m.Start = e.Logical + e.Length
		return e, true
	}
}

// Only compare immutable local snapshots on the same device. Never query
// the published image, the lazy origin, or the running sandbox's upper.
func sharedFrozen(a, b *os.File) []frozenSpan {
	var x, y unix.Stat_t
	if unix.Fstat(int(a.Fd()), &x) != nil || unix.Fstat(int(b.Fd()), &y) != nil || x.Dev != y.Dev {
		return nil
	}
	return intersectFrozen(frozenMap(a), frozenMap(b))
}

type frozenSpan struct{ start, end int64 }

// Only an explicit shared, written extent at the same physical offset
// proves equality. Holes, unwritten blocks, inline data, delayed allocation
// and unknown flags never constitute evidence of inheritance.
func intersectFrozen(a, b nextExtent) []frozenSpan {
	var spans []frozenSpan
	x, moreA := a()
	y, moreB := b()
	for moreA && moreB {
		xe, ye := x.Logical+x.Length, y.Logical+y.Length
		lo, hi := max(x.Logical, y.Logical), min(xe, ye)
		if lo < hi && x.Flags&^extentLast == extentShared && y.Flags&^extentLast == extentShared &&
			x.Physical != 0 && y.Physical != 0 && x.Physical+(lo-x.Logical) == y.Physical+(lo-y.Logical) {
			if n := len(spans); n > 0 && spans[n-1].end == int64(lo) {
				spans[n-1].end = int64(hi)
			} else {
				spans = append(spans, frozenSpan{int64(lo), int64(hi)})
			}
		}
		if xe <= ye {
			x, moreA = a()
		}
		if ye <= xe {
			y, moreB = b()
		}
	}
	return spans
}
