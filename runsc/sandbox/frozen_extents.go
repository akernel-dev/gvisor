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

// Linux uapi/linux/fiemap.h. Query a bounded prefix of each frozen local
// upper. Unmapped tails and unrecognized layouts use ordinary comparison.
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

func frozenMap(f *os.File) []frozenExtent {
	var m struct {
		Start, Length                  uint64
		Flags, Mapped, Count, Reserved uint32
		Extents                        [512]frozenExtent
	}
	m.Length, m.Flags, m.Count = math.MaxUint64, fiemapSync, uint32(len(m.Extents))
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, f.Fd(), fsIOCFiemap, uintptr(unsafe.Pointer(&m)))
	runtime.KeepAlive(f)
	if errno != 0 || m.Mapped > m.Count || m.Mapped > uint32(len(m.Extents)) {
		return nil
	}
	var end uint64
	for _, e := range m.Extents[:m.Mapped] {
		if e.Length == 0 || e.Logical < end || e.Length > math.MaxInt64 || e.Logical > math.MaxInt64-e.Length || e.Physical > math.MaxUint64-e.Length {
			return nil
		}
		end = e.Logical + e.Length
	}
	return m.Extents[:m.Mapped]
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
func intersectFrozen(a, b []frozenExtent) []frozenSpan {
	var spans []frozenSpan
	for len(a) > 0 && len(b) > 0 {
		x, y := a[0], b[0]
		xe, ye := x.Logical+x.Length, y.Logical+y.Length
		lo, hi := max(x.Logical, y.Logical), min(xe, ye)
		if lo < hi && x.Flags&^extentLast == extentShared && y.Flags&^extentLast == extentShared &&
			x.Physical != 0 && y.Physical != 0 && x.Physical+(lo-x.Logical) == y.Physical+(lo-y.Logical) {
			spans = append(spans, frozenSpan{int64(lo), int64(hi)})
		}
		if xe <= ye {
			a = a[1:]
		}
		if ye <= xe {
			b = b[1:]
		}
	}
	return spans
}
