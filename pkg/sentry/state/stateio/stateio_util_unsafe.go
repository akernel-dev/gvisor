// Copyright 2025 The gVisor Authors.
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

package stateio

import (
	"unsafe"

	"golang.org/x/sys/unix"
)

// SliceFromIovec returns a byte slice representing the memory described by
// iov.
func SliceFromIovec(iov unix.Iovec) []byte {
	return unsafe.Slice(iov.Base, iov.Len)
}

func canMergeSlice(iov unix.Iovec, bs []byte) bool {
	if len(bs) == 0 {
		return false
	}
	return uintptr(unsafe.Pointer(&bs[0])) == uintptr(unsafe.Pointer(iov.Base))+uintptr(iov.Len)
}

func preadv2Iovecs(fd int32, iovs []unix.Iovec, off int64) (uintptr, unix.Errno) {
	n, _, errno := unix.Syscall6(
		unix.SYS_PREADV2,
		uintptr(fd),
		uintptr(unsafe.Pointer(&iovs[0])),
		uintptr(len(iovs)),
		uintptr(off),
		0, /* offset_high on 64-bit is unused */
		0, /* flags */
	)
	return n, errno
}
