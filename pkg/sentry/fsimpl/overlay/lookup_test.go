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

package overlay

import (
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/fspath"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/tmpfs"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
)

func enableStubCounters(fs *stubLayerFS) {
	fs.getDentryCalls = make(map[uint64]int)
	fs.accessACLCalls = make(map[uint64]int)
	fs.defaultACLCalls = make(map[uint64]int)
	fs.opaqueXattrCalls = make(map[uint64]int)
}

func resetStubCounters(fs *stubLayerFS) {
	clear(fs.getDentryCalls)
	clear(fs.accessACLCalls)
	clear(fs.defaultACLCalls)
	clear(fs.opaqueXattrCalls)
}

func sumCounts(m map[uint64]int) int {
	total := 0
	for _, v := range m {
		total += v
	}
	return total
}

func TestLookupSkipsBottommostOpaqueAndPreservesSemantics(t *testing.T) {
	ctx, creds, vfsObj := newTestVFS(t)

	// Build a 3-layer overlay: upper + lower0 + lower1.
	upperRoot := newStubDentry(1, linux.S_IFDIR|0755)
	upperOnlyDir := newStubDentry(10, linux.S_IFDIR|0755)
	upperOnlySub := newStubDentry(11, linux.S_IFDIR|0755)
	upperOnlyDir.children = map[string]*stubLayerDentry{"sub": upperOnlySub}
	upperOpaque := newStubDentry(12, linux.S_IFDIR|0755)
	upperOpaque.xattrs = map[string]string{"trusted.overlay.opaque": "y"}
	upperOpaque.children = map[string]*stubLayerDentry{"new": newStubDentry(13, linux.S_IFREG|0644)}
	upperMerged := newStubDentry(14, linux.S_IFDIR|0755)
	upperWhiteout := newStubDentry(15, linux.S_IFCHR)
	upperTruncDir := newStubDentry(16, linux.S_IFDIR|0755)
	upperTruncDir.children = map[string]*stubLayerDentry{"top": newStubDentry(17, linux.S_IFREG|0644)}
	upperOpaqueErr := newStubDentry(18, linux.S_IFDIR|0755)
	upperRoot.children = map[string]*stubLayerDentry{
		"pure_upper": upperOnlyDir,
		"op_upper":   upperOpaque,
		"merged":     upperMerged,
		"wh_upper":   upperWhiteout,
		"trunc_dir":  upperTruncDir,
		"op_err":     upperOpaqueErr,
	}

	lower0Root := newStubDentry(1, linux.S_IFDIR|0755)
	lower0OpUpper := newStubDentry(20, linux.S_IFDIR|0755)
	lower0OpUpper.children = map[string]*stubLayerDentry{"old": newStubDentry(21, linux.S_IFREG|0644)}
	lower0OpMid := newStubDentry(22, linux.S_IFDIR|0755)
	lower0OpMid.xattrs = map[string]string{"trusted.overlay.opaque": "y"}
	lower0OpMid.children = map[string]*stubLayerDentry{"mid": newStubDentry(23, linux.S_IFREG|0644)}
	lower0Merged := newStubDentry(24, linux.S_IFDIR|0755)
	lower0Whiteout := newStubDentry(25, linux.S_IFCHR)
	lower0TruncFile := newStubDentry(27, linux.S_IFREG|0644)
	lower0OpaqueErr := newStubDentry(28, linux.S_IFDIR|0755)
	lower0Root.children = map[string]*stubLayerDentry{
		"op_upper":  lower0OpUpper,
		"op_mid":    lower0OpMid,
		"merged":    lower0Merged,
		"wh_mid":    lower0Whiteout,
		"wh_upper":  newStubDentry(26, linux.S_IFREG|0644),
		"trunc_dir": lower0TruncFile,
		"op_err":    lower0OpaqueErr,
	}

	lower1Root := newStubDentry(1, linux.S_IFDIR|0755)
	lower1A := newStubDentry(30, linux.S_IFDIR|0755)
	lower1B := newStubDentry(31, linux.S_IFDIR|0755)
	lower1F := newStubDentry(32, linux.S_IFREG|0644)
	lower1B.children = map[string]*stubLayerDentry{"f": lower1F}
	lower1A.children = map[string]*stubLayerDentry{"b": lower1B}
	lower1OpMid := newStubDentry(33, linux.S_IFDIR|0755)
	lower1OpMid.children = map[string]*stubLayerDentry{"hidden": newStubDentry(34, linux.S_IFREG|0644)}
	lower1Merged := newStubDentry(35, linux.S_IFDIR|0755)
	lower1Merged.children = map[string]*stubLayerDentry{"leaf": newStubDentry(36, linux.S_IFREG|0644)}
	lower1TruncDir := newStubDentry(39, linux.S_IFDIR|0755)
	lower1TruncDir.children = map[string]*stubLayerDentry{"blocked": newStubDentry(40, linux.S_IFREG|0644)}
	lower1OpaqueErr := newStubDentry(41, linux.S_IFDIR|0755)
	lower1OpaqueErr.children = map[string]*stubLayerDentry{"visible": newStubDentry(42, linux.S_IFREG|0644)}
	lower1Root.children = map[string]*stubLayerDentry{
		"a":         lower1A,
		"op_mid":    lower1OpMid,
		"merged":    lower1Merged,
		"wh_mid":    newStubDentry(37, linux.S_IFREG|0644),
		"io_err":    newStubDentry(38, linux.S_IFREG|0644),
		"trunc_dir": lower1TruncDir,
		"op_err":    lower1OpaqueErr,
	}

	upperFS, upperVD := newStubMount(t, vfsObj, ctx, 1, fullStatMask, upperRoot)
	lower0FS, lower0VD := newStubMount(t, vfsObj, ctx, 2, fullStatMask, lower0Root)
	lower1FS, lower1VD := newStubMount(t, vfsObj, ctx, 3, fullStatMask, lower1Root)
	enableStubCounters(upperFS)
	enableStubCounters(lower0FS)
	enableStubCounters(lower1FS)
	lower0FS.lookupErrs = map[string]error{"io_err": linuxerr.EIO}
	lower0FS.xattrErrs = map[uint64]error{28: linuxerr.EIO}

	_, ovlVD := mountTestOverlay(t, vfsObj, ctx, creds, "", upperVD, lower0VD, lower1VD)

	// 0. Verify root initialization counts before resetting: top layer (upper)
	//    fetches both AccessACL and DefaultACL once; no opaque GetXattrAt.
	if upperFS.accessACLCalls[1] != 1 || upperFS.defaultACLCalls[1] != 1 || sumCounts(upperFS.opaqueXattrCalls) != 0 {
		t.Errorf("root mount upper calls = (access=%v, default=%v, opaque=%v), want (1, 1, 0)",
			upperFS.accessACLCalls, upperFS.defaultACLCalls, upperFS.opaqueXattrCalls)
	}
	if sumCounts(lower0FS.accessACLCalls) != 0 || sumCounts(lower1FS.accessACLCalls) != 0 {
		t.Errorf("root mount should not query ACLs on lower layers: lower0=%v lower1=%v",
			lower0FS.accessACLCalls, lower1FS.accessACLCalls)
	}

	resetAll := func() {
		resetStubCounters(upperFS)
		resetStubCounters(lower0FS)
		resetStubCounters(lower1FS)
	}

	// 1. Lookup bottommost-lower exclusive path "a/b/f":
	//    - a (30) and b (31) are on bottommost layer -> 0 opaque queries;
	//    - a, b, f each fetch AccessACL and DefaultACL on lower1.
	resetAll()
	if _, err := vfsObj.StatAt(ctx, creds, &vfs.PathOperation{
		Root:  ovlVD,
		Start: ovlVD,
		Path:  fspath.Parse("a/b/f"),
	}, &vfs.StatOptions{Mask: linux.STATX_TYPE}); err != nil {
		t.Fatalf("StatAt(a/b/f): %v", err)
	}
	if sumCounts(lower1FS.opaqueXattrCalls) != 0 {
		t.Errorf("bottommost lower opaqueXattrCalls = %v, want empty", lower1FS.opaqueXattrCalls)
	}
	for _, ino := range []uint64{30, 31, 32} {
		if lower1FS.accessACLCalls[ino] != 1 || lower1FS.defaultACLCalls[ino] != 1 {
			t.Errorf("lower1 ino=%d ACL calls = (access=%d, default=%d), want (1, 1)",
				ino, lower1FS.accessACLCalls[ino], lower1FS.defaultACLCalls[ino])
		}
	}

	// 2. Pure-upper directory child "pure_upper/sub":
	//    - pure_upper (10) is checked for opaque (root has lowers);
	//    - sub (11) has pure-upper parent (0 lowerVDs) -> 0 opaque queries.
	resetAll()
	if _, err := vfsObj.StatAt(ctx, creds, &vfs.PathOperation{
		Root:  ovlVD,
		Start: ovlVD,
		Path:  fspath.Parse("pure_upper/sub"),
	}, &vfs.StatOptions{Mask: linux.STATX_TYPE}); err != nil {
		t.Fatalf("StatAt(pure_upper/sub): %v", err)
	}
	if upperFS.opaqueXattrCalls[10] != 1 || upperFS.opaqueXattrCalls[11] != 0 {
		t.Errorf("pure_upper/sub opaqueXattrCalls = %v, want {10:1, 11:0}", upperFS.opaqueXattrCalls)
	}

	// 3. Merged directory across upper + lower0 + lower1:
	//    - upper (14) and lower0 (24) MUST query opaque;
	//    - bottommost lower1 (35) MUST NOT query opaque.
	resetAll()
	if _, err := vfsObj.StatAt(ctx, creds, &vfs.PathOperation{
		Root:  ovlVD,
		Start: ovlVD,
		Path:  fspath.Parse("merged/leaf"),
	}, &vfs.StatOptions{Mask: linux.STATX_TYPE}); err != nil {
		t.Fatalf("StatAt(merged/leaf): %v", err)
	}
	if upperFS.opaqueXattrCalls[14] != 1 || lower0FS.opaqueXattrCalls[24] != 1 || sumCounts(lower1FS.opaqueXattrCalls) != 0 {
		t.Errorf("merged/leaf opaqueXattrCalls = (upper=%v, lower0=%v, lower1=%v), want upper[14]=1, lower0[24]=1, lower1=empty",
			upperFS.opaqueXattrCalls, lower0FS.opaqueXattrCalls, lower1FS.opaqueXattrCalls)
	}

	// 4. Non-ENOENT lookup error (EIO) on lower0 aborts traversal without visiting lower1.
	resetAll()
	if _, err := vfsObj.StatAt(ctx, creds, &vfs.PathOperation{
		Root:  ovlVD,
		Start: ovlVD,
		Path:  fspath.Parse("io_err"),
	}, &vfs.StatOptions{Mask: linux.STATX_TYPE}); !linuxerr.Equals(linuxerr.EIO, err) {
		t.Fatalf("StatAt(io_err) = %v, want EIO", err)
	}
	if sumCounts(lower1FS.getDentryCalls) != 0 {
		t.Errorf("non-ENOENT error on lower0 still visited lower1: %v", lower1FS.getDentryCalls)
	}

	// 5. Upper opaque directory hides lower0 entries.
	resetAll()
	if _, err := vfsObj.StatAt(ctx, creds, &vfs.PathOperation{
		Root:  ovlVD,
		Start: ovlVD,
		Path:  fspath.Parse("op_upper/old"),
	}, &vfs.StatOptions{Mask: linux.STATX_TYPE}); !linuxerr.Equals(linuxerr.ENOENT, err) {
		t.Fatalf("StatAt(op_upper/old) = %v, want ENOENT", err)
	}
	if upperFS.opaqueXattrCalls[12] != 1 || sumCounts(lower0FS.getDentryCalls) != 0 {
		t.Errorf("op_upper opaque check: upperOpaque=%v lower0GetDentry=%v", upperFS.opaqueXattrCalls, lower0FS.getDentryCalls)
	}
	if _, err := vfsObj.StatAt(ctx, creds, &vfs.PathOperation{
		Root:  ovlVD,
		Start: ovlVD,
		Path:  fspath.Parse("op_upper/new"),
	}, &vfs.StatOptions{Mask: linux.STATX_TYPE}); err != nil {
		t.Fatalf("StatAt(op_upper/new): %v", err)
	}

	// 6. Middle lower opaque directory hides lower1 entries.
	resetAll()
	if _, err := vfsObj.StatAt(ctx, creds, &vfs.PathOperation{
		Root:  ovlVD,
		Start: ovlVD,
		Path:  fspath.Parse("op_mid/hidden"),
	}, &vfs.StatOptions{Mask: linux.STATX_TYPE}); !linuxerr.Equals(linuxerr.ENOENT, err) {
		t.Fatalf("StatAt(op_mid/hidden) = %v, want ENOENT", err)
	}
	if lower0FS.opaqueXattrCalls[22] != 1 || sumCounts(lower1FS.getDentryCalls) != 0 {
		t.Errorf("op_mid opaque check: lower0Opaque=%v lower1GetDentry=%v", lower0FS.opaqueXattrCalls, lower1FS.getDentryCalls)
	}
	if _, err := vfsObj.StatAt(ctx, creds, &vfs.PathOperation{
		Root:  ovlVD,
		Start: ovlVD,
		Path:  fspath.Parse("op_mid/mid"),
	}, &vfs.StatOptions{Mask: linux.STATX_TYPE}); err != nil {
		t.Fatalf("StatAt(op_mid/mid): %v", err)
	}

	// 7. Whiteouts on upper and middle lower still hide lower entries.
	for _, wh := range []string{"wh_upper", "wh_mid"} {
		if _, err := vfsObj.StatAt(ctx, creds, &vfs.PathOperation{
			Root:  ovlVD,
			Start: ovlVD,
			Path:  fspath.Parse(wh),
		}, &vfs.StatOptions{Mask: linux.STATX_TYPE}); !linuxerr.Equals(linuxerr.ENOENT, err) {
			t.Fatalf("StatAt(%s) = %v, want ENOENT", wh, err)
		}
	}

	// 8. Middle-layer non-directory truncates merging without visiting lower1.
	resetAll()
	if _, err := vfsObj.StatAt(ctx, creds, &vfs.PathOperation{
		Root:  ovlVD,
		Start: ovlVD,
		Path:  fspath.Parse("trunc_dir/blocked"),
	}, &vfs.StatOptions{Mask: linux.STATX_TYPE}); !linuxerr.Equals(linuxerr.ENOENT, err) {
		t.Fatalf("StatAt(trunc_dir/blocked) = %v, want ENOENT", err)
	}
	if sumCounts(lower1FS.getDentryCalls) != 0 {
		t.Errorf("middle non-dir truncation still visited lower1: %v", lower1FS.getDentryCalls)
	}
	if _, err := vfsObj.StatAt(ctx, creds, &vfs.PathOperation{
		Root:  ovlVD,
		Start: ovlVD,
		Path:  fspath.Parse("trunc_dir/top"),
	}, &vfs.StatOptions{Mask: linux.STATX_TYPE}); err != nil {
		t.Fatalf("StatAt(trunc_dir/top): %v", err)
	}

	// 9. Non-bottommost opaque GetXattrAt error continues merging into lower1,
	//    while bottommost lower1 still skips opaque.
	resetAll()
	if _, err := vfsObj.StatAt(ctx, creds, &vfs.PathOperation{
		Root:  ovlVD,
		Start: ovlVD,
		Path:  fspath.Parse("op_err/visible"),
	}, &vfs.StatOptions{Mask: linux.STATX_TYPE}); err != nil {
		t.Fatalf("StatAt(op_err/visible) with non-bottommost opaque EIO: %v", err)
	}
	if lower0FS.opaqueXattrCalls[28] != 1 || sumCounts(lower1FS.opaqueXattrCalls) != 0 {
		t.Errorf("op_err opaqueXattrCalls = (lower0=%v, lower1=%v), want lower0[28]=1, lower1=empty",
			lower0FS.opaqueXattrCalls, lower1FS.opaqueXattrCalls)
	}
}

// TestLookupLowerOnlyTwoLayers verifies that a read-only overlay with no upper
// layer and two lower layers checks opaque on lower0 and skips it on lower1.
func TestLookupLowerOnlyTwoLayers(t *testing.T) {
	ctx, creds, vfsObj := newTestVFS(t)

	lower0Root := newStubDentry(1, linux.S_IFDIR|0755)
	lower0Merged := newStubDentry(10, linux.S_IFDIR|0755)
	lower0Root.children = map[string]*stubLayerDentry{"merged": lower0Merged}

	lower1Root := newStubDentry(1, linux.S_IFDIR|0755)
	lower1Merged := newStubDentry(20, linux.S_IFDIR|0755)
	lower1Merged.children = map[string]*stubLayerDentry{"leaf": newStubDentry(21, linux.S_IFREG|0644)}
	lower1Root.children = map[string]*stubLayerDentry{"merged": lower1Merged}

	lower0FS, lower0VD := newStubMount(t, vfsObj, ctx, 1, fullStatMask, lower0Root)
	lower1FS, lower1VD := newStubMount(t, vfsObj, ctx, 2, fullStatMask, lower1Root)
	enableStubCounters(lower0FS)
	enableStubCounters(lower1FS)

	_, ovlVD := mountTestOverlay(t, vfsObj, ctx, creds, "", vfs.VirtualDentry{}, lower0VD, lower1VD)
	resetStubCounters(lower0FS)
	resetStubCounters(lower1FS)

	if _, err := vfsObj.StatAt(ctx, creds, &vfs.PathOperation{
		Root:  ovlVD,
		Start: ovlVD,
		Path:  fspath.Parse("merged/leaf"),
	}, &vfs.StatOptions{Mask: linux.STATX_TYPE}); err != nil {
		t.Fatalf("StatAt(merged/leaf): %v", err)
	}
	if lower0FS.opaqueXattrCalls[10] != 1 || sumCounts(lower1FS.opaqueXattrCalls) != 0 {
		t.Errorf("lower-only opaqueXattrCalls = (lower0=%v, lower1=%v), want lower0[10]=1, lower1=empty",
			lower0FS.opaqueXattrCalls, lower1FS.opaqueXattrCalls)
	}
}

// TestLookupUserXattrStub verifies userxattr mode without relying on host
// filesystem xattr support: user.overlay.opaque is queried on upper and
// non-bottommost lower layers, and skipped on the bottommost lower layer.
func TestLookupUserXattrStub(t *testing.T) {
	ctx, creds, vfsObj := newTestVFS(t)

	upperRoot := newStubDentry(1, linux.S_IFDIR|0755)
	upperMerged := newStubDentry(10, linux.S_IFDIR|0755)
	upperRoot.children = map[string]*stubLayerDentry{"merged": upperMerged}

	lower0Root := newStubDentry(1, linux.S_IFDIR|0755)
	lower0Op := newStubDentry(20, linux.S_IFDIR|0755)
	lower0Op.xattrs = map[string]string{"user.overlay.opaque": "y"}
	lower0Op.children = map[string]*stubLayerDentry{"mid": newStubDentry(21, linux.S_IFREG|0644)}
	lower0Merged := newStubDentry(22, linux.S_IFDIR|0755)
	lower0Root.children = map[string]*stubLayerDentry{
		"opdir":  lower0Op,
		"merged": lower0Merged,
	}

	lower1Root := newStubDentry(1, linux.S_IFDIR|0755)
	lower1Op := newStubDentry(30, linux.S_IFDIR|0755)
	lower1Op.children = map[string]*stubLayerDentry{"old": newStubDentry(31, linux.S_IFREG|0644)}
	lower1Merged := newStubDentry(32, linux.S_IFDIR|0755)
	lower1Merged.children = map[string]*stubLayerDentry{"leaf": newStubDentry(33, linux.S_IFREG|0644)}
	lower1Root.children = map[string]*stubLayerDentry{
		"opdir":  lower1Op,
		"merged": lower1Merged,
	}

	upperFS, upperVD := newStubMount(t, vfsObj, ctx, 1, fullStatMask, upperRoot)
	lower0FS, lower0VD := newStubMount(t, vfsObj, ctx, 2, fullStatMask, lower0Root)
	lower1FS, lower1VD := newStubMount(t, vfsObj, ctx, 3, fullStatMask, lower1Root)
	enableStubCounters(upperFS)
	enableStubCounters(lower0FS)
	enableStubCounters(lower1FS)

	_, ovlVD := mountTestOverlay(t, vfsObj, ctx, creds, "userxattr", upperVD, lower0VD, lower1VD)

	// Non-bottommost lower0 user.overlay.opaque="y" hides lower1 opdir/old.
	if _, err := vfsObj.StatAt(ctx, creds, &vfs.PathOperation{
		Root:  ovlVD,
		Start: ovlVD,
		Path:  fspath.Parse("opdir/old"),
	}, &vfs.StatOptions{Mask: linux.STATX_TYPE}); !linuxerr.Equals(linuxerr.ENOENT, err) {
		t.Fatalf("userxattr StatAt(opdir/old) = %v, want ENOENT", err)
	}
	if _, err := vfsObj.StatAt(ctx, creds, &vfs.PathOperation{
		Root:  ovlVD,
		Start: ovlVD,
		Path:  fspath.Parse("opdir/mid"),
	}, &vfs.StatOptions{Mask: linux.STATX_TYPE}); err != nil {
		t.Fatalf("userxattr StatAt(opdir/mid): %v", err)
	}
	if lower0FS.opaqueXattrCalls[20] != 2 {
		// Both opdir/old and opdir/mid rebuild opdir (no zero-ref LRU).
		t.Errorf("lower0 opdir user.overlay.opaque calls = %d, want 2", lower0FS.opaqueXattrCalls[20])
	}

	// Merged directory skips user.overlay.opaque on bottommost lower1.
	resetStubCounters(upperFS)
	resetStubCounters(lower0FS)
	resetStubCounters(lower1FS)
	if _, err := vfsObj.StatAt(ctx, creds, &vfs.PathOperation{
		Root:  ovlVD,
		Start: ovlVD,
		Path:  fspath.Parse("merged/leaf"),
	}, &vfs.StatOptions{Mask: linux.STATX_TYPE}); err != nil {
		t.Fatalf("userxattr StatAt(merged/leaf): %v", err)
	}
	if upperFS.opaqueXattrCalls[10] != 1 || lower0FS.opaqueXattrCalls[22] != 1 || sumCounts(lower1FS.opaqueXattrCalls) != 0 {
		t.Errorf("userxattr merged opaqueXattrCalls = (upper=%v, lower0=%v, lower1=%v), want upper[10]=1, lower0[22]=1, lower1=empty",
			upperFS.opaqueXattrCalls, lower0FS.opaqueXattrCalls, lower1FS.opaqueXattrCalls)
	}
}

func mountTestTmpfs(tb testing.TB, vfsObj *vfs.VirtualFilesystem, ctx context.Context, creds *auth.Credentials) vfs.VirtualDentry {
	tb.Helper()
	fs, root, err := tmpfs.FilesystemType{}.GetFilesystem(ctx, vfsObj, creds, "", vfs.GetFilesystemOptions{})
	if err != nil {
		tb.Fatalf("tmpfs GetFilesystem: %v", err)
	}
	mnt := vfsObj.NewDisconnectedMount(fs, root, &vfs.MountOptions{})
	vd := vfs.MakeVirtualDentry(mnt, root)
	tb.Cleanup(func() {
		vd.DecRef(ctx)
		fs.DecRef(ctx)
	})
	return vd
}

// TestOverlayDirIdentityPreservedAcrossCopyUp verifies that skipping bottommost
// opaque still records the bottommost directory device/inode identity before
// and after copy-up.
func TestOverlayDirIdentityPreservedAcrossCopyUp(t *testing.T) {
	ctx, creds, vfsObj := newTestVFS(t)
	upperVD := mountTestTmpfs(t, vfsObj, ctx, creds)
	lowerVD := mountTestTmpfs(t, vfsObj, ctx, creds)

	if err := vfsObj.MkdirAt(ctx, creds, &vfs.PathOperation{
		Root:  lowerVD,
		Start: lowerVD,
		Path:  fspath.Parse("dir"),
	}, &vfs.MkdirOptions{Mode: 0755}); err != nil {
		t.Fatalf("MkdirAt(dir): %v", err)
	}

	_, ovlVD := mountTestOverlay(t, vfsObj, ctx, creds, "", upperVD, lowerVD)
	dirPop := &vfs.PathOperation{Root: ovlVD, Start: ovlVD, Path: fspath.Parse("dir")}
	before, err := vfsObj.StatAt(ctx, creds, dirPop, &vfs.StatOptions{Mask: linux.STATX_INO})
	if err != nil {
		t.Fatalf("StatAt(dir) before copy-up: %v", err)
	}
	if before.Mask&linux.STATX_INO == 0 {
		t.Fatalf("StatAt(dir) before copy-up missing STATX_INO in mask: %#x", before.Mask)
	}

	// Trigger directory copy-up by creating a child inside dir.
	fd, err := vfsObj.OpenAt(ctx, creds, &vfs.PathOperation{
		Root:  ovlVD,
		Start: ovlVD,
		Path:  fspath.Parse("dir/child"),
	}, &vfs.OpenOptions{Flags: linux.O_CREAT | linux.O_RDWR, Mode: 0644})
	if err != nil {
		t.Fatalf("OpenAt(dir/child): %v", err)
	}
	fd.DecRef(ctx)

	after, err := vfsObj.StatAt(ctx, creds, dirPop, &vfs.StatOptions{Mask: linux.STATX_INO})
	if err != nil {
		t.Fatalf("StatAt(dir) after copy-up: %v", err)
	}
	if after.Mask&linux.STATX_INO == 0 {
		t.Fatalf("StatAt(dir) after copy-up missing STATX_INO in mask: %#x", after.Mask)
	}
	if before.DevMajor != after.DevMajor || before.DevMinor != after.DevMinor || before.Ino != after.Ino {
		t.Fatalf("dir identity changed across copy-up: before=(%d:%d, ino=%d) after=(%d:%d, ino=%d)",
			before.DevMajor, before.DevMinor, before.Ino, after.DevMajor, after.DevMinor, after.Ino)
	}
	if _, err := vfsObj.StatAt(ctx, creds, &vfs.PathOperation{
		Root:  upperVD,
		Start: upperVD,
		Path:  fspath.Parse("dir/child"),
	}, &vfs.StatOptions{Mask: linux.STATX_TYPE}); err != nil {
		t.Fatalf("upper StatAt(dir/child) after copy-up: %v", err)
	}
	if _, err := vfsObj.StatAt(ctx, creds, &vfs.PathOperation{
		Root:  lowerVD,
		Start: lowerVD,
		Path:  fspath.Parse("dir/child"),
	}, &vfs.StatOptions{Mask: linux.STATX_TYPE}); !linuxerr.Equals(linuxerr.ENOENT, err) {
		t.Fatalf("lower StatAt(dir/child) after copy-up = %v, want ENOENT", err)
	}
}

func TestOverlayTmpfsPosixACLPreserved(t *testing.T) {
	ctx, creds, vfsObj := newTestVFS(t)
	upperVD := mountTestTmpfs(t, vfsObj, ctx, creds)
	lowerVD := mountTestTmpfs(t, vfsObj, ctx, creds)

	// Create a traversable lower directory (0755) containing an unreadable
	// regular file (0600), plus a second file with an internally-set DefaultACL
	// (testing non-dir DefaultACL compatibility for tar/internal callers).
	if err := vfsObj.MkdirAt(ctx, creds, &vfs.PathOperation{
		Root:  lowerVD,
		Start: lowerVD,
		Path:  fspath.Parse("dir"),
	}, &vfs.MkdirOptions{Mode: 0755}); err != nil {
		t.Fatalf("MkdirAt(dir): %v", err)
	}
	for _, p := range []string{"dir/file", "dir/file_with_defacl"} {
		fd, err := vfsObj.OpenAt(ctx, creds, &vfs.PathOperation{
			Root:  lowerVD,
			Start: lowerVD,
			Path:  fspath.Parse(p),
		}, &vfs.OpenOptions{Flags: linux.O_CREAT | linux.O_RDWR, Mode: 0600})
		if err != nil {
			t.Fatalf("OpenAt(%s): %v", p, err)
		}
		fd.DecRef(ctx)
	}

	mask := vfs.MayRead | vfs.MayWrite | vfs.MayExec
	dirAccessACL := &vfs.PosixACL{
		UGOPerms: 0755,
		Mask:     &mask,
		Users:    []vfs.ACLUser{{UID: 2000, Perms: vfs.MayRead | vfs.MayExec}},
	}
	dirDefaultACL := &vfs.PosixACL{
		UGOPerms: 0700,
		Mask:     &mask,
		Users:    []vfs.ACLUser{{UID: 2000, Perms: vfs.MayRead | vfs.MayWrite | vfs.MayExec}},
	}
	fileAccessACL := &vfs.PosixACL{
		UGOPerms: 0600,
		Mask:     &mask,
		Users:    []vfs.ACLUser{{UID: 2000, Perms: vfs.MayRead}},
	}
	if _, _, err := vfsObj.SetPosixACLAt(ctx, creds, &vfs.PathOperation{
		Root:  lowerVD,
		Start: lowerVD,
		Path:  fspath.Parse("dir"),
	}, vfs.AccessACL, dirAccessACL, false); err != nil {
		t.Fatalf("SetPosixACLAt(dir, AccessACL): %v", err)
	}
	if _, _, err := vfsObj.SetPosixACLAt(ctx, creds, &vfs.PathOperation{
		Root:  lowerVD,
		Start: lowerVD,
		Path:  fspath.Parse("dir"),
	}, vfs.DefaultACL, dirDefaultACL, false); err != nil {
		t.Fatalf("SetPosixACLAt(dir, DefaultACL): %v", err)
	}
	if _, _, err := vfsObj.SetPosixACLAt(ctx, creds, &vfs.PathOperation{
		Root:  lowerVD,
		Start: lowerVD,
		Path:  fspath.Parse("dir/file"),
	}, vfs.AccessACL, fileAccessACL, false); err != nil {
		t.Fatalf("SetPosixACLAt(dir/file, AccessACL): %v", err)
	}
	if _, _, err := vfsObj.SetPosixACLAt(ctx, creds, &vfs.PathOperation{
		Root:  lowerVD,
		Start: lowerVD,
		Path:  fspath.Parse("dir/file_with_defacl"),
	}, vfs.DefaultACL, dirDefaultACL, false); err != nil {
		t.Fatalf("SetPosixACLAt(dir/file_with_defacl, DefaultACL): %v", err)
	}

	_, ovlVD := mountTestOverlay(t, vfsObj, ctx, creds, "", upperVD, lowerVD)

	gotDirAccess, err := vfsObj.GetPosixACLAt(ctx, creds, &vfs.PathOperation{
		Root:  ovlVD,
		Start: ovlVD,
		Path:  fspath.Parse("dir"),
	}, vfs.AccessACL)
	if err != nil || gotDirAccess == nil || len(gotDirAccess.Users) != 1 || gotDirAccess.Users[0] != (vfs.ACLUser{UID: 2000, Perms: vfs.MayRead | vfs.MayExec}) {
		t.Fatalf("overlay dir AccessACL = (%v, %v), want UID 2000 r-x", gotDirAccess, err)
	}
	gotDirDefault, err := vfsObj.GetPosixACLAt(ctx, creds, &vfs.PathOperation{
		Root:  ovlVD,
		Start: ovlVD,
		Path:  fspath.Parse("dir"),
	}, vfs.DefaultACL)
	if err != nil || gotDirDefault == nil || len(gotDirDefault.Users) != 1 || gotDirDefault.Users[0] != (vfs.ACLUser{UID: 2000, Perms: vfs.MayRead | vfs.MayWrite | vfs.MayExec}) {
		t.Fatalf("overlay dir DefaultACL = (%v, %v), want UID 2000 rwx", gotDirDefault, err)
	}
	gotFileAccess, err := vfsObj.GetPosixACLAt(ctx, creds, &vfs.PathOperation{
		Root:  ovlVD,
		Start: ovlVD,
		Path:  fspath.Parse("dir/file"),
	}, vfs.AccessACL)
	if err != nil || gotFileAccess == nil || len(gotFileAccess.Users) != 1 || gotFileAccess.Users[0] != (vfs.ACLUser{UID: 2000, Perms: vfs.MayRead}) {
		t.Fatalf("overlay file AccessACL = (%v, %v), want UID 2000 r--", gotFileAccess, err)
	}
	gotFileDefault, err := vfsObj.GetPosixACLAt(ctx, creds, &vfs.PathOperation{
		Root:  ovlVD,
		Start: ovlVD,
		Path:  fspath.Parse("dir/file"),
	}, vfs.DefaultACL)
	if err != nil || gotFileDefault != nil {
		t.Fatalf("overlay file DefaultACL = (%v, %v), want (nil, nil)", gotFileDefault, err)
	}
	// Internally-set DefaultACL on a non-directory in lower tmpfs must remain
	// visible through overlay.
	gotNonDirDefault, err := vfsObj.GetPosixACLAt(ctx, creds, &vfs.PathOperation{
		Root:  ovlVD,
		Start: ovlVD,
		Path:  fspath.Parse("dir/file_with_defacl"),
	}, vfs.DefaultACL)
	if err != nil || gotNonDirDefault == nil || len(gotNonDirDefault.Users) != 1 {
		t.Fatalf("overlay non-dir DefaultACL = (%v, %v), want preserved non-nil ACL", gotNonDirDefault, err)
	}

	// Verify file-level ACL enforcement: parent dir (0755) is traversable by
	// both UID 2000 and UID 3000, so StatAt succeeds for UID 3000, while
	// OpenAt(O_RDONLY) succeeds for UID 2000 and fails with EACCES for UID 3000.
	uid2000 := auth.NewUserCredentials(2000, 2000, nil, &auth.TaskCapabilities{}, creds.UserNamespace)
	uid3000 := auth.NewUserCredentials(3000, 3000, nil, &auth.TaskCapabilities{}, creds.UserNamespace)

	if _, err := vfsObj.StatAt(ctx, uid3000, &vfs.PathOperation{
		Root:  ovlVD,
		Start: ovlVD,
		Path:  fspath.Parse("dir/file"),
	}, &vfs.StatOptions{Mask: linux.STATX_TYPE}); err != nil {
		t.Fatalf("UID 3000 StatAt(dir/file) failed; parent dir should be traversable: %v", err)
	}

	f2000, err := vfsObj.OpenAt(ctx, uid2000, &vfs.PathOperation{
		Root:  ovlVD,
		Start: ovlVD,
		Path:  fspath.Parse("dir/file"),
	}, &vfs.OpenOptions{Flags: linux.O_RDONLY})
	if err != nil {
		t.Fatalf("UID 2000 OpenAt(dir/file) failed despite ACL: %v", err)
	}
	f2000.DecRef(ctx)

	f3000, err := vfsObj.OpenAt(ctx, uid3000, &vfs.PathOperation{
		Root:  ovlVD,
		Start: ovlVD,
		Path:  fspath.Parse("dir/file"),
	}, &vfs.OpenOptions{Flags: linux.O_RDONLY})
	if f3000 != nil {
		f3000.DecRef(ctx)
	}
	if !linuxerr.Equals(linuxerr.EACCES, err) {
		t.Fatalf("UID 3000 OpenAt(dir/file) = %v, want EACCES", err)
	}
}
