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

//go:build !lockdep

package overlay_test

import (
	"os"
	"path/filepath"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/fspath"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
)

// TestNestedOverlayOverDirectFSGofer verifies nested overlay lookups over a
// DirectFS Shared gofer lower layer. It is excluded under the lockdep build
// tag because this baseline declares a single overlay rename_rwmutex lock
// class without per-nesting-depth lock classes.
func TestNestedOverlayOverDirectFSGofer(t *testing.T) {
	ctx, creds, vfsObj := newOverlayTestVFS(t, true /* withMntNS */)

	lowerHost := t.TempDir()
	opDir := filepath.Join(lowerHost, "opdir")
	if err := os.MkdirAll(opDir, 0755); err != nil {
		t.Fatalf("MkdirAll(opdir): %v", err)
	}
	if err := os.WriteFile(filepath.Join(opDir, "old"), []byte("old"), 0644); err != nil {
		t.Fatalf("WriteFile(opdir/old): %v", err)
	}

	innerUpperVD := mountTmpfs(t, vfsObj, ctx, creds)
	lowerVD := mountDirectfsGofer(t, vfsObj, ctx, creds, lowerHost)
	innerOvlVD := mountOverlay(t, vfsObj, ctx, creds, "", innerUpperVD, lowerVD)

	// Recreate opdir in inner overlay so it becomes an upper opaque directory.
	if err := vfsObj.UnlinkAt(ctx, creds, &vfs.PathOperation{
		Root:  innerOvlVD,
		Start: innerOvlVD,
		Path:  fspath.Parse("opdir/old"),
	}); err != nil {
		t.Fatalf("UnlinkAt(opdir/old): %v", err)
	}
	if err := vfsObj.RmdirAt(ctx, creds, &vfs.PathOperation{
		Root:  innerOvlVD,
		Start: innerOvlVD,
		Path:  fspath.Parse("opdir"),
	}); err != nil {
		t.Fatalf("RmdirAt(opdir): %v", err)
	}
	if err := vfsObj.MkdirAt(ctx, creds, &vfs.PathOperation{
		Root:  innerOvlVD,
		Start: innerOvlVD,
		Path:  fspath.Parse("opdir"),
	}, &vfs.MkdirOptions{Mode: 0755}); err != nil {
		t.Fatalf("MkdirAt(opdir): %v", err)
	}

	outerUpperVD := mountTmpfs(t, vfsObj, ctx, creds)
	nestedVD := mountOverlay(t, vfsObj, ctx, creds, "", outerUpperVD, innerOvlVD)
	if _, err := vfsObj.StatAt(ctx, creds, &vfs.PathOperation{
		Root:  nestedVD,
		Start: nestedVD,
		Path:  fspath.Parse("opdir"),
	}, &vfs.StatOptions{Mask: linux.STATX_TYPE}); err != nil {
		t.Fatalf("nested StatAt(opdir): %v", err)
	}
	if _, err := vfsObj.StatAt(ctx, creds, &vfs.PathOperation{
		Root:  nestedVD,
		Start: nestedVD,
		Path:  fspath.Parse("opdir/old"),
	}, &vfs.StatOptions{Mask: linux.STATX_TYPE}); !linuxerr.Equals(linuxerr.ENOENT, err) {
		t.Fatalf("nested StatAt(opdir/old) = %v, want ENOENT", err)
	}
}
