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
	"gvisor.dev/gvisor/pkg/sentry/contexttest"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
)

const fullStatMask = linux.STATX_TYPE | linux.STATX_MODE | linux.STATX_UID | linux.STATX_GID | linux.STATX_INO

// stubLayerFS is a minimal in-memory vfs.FilesystemImpl for testing overlay
// lookup behavior without host filesystem dependencies.
type stubLayerFS struct {
	vfs.FilesystemImpl
	vfsfs            vfs.Filesystem
	devMinor         uint32
	returnMask       uint32
	lookupErrs       map[string]error
	xattrErrs        map[uint64]error
	getDentryCalls   map[uint64]int
	accessACLCalls   map[uint64]int
	defaultACLCalls  map[uint64]int
	opaqueXattrCalls map[uint64]int
}

type stubLayerFSType struct{}

func (stubLayerFSType) Name() string            { return "stublayer" }
func (stubLayerFSType) Release(context.Context) {}
func (stubLayerFSType) GetFilesystem(context.Context, *vfs.VirtualFilesystem, *auth.Credentials, string, vfs.GetFilesystemOptions) (*vfs.Filesystem, *vfs.Dentry, error) {
	return nil, nil, nil
}

type stubLayerDentry struct {
	vfs.DentryImpl
	vfsd      vfs.Dentry
	devMinor  uint32 // overrides fs.devMinor when non-zero
	ino       uint64
	mode      uint16
	rdevMajor uint32
	rdevMinor uint32
	xattrs    map[string]string
	children  map[string]*stubLayerDentry
}

func newStubDentry(ino uint64, mode uint16) *stubLayerDentry {
	d := &stubLayerDentry{ino: ino, mode: mode}
	d.vfsd.Init(d)
	return d
}

func (*stubLayerDentry) IncRef()                {}
func (*stubLayerDentry) TryIncRef() bool        { return true }
func (*stubLayerDentry) DecRef(context.Context) {}
func (*stubLayerFS) Release(context.Context)    {}

func (fs *stubLayerFS) resolveDentry(rp *vfs.ResolvingPath) (*stubLayerDentry, error) {
	d := rp.Start().Impl().(*stubLayerDentry)
	for !rp.Done() {
		name := rp.Component()
		if err, ok := fs.lookupErrs[name]; ok {
			return nil, err
		}
		child, ok := d.children[name]
		if !ok {
			return nil, linuxerr.ENOENT
		}
		d = child
		rp.Advance()
	}
	return d, nil
}

func (fs *stubLayerFS) GetDentryAt(_ context.Context, rp *vfs.ResolvingPath, _ vfs.GetDentryOptions) (*vfs.Dentry, error) {
	d, err := fs.resolveDentry(rp)
	if err != nil {
		return nil, err
	}
	if fs.getDentryCalls != nil {
		fs.getDentryCalls[d.ino]++
	}
	return &d.vfsd, nil
}

func (fs *stubLayerFS) StatAt(_ context.Context, rp *vfs.ResolvingPath, _ vfs.StatOptions) (linux.Statx, error) {
	d, err := fs.resolveDentry(rp)
	if err != nil {
		return linux.Statx{}, err
	}
	mode := d.mode
	if mode == 0 {
		mode = linux.S_IFREG | 0644
	}
	devMinor := d.devMinor
	if devMinor == 0 {
		devMinor = fs.devMinor
	}
	return linux.Statx{
		Mask:      fs.returnMask,
		Mode:      mode,
		DevMinor:  devMinor,
		RdevMajor: d.rdevMajor,
		RdevMinor: d.rdevMinor,
		Ino:       d.ino,
	}, nil
}

func (fs *stubLayerFS) GetPosixACLAt(_ context.Context, rp *vfs.ResolvingPath, t vfs.ACLType) (*vfs.PosixACL, error) {
	d, err := fs.resolveDentry(rp)
	if err != nil {
		return nil, err
	}
	switch t {
	case vfs.AccessACL:
		if fs.accessACLCalls != nil {
			fs.accessACLCalls[d.ino]++
		}
	case vfs.DefaultACL:
		if fs.defaultACLCalls != nil {
			fs.defaultACLCalls[d.ino]++
		}
	}
	return nil, nil
}

func (fs *stubLayerFS) GetXattrAt(_ context.Context, rp *vfs.ResolvingPath, opts vfs.GetXattrOptions) (string, error) {
	d, err := fs.resolveDentry(rp)
	if err != nil {
		return "", err
	}
	if opts.Name == "trusted.overlay.opaque" || opts.Name == "user.overlay.opaque" {
		if fs.opaqueXattrCalls != nil {
			fs.opaqueXattrCalls[d.ino]++
		}
	}
	if err, ok := fs.xattrErrs[d.ino]; ok {
		return "", err
	}
	if v, ok := d.xattrs[opts.Name]; ok {
		return v, nil
	}
	return "", linuxerr.ENODATA
}

func (*stubLayerFS) SetXattrAt(context.Context, *vfs.ResolvingPath, vfs.SetXattrOptions) error {
	return linuxerr.EOPNOTSUPP
}

func (*stubLayerFS) StatFSAt(context.Context, *vfs.ResolvingPath) (linux.Statfs, error) {
	return linux.Statfs{NameLength: linux.NAME_MAX}, nil
}

func newStubMount(tb testing.TB, vfsObj *vfs.VirtualFilesystem, ctx context.Context, devMinor uint32, returnMask uint32, root *stubLayerDentry) (*stubLayerFS, vfs.VirtualDentry) {
	tb.Helper()
	fs := &stubLayerFS{
		devMinor:   devMinor,
		returnMask: returnMask,
	}
	fs.vfsfs.Init(vfsObj, stubLayerFSType{}, fs)
	mnt := vfsObj.NewDisconnectedMount(&fs.vfsfs, &root.vfsd, &vfs.MountOptions{})
	vd := vfs.MakeVirtualDentry(mnt, &root.vfsd)
	tb.Cleanup(func() {
		vd.DecRef(ctx)
		fs.vfsfs.DecRef(ctx)
	})
	return fs, vd
}

func mountTestOverlay(tb testing.TB, vfsObj *vfs.VirtualFilesystem, ctx context.Context, creds *auth.Credentials, data string, upper vfs.VirtualDentry, lowers ...vfs.VirtualDentry) (*filesystem, vfs.VirtualDentry) {
	tb.Helper()
	ovlFS, ovlRoot, err := FilesystemType{}.GetFilesystem(ctx, vfsObj, creds, "", vfs.GetFilesystemOptions{
		Data:         data,
		InternalData: FilesystemOptions{UpperRoot: upper, LowerRoots: lowers},
	})
	if err != nil {
		tb.Fatalf("GetFilesystem(data=%q): %v", data, err)
	}
	mnt := vfsObj.NewDisconnectedMount(ovlFS, ovlRoot, &vfs.MountOptions{})
	vd := vfs.MakeVirtualDentry(mnt, ovlRoot)
	tb.Cleanup(func() {
		vd.DecRef(ctx)
		ovlFS.DecRef(ctx)
	})
	return ovlFS.Impl().(*filesystem), vd
}

func newTestVFS(tb testing.TB) (context.Context, *auth.Credentials, *vfs.VirtualFilesystem) {
	tb.Helper()
	ctx := contexttest.RootContext(tb)
	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		tb.Fatalf("vfsObj.Init: %v", err)
	}
	tb.Cleanup(func() { vfsObj.Release(ctx) })
	return ctx, auth.CredentialsFromContext(ctx), vfsObj
}
