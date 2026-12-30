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

package overlay_test

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/fspath"
	"gvisor.dev/gvisor/pkg/lisafs"
	"gvisor.dev/gvisor/pkg/sentry/contexttest"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/gofer"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/overlay"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/tmpfs"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/unet"
)

type trackedConnImpl interface {
	lisafs.ConnectionImpl
	wasMounted() bool
}

// startAndMountGofer starts a lisafs test server and mounts a disconnected
// gofer filesystem with proper cleanup ordering (VD/FS DecRef before
// srv.Wait/Destroy) and safe socket FD ownership handoff.
func startAndMountGofer(
	tb testing.TB,
	vfsObj *vfs.VirtualFilesystem,
	ctx context.Context,
	creds *auth.Credentials,
	connOpts lisafs.ConnectionOpts,
	connImpl trackedConnImpl,
	extraMountOpts string,
) vfs.VirtualDentry {
	tb.Helper()
	serverSock, clientSock, err := unet.SocketPair(false)
	if err != nil {
		tb.Fatalf("unet.SocketPair: %v", err)
	}

	rawClientFD := clientSock.FD()
	sockFD, err := clientSock.Release()
	if err != nil {
		if rawClientFD >= 0 {
			_ = unix.Close(rawClientFD)
		}
		_ = serverSock.Close()
		tb.Fatalf("clientSock.Release: %v", err)
	}

	probeFD, err := unix.Dup(sockFD)
	if err != nil {
		_ = unix.Close(sockFD)
		_ = serverSock.Close()
		tb.Fatalf("unix.Dup(sockFD): %v", err)
	}
	defer func() { _ = unix.Close(probeFD) }()

	var origStat unix.Stat_t
	if err := unix.Fstat(probeFD, &origStat); err != nil {
		_ = unix.Close(sockFD)
		_ = serverSock.Close()
		tb.Fatalf("unix.Fstat(probeFD): %v", err)
	}

	srv := lisafs.NewServer()
	conn, err := srv.CreateConnection(serverSock, "/", connOpts, connImpl)
	if err != nil {
		_ = unix.Close(sockFD)
		_ = serverSock.Close()
		srv.Destroy()
		tb.Fatalf("srv.CreateConnection: %v", err)
	}
	tb.Cleanup(func() { srv.Destroy() })
	srv.StartConnection(conn)
	tb.Cleanup(func() { srv.Wait() })

	data := fmt.Sprintf("trans=fd,rfdno=%d,wfdno=%d,%s", sockFD, sockFD, extraMountOpts)
	fs, root, err := gofer.FilesystemType{}.GetFilesystem(ctx, vfsObj, creds, "", vfs.GetFilesystemOptions{
		Data: data,
	})
	if err != nil {
		var curStat unix.Stat_t
		if fstatErr := unix.Fstat(sockFD, &curStat); fstatErr == nil &&
			curStat.Dev == origStat.Dev && curStat.Ino == origStat.Ino {
			_ = unix.Close(sockFD)
		}
		tb.Fatalf("gofer GetFilesystem(%q): %v", extraMountOpts, err)
	}
	mnt := vfsObj.NewDisconnectedMount(fs, root, &vfs.MountOptions{ReadOnly: true})
	vd := vfs.MakeVirtualDentry(mnt, root)
	tb.Cleanup(func() {
		vd.DecRef(ctx)
		fs.DecRef(ctx)
	})
	return vd
}

func newOverlayTestVFS(tb testing.TB, withMntNS bool) (context.Context, *auth.Credentials, *vfs.VirtualFilesystem) {
	tb.Helper()
	ctx := contexttest.RootContext(tb)
	creds := auth.CredentialsFromContext(ctx)
	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		tb.Fatalf("vfsObj.Init: %v", err)
	}
	tb.Cleanup(func() { vfsObj.Release(ctx) })
	if withMntNS {
		vfsObj.MustRegisterFilesystemType(tmpfs.Name, tmpfs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{})
		mntns, err := vfsObj.NewMountNamespace(ctx, creds, "", tmpfs.Name, &vfs.MountOptions{}, nil)
		if err != nil {
			tb.Fatalf("NewMountNamespace: %v", err)
		}
		tb.Cleanup(func() { mntns.DecRef(ctx) })
		ctx = vfs.WithMountNamespace(ctx, mntns)
	}
	return ctx, creds, vfsObj
}

func newNonOwnerUnprivCreds(tb testing.TB, hostPath string, userNS *auth.UserNamespace) *auth.Credentials {
	tb.Helper()
	var st unix.Stat_t
	if err := unix.Stat(hostPath, &st); err != nil {
		tb.Fatalf("unix.Stat(%q): %v", hostPath, err)
	}
	uid := auth.KUID(65534)
	if uint32(uid) == st.Uid {
		uid = auth.KUID(65533)
	}
	gid := auth.KGID(65534)
	if uint32(gid) == st.Gid {
		gid = auth.KGID(65533)
	}
	return auth.NewUserCredentials(uid, gid, nil, &auth.TaskCapabilities{}, userNS)
}

type directfsOverlayConnImpl struct {
	rootDir     string
	mountCalled atomicbitops.Bool
}

func (s *directfsOverlayConnImpl) wasMounted() bool {
	return s.mountCalled.Load()
}

// +checklocksread:c.server.renameMu
// +checklocksexclude:c.fdsMu
func (s *directfsOverlayConnImpl) Mount(c *lisafs.Connection, mountNode *lisafs.Node) (*lisafs.ControlFD, lisafs.Statx, int, error) {
	s.mountCalled.Store(true)
	rootFD, err := unix.Open(s.rootDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, lisafs.Statx{}, -1, err
	}
	var st unix.Statx_t
	if err := unix.Statx(rootFD, "", unix.AT_EMPTY_PATH, unix.STATX_BASIC_STATS, &st); err != nil {
		_ = unix.Close(rootFD)
		return nil, lisafs.Statx{}, -1, err
	}
	lstat := lisafs.Statx{
		Mask:     linux.STATX_TYPE | linux.STATX_MODE | linux.STATX_INO | linux.STATX_UID | linux.STATX_GID,
		Mode:     st.Mode,
		DevMajor: st.Dev_major,
		DevMinor: st.Dev_minor,
		Ino:      st.Ino,
		UID:      st.Uid,
		GID:      st.Gid,
	}
	mountNode.IncRef()
	fd := &directfsOverlayControlFD{stat: lstat}
	fd.Init(c, mountNode, linux.ModeDirectory, fd)
	return fd.FD(), lstat, rootFD, nil
}

func (*directfsOverlayConnImpl) MaxMessageSize() uint32 {
	return lisafs.MaxMessageSize()
}

func (*directfsOverlayConnImpl) SupportedMessages() []lisafs.MID {
	return []lisafs.MID{
		lisafs.Mount,
		lisafs.Channel,
		lisafs.Close,
		lisafs.Flush,
	}
}

type directfsOverlayControlFD struct {
	lisafs.ControlFD
	lisafs.ControlFDImpl
	stat lisafs.Statx
}

func (fd *directfsOverlayControlFD) FD() *lisafs.ControlFD       { return &fd.ControlFD }
func (fd *directfsOverlayControlFD) Close()                      {}
func (fd *directfsOverlayControlFD) Stat() (lisafs.Statx, error) { return fd.stat, nil }

func mountTmpfs(tb testing.TB, vfsObj *vfs.VirtualFilesystem, ctx context.Context, creds *auth.Credentials) vfs.VirtualDentry {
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

func mountDirectfsGofer(tb testing.TB, vfsObj *vfs.VirtualFilesystem, ctx context.Context, creds *auth.Credentials, hostDir string) vfs.VirtualDentry {
	tb.Helper()
	return startAndMountGofer(
		tb, vfsObj, ctx, creds,
		lisafs.ConnectionOpts{},
		&directfsOverlayConnImpl{rootDir: hostDir},
		"cache=remote_revalidating,directfs",
	)
}

func mountOverlay(tb testing.TB, vfsObj *vfs.VirtualFilesystem, ctx context.Context, creds *auth.Credentials, data string, upper vfs.VirtualDentry, lowers ...vfs.VirtualDentry) vfs.VirtualDentry {
	tb.Helper()
	ovlFS, ovlRoot, err := overlay.FilesystemType{}.GetFilesystem(ctx, vfsObj, creds, "", vfs.GetFilesystemOptions{
		Data:         data,
		InternalData: overlay.FilesystemOptions{UpperRoot: upper, LowerRoots: lowers},
	})
	if err != nil {
		tb.Fatalf("overlay GetFilesystem: %v", err)
	}
	mnt := vfsObj.NewDisconnectedMount(ovlFS, ovlRoot, &vfs.MountOptions{})
	vd := vfs.MakeVirtualDentry(mnt, ovlRoot)
	tb.Cleanup(func() {
		vd.DecRef(ctx)
		ovlFS.DecRef(ctx)
	})
	return vd
}

func TestOverlayOverDirectFSGoferSharedSemantics(t *testing.T) {
	ctx, creds, vfsObj := newOverlayTestVFS(t, true /* withMntNS */)

	lower1Host := t.TempDir()
	abDir := filepath.Join(lower1Host, "a", "b")
	filePath := filepath.Join(abDir, "f")
	restrictedDir := filepath.Join(lower1Host, "restricted")
	secretFile := filepath.Join(restrictedDir, "secret")
	opDir := filepath.Join(lower1Host, "opdir")
	opOldFile := filepath.Join(opDir, "old")

	if err := os.MkdirAll(abDir, 0755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	if err := os.WriteFile(filePath, []byte("lower1"), 0644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if err := os.Mkdir(restrictedDir, 0700); err != nil {
		t.Fatalf("Mkdir(restricted): %v", err)
	}
	if err := os.WriteFile(secretFile, []byte("s"), 0600); err != nil {
		t.Fatalf("WriteFile(secret): %v", err)
	}
	if err := os.MkdirAll(opDir, 0755); err != nil {
		t.Fatalf("MkdirAll(opdir): %v", err)
	}
	if err := os.WriteFile(opOldFile, []byte("old"), 0644); err != nil {
		t.Fatalf("WriteFile(opdir/old): %v", err)
	}
	// Explicitly enforce modes independent of host umask.
	for _, p := range []struct {
		path string
		mode os.FileMode
	}{
		{lower1Host, 0755},
		{filepath.Join(lower1Host, "a"), 0755},
		{abDir, 0755},
		{filePath, 0644},
		{restrictedDir, 0700},
		{secretFile, 0600},
		{opDir, 0755},
		{opOldFile, 0644},
	} {
		if err := os.Chmod(p.path, p.mode); err != nil {
			t.Fatalf("Chmod(%q, %#o): %v", p.path, p.mode, err)
		}
	}

	unprivCreds := newNonOwnerUnprivCreds(t, restrictedDir, creds.UserNamespace)
	upperVD := mountTmpfs(t, vfsObj, ctx, creds)
	lower1VD := mountDirectfsGofer(t, vfsObj, ctx, creds, lower1Host)
	ovlVD := mountOverlay(t, vfsObj, ctx, creds, "", upperVD, lower1VD)

	// 1. Lookup and stat a/b/f across overlay -> DirectFS Shared gofer.
	st, err := vfsObj.StatAt(ctx, creds, &vfs.PathOperation{
		Root:  ovlVD,
		Start: ovlVD,
		Path:  fspath.Parse("a/b/f"),
	}, &vfs.StatOptions{Mask: linux.STATX_BASIC_STATS})
	if err != nil {
		t.Fatalf("StatAt(a/b/f): %v", err)
	}
	if st.Size != 6 {
		t.Fatalf("StatAt(a/b/f) size = %d, want 6", st.Size)
	}

	// 2. Permissions and missing path semantics on user GetXattrAt.
	//    First verify unprivCreds can traverse the mount root and open sibling.
	if _, err := vfsObj.StatAt(ctx, unprivCreds, &vfs.PathOperation{
		Root:  ovlVD,
		Start: ovlVD,
		Path:  fspath.Parse("a/b/f"),
	}, &vfs.StatOptions{Mask: linux.STATX_TYPE}); err != nil {
		t.Fatalf("unpriv StatAt(a/b/f) failed; open sibling should be traversable: %v", err)
	}
	if _, err := vfsObj.GetXattrAt(ctx, creds, &vfs.PathOperation{
		Root:  ovlVD,
		Start: ovlVD,
		Path:  fspath.Parse("a/b/missing"),
	}, &vfs.GetXattrOptions{Name: "trusted.overlay.opaque"}); !linuxerr.Equals(linuxerr.ENOENT, err) {
		t.Fatalf("GetXattrAt(a/b/missing) = %v, want ENOENT", err)
	}
	if _, err := vfsObj.GetXattrAt(ctx, unprivCreds, &vfs.PathOperation{
		Root:  ovlVD,
		Start: ovlVD,
		Path:  fspath.Parse("restricted/secret"),
	}, &vfs.GetXattrOptions{Name: linux.XATTR_NAME_POSIX_ACL_ACCESS}); !linuxerr.Equals(linuxerr.EACCES, err) {
		t.Fatalf("GetXattrAt(restricted/secret, unpriv) = %v, want EACCES", err)
	}

	// 3. Whiteout via UnlinkAt hides lower file.
	if err := vfsObj.UnlinkAt(ctx, creds, &vfs.PathOperation{
		Root:  ovlVD,
		Start: ovlVD,
		Path:  fspath.Parse("a/b/f"),
	}); err != nil {
		t.Fatalf("UnlinkAt(a/b/f): %v", err)
	}
	if _, err := vfsObj.StatAt(ctx, creds, &vfs.PathOperation{
		Root:  ovlVD,
		Start: ovlVD,
		Path:  fspath.Parse("a/b/f"),
	}, &vfs.StatOptions{Mask: linux.STATX_TYPE}); !linuxerr.Equals(linuxerr.ENOENT, err) {
		t.Fatalf("StatAt(a/b/f) after unlink = %v, want ENOENT", err)
	}

	// 4. Recreating opdir after rmdir creates an upper opaque dir that hides lower opdir/old.
	if err := vfsObj.UnlinkAt(ctx, creds, &vfs.PathOperation{
		Root:  ovlVD,
		Start: ovlVD,
		Path:  fspath.Parse("opdir/old"),
	}); err != nil {
		t.Fatalf("UnlinkAt(opdir/old): %v", err)
	}
	if err := vfsObj.RmdirAt(ctx, creds, &vfs.PathOperation{
		Root:  ovlVD,
		Start: ovlVD,
		Path:  fspath.Parse("opdir"),
	}); err != nil {
		t.Fatalf("RmdirAt(opdir): %v", err)
	}
	if err := vfsObj.MkdirAt(ctx, creds, &vfs.PathOperation{
		Root:  ovlVD,
		Start: ovlVD,
		Path:  fspath.Parse("opdir"),
	}, &vfs.MkdirOptions{Mode: 0755}); err != nil {
		t.Fatalf("MkdirAt(opdir): %v", err)
	}
	if _, err := vfsObj.StatAt(ctx, creds, &vfs.PathOperation{
		Root:  ovlVD,
		Start: ovlVD,
		Path:  fspath.Parse("opdir/old"),
	}, &vfs.StatOptions{Mask: linux.STATX_TYPE}); !linuxerr.Equals(linuxerr.ENOENT, err) {
		t.Fatalf("StatAt(opdir/old) after opaque recreate = %v, want ENOENT", err)
	}

	// 5. userxattr mode across two DirectFS gofer lower layers: split into a
	//    subtest so an explicit Skip is recorded if the host tempfs rejects
	//    user.* xattrs.
	t.Run("userxattr_host", func(t *testing.T) {
		lower0Host := t.TempDir()
		opMidHost := filepath.Join(lower0Host, "opdir")
		if err := os.Mkdir(opMidHost, 0755); err != nil {
			t.Fatalf("Mkdir(lower0/opdir): %v", err)
		}
		if err := os.WriteFile(filepath.Join(opMidHost, "mid"), []byte("mid"), 0644); err != nil {
			t.Fatalf("WriteFile(lower0/opdir/mid): %v", err)
		}
		if xerr := unix.Setxattr(opMidHost, "user.overlay.opaque", []byte("y"), 0); xerr == unix.EOPNOTSUPP {
			t.Skipf("host temp dir does not support user.* xattrs: %v", xerr)
		} else if xerr != nil {
			t.Fatalf("Setxattr(user.overlay.opaque): %v", xerr)
		}
		lower0VD := mountDirectfsGofer(t, vfsObj, ctx, creds, lower0Host)
		upperUserVD := mountTmpfs(t, vfsObj, ctx, creds)
		userOvlVD := mountOverlay(t, vfsObj, ctx, creds, "userxattr", upperUserVD, lower0VD, lower1VD)
		if _, err := vfsObj.StatAt(ctx, creds, &vfs.PathOperation{
			Root:  userOvlVD,
			Start: userOvlVD,
			Path:  fspath.Parse("opdir/old"),
		}, &vfs.StatOptions{Mask: linux.STATX_TYPE}); !linuxerr.Equals(linuxerr.ENOENT, err) {
			t.Fatalf("userxattr StatAt(opdir/old) = %v, want ENOENT (hidden by lower0 user.overlay.opaque)", err)
		}
		if _, err := vfsObj.StatAt(ctx, creds, &vfs.PathOperation{
			Root:  userOvlVD,
			Start: userOvlVD,
			Path:  fspath.Parse("opdir/mid"),
		}, &vfs.StatOptions{Mask: linux.STATX_TYPE}); err != nil {
			t.Fatalf("userxattr StatAt(opdir/mid): %v", err)
		}
	})
}

type lisafsTreeConnImpl struct {
	mountCalled   atomicbitops.Bool
	walkStatCalls atomicbitops.Int64
	mu            sync.Mutex
	callsByKind   map[string]int
	failKind      string
	failOnCall    int // 1-based empty-path WalkStat call index on failKind
	failErr       error
	rootStat      lisafs.Statx
	aStat         lisafs.Statx
	bStat         lisafs.Statx
	fStat         lisafs.Statx
}

func (s *lisafsTreeConnImpl) wasMounted() bool {
	return s.mountCalled.Load()
}

func (s *lisafsTreeConnImpl) resetCounters() {
	s.walkStatCalls.Store(0)
	s.mu.Lock()
	s.callsByKind = make(map[string]int)
	s.mu.Unlock()
}

func (s *lisafsTreeConnImpl) setFailEmpty(kind string, onCall int, err error) {
	s.mu.Lock()
	s.failKind = kind
	s.failOnCall = onCall
	s.failErr = err
	s.mu.Unlock()
}

// +checklocksread:c.server.renameMu
// +checklocksexclude:c.fdsMu
func (s *lisafsTreeConnImpl) Mount(c *lisafs.Connection, mountNode *lisafs.Node) (*lisafs.ControlFD, lisafs.Statx, int, error) {
	s.mountCalled.Store(true)
	mountNode.IncRef()
	fd := &lisafsTreeControlFD{connImpl: s, kind: "root", stat: s.rootStat}
	fd.Init(c, mountNode, linux.ModeDirectory, fd)
	return fd.FD(), s.rootStat, -1, nil
}

func (*lisafsTreeConnImpl) MaxMessageSize() uint32 { return lisafs.MaxMessageSize() }

func (*lisafsTreeConnImpl) SupportedMessages() []lisafs.MID {
	return []lisafs.MID{
		lisafs.Mount,
		lisafs.Channel,
		lisafs.FStat,
		lisafs.Walk,
		lisafs.WalkStat,
		lisafs.Close,
		lisafs.Flush,
	}
}

type lisafsTreeControlFD struct {
	lisafs.ControlFD
	lisafs.ControlFDImpl
	connImpl *lisafsTreeConnImpl
	kind     string
	stat     lisafs.Statx
}

func (fd *lisafsTreeControlFD) FD() *lisafs.ControlFD       { return &fd.ControlFD }
func (fd *lisafsTreeControlFD) Close()                      {}
func (fd *lisafsTreeControlFD) Stat() (lisafs.Statx, error) { return fd.stat, nil }

// +checklocksread:fd.ControlFD.conn.server.renameMu
// +checklocksexclude:fd.ControlFD.conn.fdsMu
func (fd *lisafsTreeControlFD) Walk(name string) (*lisafs.ControlFD, lisafs.Statx, error) {
	var (
		kind string
		st   lisafs.Statx
	)
	switch {
	case fd.kind == "root" && name == "a":
		kind, st = "a", fd.connImpl.aStat
	case fd.kind == "a" && name == "b":
		kind, st = "b", fd.connImpl.bStat
	case fd.kind == "b" && name == "f":
		kind, st = "f", fd.connImpl.fStat
	default:
		return nil, lisafs.Statx{}, unix.ENOENT
	}
	var childNode *lisafs.Node
	parentNode := fd.Node()
	parentNode.WithChildrenMu(func() {
		childNode = parentNode.LookupChildLocked(name)
		if childNode == nil {
			childNode = &lisafs.Node{}
			childNode.InitLocked(name, parentNode)
		} else {
			childNode.IncRef()
		}
	})
	child := &lisafsTreeControlFD{connImpl: fd.connImpl, kind: kind, stat: st}
	child.Init(fd.Conn(), childNode, linux.FileMode(st.Mode), child) // +checklocksignore: fd.Conn() returns fd.ControlFD.conn whose locks are held by Walk.
	return child.FD(), st, nil
}

func (fd *lisafsTreeControlFD) WalkStat(path lisafs.StringArray, recordStat func(lisafs.Statx)) error {
	fd.connImpl.walkStatCalls.Add(1)
	key := fd.kind + ":"
	if len(path) == 1 && path[0] == "" {
		key += "empty"
	} else {
		key += "walk"
	}
	fd.connImpl.mu.Lock()
	if fd.connImpl.callsByKind == nil {
		fd.connImpl.callsByKind = make(map[string]int)
	}
	fd.connImpl.callsByKind[key]++
	n := fd.connImpl.callsByKind[key]
	var injErr error
	if len(path) == 1 && path[0] == "" && fd.connImpl.failErr != nil && fd.kind == fd.connImpl.failKind && n == fd.connImpl.failOnCall {
		injErr = fd.connImpl.failErr
	}
	fd.connImpl.mu.Unlock()
	if injErr != nil {
		return injErr
	}
	curKind := fd.kind
	for i, comp := range path {
		if i == 0 && comp == "" {
			recordStat(fd.stat)
			continue
		}
		switch {
		case curKind == "root" && comp == "a":
			recordStat(fd.connImpl.aStat)
			curKind = "a"
		case curKind == "a" && comp == "b":
			recordStat(fd.connImpl.bStat)
			curKind = "b"
		case curKind == "b" && comp == "f":
			recordStat(fd.connImpl.fStat)
			curKind = "f"
		default:
			return nil
		}
	}
	return nil
}

func mountLisafsTreeOverlay(tb testing.TB) (context.Context, *auth.Credentials, *vfs.VirtualFilesystem, *lisafsTreeConnImpl, vfs.VirtualDentry) {
	tb.Helper()
	ctx, creds, vfsObj := newOverlayTestVFS(tb, false /* withMntNS */)
	dirMask := uint32(linux.STATX_TYPE | linux.STATX_MODE | linux.STATX_INO | linux.STATX_UID | linux.STATX_GID)
	regMask := dirMask | linux.STATX_SIZE | linux.STATX_NLINK
	connImpl := &lisafsTreeConnImpl{
		rootStat: lisafs.Statx{Mask: dirMask, Mode: linux.S_IFDIR | 0755, DevMinor: 1, Ino: 1},
		aStat:    lisafs.Statx{Mask: dirMask, Mode: linux.S_IFDIR | 0755, DevMinor: 1, Ino: 2},
		bStat:    lisafs.Statx{Mask: dirMask, Mode: linux.S_IFDIR | 0755, DevMinor: 1, Ino: 3},
		fStat:    lisafs.Statx{Mask: regMask, Mode: linux.S_IFREG | 0644, DevMinor: 1, Ino: 4, Size: 6, Nlink: 1},
	}
	lowerVD := startAndMountGofer(
		tb, vfsObj, ctx, creds,
		lisafs.ConnectionOpts{WalkStatSupported: true},
		connImpl,
		"cache=remote_revalidating",
	)
	upperVD := mountTmpfs(tb, vfsObj, ctx, creds)
	ovlVD := mountOverlay(tb, vfsObj, ctx, creds, "", upperVD, lowerVD)
	tb.Cleanup(func() { connImpl.setFailEmpty("", 0, nil) })
	return ctx, creds, vfsObj, connImpl, ovlVD
}

// TestOverlayOverLisafsGoferHotLookupRevalidateCount verifies the Shared LISAFS
// contract for this fixture: bottommost opaque lookups are skipped (13 WalkStat
// RPCs/op vs 15 baseline), while Shared LISAFS ACL revalidations are preserved.
func TestOverlayOverLisafsGoferHotLookupRevalidateCount(t *testing.T) {
	ctx, creds, vfsObj, connImpl, ovlVD := mountLisafsTreeOverlay(t)

	pop := &vfs.PathOperation{Root: ovlVD, Start: ovlVD, Path: fspath.Parse("a/b/f")}
	opts := &vfs.StatOptions{Mask: linux.STATX_BASIC_STATS}
	if _, err := vfsObj.StatAt(ctx, creds, pop, opts); err != nil {
		t.Fatalf("warmup StatAt(a/b/f): %v", err)
	}

	const iters = 10
	connImpl.resetCounters()
	for range iters {
		st, err := vfsObj.StatAt(ctx, creds, pop, opts)
		if err != nil {
			t.Fatalf("hot StatAt(a/b/f): %v", err)
		}
		if st.Size != 6 {
			t.Fatalf("StatAt(a/b/f) size = %d, want 6", st.Size)
		}
	}
	// Per op:
	//   root:walk (a), a:empty (StatAt + AccessACL + DefaultACL = 3; 0 opaque)
	//   a:walk (b),    b:empty (StatAt + AccessACL + DefaultACL = 3; 0 opaque)
	//   b:walk (f),    f:empty (StatAt + AccessACL + DefaultACL + final StatAt = 4)
	// Total = 13 WalkStat RPCs/op.
	const wantPerOp = 13
	if got := connImpl.walkStatCalls.Load(); got != iters*wantPerOp {
		t.Fatalf("hot StatAt(a/b/f) WalkStat RPCs over %d iters = %d (%.1f/op), want %d (%d/op)",
			iters, got, float64(got)/iters, iters*wantPerOp, wantPerOp)
	}
	wantByKind := map[string]int{
		"root:walk": iters,
		"a:empty":   iters * 3,
		"a:walk":    iters,
		"b:empty":   iters * 3,
		"b:walk":    iters,
		"f:empty":   iters * 4,
	}
	connImpl.mu.Lock()
	for k, want := range wantByKind {
		if got := connImpl.callsByKind[k]; got != want {
			t.Errorf("callsByKind[%q] = %d, want %d", k, got, want)
		}
	}
	connImpl.mu.Unlock()
}

// TestOverlayOverLisafsGoferACLErrorPropagated verifies that when first-hit
// StatAt succeeds on a Shared LISAFS lower layer and either the AccessACL (#2)
// or DefaultACL (#3) empty-path WalkStat([""]) fails with EIO, overlay fails
// lookup cleanly and recovers once the error is cleared.
func TestOverlayOverLisafsGoferACLErrorPropagated(t *testing.T) {
	ctx, creds, vfsObj, connImpl, ovlVD := mountLisafsTreeOverlay(t)

	pop := &vfs.PathOperation{Root: ovlVD, Start: ovlVD, Path: fspath.Parse("a/b/f")}
	opts := &vfs.StatOptions{Mask: linux.STATX_BASIC_STATS}
	if _, err := vfsObj.StatAt(ctx, creds, pop, opts); err != nil {
		t.Fatalf("warmup StatAt(a/b/f): %v", err)
	}

	// Empty-path WalkStat calls per newly-constructed overlay dentry on a Shared
	// LISAFS lower layer: #1 StatAt, #2 AccessACL, #3 DefaultACL.
	for _, tc := range []struct {
		kind   string
		onCall int
		label  string
	}{
		{kind: "a", onCall: 2, label: "AccessACL on dir 'a'"},
		{kind: "a", onCall: 3, label: "DefaultACL on dir 'a'"},
		{kind: "f", onCall: 2, label: "AccessACL on file 'f'"},
		{kind: "f", onCall: 3, label: "DefaultACL on file 'f'"},
	} {
		connImpl.resetCounters()
		connImpl.setFailEmpty(tc.kind, tc.onCall, unix.EIO)
		if _, err := vfsObj.StatAt(ctx, creds, pop, opts); !linuxerr.Equals(linuxerr.EIO, err) {
			t.Fatalf("StatAt(a/b/f) with EIO on %s = %v, want EIO", tc.label, err)
		}
		connImpl.setFailEmpty("", 0, nil)
		if st, err := vfsObj.StatAt(ctx, creds, pop, opts); err != nil || st.Size != 6 {
			t.Fatalf("StatAt(a/b/f) recovery after %s = (size=%d, err=%v), want (6, nil)", tc.label, st.Size, err)
		}
	}
}

// TestOverlayOverDirectFSGoferWarmStatRecheck performs a warmup StatAt and
// repeated re-checks across overlay -> DirectFS Shared gofer to verify stable
// lookup semantics across cold and warm gofer dcache states.
func TestOverlayOverDirectFSGoferWarmStatRecheck(t *testing.T) {
	ctx, creds, vfsObj := newOverlayTestVFS(t, false /* withMntNS */)

	hostRoot := t.TempDir()
	if err := os.MkdirAll(filepath.Join(hostRoot, "a", "b"), 0755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	if err := os.WriteFile(filepath.Join(hostRoot, "a", "b", "f"), []byte("hello!"), 0644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	upperVD := mountTmpfs(t, vfsObj, ctx, creds)
	lowerVD := mountDirectfsGofer(t, vfsObj, ctx, creds, hostRoot)
	ovlVD := mountOverlay(t, vfsObj, ctx, creds, "", upperVD, lowerVD)

	pop := &vfs.PathOperation{Root: ovlVD, Start: ovlVD, Path: fspath.Parse("a/b/f")}
	opts := &vfs.StatOptions{Mask: linux.STATX_BASIC_STATS}
	if st, err := vfsObj.StatAt(ctx, creds, pop, opts); err != nil || st.Size != 6 {
		t.Fatalf("warmup StatAt(a/b/f) = (size=%d, err=%v), want (6, nil)", st.Size, err)
	}
	for range 5 {
		st, err := vfsObj.StatAt(ctx, creds, pop, opts)
		if err != nil || st.Size != 6 {
			t.Fatalf("recheck StatAt(a/b/f) = (size=%d, err=%v), want (6, nil)", st.Size, err)
		}
	}
}
