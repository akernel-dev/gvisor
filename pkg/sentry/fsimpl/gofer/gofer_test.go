// Copyright 2020 The gVisor Authors.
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

package gofer

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/fspath"
	"gvisor.dev/gvisor/pkg/lisafs"
	"gvisor.dev/gvisor/pkg/sentry/contexttest"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/ktime"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/unet"
)

func TestDestroyIdempotent(t *testing.T) {
	ctx := contexttest.Context(t)
	fs := filesystem{
		mf:         pgalloc.MemoryFileFromContext(ctx),
		inoByKey:   make(map[inoKey]uint64),
		inodeByKey: make(map[inoKey]*inode),
		clock:      ktime.RealtimeClockFromContext(ctx),
		// Test relies on no dentry being held in the cache.
		dentryCache: &dentryCache{maxCachedDentries: 0},
		client:      &lisafs.Client{},
	}

	parentInode := lisafs.Inode{
		ControlFD: 1,
		Stat: lisafs.Statx{
			Mask: linux.STATX_TYPE | linux.STATX_MODE,
			Mode: linux.S_IFDIR | 0666,
		},
	}
	parent, err := fs.newLisafsDentry(ctx, &parentInode)
	if err != nil {
		t.Fatalf("fs.newDentry(): %v", err)
	}

	childInode := lisafs.Inode{
		ControlFD: 2,
		Stat: lisafs.Statx{
			Mask: linux.STATX_TYPE | linux.STATX_MODE | linux.STATX_SIZE,
			Mode: linux.S_IFREG | 0666,
			Size: 0,
		},
	}

	child, err := fs.newLisafsDentry(ctx, &childInode)
	if err != nil {
		t.Fatalf("fs.newDentry(): %v", err)
	}
	parent.opMu.Lock()
	parent.childrenMu.Lock()
	parent.cacheNewChildLocked(child, "child")
	parent.childrenMu.Unlock()
	parent.opMu.Unlock()

	fs.renameMu.Lock()
	defer fs.renameMu.Unlock()
	child.checkCachingLocked(ctx, true /* renameMuWriteLocked */)
	if got := child.refs.Load(); got != -1 {
		t.Fatalf("child.refs=%d, want: -1", got)
	}
	// Parent will also be destroyed when child reference is removed.
	if got := parent.refs.Load(); got != -1 {
		t.Fatalf("parent.refs=%d, want: -1", got)
	}
	child.checkCachingLocked(ctx, true /* renameMuWriteLocked */)
	child.checkCachingLocked(ctx, true /* renameMuWriteLocked */)
}

func TestStringFixedCache(t *testing.T) {
	names := []string{"a", "b", "c"}
	cache := stringFixedCache{}

	cache.init(uint64(len(names)))
	if inited := cache.isInited(); !inited {
		t.Fatalf("cache.isInited(): %v, want: true", inited)
	}
	for _, s := range names {
		victim := cache.add(s)
		if victim != "" {
			t.Fatalf("cache.add(): %v, want: \"\"", victim)
		}
	}
	for _, s := range names {
		victim := cache.add("something")
		if victim != s {
			t.Fatalf("cache.add(): %v, want: %v", victim, s)
		}
	}
}

func TestXattrCacheValues(t *testing.T) {
	ino := &inode{}

	// 1. Initial state
	if _, _, found := ino.xattrCache.get("user.foo"); found {
		t.Errorf("get(user.foo) got found=true, want false")
	}

	// 2. Cache present xattr
	ino.xattrCache.add("user.foo", "bar")
	val, negative, found := ino.xattrCache.get("user.foo")
	if !found || negative || val != "bar" {
		t.Errorf("get(user.foo) = (%q, %v, %v), want (%q, false, true)", val, negative, found, "bar")
	}

	// 3. Cache negative xattr
	ino.xattrCache.addNegative("user.neg")
	val, negative, found = ino.xattrCache.get("user.neg")
	if !found || !negative || val != "" {
		t.Errorf("get(user.neg) = (%q, %v, %v), want (%q, true, true)", val, negative, found, "")
	}

	// Overwrite negative xattr with present xattr
	ino.xattrCache.add("user.neg", "baz")
	val, negative, found = ino.xattrCache.get("user.neg")
	if !found || negative || val != "baz" {
		t.Errorf("get(user.neg) = (%q, %v, %v), want (%q, false, true)", val, negative, found, "baz")
	}

	// 4. Overlay opaque xattr
	ino.xattrCache.addNegative(xattrOverlayOpaque)
	val, negative, found = ino.xattrCache.get(xattrOverlayOpaque)
	if !found || !negative || val != "" {
		t.Errorf("get(xattrOverlayOpaque) = (%q, %v, %v), want (%q, true, true)", val, negative, found, "")
	}

	// Overwrite overlay opaque xattr with present xattr
	ino.xattrCache.add(xattrOverlayOpaque, "y")
	val, negative, found = ino.xattrCache.get(xattrOverlayOpaque)
	if !found || negative || val != "y" {
		t.Errorf("get(xattrOverlayOpaque) = (%q, %v, %v), want (%q, false, true)", val, negative, found, "y")
	}
}

func TestXattrCacheList(t *testing.T) {
	ino := &inode{}

	// 1. Initial state
	if _, found := ino.xattrCache.getList(); found {
		t.Errorf("getList() got found=true, want false")
	}

	// 2. Cache empty list
	ino.xattrCache.setList([]string{})
	list, found := ino.xattrCache.getList()
	if !found || len(list) != 0 {
		t.Errorf("getList() = (%v, %v), want ([], true)", list, found)
	}

	// 3. Cache non-empty list
	initialList := []string{"user.foo", "user.bar"}
	ino.xattrCache.setList(initialList)
	list, found = ino.xattrCache.getList()
	if !found || !slices.Equal(list, initialList) {
		t.Errorf("getList() = (%v, %v), want (%v, true)", list, found, initialList)
	}

	// 4. Cache new xattr updates list
	ino.xattrCache.add("user.baz", "val")
	wantList := []string{"user.foo", "user.bar", "user.baz"}
	list, found = ino.xattrCache.getList()
	if !found || !slices.Equal(list, wantList) {
		t.Errorf("getList() = (%v, %v), want (%v, true)", list, found, wantList)
	}

	// 5. Cache existing xattr does not duplicate in list
	ino.xattrCache.add("user.foo", "val2")
	list, found = ino.xattrCache.getList()
	if !found || !slices.Equal(list, wantList) {
		t.Errorf("getList() = (%v, %v), want (%v, true)", list, found, wantList)
	}

	// 6. Cache negative xattr removes from list
	ino.xattrCache.addNegative("user.bar")
	wantList = []string{"user.foo", "user.baz"}
	list, found = ino.xattrCache.getList()
	if !found || !slices.Equal(list, wantList) {
		t.Errorf("getList() = (%v, %v), want (%v, true)", list, found, wantList)
	}
}

type trackedConnImpl interface {
	lisafs.ConnectionImpl
	wasMounted() bool
}

// testServerRegistry coordinates lisafs.Server cleanup so fault injections are
// always cleared before UmountAt, and Wait/Destroy always run after all VDs,
// FDs, MountNamespaces, and VirtualFilesystems have been released.
type testServerRegistry struct {
	mu      sync.Mutex
	servers []*lisafs.Server
	resets  []func()
}

func newTestServerRegistry(tb testing.TB) *testServerRegistry {
	tb.Helper()
	reg := &testServerRegistry{}
	tb.Cleanup(func() {
		reg.mu.Lock()
		servers := append([]*lisafs.Server(nil), reg.servers...)
		reg.mu.Unlock()
		for _, srv := range servers {
			srv.Wait()
		}
		for _, srv := range servers {
			srv.Destroy()
		}
	})
	return reg
}

func (r *testServerRegistry) addServer(srv *lisafs.Server) {
	r.mu.Lock()
	r.servers = append(r.servers, srv)
	r.mu.Unlock()
}

func (r *testServerRegistry) addFaultReset(fn func()) {
	r.mu.Lock()
	r.resets = append(r.resets, fn)
	r.mu.Unlock()
}

func (r *testServerRegistry) clearAllFaults() {
	r.mu.Lock()
	resets := append([]func(){}, r.resets...)
	r.mu.Unlock()
	for _, fn := range resets {
		fn()
	}
}

// startAndMount starts a lisafs server connection and hands the client socket
// FD to mountFn.
func (r *testServerRegistry) startAndMount(
	tb testing.TB,
	connOpts lisafs.ConnectionOpts,
	connImpl trackedConnImpl,
	mountFn func(sockFD int) error,
) error {
	tb.Helper()
	return r.startAndMountWithCloseCounter(tb, connOpts, connImpl, mountFn, unix.Close)
}

// startAndMountWithCloseCounter exclusively releases the client socket FD
// before starting the server, pins the socket's (Dev, Ino) identity via a
// temporary dup, and on mount error invokes closeOldFD only if sockFD still
// refers to the exact same open socket (never closing an FD already closed or
// reused after client handoff).
func (r *testServerRegistry) startAndMountWithCloseCounter(
	tb testing.TB,
	connOpts lisafs.ConnectionOpts,
	connImpl trackedConnImpl,
	mountFn func(sockFD int) error,
	closeOldFD func(fd int) error,
) error {
	tb.Helper()
	serverSock, clientSock, err := unet.SocketPair(false)
	if err != nil {
		return fmt.Errorf("unet.SocketPair: %w", err)
	}

	rawClientFD := clientSock.FD()
	sockFD, err := clientSock.Release()
	if err != nil {
		if rawClientFD >= 0 {
			_ = unix.Close(rawClientFD)
		}
		_ = serverSock.Close()
		return fmt.Errorf("clientSock.Release: %w", err)
	}

	probeFD, err := unix.Dup(sockFD)
	if err != nil {
		_ = unix.Close(sockFD)
		_ = serverSock.Close()
		return fmt.Errorf("unix.Dup(sockFD): %w", err)
	}
	defer func() { _ = unix.Close(probeFD) }()

	var origStat unix.Stat_t
	if err := unix.Fstat(probeFD, &origStat); err != nil {
		_ = unix.Close(sockFD)
		_ = serverSock.Close()
		return fmt.Errorf("unix.Fstat(probeFD): %w", err)
	}

	srv := lisafs.NewServer()
	conn, err := srv.CreateConnection(serverSock, "/", connOpts, connImpl)
	if err != nil {
		_ = unix.Close(sockFD)
		_ = serverSock.Close()
		srv.Destroy()
		return fmt.Errorf("srv.CreateConnection: %w", err)
	}
	srv.StartConnection(conn)
	r.addServer(srv)

	if err := mountFn(sockFD); err != nil {
		var curStat unix.Stat_t
		if fstatErr := unix.Fstat(sockFD, &curStat); fstatErr == nil &&
			curStat.Dev == origStat.Dev && curStat.Ino == origStat.Ino {
			_ = closeOldFD(sockFD)
		}
		return err
	}
	return nil
}

type noMountConnImpl struct {
	*xattrTestConnImpl
}

func (*noMountConnImpl) SupportedMessages() []lisafs.MID {
	return []lisafs.MID{
		lisafs.Channel,
		lisafs.FStat,
		lisafs.Walk,
		lisafs.WalkStat,
		lisafs.OpenAt,
		lisafs.ReadLinkAt,
		lisafs.FGetXattr,
		lisafs.Close,
		lisafs.Flush,
	}
}

type xattrTestOpenFD struct {
	lisafs.OpenFD
	lisafs.OpenFDImpl
	stat lisafs.Statx
}

func (fd *xattrTestOpenFD) FD() *lisafs.OpenFD          { return &fd.OpenFD }
func (fd *xattrTestOpenFD) Close()                      {}
func (fd *xattrTestOpenFD) Stat() (lisafs.Statx, error) { return fd.stat, nil }

type xattrTestConnImpl struct {
	rootStat          lisafs.Statx
	targetStat        lisafs.Statx
	restrictedStat    lisafs.Statx
	symlinkStat       lisafs.Statx
	absRootLinkStat   lisafs.Statx
	subDirStat        lisafs.Statx
	relDotDotLinkStat lisafs.Statx
	relDotDotMissStat lisafs.Statx
	mntDirStat        lisafs.Statx
	mountCalled       atomicbitops.Bool
	mountErr          error
	walkStatCalls     atomicbitops.Int64
	getXattrCalls     atomicbitops.Int64
	mu                sync.Mutex
	walkStatEmptyErr  error
}

func (s *xattrTestConnImpl) wasMounted() bool {
	return s.mountCalled.Load()
}

func (s *xattrTestConnImpl) setWalkStatEmptyErr(err error) {
	s.mu.Lock()
	s.walkStatEmptyErr = err
	s.mu.Unlock()
}

func (s *xattrTestConnImpl) getWalkStatEmptyErr() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.walkStatEmptyErr
}

// +checklocksread:c.server.renameMu
// +checklocksexclude:c.fdsMu
func (s *xattrTestConnImpl) Mount(c *lisafs.Connection, mountNode *lisafs.Node) (*lisafs.ControlFD, lisafs.Statx, int, error) {
	s.mountCalled.Store(true)
	if s.mountErr != nil {
		return nil, lisafs.Statx{}, -1, s.mountErr
	}
	mountNode.IncRef()
	fd := &xattrTestControlFD{connImpl: s, kind: "root", stat: s.rootStat}
	fd.Init(c, mountNode, linux.ModeDirectory, fd)
	return fd.FD(), s.rootStat, -1, nil
}

func (s *xattrTestConnImpl) MaxMessageSize() uint32 {
	return lisafs.MaxMessageSize()
}

func (s *xattrTestConnImpl) SupportedMessages() []lisafs.MID {
	return []lisafs.MID{
		lisafs.Mount,
		lisafs.Channel,
		lisafs.FStat,
		lisafs.Walk,
		lisafs.WalkStat,
		lisafs.OpenAt,
		lisafs.ReadLinkAt,
		lisafs.FGetXattr,
		lisafs.Close,
		lisafs.Flush,
	}
}

func (s *xattrTestConnImpl) lookupChild(parentKind, name string) (string, lisafs.Statx, bool) {
	switch {
	case parentKind == "root" && name == "target":
		return "target", s.targetStat, true
	case parentKind == "root" && name == "restricted":
		return "restricted", s.restrictedStat, true
	case parentKind == "restricted" && name == "secret":
		return "target", s.targetStat, true
	case parentKind == "root" && name == "dangling_link":
		return "dangling_link", s.symlinkStat, true
	case parentKind == "root" && name == "abs_root_link":
		return "abs_root_link", s.absRootLinkStat, true
	case parentKind == "root" && name == "sub":
		return "sub", s.subDirStat, true
	case parentKind == "sub" && name == "rel_dotdot_link":
		return "rel_dotdot_link", s.relDotDotLinkStat, true
	case parentKind == "sub" && name == "rel_dotdot_missing":
		return "rel_dotdot_missing", s.relDotDotMissStat, true
	case parentKind == "root" && name == "mnt":
		return "mnt", s.mntDirStat, true
	default:
		return "", lisafs.Statx{}, false
	}
}

type xattrTestControlFD struct {
	lisafs.ControlFD
	lisafs.ControlFDImpl
	connImpl *xattrTestConnImpl
	kind     string
	stat     lisafs.Statx
}

func (fd *xattrTestControlFD) FD() *lisafs.ControlFD { return &fd.ControlFD }
func (fd *xattrTestControlFD) Close()                {}

func (fd *xattrTestControlFD) Stat() (lisafs.Statx, error) {
	return fd.stat, nil
}

func (fd *xattrTestControlFD) Open(flags uint32) (*lisafs.OpenFD, int, error) {
	ofd := &xattrTestOpenFD{stat: fd.stat}
	ofd.Init(fd.FD(), flags, ofd)
	return &ofd.OpenFD, -1, nil
}

func (fd *xattrTestControlFD) Readlink(getLinkBuf func(uint32) []byte) (uint16, error) {
	var target string
	switch fd.kind {
	case "dangling_link":
		target = "nonexistent_target"
	case "abs_root_link":
		target = "/"
	case "rel_dotdot_link":
		target = "../target"
	case "rel_dotdot_missing":
		target = "../missing"
	default:
		return 0, unix.EINVAL
	}
	buf := getLinkBuf(uint32(len(target)))
	copy(buf, target)
	return uint16(len(target)), nil
}

// +checklocksread:fd.ControlFD.conn.server.renameMu
// +checklocksexclude:fd.ControlFD.conn.fdsMu
func (fd *xattrTestControlFD) Walk(name string) (*lisafs.ControlFD, lisafs.Statx, error) {
	kind, st, ok := fd.connImpl.lookupChild(fd.kind, name)
	if !ok {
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
	child := &xattrTestControlFD{connImpl: fd.connImpl, kind: kind, stat: st}
	child.Init(fd.Conn(), childNode, linux.FileMode(st.Mode), child) // +checklocksignore: fd.Conn() returns fd.ControlFD.conn whose locks are held by Walk.
	return child.FD(), st, nil
}

func (fd *xattrTestControlFD) WalkStat(path lisafs.StringArray, recordStat func(lisafs.Statx)) error {
	fd.connImpl.walkStatCalls.Add(1)
	if len(path) == 1 && path[0] == "" {
		if err := fd.connImpl.getWalkStatEmptyErr(); err != nil {
			return err
		}
	}
	curKind := fd.kind
	for i, comp := range path {
		if i == 0 && comp == "" {
			recordStat(fd.stat)
			continue
		}
		nextKind, st, ok := fd.connImpl.lookupChild(curKind, comp)
		if !ok {
			return nil
		}
		recordStat(st)
		curKind = nextKind
	}
	return nil
}

func (fd *xattrTestControlFD) GetXattr(name string, size uint32, getBuf func(uint32) []byte) (uint16, error) {
	fd.connImpl.getXattrCalls.Add(1)
	if name == "user.overlay.opaque" {
		buf := getBuf(1)
		buf[0] = 'y'
		return 1, nil
	}
	return 0, unix.ENODATA
}

type directfsTestConnImpl struct {
	rootDir     string
	mountCalled atomicbitops.Bool
}

func (s *directfsTestConnImpl) wasMounted() bool {
	return s.mountCalled.Load()
}

// +checklocksread:c.server.renameMu
// +checklocksexclude:c.fdsMu
func (s *directfsTestConnImpl) Mount(c *lisafs.Connection, mountNode *lisafs.Node) (*lisafs.ControlFD, lisafs.Statx, int, error) {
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
	fd := &directfsTestControlFD{stat: lstat}
	fd.Init(c, mountNode, linux.ModeDirectory, fd)
	return fd.FD(), lstat, rootFD, nil
}

func (*directfsTestConnImpl) MaxMessageSize() uint32 {
	return lisafs.MaxMessageSize()
}

func (*directfsTestConnImpl) SupportedMessages() []lisafs.MID {
	return []lisafs.MID{
		lisafs.Mount,
		lisafs.Channel,
		lisafs.Close,
		lisafs.Flush,
	}
}

type directfsTestControlFD struct {
	lisafs.ControlFD
	lisafs.ControlFDImpl
	stat lisafs.Statx
}

func (fd *directfsTestControlFD) FD() *lisafs.ControlFD       { return &fd.ControlFD }
func (fd *directfsTestControlFD) Close()                      {}
func (fd *directfsTestControlFD) Stat() (lisafs.Statx, error) { return fd.stat, nil }

func newXattrTestConnImpl() *xattrTestConnImpl {
	dirMask := uint32(linux.STATX_TYPE | linux.STATX_MODE | linux.STATX_INO | linux.STATX_UID | linux.STATX_GID)
	return &xattrTestConnImpl{
		rootStat:          lisafs.Statx{Mask: dirMask, Mode: linux.S_IFDIR | 0755, DevMinor: 1, Ino: 1},
		targetStat:        lisafs.Statx{Mask: dirMask | linux.STATX_SIZE, Mode: linux.S_IFREG | 0644, DevMinor: 1, Ino: 2, Size: 16},
		restrictedStat:    lisafs.Statx{Mask: dirMask, Mode: linux.S_IFDIR | 0700, DevMinor: 1, Ino: 3},
		symlinkStat:       lisafs.Statx{Mask: dirMask, Mode: linux.S_IFLNK | 0777, DevMinor: 1, Ino: 4},
		absRootLinkStat:   lisafs.Statx{Mask: dirMask, Mode: linux.S_IFLNK | 0777, DevMinor: 1, Ino: 5},
		subDirStat:        lisafs.Statx{Mask: dirMask, Mode: linux.S_IFDIR | 0755, DevMinor: 1, Ino: 6},
		relDotDotLinkStat: lisafs.Statx{Mask: dirMask, Mode: linux.S_IFLNK | 0777, DevMinor: 1, Ino: 7},
		relDotDotMissStat: lisafs.Statx{Mask: dirMask, Mode: linux.S_IFLNK | 0777, DevMinor: 1, Ino: 8},
		mntDirStat:        lisafs.Statx{Mask: dirMask, Mode: linux.S_IFDIR | 0755, DevMinor: 1, Ino: 9},
	}
}

type xattrTestEnv struct {
	ctx    context.Context
	creds  *auth.Credentials
	vfsObj *vfs.VirtualFilesystem
	reg    *testServerRegistry
	mntns  *vfs.MountNamespace
	root   vfs.VirtualDentry
}

func newXattrTestVFS(tb testing.TB) (context.Context, *auth.Credentials, *vfs.VirtualFilesystem, *testServerRegistry) {
	tb.Helper()
	// Register server Wait/Destroy before vfsObj/mntns so LIFO cleanup always
	// tears down VDs, MountNamespace, and VFS before waiting on servers.
	reg := newTestServerRegistry(tb)
	ctx := contexttest.RootContext(tb)
	creds := auth.CredentialsFromContext(ctx)
	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		tb.Fatalf("vfsObj.Init: %v", err)
	}
	tb.Cleanup(func() { vfsObj.Release(ctx) })
	vfsObj.MustRegisterFilesystemType(Name, FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
	return ctx, creds, vfsObj, reg
}

func mountXattrLisafsEnv(tb testing.TB, cacheOpt string) (*xattrTestEnv, *xattrTestConnImpl) {
	tb.Helper()
	ctx, creds, vfsObj, reg := newXattrTestVFS(tb)
	connImpl := newXattrTestConnImpl()
	reg.addFaultReset(func() { connImpl.setWalkStatEmptyErr(nil) })

	var mntns *vfs.MountNamespace
	if err := reg.startAndMount(tb, lisafs.ConnectionOpts{WalkStatSupported: true}, connImpl, func(sockFD int) error {
		var err error
		mntns, err = vfsObj.NewMountNamespace(ctx, creds, "", Name, &vfs.MountOptions{
			GetFilesystemOptions: vfs.GetFilesystemOptions{
				Data: fmt.Sprintf("trans=fd,rfdno=%d,wfdno=%d,cache=%s", sockFD, sockFD, cacheOpt),
			},
		}, nil)
		return err
	}); err != nil {
		tb.Fatalf("NewMountNamespace(%s): %v", cacheOpt, err)
	}
	tb.Cleanup(func() { mntns.DecRef(ctx) })
	root := mntns.Root(ctx)
	tb.Cleanup(func() { root.DecRef(ctx) })
	ctx = vfs.WithMountNamespace(ctx, mntns)
	return &xattrTestEnv{
		ctx:    ctx,
		creds:  creds,
		vfsObj: vfsObj,
		reg:    reg,
		mntns:  mntns,
		root:   root,
	}, connImpl
}

func mountDirectfsEnv(tb testing.TB, hostRoot string) *xattrTestEnv {
	tb.Helper()
	ctx, creds, vfsObj, reg := newXattrTestVFS(tb)
	connImpl := &directfsTestConnImpl{rootDir: hostRoot}

	var mntns *vfs.MountNamespace
	if err := reg.startAndMount(tb, lisafs.ConnectionOpts{}, connImpl, func(sockFD int) error {
		var err error
		mntns, err = vfsObj.NewMountNamespace(ctx, creds, "", Name, &vfs.MountOptions{
			GetFilesystemOptions: vfs.GetFilesystemOptions{
				Data: fmt.Sprintf("trans=fd,rfdno=%d,wfdno=%d,cache=remote_revalidating,directfs", sockFD, sockFD),
			},
		}, nil)
		return err
	}); err != nil {
		tb.Fatalf("NewMountNamespace(directfs): %v", err)
	}
	tb.Cleanup(func() { mntns.DecRef(ctx) })
	root := mntns.Root(ctx)
	tb.Cleanup(func() { root.DecRef(ctx) })
	ctx = vfs.WithMountNamespace(ctx, mntns)
	return &xattrTestEnv{
		ctx:    ctx,
		creds:  creds,
		vfsObj: vfsObj,
		reg:    reg,
		mntns:  mntns,
		root:   root,
	}
}

// newNonOwnerUnprivCreds builds capability-free credentials whose KUID and KGID
// are guaranteed to differ from hostPath's actual owner.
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

var unsupportedXattrNames = []string{
	linux.XATTR_NAME_POSIX_ACL_ACCESS,
	linux.XATTR_NAME_POSIX_ACL_DEFAULT,
	"trusted.overlay.opaque",
}

func assertEmptyPathNormalResults(t *testing.T, env *xattrTestEnv, unprivCreds *auth.Credentials, vd vfs.VirtualDentry, isDir bool) {
	t.Helper()
	pop := &vfs.PathOperation{Root: vd, Start: vd}
	mustBeDirPop := &vfs.PathOperation{Root: vd, Start: vd, Path: fspath.Path{Dir: true}}

	for _, aclType := range []vfs.ACLType{vfs.AccessACL, vfs.DefaultACL} {
		acl, err := env.vfsObj.GetPosixACLAt(env.ctx, env.creds, pop, aclType)
		if err != nil || acl != nil {
			t.Fatalf("GetPosixACLAt(%v) = (%v, %v), want (nil, nil)", aclType, acl, err)
		}
	}
	for _, name := range unsupportedXattrNames {
		if _, err := env.vfsObj.GetXattrAt(env.ctx, env.creds, pop, &vfs.GetXattrOptions{Name: name}); !linuxerr.Equals(linuxerr.EOPNOTSUPP, err) {
			t.Fatalf("GetXattrAt(%q) = %v, want EOPNOTSUPP", name, err)
		}
	}
	if unprivCreds != nil {
		if _, err := env.vfsObj.GetXattrAt(env.ctx, unprivCreds, pop, &vfs.GetXattrOptions{Name: "trusted.overlay.opaque"}); !linuxerr.Equals(linuxerr.EOPNOTSUPP, err) {
			t.Fatalf("unpriv GetXattrAt(trusted.*) = %v, want EOPNOTSUPP", err)
		}
	}
	if !isDir {
		if _, err := env.vfsObj.GetPosixACLAt(env.ctx, env.creds, mustBeDirPop, vfs.AccessACL); !linuxerr.Equals(linuxerr.ENOTDIR, err) {
			t.Fatalf("GetPosixACLAt(Dir=true) = %v, want ENOTDIR", err)
		}
		if _, err := env.vfsObj.GetXattrAt(env.ctx, env.creds, mustBeDirPop, &vfs.GetXattrOptions{Name: "trusted.overlay.opaque"}); !linuxerr.Equals(linuxerr.ENOTDIR, err) {
			t.Fatalf("GetXattrAt(Dir=true, trusted.*) = %v, want ENOTDIR", err)
		}
	}
}

type errMatcher struct {
	name  string
	match func(error) bool
}

var (
	wantNil        = errMatcher{"nil", func(err error) bool { return err == nil }}
	wantEOPNOTSUPP = errMatcher{"EOPNOTSUPP", func(err error) bool { return linuxerr.Equals(linuxerr.EOPNOTSUPP, err) }}
	wantENOENT     = errMatcher{"ENOENT", func(err error) bool { return linuxerr.Equals(linuxerr.ENOENT, err) }}
	wantENOTDIR    = errMatcher{"ENOTDIR", func(err error) bool { return linuxerr.Equals(linuxerr.ENOTDIR, err) }}
)

type symlinkPathCase struct {
	name         string
	path         string
	follow       bool
	dir          bool
	wantXattrErr errMatcher
	wantACLErr   errMatcher
}

func assertSymlinkPathTable(t *testing.T, label string, env *xattrTestEnv, connImpl *xattrTestConnImpl) {
	t.Helper()
	for _, tc := range []symlinkPathCase{
		{name: "dangling_nofollow", path: "dangling_link", follow: false, wantXattrErr: wantEOPNOTSUPP, wantACLErr: wantNil},
		{name: "dangling_follow", path: "dangling_link", follow: true, wantXattrErr: wantENOENT, wantACLErr: wantENOENT},
		{name: "abs_root_follow", path: "abs_root_link", follow: true, dir: true, wantXattrErr: wantEOPNOTSUPP, wantACLErr: wantNil},
		{name: "rel_dotdot_target_follow", path: "sub/rel_dotdot_link", follow: true, wantXattrErr: wantEOPNOTSUPP, wantACLErr: wantNil},
		{name: "rel_dotdot_target_dir", path: "sub/rel_dotdot_link", follow: true, dir: true, wantXattrErr: wantENOTDIR, wantACLErr: wantENOTDIR},
		{name: "rel_dotdot_missing_follow", path: "sub/rel_dotdot_missing", follow: true, wantXattrErr: wantENOENT, wantACLErr: wantENOENT},
		{name: "rel_dotdot_missing_nofollow", path: "sub/rel_dotdot_missing", follow: false, wantXattrErr: wantEOPNOTSUPP, wantACLErr: wantNil},
	} {
		p := fspath.Parse(tc.path)
		p.Dir = tc.dir
		pop := &vfs.PathOperation{Root: env.root, Start: env.root, Path: p, FollowFinalSymlink: tc.follow}
		if connImpl != nil {
			connImpl.getXattrCalls.Store(0)
		}
		if _, err := env.vfsObj.GetXattrAt(env.ctx, env.creds, pop, &vfs.GetXattrOptions{Name: "trusted.overlay.opaque"}); !tc.wantXattrErr.match(err) {
			t.Fatalf("%s %s GetXattrAt(trusted.*) = %v, want %s", label, tc.name, err, tc.wantXattrErr.name)
		}
		if connImpl != nil {
			if got := connImpl.getXattrCalls.Load(); got != 0 {
				t.Fatalf("%s %s GetXattrAt(trusted.*) invoked %d FGetXattr RPCs, want 0", label, tc.name, got)
			}
		}
		acl, err := env.vfsObj.GetPosixACLAt(env.ctx, env.creds, pop, vfs.AccessACL)
		if !tc.wantACLErr.match(err) || (err == nil && acl != nil) {
			t.Fatalf("%s %s GetPosixACLAt = (%v, %v), want (nil, %s)", label, tc.name, acl, err, tc.wantACLErr.name)
		}
	}
}

func assertHeldSymlinkEmptyPath(t *testing.T, env *xattrTestEnv, linkVD vfs.VirtualDentry) {
	t.Helper()
	for _, follow := range []bool{false, true} {
		pop := &vfs.PathOperation{Root: linkVD, Start: linkVD, FollowFinalSymlink: follow}
		for _, aclType := range []vfs.ACLType{vfs.AccessACL, vfs.DefaultACL} {
			acl, err := env.vfsObj.GetPosixACLAt(env.ctx, env.creds, pop, aclType)
			if err != nil || acl != nil {
				t.Fatalf("held link GetPosixACLAt(follow=%v, %v) = (%v, %v), want (nil, nil)", follow, aclType, acl, err)
			}
		}
		for _, name := range unsupportedXattrNames {
			if _, err := env.vfsObj.GetXattrAt(env.ctx, env.creds, pop, &vfs.GetXattrOptions{Name: name}); !linuxerr.Equals(linuxerr.EOPNOTSUPP, err) {
				t.Fatalf("held link GetXattrAt(follow=%v, %q) = %v, want EOPNOTSUPP", follow, name, err)
			}
		}
		if _, err := env.vfsObj.GetXattrAt(env.ctx, env.creds, pop, &vfs.GetXattrOptions{Name: "user.overlay.opaque", Size: 1}); !linuxerr.Equals(linuxerr.ENODATA, err) {
			t.Fatalf("held link GetXattrAt(follow=%v, user.*) = %v, want ENODATA", follow, err)
		}

		mustBeDirPop := &vfs.PathOperation{Root: linkVD, Start: linkVD, Path: fspath.Path{Dir: true}, FollowFinalSymlink: follow}
		for _, aclType := range []vfs.ACLType{vfs.AccessACL, vfs.DefaultACL} {
			if _, err := env.vfsObj.GetPosixACLAt(env.ctx, env.creds, mustBeDirPop, aclType); !linuxerr.Equals(linuxerr.ENOTDIR, err) {
				t.Fatalf("held link GetPosixACLAt(follow=%v, Dir=true, %v) = %v, want ENOTDIR", follow, aclType, err)
			}
		}
		for _, name := range unsupportedXattrNames {
			if _, err := env.vfsObj.GetXattrAt(env.ctx, env.creds, mustBeDirPop, &vfs.GetXattrOptions{Name: name}); !linuxerr.Equals(linuxerr.ENOTDIR, err) {
				t.Fatalf("held link GetXattrAt(follow=%v, Dir=true, %q) = %v, want ENOTDIR", follow, name, err)
			}
		}
	}
}

func assertSyntheticEmptyPath(t *testing.T, env *xattrTestEnv) {
	t.Helper()
	goferFS := env.root.Mount().Filesystem().Impl().(*filesystem)
	synthDir := goferFS.newSyntheticDentry(&createSyntheticOpts{name: "synth_dir", mode: linux.S_IFDIR | 0755})
	synthSock := goferFS.newSyntheticDentry(&createSyntheticOpts{name: "synth_sock", mode: linux.S_IFSOCK | 0777})
	t.Cleanup(func() {
		synthDir.DecRef(env.ctx)
		synthSock.DecRef(env.ctx)
	})

	for _, sc := range []struct {
		label string
		d     *dentry
	}{
		{label: "synth_dir", d: synthDir},
		{label: "synth_sock", d: synthSock},
	} {
		svd := vfs.MakeVirtualDentry(env.root.Mount(), &sc.d.vfsd)
		spop := &vfs.PathOperation{Root: svd, Start: svd}
		for _, name := range unsupportedXattrNames {
			if _, err := env.vfsObj.GetXattrAt(env.ctx, env.creds, spop, &vfs.GetXattrOptions{Name: name}); !linuxerr.Equals(linuxerr.ENODATA, err) {
				t.Fatalf("GetXattrAt(synthetic %s, %q) = %v, want ENODATA", sc.label, name, err)
			}
		}
		for _, aclType := range []vfs.ACLType{vfs.AccessACL, vfs.DefaultACL} {
			if acl, err := env.vfsObj.GetPosixACLAt(env.ctx, env.creds, spop, aclType); err != nil || acl != nil {
				t.Fatalf("GetPosixACLAt(synthetic %s, %v) = (%v, %v), want (nil, nil)", sc.label, aclType, acl, err)
			}
		}
	}
	sockVD := vfs.MakeVirtualDentry(env.root.Mount(), &synthSock.vfsd)
	sockMustBeDir := &vfs.PathOperation{Root: sockVD, Start: sockVD, Path: fspath.Path{Dir: true}}
	if _, err := env.vfsObj.GetXattrAt(env.ctx, env.creds, sockMustBeDir, &vfs.GetXattrOptions{Name: "trusted.overlay.opaque"}); !linuxerr.Equals(linuxerr.ENOTDIR, err) {
		t.Fatalf("GetXattrAt(synthetic sock, Dir=true) = %v, want ENOTDIR", err)
	}
	if _, err := env.vfsObj.GetPosixACLAt(env.ctx, env.creds, sockMustBeDir, vfs.AccessACL); !linuxerr.Equals(linuxerr.ENOTDIR, err) {
		t.Fatalf("GetPosixACLAt(synthetic sock, Dir=true) = %v, want ENOTDIR", err)
	}
}

func TestEmptyPathUnsupportedXattrAndACLSkipRevalidate(t *testing.T) {
	t.Run("lisafs_shared_error_propagation", func(t *testing.T) {
		env, connImpl := mountXattrLisafsEnv(t, "remote_revalidating")
		unprivCreds := auth.NewUserCredentials(65534, 65534, nil, &auth.TaskCapabilities{}, env.creds.UserNamespace)

		targetVD, err := env.vfsObj.GetDentryAt(env.ctx, env.creds, &vfs.PathOperation{
			Root:  env.root,
			Start: env.root,
			Path:  fspath.Parse("target"),
		}, &vfs.GetDentryOptions{})
		if err != nil {
			t.Fatalf("GetDentryAt(target): %v", err)
		}
		t.Cleanup(func() { targetVD.DecRef(env.ctx) })

		targetPop := &vfs.PathOperation{Root: targetVD, Start: targetVD}
		mustBeDirPop := &vfs.PathOperation{Root: targetVD, Start: targetVD, Path: fspath.Path{Dir: true}}

		// Shared non-synthetic LISAFS dentries must still revalidate on empty
		// paths and propagate WalkStat([""]) errors before ENOTDIR/EOPNOTSUPP.
		for _, tc := range []struct {
			inj   error
			match func(error) bool
		}{
			{inj: unix.EIO, match: func(err error) bool { return linuxerr.Equals(linuxerr.EIO, err) }},
			{inj: unix.ESTALE, match: func(err error) bool { return linuxerr.Equals(linuxerr.ESTALE, err) }},
		} {
			connImpl.setWalkStatEmptyErr(tc.inj)
			connImpl.walkStatCalls.Store(0)
			connImpl.getXattrCalls.Store(0)
			for _, aclType := range []vfs.ACLType{vfs.AccessACL, vfs.DefaultACL} {
				if _, err := env.vfsObj.GetPosixACLAt(env.ctx, env.creds, targetPop, aclType); !tc.match(err) {
					t.Fatalf("GetPosixACLAt(%v) with WalkStat err=%v got %v, want %v", aclType, tc.inj, err, tc.inj)
				}
			}
			for _, name := range unsupportedXattrNames {
				if _, err := env.vfsObj.GetXattrAt(env.ctx, env.creds, targetPop, &vfs.GetXattrOptions{Name: name}); !tc.match(err) {
					t.Fatalf("GetXattrAt(%q) with WalkStat err=%v got %v, want %v", name, tc.inj, err, tc.inj)
				}
			}
			if _, err := env.vfsObj.GetPosixACLAt(env.ctx, env.creds, mustBeDirPop, vfs.AccessACL); !tc.match(err) {
				t.Fatalf("GetPosixACLAt(Dir=true) with WalkStat err=%v got %v, want %v", tc.inj, err, tc.inj)
			}
			if _, err := env.vfsObj.GetXattrAt(env.ctx, env.creds, mustBeDirPop, &vfs.GetXattrOptions{Name: "trusted.overlay.opaque"}); !tc.match(err) {
				t.Fatalf("GetXattrAt(Dir=true, trusted.*) with WalkStat err=%v got %v, want %v", tc.inj, err, tc.inj)
			}
			if got := connImpl.walkStatCalls.Load(); got != 7 {
				t.Fatalf("Shared LISAFS WalkStat calls = %d, want 7", got)
			}
			if got := connImpl.getXattrCalls.Load(); got != 0 {
				t.Fatalf("unsupported xattrs invoked %d FGetXattr RPCs, want 0", got)
			}
		}
		connImpl.setWalkStatEmptyErr(nil)

		// Without WalkStat error, Shared LISAFS returns standard results and
		// never invokes FGetXattr for unsupported namespaces.
		connImpl.getXattrCalls.Store(0)
		assertEmptyPathNormalResults(t, env, unprivCreds, targetVD, false /* isDir */)
		if got := connImpl.getXattrCalls.Load(); got != 0 {
			t.Fatalf("unsupported xattrs invoked %d FGetXattr RPCs, want 0", got)
		}

		// Supported xattr namespace ("user.*") must revalidate and call FGetXattr.
		connImpl.walkStatCalls.Store(0)
		val, err := env.vfsObj.GetXattrAt(env.ctx, env.creds, targetPop, &vfs.GetXattrOptions{Name: "user.overlay.opaque", Size: 1})
		if err != nil || val != "y" {
			t.Fatalf("GetXattrAt(user.overlay.opaque) = (%q, %v), want (\"y\", nil)", val, err)
		}
		if got := connImpl.walkStatCalls.Load(); got == 0 {
			t.Fatalf("GetXattrAt(user.overlay.opaque) skipped WalkStat revalidation")
		}
		if got := connImpl.getXattrCalls.Load(); got != 1 {
			t.Fatalf("GetXattrAt(user.overlay.opaque) FGetXattr calls = %d, want 1", got)
		}

		// Regular open FD GetXattr with unprivileged creds must return EOPNOTSUPP.
		regFD, err := env.vfsObj.OpenAt(env.ctx, env.creds, &vfs.PathOperation{
			Root:  env.root,
			Start: env.root,
			Path:  fspath.Parse("target"),
		}, &vfs.OpenOptions{Flags: linux.O_RDONLY})
		if err != nil {
			t.Fatalf("OpenAt(target): %v", err)
		}
		t.Cleanup(func() { regFD.DecRef(env.ctx) })
		unprivCtx := auth.ContextWithCredentials(env.ctx, unprivCreds)
		if _, err := regFD.GetXattr(unprivCtx, &vfs.GetXattrOptions{Name: "trusted.overlay.opaque"}); !linuxerr.Equals(linuxerr.EOPNOTSUPP, err) {
			t.Fatalf("regFD.GetXattr(unpriv, trusted.*) = %v, want EOPNOTSUPP", err)
		}
	})

	t.Run("lisafs_shared_submount_crossing", func(t *testing.T) {
		env, _ := mountXattrLisafsEnv(t, "remote_revalidating")

		subConnImpl := newXattrTestConnImpl()
		env.reg.addFaultReset(func() { subConnImpl.setWalkStatEmptyErr(nil) })

		mntPop := &vfs.PathOperation{Root: env.root, Start: env.root, Path: fspath.Parse("mnt")}
		if err := env.reg.startAndMount(t, lisafs.ConnectionOpts{WalkStatSupported: true}, subConnImpl, func(sockFD int) error {
			_, err := env.vfsObj.MountAt(env.ctx, env.creds, "", mntPop, Name, &vfs.MountOptions{
				GetFilesystemOptions: vfs.GetFilesystemOptions{
					Data: fmt.Sprintf("trans=fd,rfdno=%d,wfdno=%d,cache=remote_revalidating", sockFD, sockFD),
				},
			})
			return err
		}); err != nil {
			t.Fatalf("MountAt(/mnt): %v", err)
		}
		t.Cleanup(func() {
			// Clear all fault injections (submount + parent) before UmountAt so
			// early assertion failures cannot block cleanup; even if UmountAt
			// fails, mntns.DecRef runs before server Wait/Destroy.
			env.reg.clearAllFaults()
			if err := env.vfsObj.UmountAt(env.ctx, env.creds, mntPop, &vfs.UmountOptions{}); err != nil {
				t.Errorf("UmountAt(/mnt): %v", err)
			}
		})

		subConnImpl.setWalkStatEmptyErr(unix.EIO)
		if _, err := env.vfsObj.GetXattrAt(env.ctx, env.creds, mntPop, &vfs.GetXattrOptions{Name: "trusted.overlay.opaque"}); !linuxerr.Equals(linuxerr.EIO, err) {
			t.Fatalf("GetXattrAt(/mnt, trusted.*) across mountpoint = %v, want EIO", err)
		}
		if _, err := env.vfsObj.GetPosixACLAt(env.ctx, env.creds, mntPop, vfs.AccessACL); !linuxerr.Equals(linuxerr.EIO, err) {
			t.Fatalf("GetPosixACLAt(/mnt) across mountpoint = %v, want EIO", err)
		}
		subConnImpl.setWalkStatEmptyErr(nil)
		if _, err := env.vfsObj.GetXattrAt(env.ctx, env.creds, mntPop, &vfs.GetXattrOptions{Name: "trusted.overlay.opaque"}); !linuxerr.Equals(linuxerr.EOPNOTSUPP, err) {
			t.Fatalf("GetXattrAt(/mnt, trusted.*) after clearing err = %v, want EOPNOTSUPP", err)
		}
	})

	t.Run("lisafs_shared_symlinks", func(t *testing.T) {
		env, connImpl := mountXattrLisafsEnv(t, "remote_revalidating")

		// 1. Already-held dangling symlink VD exercises the true rp.Done() empty-path branch.
		linkVD, err := env.vfsObj.GetDentryAt(env.ctx, env.creds, &vfs.PathOperation{
			Root:               env.root,
			Start:              env.root,
			Path:               fspath.Parse("dangling_link"),
			FollowFinalSymlink: false,
		}, &vfs.GetDentryOptions{})
		if err != nil {
			t.Fatalf("GetDentryAt(dangling_link, nofollow): %v", err)
		}
		t.Cleanup(func() { linkVD.DecRef(env.ctx) })

		connImpl.getXattrCalls.Store(0)
		assertHeldSymlinkEmptyPath(t, env, linkVD)
		if got := connImpl.getXattrCalls.Load(); got != 0 {
			t.Fatalf("held dangling_link invoked %d FGetXattr RPCs, want 0", got)
		}

		// Under Shared LISAFS, injected WalkStat([""]) errors on a held symlink VD
		// must precede ENOTDIR and trigger zero FGetXattr RPCs.
		for _, tc := range []struct {
			inj   error
			match func(error) bool
		}{
			{inj: unix.EIO, match: func(err error) bool { return linuxerr.Equals(linuxerr.EIO, err) }},
			{inj: unix.ESTALE, match: func(err error) bool { return linuxerr.Equals(linuxerr.ESTALE, err) }},
		} {
			connImpl.setWalkStatEmptyErr(tc.inj)
			connImpl.walkStatCalls.Store(0)
			connImpl.getXattrCalls.Store(0)
			for _, follow := range []bool{false, true} {
				for _, dir := range []bool{false, true} {
					pop := &vfs.PathOperation{Root: linkVD, Start: linkVD, Path: fspath.Path{Dir: dir}, FollowFinalSymlink: follow}
					if _, err := env.vfsObj.GetXattrAt(env.ctx, env.creds, pop, &vfs.GetXattrOptions{Name: "trusted.overlay.opaque"}); !tc.match(err) {
						t.Fatalf("held link GetXattrAt(follow=%v, dir=%v) with %v got %v", follow, dir, tc.inj, err)
					}
					if _, err := env.vfsObj.GetPosixACLAt(env.ctx, env.creds, pop, vfs.AccessACL); !tc.match(err) {
						t.Fatalf("held link GetPosixACLAt(follow=%v, dir=%v) with %v got %v", follow, dir, tc.inj, err)
					}
				}
			}
			if got := connImpl.walkStatCalls.Load(); got != 8 {
				t.Fatalf("held link Shared LISAFS WalkStat calls = %d, want 8", got)
			}
			if got := connImpl.getXattrCalls.Load(); got != 0 {
				t.Fatalf("held link error path invoked %d FGetXattr RPCs, want 0", got)
			}
		}
		connImpl.setWalkStatEmptyErr(nil)

		// 2. Non-empty symlink paths: dangling, absolute "/", and relative "..".
		assertSymlinkPathTable(t, "lisafs", env, connImpl)

		// Following an absolute "/" symlink retries at root with rp.Done() == true,
		// so Shared LISAFS must still propagate empty-path WalkStat errors there.
		connImpl.setWalkStatEmptyErr(unix.EIO)
		absPop := &vfs.PathOperation{Root: env.root, Start: env.root, Path: fspath.Parse("abs_root_link"), FollowFinalSymlink: true}
		if _, err := env.vfsObj.GetXattrAt(env.ctx, env.creds, absPop, &vfs.GetXattrOptions{Name: "trusted.overlay.opaque"}); !linuxerr.Equals(linuxerr.EIO, err) {
			t.Fatalf("abs_root_link GetXattrAt with root EIO = %v, want EIO", err)
		}
		if _, err := env.vfsObj.GetPosixACLAt(env.ctx, env.creds, absPop, vfs.AccessACL); !linuxerr.Equals(linuxerr.EIO, err) {
			t.Fatalf("abs_root_link GetPosixACLAt with root EIO = %v, want EIO", err)
		}
		connImpl.setWalkStatEmptyErr(nil)
	})

	t.Run("lisafs_shared_synthetic_and_nonempty", func(t *testing.T) {
		env, connImpl := mountXattrLisafsEnv(t, "remote_revalidating")
		unprivCreds := auth.NewUserCredentials(65534, 65534, nil, &auth.TaskCapabilities{}, env.creds.UserNamespace)

		// Non-empty paths must still perform full path resolution and permission checks.
		if _, err := env.vfsObj.GetXattrAt(env.ctx, env.creds, &vfs.PathOperation{
			Root:  env.root,
			Start: env.root,
			Path:  fspath.Parse("missing"),
		}, &vfs.GetXattrOptions{Name: "trusted.overlay.opaque"}); !linuxerr.Equals(linuxerr.ENOENT, err) {
			t.Fatalf("GetXattrAt(missing, trusted.*) = %v, want ENOENT", err)
		}
		if _, err := env.vfsObj.GetPosixACLAt(env.ctx, env.creds, &vfs.PathOperation{
			Root:  env.root,
			Start: env.root,
			Path:  fspath.Parse("missing"),
		}, vfs.AccessACL); !linuxerr.Equals(linuxerr.ENOENT, err) {
			t.Fatalf("GetPosixACLAt(missing) = %v, want ENOENT", err)
		}
		if _, err := env.vfsObj.GetXattrAt(env.ctx, unprivCreds, &vfs.PathOperation{
			Root:  env.root,
			Start: env.root,
			Path:  fspath.Parse("restricted/secret"),
		}, &vfs.GetXattrOptions{Name: "trusted.overlay.opaque"}); !linuxerr.Equals(linuxerr.EACCES, err) {
			t.Fatalf("GetXattrAt(restricted/secret, unpriv) = %v, want EACCES", err)
		}

		// Synthetic dentries skip WalkStat even under Shared LISAFS.
		connImpl.setWalkStatEmptyErr(unix.EIO)
		connImpl.walkStatCalls.Store(0)
		assertSyntheticEmptyPath(t, env)
		if got := connImpl.walkStatCalls.Load(); got != 0 {
			t.Fatalf("synthetic empty-path calls triggered %d WalkStat RPCs, want 0", got)
		}
		connImpl.setWalkStatEmptyErr(nil)
	})

	t.Run("lisafs_mount_handoff_failure", func(t *testing.T) {
		ctx, creds, vfsObj, reg := newXattrTestVFS(t)

		tryMount := func(cacheOpt string) func(sockFD int) error {
			return func(sockFD int) error {
				ns, err := vfsObj.NewMountNamespace(ctx, creds, "", Name, &vfs.MountOptions{
					GetFilesystemOptions: vfs.GetFilesystemOptions{
						Data: fmt.Sprintf("trans=fd,rfdno=%d,wfdno=%d,cache=%s", sockFD, sockFD, cacheOpt),
					},
				}, nil)
				if ns != nil {
					ns.DecRef(ctx)
				}
				return err
			}
		}

		// 1. Pre-handoff failure (invalid cache option): Mount is never reached,
		//    helper closes sockFD exactly once, and server Wait exits cleanly.
		preConn := newXattrTestConnImpl()
		preCloseCount := 0
		if err := reg.startAndMountWithCloseCounter(
			t,
			lisafs.ConnectionOpts{WalkStatSupported: true},
			preConn,
			tryMount("invalid_mode"),
			func(fd int) error {
				preCloseCount++
				return unix.Close(fd)
			},
		); !linuxerr.Equals(linuxerr.EINVAL, err) {
			t.Fatalf("pre-handoff invalid cache mount = %v, want EINVAL", err)
		}
		if preConn.wasMounted() {
			t.Fatalf("pre-handoff failure unexpectedly invoked server Mount")
		}
		if preCloseCount != 1 {
			t.Fatalf("pre-handoff helper close count = %d, want 1", preCloseCount)
		}

		// 2. Post-handoff failure before server Mount callback: lisafs.Connection
		//    rejects unsupported Mount with EOPNOTSUPP and lisafs.NewClient
		//    closes sockFD; helper must not close sockFD a second time.
		noMountConn := &noMountConnImpl{xattrTestConnImpl: newXattrTestConnImpl()}
		midCloseCount := 0
		if err := reg.startAndMountWithCloseCounter(
			t,
			lisafs.ConnectionOpts{WalkStatSupported: true},
			noMountConn,
			tryMount("remote_revalidating"),
			func(fd int) error {
				midCloseCount++
				return unix.Close(fd)
			},
		); !linuxerr.Equals(linuxerr.EOPNOTSUPP, err) {
			t.Fatalf("unsupported Mount RPC = %v, want EOPNOTSUPP", err)
		}
		if noMountConn.wasMounted() {
			t.Fatalf("unsupported Mount RPC unexpectedly invoked server Mount callback")
		}
		if midCloseCount != 0 {
			t.Fatalf("post-handoff pre-Mount helper close count = %d, want 0", midCloseCount)
		}

		// 3. Post-handoff failure inside server Mount callback (EIO):
		//    lisafs.NewClient owns and closes sockFD; helper close count must be 0.
		postConn := newXattrTestConnImpl()
		postConn.mountErr = unix.EIO
		postCloseCount := 0
		if err := reg.startAndMountWithCloseCounter(
			t,
			lisafs.ConnectionOpts{WalkStatSupported: true},
			postConn,
			tryMount("remote_revalidating"),
			func(fd int) error {
				postCloseCount++
				return unix.Close(fd)
			},
		); !linuxerr.Equals(linuxerr.EIO, err) {
			t.Fatalf("post-handoff mount with Mount err=EIO = %v, want EIO", err)
		}
		if !postConn.wasMounted() {
			t.Fatalf("post-handoff failure did not record server Mount")
		}
		if postCloseCount != 0 {
			t.Fatalf("post-handoff Mount EIO helper close count = %d, want 0", postCloseCount)
		}
	})

	t.Run("lisafs_non_shared_fast_path", func(t *testing.T) {
		for _, cacheOpt := range []string{"fscache", "fscache_writethrough"} {
			t.Run(cacheOpt, func(t *testing.T) {
				env, connImpl := mountXattrLisafsEnv(t, cacheOpt)
				targetVD, err := env.vfsObj.GetDentryAt(env.ctx, env.creds, &vfs.PathOperation{
					Root:  env.root,
					Start: env.root,
					Path:  fspath.Parse("target"),
				}, &vfs.GetDentryOptions{})
				if err != nil {
					t.Fatalf("GetDentryAt(target): %v", err)
				}
				t.Cleanup(func() { targetVD.DecRef(env.ctx) })

				connImpl.walkStatCalls.Store(0)
				assertEmptyPathNormalResults(t, env, nil, targetVD, false /* isDir */)
				if got := connImpl.walkStatCalls.Load(); got != 0 {
					t.Fatalf("%s empty-path calls triggered %d WalkStat RPCs, want 0", cacheOpt, got)
				}
			})
		}
	})

	t.Run("directfs_shared_cache_and_semantics", func(t *testing.T) {
		hostRoot := t.TempDir()
		hostFile := filepath.Join(hostRoot, "a", "b", "f")
		if err := os.MkdirAll(filepath.Dir(hostFile), 0755); err != nil {
			t.Fatalf("MkdirAll: %v", err)
		}
		if err := os.WriteFile(hostFile, []byte("hello"), 0644); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		truncHostFile := filepath.Join(hostRoot, "trunc_file")
		twoPages := make([]byte, 2*os.Getpagesize())
		if err := os.WriteFile(truncHostFile, twoPages, 0644); err != nil {
			t.Fatalf("WriteFile(trunc_file): %v", err)
		}

		env := mountDirectfsEnv(t, hostRoot)
		unprivCreds := newNonOwnerUnprivCreds(t, hostRoot, env.creds.UserNamespace)

		goferFS := env.root.Mount().Filesystem().Impl().(*filesystem)
		if !goferFS.opts.directfs.enabled {
			t.Fatalf("expected directfs to be enabled")
		}

		fileVD, err := env.vfsObj.GetDentryAt(env.ctx, env.creds, &vfs.PathOperation{
			Root:  env.root,
			Start: env.root,
			Path:  fspath.Parse("a/b/f"),
		}, &vfs.GetDentryOptions{})
		if err != nil {
			t.Fatalf("GetDentryAt(a/b/f): %v", err)
		}
		t.Cleanup(func() { fileVD.DecRef(env.ctx) })
		fileDentry := fileVD.Dentry().Impl().(*dentry)
		if got := fileDentry.inode.size.Load(); got != 5 {
			t.Fatalf("initial cached size = %d, want 5", got)
		}

		// Modify file size externally on the host. Empty-path ACL and
		// unsupported xattr queries must skip statx and leave cached size at 5.
		if err := os.WriteFile(hostFile, []byte("hello world!"), 0644); err != nil {
			t.Fatalf("WriteFile(update): %v", err)
		}
		assertEmptyPathNormalResults(t, env, unprivCreds, fileVD, false /* isDir */)
		if got := fileDentry.inode.size.Load(); got != 5 {
			t.Fatalf("empty-path ACL/unsupported-xattr refreshed cached size to %d, want 5", got)
		}

		// Supported xattr namespace must still revalidate in Shared mode and
		// observe the updated host size.
		filePop := &vfs.PathOperation{Root: fileVD, Start: fileVD}
		_, err = env.vfsObj.GetXattrAt(env.ctx, env.creds, filePop, &vfs.GetXattrOptions{Name: "user.overlay.opaque"})
		if !linuxerr.Equals(linuxerr.ENODATA, err) && !linuxerr.Equals(linuxerr.EOPNOTSUPP, err) {
			t.Fatalf("GetXattrAt(user.overlay.opaque) = %v, want ENODATA or EOPNOTSUPP", err)
		}
		if got := fileDentry.inode.size.Load(); got != 12 {
			t.Fatalf("GetXattrAt(user.overlay.opaque) cached size = %d, want 12 (revalidated)", got)
		}

		// Cache-timing check across a page boundary: hold VD, truncate file on
		// host across page boundary, verify empty-path ACL does not refresh size,
		// and verify synchronous StatAt updates cached size.
		truncVD, err := env.vfsObj.GetDentryAt(env.ctx, env.creds, &vfs.PathOperation{
			Root:  env.root,
			Start: env.root,
			Path:  fspath.Parse("trunc_file"),
		}, &vfs.GetDentryOptions{})
		if err != nil {
			t.Fatalf("GetDentryAt(trunc_file): %v", err)
		}
		t.Cleanup(func() { truncVD.DecRef(env.ctx) })
		truncDentry := truncVD.Dentry().Impl().(*dentry)
		wantInitialSize := uint64(len(twoPages))
		if got := truncDentry.inode.size.Load(); got != wantInitialSize {
			t.Fatalf("trunc_file initial cached size = %d, want %d", got, wantInitialSize)
		}
		const truncatedSize = 128
		if err := os.Truncate(truncHostFile, truncatedSize); err != nil {
			t.Fatalf("os.Truncate(trunc_file): %v", err)
		}
		truncPop := &vfs.PathOperation{Root: truncVD, Start: truncVD}
		if acl, err := env.vfsObj.GetPosixACLAt(env.ctx, env.creds, truncPop, vfs.AccessACL); err != nil || acl != nil {
			t.Fatalf("trunc_file GetPosixACLAt = (%v, %v), want (nil, nil)", acl, err)
		}
		if got := truncDentry.inode.size.Load(); got != wantInitialSize {
			t.Fatalf("empty-path ACL unexpectedly refreshed truncated size to %d, want cached %d", got, wantInitialSize)
		}
		if st, err := env.vfsObj.StatAt(env.ctx, env.creds, truncPop, &vfs.StatOptions{Mask: linux.STATX_SIZE, Sync: linux.AT_STATX_DONT_SYNC}); err != nil || st.Size != wantInitialSize {
			t.Fatalf("AT_STATX_DONT_SYNC StatAt = (size=%d, err=%v), want (%d, nil)", st.Size, err, wantInitialSize)
		}
		if st, err := env.vfsObj.StatAt(env.ctx, env.creds, truncPop, &vfs.StatOptions{Mask: linux.STATX_SIZE}); err != nil || st.Size != truncatedSize {
			t.Fatalf("synchronous StatAt after host cross-page truncate = (size=%d, err=%v), want (%d, nil)", st.Size, err, truncatedSize)
		}
		if got := truncDentry.inode.size.Load(); got != truncatedSize {
			t.Fatalf("cached size after synchronous StatAt = %d, want %d", got, truncatedSize)
		}

		// Regular open FD GetXattr with unprivileged creds.
		regFD, err := env.vfsObj.OpenAt(env.ctx, env.creds, &vfs.PathOperation{
			Root:  env.root,
			Start: env.root,
			Path:  fspath.Parse("a/b/f"),
		}, &vfs.OpenOptions{Flags: linux.O_RDONLY})
		if err != nil {
			t.Fatalf("OpenAt(a/b/f): %v", err)
		}
		t.Cleanup(func() { regFD.DecRef(env.ctx) })
		unprivCtx := auth.ContextWithCredentials(env.ctx, unprivCreds)
		if _, err := regFD.GetXattr(unprivCtx, &vfs.GetXattrOptions{Name: "trusted.overlay.opaque"}); !linuxerr.Equals(linuxerr.EOPNOTSUPP, err) {
			t.Fatalf("directfs regFD.GetXattr(unpriv, trusted.*) = %v, want EOPNOTSUPP", err)
		}
	})

	t.Run("directfs_shared_symlinks_and_permissions", func(t *testing.T) {
		hostRoot := t.TempDir()
		openDir := filepath.Join(hostRoot, "open")
		openFile := filepath.Join(openDir, "f")
		subDir := filepath.Join(hostRoot, "sub")
		restrictedDir := filepath.Join(hostRoot, "restricted")
		secretFile := filepath.Join(restrictedDir, "secret")

		for _, dir := range []string{openDir, subDir} {
			if err := os.MkdirAll(dir, 0755); err != nil {
				t.Fatalf("MkdirAll(%q): %v", dir, err)
			}
		}
		if err := os.WriteFile(openFile, []byte("open"), 0644); err != nil {
			t.Fatalf("WriteFile(open/f): %v", err)
		}
		if err := os.Mkdir(restrictedDir, 0700); err != nil {
			t.Fatalf("Mkdir(restricted): %v", err)
		}
		if err := os.WriteFile(secretFile, []byte("s"), 0600); err != nil {
			t.Fatalf("WriteFile(secret): %v", err)
		}
		// Explicitly enforce modes independent of host umask.
		for _, p := range []struct {
			path string
			mode os.FileMode
		}{
			{hostRoot, 0755},
			{openDir, 0755},
			{subDir, 0755},
			{openFile, 0644},
			{restrictedDir, 0700},
			{secretFile, 0600},
		} {
			if err := os.Chmod(p.path, p.mode); err != nil {
				t.Fatalf("Chmod(%q, %#o): %v", p.path, p.mode, err)
			}
		}
		if err := os.Symlink("nonexistent_target", filepath.Join(hostRoot, "dangling_link")); err != nil {
			t.Fatalf("Symlink(dangling_link): %v", err)
		}
		if err := os.Symlink("/", filepath.Join(hostRoot, "abs_root_link")); err != nil {
			t.Fatalf("Symlink(abs_root_link): %v", err)
		}
		if err := os.Symlink("../open/f", filepath.Join(subDir, "rel_dotdot_link")); err != nil {
			t.Fatalf("Symlink(rel_dotdot_link): %v", err)
		}
		if err := os.Symlink("../missing", filepath.Join(subDir, "rel_dotdot_missing")); err != nil {
			t.Fatalf("Symlink(rel_dotdot_missing): %v", err)
		}

		env := mountDirectfsEnv(t, hostRoot)
		unprivCreds := newNonOwnerUnprivCreds(t, restrictedDir, env.creds.UserNamespace)

		// Verify the non-owner unprivileged creds can traverse hostRoot/open
		// before asserting EACCES on restricted/secret.
		if _, err := env.vfsObj.StatAt(env.ctx, unprivCreds, &vfs.PathOperation{
			Root:  env.root,
			Start: env.root,
			Path:  fspath.Parse("open/f"),
		}, &vfs.StatOptions{Mask: linux.STATX_TYPE}); err != nil {
			t.Fatalf("unpriv StatAt(open/f) failed; mount root/open should be traversable: %v", err)
		}
		if _, err := env.vfsObj.GetXattrAt(env.ctx, unprivCreds, &vfs.PathOperation{
			Root:  env.root,
			Start: env.root,
			Path:  fspath.Parse("restricted/secret"),
		}, &vfs.GetXattrOptions{Name: linux.XATTR_NAME_POSIX_ACL_ACCESS}); !linuxerr.Equals(linuxerr.EACCES, err) {
			t.Fatalf("GetXattrAt(restricted/secret, unpriv) = %v, want EACCES", err)
		}
		if _, err := env.vfsObj.GetXattrAt(env.ctx, env.creds, &vfs.PathOperation{
			Root:  env.root,
			Start: env.root,
			Path:  fspath.Parse("open/missing"),
		}, &vfs.GetXattrOptions{Name: "trusted.overlay.opaque"}); !linuxerr.Equals(linuxerr.ENOENT, err) {
			t.Fatalf("GetXattrAt(open/missing, trusted.*) = %v, want ENOENT", err)
		}

		// Held dangling symlink VD exercises the true empty-path DirectFS fast path
		// without resolving the dangling target.
		linkVD, err := env.vfsObj.GetDentryAt(env.ctx, env.creds, &vfs.PathOperation{
			Root:               env.root,
			Start:              env.root,
			Path:               fspath.Parse("dangling_link"),
			FollowFinalSymlink: false,
		}, &vfs.GetDentryOptions{})
		if err != nil {
			t.Fatalf("GetDentryAt(dangling_link, nofollow): %v", err)
		}
		t.Cleanup(func() { linkVD.DecRef(env.ctx) })
		assertHeldSymlinkEmptyPath(t, env, linkVD)

		// Non-empty symlink paths: dangling, absolute "/", and relative "..".
		assertSymlinkPathTable(t, "directfs", env, nil)
	})

	t.Run("directfs_shared_synthetic_and_unlinked", func(t *testing.T) {
		hostRoot := t.TempDir()
		hostFile := filepath.Join(hostRoot, "victim")
		if err := os.WriteFile(hostFile, []byte("bye"), 0644); err != nil {
			t.Fatalf("WriteFile(victim): %v", err)
		}
		env := mountDirectfsEnv(t, hostRoot)

		fileVD, err := env.vfsObj.GetDentryAt(env.ctx, env.creds, &vfs.PathOperation{
			Root:  env.root,
			Start: env.root,
			Path:  fspath.Parse("victim"),
		}, &vfs.GetDentryOptions{})
		if err != nil {
			t.Fatalf("GetDentryAt(victim): %v", err)
		}
		t.Cleanup(func() { fileVD.DecRef(env.ctx) })

		// Unlinked-but-held VD preserves empty-path fast-path results.
		if err := os.Remove(hostFile); err != nil {
			t.Fatalf("os.Remove(victim): %v", err)
		}
		assertEmptyPathNormalResults(t, env, nil, fileVD, false /* isDir */)

		// Synthetic dentries on DirectFS preserve ENODATA, (nil, nil), and ENOTDIR.
		assertSyntheticEmptyPath(t, env)
	})
}
