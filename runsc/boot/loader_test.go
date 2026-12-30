// Copyright 2018 The gVisor Authors.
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
	"context"
	"fmt"
	"math/rand"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/moby/sys/capability"
	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/cleanup"
	gvisorctx "gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/control/server"
	"gvisor.dev/gvisor/pkg/cpuid"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/fd"
	"gvisor.dev/gvisor/pkg/fspath"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/lisafs"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/checkpoint"
	"gvisor.dev/gvisor/pkg/sentry/control"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/cgroup2fs"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/host"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/tmpfs"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/kernel/sched"
	"gvisor.dev/gvisor/pkg/sentry/limits"
	"gvisor.dev/gvisor/pkg/sentry/loader"
	"gvisor.dev/gvisor/pkg/sentry/mm"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/platform"
	"gvisor.dev/gvisor/pkg/sentry/seccheck"
	"gvisor.dev/gvisor/pkg/sentry/state"
	sentrytime "gvisor.dev/gvisor/pkg/sentry/time"
	"gvisor.dev/gvisor/pkg/sentry/usage"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/unet"
	"gvisor.dev/gvisor/runsc/config"
	"gvisor.dev/gvisor/runsc/flag"
	"gvisor.dev/gvisor/runsc/fsgofer"
	"gvisor.dev/gvisor/runsc/specutils"
)

func init() {
	// Reserve the initial thread for main so capability tests use threads that
	// can exit if restoration fails. Locking during init pins main to this thread:
	// https://pkg.go.dev/runtime#LockOSThread.
	runtime.LockOSThread()

	log.SetLevel(log.Debug)
	if err := fsgofer.OpenProcSelfFD("/proc/self/fd"); err != nil {
		panic(err)
	}
}

func TestRestoreBaselineRequiresSystrap(t *testing.T) {
	o := RestoreOpts{FilestoreBaselineFile: true}
	o.Files = make([]*os.File, 2)
	if err := o.validate(&config.Config{Platform: "systrap"}); err != nil {
		t.Fatal(err)
	}
	if err := o.validate(&config.Config{Platform: "kvm"}); err == nil {
		t.Error("accepted donated baseline on kvm")
	}
}

// waitObserver signals when Cond.Wait has registered a waiter. This avoids
// relying on scheduling delays to race container startup with the waiters.
type waitObserver struct {
	sync.Locker
	waiting chan struct{}
}

// +checklocksrelease:o.Locker
func (o *waitObserver) Unlock() {
	o.Locker.Unlock()
	o.waiting <- struct{}{}
}

func TestWaitContainerDuringBackgroundRestore(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(fmt.Sprintf("fail=%t", fail), func(t *testing.T) {
			l := &Loader{state: restoringUnstarted}
			waiting := make(chan struct{}, 3)
			l.restoreDone = sync.NewCond(&waitObserver{&l.mu, waiting})
			container, restore := make(chan error, 1), make(chan error, 1)
			// A missing container returns a lookup error as soon as startup
			// completes, without requiring a running kernel.
			go func() { container <- l.waitContainer("missing", new(uint32)) }()
			go func() { restore <- l.waitRestore() }()
			deadline := time.After(5 * time.Second)
			awaitWait := func() {
				t.Helper()
				select {
				case <-waiting:
				case err := <-restore:
					t.Fatalf("waitRestore returned early: %v", err)
				case <-deadline:
					t.Fatal("waiter did not block")
				}
			}
			awaitWait()
			awaitWait()
			l.mu.Lock()
			l.markStartedLocked()
			l.mu.Unlock()
			select {
			case err := <-container:
				if err == nil {
					t.Fatal("missing container unexpectedly found")
				}
			case <-deadline:
				t.Fatal("waitContainer blocked after startup")
			}
			awaitWait()
			cm := &containerManager{l: l}
			var want error
			if fail {
				want = fmt.Errorf("background restore failed")
				cm.onRestoreFailed(want)
			} else {
				cm.onRestoreDone(Savings{})
			}
			select {
			case err := <-restore:
				if err != want {
					t.Fatalf("waitRestore = %v, want %v", err, want)
				}
			case <-deadline:
				t.Fatal("waitRestore blocked after completion")
			}
		})
	}
}

func testConfig() *config.Config {
	testFlags := flag.NewFlagSet("test", flag.ContinueOnError)
	config.RegisterFlags(testFlags)
	conf, err := config.NewFromFlags(testFlags)
	if err != nil {
		panic(err)
	}
	// Change test defaults.
	conf.RootDir = "unused_root_dir"
	conf.Network = config.NetworkNone
	conf.DisableSeccomp = true
	return conf
}

// testSpec returns a simple spec that can be used in tests.
func testSpec() *specs.Spec {
	return &specs.Spec{
		// The host filesystem root is the sandbox root.
		Root: &specs.Root{
			Path:     "/",
			Readonly: true,
		},
		Process: &specs.Process{
			Args: []string{"/bin/true"},
		},
	}
}

// startGofer starts a new gofer routine serving 'root' path. It returns the
// sandbox side of the connection, and a function that when called will stop the
// gofer.
func startGofer(root string, conf *config.Config) (int, func(), error) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return 0, nil, err
	}
	sandboxEnd, goferEnd := fds[0], fds[1]

	socket, err := unet.NewSocket(goferEnd)
	if err != nil {
		unix.Close(sandboxEnd)
		unix.Close(goferEnd)
		return 0, nil, fmt.Errorf("error creating server on FD %d: %v", goferEnd, err)
	}
	server := lisafs.NewServer()
	connImpl := fsgofer.NewConnectionImpl(&fsgofer.Config{
		HostUDS:            conf.GetHostUDS(),
		HostFifo:           conf.HostFifo,
		DonateMountPointFD: conf.DirectFS,
	})
	c, err := server.CreateConnection(socket, root, fsgofer.ConnectionOpts(true), connImpl)
	if err != nil {
		return 0, nil, err
	}
	server.StartConnection(c)
	// Closing the gofer socket will stop the gofer and exit goroutine above.
	cleanup := func() {
		if err := socket.Close(); err != nil {
			log.Warningf("Error closing gofer socket: %v", err)
		}
		server.Wait()
		server.Destroy()
	}
	return sandboxEnd, cleanup, nil
}

func createLoader(conf *config.Config, spec *specs.Spec) (*Loader, func(), error) {
	sock := fmt.Sprintf("\x00loader-test.%010d", rand.Int())
	fd, err := server.CreateSocket(sock)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create socket: %w", err)
	}
	sandEnd, cleanup, err := startGofer(spec.Root.Path, conf)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to start gofer: %w", err)
	}

	// Loader takes ownership of stdio.
	var stdio []int
	for _, f := range []*os.File{os.Stdin, os.Stdout, os.Stderr} {
		fd := int(f.Fd())
		newFd, err := unix.Dup(fd)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to dup FD %d: %w", fd, err)
		}
		stdio = append(stdio, newFd)
	}

	args := Args{
		ID:               "foo",
		Spec:             spec,
		Conf:             conf,
		ControllerFD:     fd,
		GoferFDs:         []int{sandEnd},
		DevGoferFD:       -1,
		StdioFDs:         stdio,
		GoferMountConfs:  []specutils.GoferMountConf{{Lower: specutils.Lisafs, Upper: specutils.NoOverlay}},
		PodInitConfigFD:  -1,
		ExecFD:           -1,
		RootfsUpperTarFD: -1,
		CPUDMALatencyFD:  -1,
	}
	l, err := New(args)
	if err != nil {
		cleanup()
		return nil, nil, fmt.Errorf("boot.New: %w", err)
	}
	return l, cleanup, nil
}

// TestRun runs a simple application in a sandbox and checks that it succeeds.
func TestRun(t *testing.T) {
	l, cleanup, err := createLoader(testConfig(), testSpec())
	if err != nil {
		t.Fatalf("error creating loader: %v", err)
	}

	defer l.Destroy()
	defer cleanup()

	// Start a goroutine to read the start chan result, otherwise Run will
	// block forever.
	var resultChanErr error
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		resultChanErr = <-l.ctrl.manager.startResultChan
		wg.Done()
	}()

	// Run the container.
	if err := l.Run(); err != nil {
		t.Errorf("error running container: %v", err)
	}

	// We should have not gotten an error on the startResultChan.
	wg.Wait()
	if resultChanErr != nil {
		t.Errorf("error on startResultChan: %v", resultChanErr)
	}

	// Wait for the application to exit.  It should succeed.
	if status := l.WaitExit(); !status.Exited() || status.ExitStatus() != 0 {
		t.Errorf("application exited with %s, want exit status 0", status)
	}
}

// TestStartSignal tests that the controller Start message will cause
// WaitForStartSignal to return.
func TestStartSignal(t *testing.T) {
	l, cleanup, err := createLoader(testConfig(), testSpec())
	if err != nil {
		t.Fatalf("error creating loader: %v", err)
	}
	defer l.Destroy()
	defer cleanup()

	// We aren't going to wait on this application, so the control server
	// needs to be shut down manually.
	defer l.ctrl.srv.Stop(time.Hour)

	// Start a goroutine that calls WaitForStartSignal and writes to a
	// channel when it returns.
	waitFinished := make(chan struct{})
	go func() {
		l.WaitForStartSignal()
		// Pretend that Run() executed and returned no error.
		l.ctrl.manager.startResultChan <- nil
		waitFinished <- struct{}{}
	}()

	// Nothing has been written to the channel, so waitFinished should not
	// return.  Give it a little bit of time to make sure the goroutine has
	// started.
	select {
	case <-waitFinished:
		t.Errorf("WaitForStartSignal completed but it should not have")
	case <-time.After(50 * time.Millisecond):
		// OK.
	}

	// Trigger the control server StartRoot method.
	cid := "foo"
	if err := l.ctrl.manager.StartRoot(&cid, nil); err != nil {
		t.Errorf("error calling StartRoot: %v", err)
	}

	// Now WaitForStartSignal should return (within a short amount of
	// time).
	select {
	case <-waitFinished:
		// OK.
	case <-time.After(50 * time.Millisecond):
		t.Errorf("WaitForStartSignal did not complete but it should have")
	}
}

// Test that network=host with raw sockets enabled requires CAP_NET_RAW on the
// host.
func TestHostnetWithRawSockets(t *testing.T) {
	// Capabilities are per-thread. Pin before saving or changing them.
	runtime.LockOSThread()
	restoreFailed := false
	t.Cleanup(func() {
		if !restoreFailed {
			runtime.UnlockOSThread()
		}
	})

	// Drop CAP_NET_RAW from effective capabilities, if we have it.
	pid := os.Getpid()
	caps, err := capability.NewPid2(0)
	if err != nil {
		t.Fatalf("error getting capabilities for pid %d: %v", pid, err)
	}
	if err := caps.Load(); err != nil {
		t.Fatalf("error loading capabilities: %v", err)
	}
	if caps.Get(capability.EFFECTIVE, capability.CAP_NET_RAW) {
		caps.Unset(capability.EFFECTIVE, capability.CAP_NET_RAW)
		if err := caps.Apply(capability.CAPS); err != nil {
			t.Fatalf("error applying capabilities: %v", err)
		}
		t.Cleanup(func() {
			caps.Set(capability.EFFECTIVE, capability.CAP_NET_RAW)
			if err := caps.Apply(capability.CAPS); err != nil {
				// Do not return a thread with altered capabilities to the runtime.
				restoreFailed = true
				t.Errorf("error restoring capabilities: %v", err)
			}
		})
	}

	// Configure host network with raw sockets.
	conf := testConfig()
	conf.Network = config.NetworkHost
	conf.EnableRaw = true

	// Creating loader should fail.
	l, err := New(Args{
		ID:              "should-fail",
		Spec:            testSpec(),
		Conf:            conf,
		DevGoferFD:      -1,
		PodInitConfigFD: -1,
		ExecFD:          -1,
		CPUDMALatencyFD: -1,
	})
	if err == nil {
		l.Destroy()
		t.Fatalf("expected loader.New() to fail but it did not")
	}
	// Error message must be about CAP_NET_RAW.
	if !strings.Contains(err.Error(), "CAP_NET_RAW") {
		t.Errorf("expected error to contain CAP_NET_RAW but got %q", err)
	}
}

type CreateMountTestcase struct {
	name string
	// Spec that will be used to create the mount manager.  Note
	// that we can't mount procfs without a kernel, so each spec
	// MUST contain something other than procfs mounted at /proc.
	spec specs.Spec
	// Paths that are expected to exist in the resulting fs.
	expectedPaths []string
}

func createMountTestcases() []*CreateMountTestcase {
	testCases := []*CreateMountTestcase{
		{
			// Only proc.
			name: "only proc mount",
			spec: specs.Spec{
				Root: &specs.Root{
					Path:     os.TempDir(),
					Readonly: true,
				},
				Mounts: []specs.Mount{
					{
						Destination: "/proc",
						Type:        "tmpfs",
					},
				},
			},
			// /proc, /dev, and /sys should always be mounted.
			expectedPaths: []string{"/proc", "/dev", "/sys"},
		},
		{
			// Mount at a deep path, with many components that do
			// not exist in the root.
			name: "deep mount path",
			spec: specs.Spec{
				Root: &specs.Root{
					Path:     os.TempDir(),
					Readonly: true,
				},
				Mounts: []specs.Mount{
					{
						Destination: "/some/very/very/deep/path",
						Type:        "tmpfs",
					},
					{
						Destination: "/proc",
						Type:        "tmpfs",
					},
				},
			},
			// /some/deep/path should be mounted, along with /proc, /dev, and /sys.
			expectedPaths: []string{"/some/very/very/deep/path", "/proc", "/dev", "/sys"},
		},
		{
			// Mounts are nested inside each other.
			name: "nested mounts",
			spec: specs.Spec{
				Root: &specs.Root{
					Path:     os.TempDir(),
					Readonly: true,
				},
				Mounts: []specs.Mount{
					{
						Destination: "/proc",
						Type:        "tmpfs",
					},
					{
						Destination: "/foo",
						Type:        "tmpfs",
					},
					{
						Destination: "/foo/qux",
						Type:        "tmpfs",
					},
					{
						// File mounts with the same prefix.
						Destination: "/foo/qux-quz",
						Type:        "tmpfs",
					},
					{
						Destination: "/foo/bar",
						Type:        "tmpfs",
					},
					{
						Destination: "/foo/bar/baz",
						Type:        "tmpfs",
					},
					{
						// A deep path that is in foo but not the other mounts.
						Destination: "/foo/some/very/very/deep/path",
						Type:        "tmpfs",
					},
				},
			},
			expectedPaths: []string{"/foo", "/foo/bar", "/foo/bar/baz", "/foo/qux",
				"/foo/qux-quz", "/foo/some/very/very/deep/path", "/proc", "/dev", "/sys"},
		},
		{
			name: "mount inside /dev",
			spec: specs.Spec{
				Root: &specs.Root{
					Path:     os.TempDir(),
					Readonly: true,
				},
				Mounts: []specs.Mount{
					{
						Destination: "/proc",
						Type:        "tmpfs",
					},
					{
						Destination: "/dev",
						Type:        "tmpfs",
					},
					{
						// Mount with the same prefix.
						Destination: "/dev/fd-foo",
						Type:        "tmpfs",
					},
					{
						// Unsupported fs type.
						Destination: "/dev/mqueue",
						Type:        "mqueue",
					},
					{
						Destination: "/dev/foo",
						Type:        "tmpfs",
					},
					{
						Destination: "/dev/bar",
						Type:        "tmpfs",
					},
				},
			},
			expectedPaths: []string{"/proc", "/dev", "/dev/fd-foo", "/dev/foo", "/dev/bar", "/sys"},
		},
		{
			name: "mounts inside mandatory mounts",
			spec: specs.Spec{
				Root: &specs.Root{
					Path:     os.TempDir(),
					Readonly: true,
				},
				Mounts: []specs.Mount{
					{
						Destination: "/proc",
						Type:        "tmpfs",
					},
					{
						Destination: "/sys/bar",
						Type:        "tmpfs",
					},
					{
						Destination: "/tmp/baz",
						Type:        "tmpfs",
					},
					{
						Destination: "/dev/goo",
						Type:        "tmpfs",
					},
				},
			},
			expectedPaths: []string{"/proc", "/sys", "/sys/bar", "/tmp", "/tmp/baz", "/dev/goo"},
		},
	}

	return testCases
}

// Test that MountNamespace can be created with various specs.
func TestCreateMountNamespace(t *testing.T) {
	for _, tc := range createMountTestcases() {
		t.Run(tc.name, func(t *testing.T) {
			spec := testSpec()
			spec.Mounts = tc.spec.Mounts
			spec.Root = tc.spec.Root

			t.Logf("Using root: %q", spec.Root.Path)
			l, loaderCleanup, err := createLoader(testConfig(), spec)
			if err != nil {
				t.Fatalf("failed to create loader: %v", err)
			}
			defer l.Destroy()
			defer loaderCleanup()

			l.mu.Lock()
			defer l.mu.Unlock()
			mntr := l.newContainerMounter(&l.root)
			ctx := l.k.SupervisorContext()
			creds := auth.NewRootCredentials(l.root.procArgs.Credentials.UserNamespace)
			mns, err := mntr.mountAll(ctx, creds, l.root.spec, l.root.conf, &l.root.procArgs)
			if err != nil {
				t.Fatalf("mountAll: %v", err)
			}

			root := mns.Root(ctx)
			defer root.DecRef(ctx)
			for _, p := range tc.expectedPaths {
				target := &vfs.PathOperation{
					Root:  root,
					Start: root,
					Path:  fspath.Parse(p),
				}

				if d, err := l.k.VFS().GetDentryAt(ctx, l.root.procArgs.Credentials, target, &vfs.GetDentryOptions{}); err != nil {
					t.Errorf("expected path %v to exist with spec %v, but got error %v", p, tc.spec, err)
				} else {
					d.DecRef(ctx)
				}
			}
		})
	}
}

type createMountPointTestCase struct {
	name string
	path string
	mode linux.FileMode
	fail bool
}

func TestCreateMountPoint(t *testing.T) {
	createMountPointTestCases := []createMountPointTestCase{
		{
			name: "File",
			path: "/test/test-file",
			mode: linux.ModeRegular,
		},
		{
			name: "Directory",
			path: "/test/test-dir",
			mode: linux.ModeDirectory,
		},
		{
			name: "FileWithIntDirs",
			path: "/test/a/b/c/test-file",
			mode: linux.ModeRegular,
		},
		{
			name: "DirectoryWithIntDirs",
			path: "/test/d/e/f/g/test-dir",
			mode: linux.ModeDirectory,
		},
		{
			name: "ExistingFile",
			path: "/test/test-file",
			mode: linux.ModeRegular,
		},
		{
			name: "ExistingDirectory",
			path: "/test/test-dir",
			mode: linux.ModeDirectory,
		},
		{
			name: "DirVSFile",
			path: "/test/test-file",
			mode: linux.ModeDirectory,
			fail: true,
		},
		{
			name: "FileVSDir",
			path: "/test/test-dir",
			mode: linux.ModeRegular,
			fail: true,
		},
	}

	spec := testSpec()
	spec.Root = &specs.Root{
		Path: os.TempDir(),
	}
	spec.Mounts = append(spec.Mounts, specs.Mount{
		Destination: "/test",
		Type:        "tmpfs",
	})

	t.Logf("Using root: %q", spec.Root.Path)
	l, loaderCleanup, err := createLoader(testConfig(), spec)
	if err != nil {
		t.Fatalf("failed to create loader: %v", err)
	}
	defer l.Destroy()
	defer loaderCleanup()

	l.mu.Lock()
	defer l.mu.Unlock()
	mntr := l.newContainerMounter(&l.root)
	ctx := l.k.SupervisorContext()
	creds := auth.NewRootCredentials(l.root.procArgs.Credentials.UserNamespace)
	mns, err := mntr.mountAll(ctx, creds, l.root.spec, l.root.conf, &l.root.procArgs)
	if err != nil {
		t.Fatalf("mountAll: %v", err)
	}

	root := mns.Root(ctx)
	defer root.DecRef(ctx)

	for _, tc := range createMountPointTestCases {
		t.Run(tc.name, func(t *testing.T) {
			if err := mntr.makeMountPoint(ctx, creds, mns, tc.path, tc.mode); err != nil {
				if tc.fail {
					return
				}
				t.Fatalf("makeMountPoint failed: %v", err)
			} else {
				if tc.fail {
					t.Fatalf("makeMountPoint doesn't fail")
				}
			}
			target := &vfs.PathOperation{
				Root:  root,
				Start: root,
				Path:  fspath.Parse(tc.path),
			}

			if mode, err := mntr.getPathMode(ctx, creds, target); err != nil {
				t.Errorf("expected path %v, but got error %v", tc.path, err)
			} else {
				if mode.IsDir() != tc.mode.IsDir() {
					t.Errorf("path mode %v doesn't match the mount mode %v", mode, tc.mode)
				}
			}
		})
	}
}

func TestMain(m *testing.M) {
	cpuid.Initialize()
	seccheck.Initialize()
	os.Exit(m.Run())
}

func TestNetworkConfig(t *testing.T) {
	l, cleanup, err := createLoader(testConfig(), testSpec())
	if err != nil {
		t.Fatalf("error creating loader: %v", err)
	}
	defer l.Destroy()
	defer cleanup()

	// We aren't going to wait on this application, so the control server
	// needs to be shut down manually.
	defer l.ctrl.srv.Stop(time.Hour)

	go func() {
		l.WaitForStartSignal()
		l.ctrl.manager.startResultChan <- nil
	}()

	args := &CreateLinksAndRoutesArgs{
		LoopbackLinks: []LoopbackLink{
			{
				Name: "lo",
				Addresses: []IPWithPrefix{
					{Address: net.IP("\x7f\x00\x00\x01"), PrefixLen: 8},
				},
				Routes: []Route{
					{
						Destination: net.IPNet{
							IP:   net.IP{127, 0, 0, 0},
							Mask: net.IPMask{255, 0, 0, 0},
						},
					},
				},
			},
		},
	}
	if err := l.ctrl.manager.SetNetworkArgs(args, nil); err != nil {
		t.Errorf("error calling SetNetworkConfig: %v", err)
	}
	var networkArgs CreateLinksAndRoutesArgs
	if err := l.ctrl.manager.GetNetworkConfig(nil, &networkArgs); err != nil {
		t.Errorf("error calling NetworkConfig: %v", err)
	}
	if diff := cmp.Diff(networkArgs.LoopbackLinks, args.LoopbackLinks); diff != "" {
		t.Errorf("Network config content mismatch (-want +got):\n%s", diff)
	}
}

type restoreTestReader struct{ *os.File }

func (*restoreTestReader) Verify() error { return nil }

func TestRestoreFailureBeforeKernel(t *testing.T) {
	// Previous loaders can still be closing their runsc-memory descriptors.
	// Count in a fresh process so an unrelated close cannot hide a leaked FD.
	if os.Getenv("RUNSC_TEST_RESTORE_FD_COUNT") != "1" {
		child := exec.Command(os.Args[0], "-test.run=^TestRestoreFailureBeforeKernel$")
		child.Env = append(os.Environ(), "RUNSC_TEST_RESTORE_FD_COUNT=1")
		if output, err := child.CombinedOutput(); err != nil {
			t.Fatalf("restore FD check: %v\n%s", err, output)
		}
		return
	}
	for _, parent := range []bool{false, true} {
		l := &Loader{}
		l.root.conf = &config.Config{Platform: "systrap", CheckpointMode: "incremental", RestorePagePrefetch: "none"}
		o := RestoreOpts{HavePagesFile: true, Background: true, memoryGeneration: "G0"}
		want := "creating statefile reader"
		if parent {
			l.root.conf.RestoreParentPages = "immutable"
			want = "enable parent mappings"
		}
		for i := 0; i < 3; i++ {
			f, err := os.CreateTemp(t.TempDir(), "image")
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			if _, err := f.WriteAt([]byte{1}, 0); err != nil {
				t.Fatal(err)
			}
			o.Files = append(o.Files, f)
		}
		count := func() int {
			files, err := os.ReadDir("/proc/self/fd")
			if err != nil {
				t.Fatal(err)
			}
			n := 0
			for _, f := range files {
				target, _ := os.Readlink("/proc/self/fd/" + f.Name())
				if strings.Contains(target, "runsc-memory") || strings.Contains(target, "/image") {
					n++
				}
			}
			return n
		}
		before := count()
		cm := containerManager{l: l}
		if err := cm.Restore(&o, nil); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("restore got %v, want %s", err, want)
		}
		if after := count(); after != before {
			t.Fatalf("restore descriptors %d -> %d", before, after)
		}
	}
}

func TestRestoreRollbackOwnership(t *testing.T) {
	open := func() *os.File {
		f, err := os.CreateTemp(t.TempDir(), "restore")
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	newMF := func() *pgalloc.MemoryFile {
		mf, err := pgalloc.NewMemoryFile(open(), pgalloc.MemoryFileOpts{MemoryAccounting: pgalloc.MemoryAccountingDisabled, DisableIMAWorkAround: true})
		if err != nil {
			t.Fatal(err)
		}
		return mf
	}
	a, b := checkpoint.ResourceID{Path: "/"}, checkpoint.ResourceID{Path: "/data"}
	main, private, adopted := newMF(), newMF(), newMF()
	defer adopted.Destroy()
	state := open()
	raw, err := unix.Dup(int(state.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	r := &restorer{mainMF: main, stateFile: &restoreTestReader{state}, mounts: &restoreMounts{
		mfmap: map[checkpoint.ResourceID]*pgalloc.MemoryFile{a: private, b: adopted},
		fdmap: map[checkpoint.ResourceID]int{a: raw, b: int(adopted.File().Fd())},
	}, adoptedMFs: make(map[*pgalloc.MemoryFile]bool), adoptedFDs: make(map[int]bool)}
	ctx := context.WithValue(context.Background(), pgalloc.CtxAdoptedMemoryFiles, r.adoptedMFs)
	ctx = context.WithValue(ctx, vfs.CtxAdoptedFDs, r.adoptedFDs)
	pgalloc.AdoptRestoreMemoryFile(ctx, adopted)
	vfs.AdoptRestoreFD(ctx, r.mounts.fdmap[b])
	l := &Loader{}
	l.restoreDone = sync.NewCond(&l.mu)
	cm := containerManager{l: l, restorer: r}
	files := []*os.File{main.File(), private.File(), state}
	cm.onRestoreFailed(fmt.Errorf("invalid metadata"))
	for _, f := range files {
		if _, err := f.Stat(); err == nil {
			t.Errorf("orphan %q remains open", f.Name())
		}
	}
	if _, err := unix.FcntlInt(uintptr(raw), unix.F_GETFD, 0); err != unix.EBADF {
		t.Errorf("orphan raw FD: %v", err)
	}
	if _, err := adopted.File().Stat(); err != nil {
		t.Fatalf("adopted file closed: %v", err)
	}
}

func TestRestoreAdmission(t *testing.T) {
	l := &Loader{}
	l.restoreDone = sync.NewCond(&l.mu)
	r := &restorer{totalContainers: 3}
	cm := containerManager{l: l, restorer: r}
	cm.restoreMu.Lock()
	results := make(chan error, 2)
	for i := 0; i < 2; i++ {
		go func() { results <- cm.RestoreSubcontainer(&StartArgs{}, nil) }()
	}
	l.mu.Lock()
	r.registerRoot(l)
	l.mu.Unlock()
	waiter := make(chan error, 1)
	go func() { waiter <- l.waitRestore() }()
	cm.restoreMu.Unlock()
	a, b := <-results, <-results
	if a == nil || b == nil || a.Error() == b.Error() {
		t.Fatalf("expected one validation failure and one rejection, got %v and %v", a, b)
	}
	if err := <-waiter; err == nil || !strings.Contains(err.Error(), "missing spec") {
		t.Fatalf("waitRestore = %v", err)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(r.containers) != 1 || r.containers[0] != &l.root || cm.restorer != nil || l.state != restoreFailed {
		t.Fatal("incorrect root or terminal state")
	}
}

func TestSignalUnkillablePolicyMapping(t *testing.T) {
	for _, tc := range []struct {
		confPolicy   config.SignalUnkillablePolicy
		kernelPolicy kernel.SignalUnkillablePolicy
	}{
		{config.SignalUnkillableNone, kernel.SignalUnkillableNone},
		{config.SignalUnkillableLinux, kernel.SignalUnkillableLinux},
		{config.SignalUnkillablePolicy(-1), kernel.SignalUnkillableNone},
	} {
		if got := signalUnkillablePolicy(tc.confPolicy); got != tc.kernelPolicy {
			t.Errorf("signalUnkillablePolicy(%v) = %v, want %v", tc.confPolicy, got, tc.kernelPolicy)
		}
	}
}

func TestRestoreFailureClosesDonatedBaseline(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "baseline")
	if err != nil {
		t.Fatal(err)
	}
	l := &Loader{}
	l.restoreDone = sync.NewCond(&l.mu)
	cm := containerManager{l: l, restorer: &restorer{filestoreBaselines: filestoreBaselines{{Path: "/"}: f}}}
	cm.onRestoreFailed(fmt.Errorf("invalid state file"))
	if _, err := f.Stat(); err == nil {
		t.Errorf("restore failure left %s open", f.Name())
	}
}

func TestRestoreRejectsConflictingBaselineSources(t *testing.T) {
	for _, tc := range []struct {
		name  string
		gofer bool
		conf  config.Config
	}{
		{"checkpoint-gofer", true, config.Config{}},
		{"lazy-adopt", false, config.Config{Platform: "systrap", FilestoreLazyRestore: config.RestoreLazy}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := RestoreOpts{UseCheckpointGofer: tc.gofer, FilestoreBaselineFile: true}
			o.Files = make([]*os.File, 2)
			if err := o.validate(&tc.conf); err == nil {
				t.Fatal("accepted conflicting restore sources")
			}
		})
	}
}

func newTestDeltaMemoryFile(t *testing.T) *pgalloc.MemoryFile {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "memfile")
	if err != nil {
		t.Fatal(err)
	}
	mf, err := pgalloc.NewMemoryFile(f, pgalloc.MemoryFileOpts{MemoryAccounting: pgalloc.MemoryAccountingDisabled, DisableIMAWorkAround: true})
	if err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	mf.EnableDirtyTracking()
	return mf
}

func testCheckpointHeads(t *testing.T) func(string) *CheckpointHead {
	t.Helper()
	file, err := os.CreateTemp(t.TempDir(), "pages")
	if err != nil {
		t.Fatal(err)
	}
	file.Close()
	reader, err := os.Open(file.Name())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { reader.Close() })
	return func(generation string) *CheckpointHead {
		h := &CheckpointHead{Generation: generation, Digest: "image"}
		h.Files = []*os.File{reader}
		return h
	}
}

func TestFailedRestoreDropsCheckpointHead(t *testing.T) {
	l := &Loader{state: restoringStarted}
	l.root.conf = &config.Config{CheckpointMode: "incremental"}
	l.restoreDone = sync.NewCond(&l.mu)
	cm := &containerManager{l: l}
	src := testCheckpointHeads(t)("G0")
	l.checkpointHead = *src
	if err := l.checkpointHead.duplicate(); err != nil {
		t.Fatal(err)
	}
	owned := l.checkpointHead.Files[0]
	t.Cleanup(func() { owned.Close() })
	var borrowed CheckpointHead
	if err := cm.GetCheckpointHead(nil, &borrowed); err != nil {
		t.Fatal(err)
	}
	defer borrowed.Close()
	cm.onRestoreFailed(fmt.Errorf("background read failed"))
	if _, err := owned.Stat(); err == nil || l.checkpointHead.Generation != "" {
		t.Error("failed loader still retains the restore baseline")
	}
	var late CheckpointHead
	defer late.Close()
	if err := cm.GetCheckpointHead(nil, &late); err == nil {
		t.Error("failed loader lent out a baseline")
	}
	for _, f := range []*os.File{src.Files[0], borrowed.Files[0]} {
		if _, err := f.Stat(); err != nil {
			t.Errorf("closed a separately owned descriptor: %v", err)
		}
	}
}

func TestContainerManagerMemoryDeltaRPCValidation(t *testing.T) {
	mf := newTestDeltaMemoryFile(t)
	defer mf.Destroy()
	k := &kernel.Kernel{}
	k.SetMemoryFile(mf)
	l := &Loader{k: k, state: started}
	l.root.conf = &config.Config{CheckpointMode: "incremental"}
	defer l.checkpointHead.Close()
	cm := &containerManager{l: l}
	head := testCheckpointHeads(t)

	// Empty or nil args rejected.
	if err := cm.CommitCheckpointHead(nil, nil); err == nil {
		t.Fatal("CommitCheckpointHead(nil) succeeded")
	}
	if err := cm.CommitCheckpointHead(&CheckpointHead{}, nil); err == nil {
		t.Fatal("CommitCheckpointHead(empty) succeeded")
	}
	if err := cm.DiscardMemoryDelta(nil, nil); err == nil {
		t.Fatal("DiscardMemoryDelta(nil) succeeded")
	}
	if err := cm.DiscardMemoryDelta(&MemoryDeltaArgs{}, nil); err == nil {
		t.Fatal("DiscardMemoryDelta(empty) succeeded")
	}

	// Commit and discard require exact pending generation.
	mf.StageMemoryDelta(&pgalloc.MemoryDelta{Generation: "G1"})
	if err := cm.CommitCheckpointHead(head("wrong"), nil); err == nil {
		t.Fatal("CommitCheckpointHead(wrong) succeeded")
	}
	if err := cm.DiscardMemoryDelta(&MemoryDeltaArgs{MemoryGeneration: "wrong"}, nil); err == nil {
		t.Fatal("DiscardMemoryDelta(wrong) succeeded")
	}
	if err := cm.DiscardMemoryDelta(&MemoryDeltaArgs{MemoryGeneration: "G1"}, nil); err != nil {
		t.Fatalf("DiscardMemoryDelta(G1): %v", err)
	}
	if err := cm.DiscardMemoryDelta(&MemoryDeltaArgs{MemoryGeneration: "G1"}, nil); err == nil {
		t.Fatal("duplicate DiscardMemoryDelta(G1) succeeded")
	}

	// Stage G2, commit, verify idempotent replay, then verify non-active states reject.
	mf.StageMemoryDelta(&pgalloc.MemoryDelta{Generation: "G2"})
	if err := cm.CommitCheckpointHead(head("G2"), nil); err != nil {
		t.Fatalf("CommitCheckpointHead(G2): %v", err)
	}
	if err := cm.CommitCheckpointHead(head("G2"), nil); err != nil {
		t.Fatalf("idempotent CommitCheckpointHead(G2): %v", err)
	}

	changed := head("G2")
	changed.Digest = "different"
	if err := cm.CommitCheckpointHead(changed, nil); err == nil {
		t.Fatal("conflicting replay accepted")
	}
	for _, st := range []loaderState{created, restoringUnstarted, restoreFailed} {
		mf.StageMemoryDelta(&pgalloc.MemoryDelta{Generation: "G3"})
		l.mu.Lock()
		l.state = st
		l.mu.Unlock()
		if err := cm.CommitCheckpointHead(head("G3"), nil); err == nil {
			t.Fatalf("CommitCheckpointHead succeeded in state %s", st)
		}
		if err := cm.DiscardMemoryDelta(&MemoryDeltaArgs{MemoryGeneration: "G3"}, nil); err == nil {
			t.Fatalf("DiscardMemoryDelta succeeded in state %s", st)
		}
	}

	// Restored and restoringStarted states allow completing staged deltas.
	for _, st := range []loaderState{restoringStarted, restored} {
		l.mu.Lock()
		l.state = st
		l.mu.Unlock()
		mf.StageMemoryDelta(&pgalloc.MemoryDelta{Generation: "G-" + st.String()})
		if err := cm.CommitCheckpointHead(head("G-"+st.String()), nil); err != nil {
			t.Fatalf("CommitCheckpointHead in state %s: %v", st, err)
		}
	}
}

func TestConcurrentRestoreAndMemoryDeltaRPCNoRace(t *testing.T) {
	origRelease := releaseKernelFn
	releaseKernelFn = func(k *kernel.Kernel) {
		if mf := k.MemoryFile(); mf != nil {
			mf.Destroy()
		}
	}
	defer func() { releaseKernelFn = origRelease }()

	oldMF := newTestDeltaMemoryFile(t)
	oldMF.StageMemoryDelta(&pgalloc.MemoryDelta{Generation: "G0"})
	oldK := &kernel.Kernel{}
	oldK.SetMemoryFile(oldMF)
	newMF := newTestDeltaMemoryFile(t)
	defer newMF.Destroy()

	l := &Loader{k: oldK, state: created}
	l.root.conf = &config.Config{CheckpointMode: "incremental"}
	defer l.checkpointHead.Close()
	head := testCheckpointHeads(t)
	cm := &containerManager{l: l}
	r := &restorer{}

	start := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(5)
	go func() {
		defer wg.Done()
		<-start
		l.mu.Lock()
		r.registerRoot(l)
		l.mu.Unlock()
		l.replaceKernel(nil, newMF)
		l.mu.Lock()
		l.state = restored
		l.mu.Unlock()
	}()
	for i := 0; i < 4; i++ {
		go func(idx int) {
			defer wg.Done()
			<-start
			for j := 0; j < 50; j++ {
				if idx%2 == 0 {
					_ = cm.CommitCheckpointHead(head("G0"), nil)
				} else {
					_ = cm.DiscardMemoryDelta(&MemoryDeltaArgs{MemoryGeneration: "G0"}, nil)
				}
			}
		}(i)
	}
	close(start)
	wg.Wait()

	l.mu.Lock()
	gotK := l.k
	l.mu.Unlock()
	if gotK == nil || gotK.MemoryFile() != newMF {
		t.Fatalf("restored kernel = %v, want MemoryFile %v", gotK, newMF)
	}
	newMF.StageMemoryDelta(&pgalloc.MemoryDelta{Generation: "G1"})
	if err := cm.CommitCheckpointHead(head("G1"), nil); err != nil {
		t.Fatalf("CommitCheckpointHead(G1) after restore: %v", err)
	}
}

func TestEventAndSaveRejectedDuringRestoreKernelRelease(t *testing.T) {
	origRelease := releaseKernelFn
	inRelease := make(chan struct{})
	proceedRelease := make(chan struct{})
	releaseKernelFn = func(k *kernel.Kernel) {
		close(inRelease)
		<-proceedRelease
		if mf := k.MemoryFile(); mf != nil {
			mf.Destroy()
		}
	}
	defer func() { releaseKernelFn = origRelease }()

	oldMF := newTestDeltaMemoryFile(t)
	oldK := &kernel.Kernel{}
	oldK.SetMemoryFile(oldMF)
	newMF := newTestDeltaMemoryFile(t)
	defer newMF.Destroy()

	const rootCID = "root"
	l := &Loader{
		k:         oldK,
		state:     created,
		sandboxID: rootCID,
		processes: map[execID]*execProcess{
			{cid: rootCID}: {}, // matches created root entry where tg is nil
		},
	}
	cm := &containerManager{l: l}
	r := &restorer{}

	done := make(chan struct{})
	var releaseOnce sync.Once
	release := func() {
		releaseOnce.Do(func() { close(proceedRelease) })
	}
	defer func() {
		release()
		<-done
	}()
	go func() {
		defer close(done)
		cm.restoreMu.Lock()
		defer cm.restoreMu.Unlock()
		l.mu.Lock()
		r.registerRoot(l)
		l.mu.Unlock()
		l.replaceKernel(nil, newMF)
	}()

	<-inRelease
	// While Restore holds restoreMu and blocks inside releaseKernelFn,
	// Checkpoint/saveWithOpts must be rejected immediately by activeKernel,
	// and every concurrent Event must enter, block on restoreMu.RLock (never
	// returning early or touching oldK during release), and then be rejected
	// by activeKernel once restoreMu unlocks while l.state is still
	// restoringUnstarted.
	var (
		enteredWG sync.WaitGroup
		evWG      sync.WaitGroup
	)
	evDone := make(chan struct{})
	earlyRet := make(chan int, 4)
	evErrs := make([]error, 4)
	for i := range evErrs {
		enteredWG.Add(1)
		evWG.Add(1)
		go func(idx int) {
			defer evWG.Done()
			cid := rootCID
			var out EventOut
			enteredWG.Done()
			evErrs[idx] = cm.Event(&cid, &out)
			earlyRet <- idx
		}(i)
	}
	go func() {
		evWG.Wait()
		close(evDone)
	}()

	enteredWG.Wait()
	saveErr := l.saveWithOpts(&state.SaveOpts{}, nil)
	cpErr := cm.Checkpoint(&control.SaveOpts{}, &control.SaveResult{})

	select {
	case idx := <-earlyRet:
		t.Fatalf("Event[%d] returned while Restore still held restoreMu inside releaseKernelFn", idx)
	case <-time.After(20 * time.Millisecond):
	}

	release()
	<-done
	<-evDone

	for i, err := range evErrs {
		if err == nil {
			t.Errorf("concurrent Event[%d] during kernel release succeeded, want error", i)
		}
	}
	if saveErr == nil {
		t.Error("saveWithOpts during kernel release succeeded, want error")
	}
	if cpErr == nil {
		t.Error("Checkpoint during kernel release succeeded, want error")
	}

	// Even without restoreMu held, restoringUnstarted and restoreFailed states
	// must reject Event and saveWithOpts without dereferencing l.k.TaskSet().
	for _, st := range []loaderState{restoringUnstarted, restoreFailed} {
		l.mu.Lock()
		l.state = st
		l.mu.Unlock()
		cid := rootCID
		var out EventOut
		if err := cm.Event(&cid, &out); err == nil {
			t.Errorf("Event succeeded in state %s, want error", st)
		}
		if err := l.saveWithOpts(&state.SaveOpts{}, nil); err == nil {
			t.Errorf("saveWithOpts succeeded in state %s, want error", st)
		}
	}
}

func TestCheckpointPostCoreSaveErrorStructuredResult(t *testing.T) {
	postErr := &checkpoint.PostCoreSaveError{
		Err: fmt.Errorf("writing snapshot completion receipt: ENOSPC"),
	}
	// Stopping capture with non-nil SaveResult converts PostCoreSaveError into
	// a structured result with nil RPC error so uRPC delivers the payload.
	var res control.SaveResult
	if err := handleCheckpointSaveError(&control.SaveOpts{}, postErr, &res); err != nil {
		t.Fatalf("handleCheckpointSaveError(stopping, postCore) = %v, want nil", err)
	}
	if !strings.Contains(res.PostSaveError, "ENOSPC") {
		t.Fatalf("unexpected SaveResult: %+v", res)
	}

	// Sidecar errors have the same recovery boundary as receipt errors.
	var resNoSidecar control.SaveResult
	sidecarErr := &checkpoint.PostCoreSaveError{
		Err: fmt.Errorf("failed to write filestores.json sidecar: ENOSPC"),
	}
	if err := handleCheckpointSaveError(&control.SaveOpts{}, sidecarErr, &resNoSidecar); err != nil {
		t.Fatalf("handleCheckpointSaveError(stopping, sidecarErr) = %v, want nil", err)
	}
	if !strings.Contains(resNoSidecar.PostSaveError, "sidecar") {
		t.Fatalf("unexpected SaveResult: %+v", resNoSidecar)
	}

	// Leave-running capture still returns the RPC error so host cleans up and retries.
	var resLeave control.SaveResult
	if err := handleCheckpointSaveError(&control.SaveOpts{Resume: true}, postErr, &resLeave); err == nil {
		t.Fatal("handleCheckpointSaveError(leave-running, postCore) = nil, want error")
	}
	if resLeave.PostSaveError != "" {
		t.Fatalf("leave-running SaveResult mutated: %+v", resLeave)
	}
	var tracked control.SaveResult
	if err := handleCheckpointSaveError(&control.SaveOpts{MemoryGeneration: "g1"}, postErr, &tracked); err != postErr || tracked.PostSaveError != "" {
		t.Fatalf("failed tracked stopping capture must be retryable on the running kernel, got %v, %+v", err, tracked)
	}

	// True core save failure returns non-nil RPC error (RemoteError) with empty result.
	var resCoreFail control.SaveResult
	if err := handleCheckpointSaveError(&control.SaveOpts{}, fmt.Errorf("core state save failed"), &resCoreFail); err == nil {
		t.Fatal("handleCheckpointSaveError(stopping, coreFail) = nil, want error")
	}
	if resCoreFail.PostSaveError != "" {
		t.Fatalf("core-fail SaveResult mutated: %+v", resCoreFail)
	}
}

type testDummyPlatformContext struct {
	platform.Context
}

func (testDummyPlatformContext) Release()     {}
func (testDummyPlatformContext) Interrupt()   {}
func (testDummyPlatformContext) PrepareStop() {}
func (testDummyPlatformContext) PrepareExit() {}
func (testDummyPlatformContext) PullFullState(platform.AddressSpace, *arch.Context64) error {
	return nil
}

type testDummyPlatform struct {
	platform.Platform
}

func (testDummyPlatform) HasCPUNumbers() bool           { return false }
func (testDummyPlatform) DetectsCPUPreemption() bool    { return false }
func (testDummyPlatform) SupportsAddressSpaceIO() bool  { return false }
func (testDummyPlatform) HaveGlobalMemoryBarrier() bool { return false }
func (testDummyPlatform) MapUnit() uint64               { return 0 }
func (testDummyPlatform) ConcurrencyCount() int         { return 1 }
func (testDummyPlatform) PreemptAllCPUs() error         { return nil }
func (testDummyPlatform) MinUserAddress() hostarch.Addr { return 0x10000 }
func (testDummyPlatform) MaxUserAddress() hostarch.Addr { return 0x7fffffffe000 }
func (testDummyPlatform) NewAddressSpace(platform.AddressSpaceOptions) (platform.AddressSpace, error) {
	return nil, nil
}
func (testDummyPlatform) NewContext(gvisorctx.Context) platform.Context {
	return testDummyPlatformContext{}
}

func TestInitialCgroupRollback(t *testing.T) {
	if err := usage.Init(); err != nil {
		t.Fatal(err)
	}
	k := newTestKernelWithMemory(t, pgalloc.MemoryFileOpts{MemoryAccounting: pgalloc.MemoryAccountingAllocated, InSandboxOOMKiller: true})
	ctx := k.SupervisorContext()
	l := &Loader{k: k}
	l.root.conf = testConfig()
	l.root.conf.InSandboxCgroup = config.InSandboxCgroupV2
	l.root.conf.InSandboxOOMKiller = config.OOMKillerCgroup
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.setupCgroup2(); err != nil {
		t.Fatal(err)
	}
	defer l.cgroup2Mount.DecRef(ctx)

	// Fail after creating the cgroup, before CreateProcess installs global init.
	injected := fmt.Errorf("injected setup failure")
	for _, limit := range []int64{1, 128 << 20} {
		info := containerInfo{cid: "child", spec: testSpec()}
		info.spec.Linux = &specs.Linux{Resources: &specs.LinuxResources{Memory: &specs.LinuxMemory{Limit: &limit}}}
		info.procArgs.Credentials = auth.NewRootCredentials(k.RootUserNamespace())
		err := func() error {
			var rollback cleanup.Cleanup
			defer rollback.Clean()
			release, err := l.setupContainerCgroup2(&info, &rollback)
			if err != nil {
				return err
			}
			defer release()
			return injected
		}()
		if limit == 1 {
			if err == nil || !strings.Contains(err.Error(), "smaller than a guest page") {
				t.Fatalf("invalid limit: got %v", err)
			}
		} else if cg := info.procArgs.InitialCgroupV2; err != injected || cg == nil || !cg.Deleted() {
			t.Fatalf("expected original error and deleted cgroup, got %v, %v", err, cg)
		}
		if _, err := k.Cgroup2FS().FindCgroup(ctx, "/child"); !linuxerr.Equals(linuxerr.ENOENT, err) {
			t.Fatalf("limit %d: cgroup lookup after rollback: got %v, want ENOENT", limit, err)
		}
	}
}

func newTestInitializedKernel(t *testing.T) *kernel.Kernel {
	t.Helper()
	return newTestKernelWithMemory(t, pgalloc.MemoryFileOpts{MemoryAccounting: pgalloc.MemoryAccountingDisabled})
}

func newTestKernelWithMemory(t *testing.T, opts pgalloc.MemoryFileOpts) *kernel.Kernel {
	t.Helper()
	mfFile, err := os.CreateTemp(t.TempDir(), "test-mf")
	if err != nil {
		t.Fatal(err)
	}
	opts.DisableIMAWorkAround = true
	mf, err := pgalloc.NewMemoryFile(mfFile, opts)
	if err != nil {
		_ = mfFile.Close()
		t.Fatal(err)
	}
	vdso, err := loader.PrepareVDSO(mf)
	if err != nil {
		mf.Destroy()
		t.Fatalf("PrepareVDSO: %v", err)
	}
	userns := auth.NewRootUserNamespace()
	tk := kernel.NewTimekeeper()
	params := kernel.NewVDSOParamPage(mf, vdso.ParamPage.FileRange())
	tk.SetClocks(sentrytime.NewCalibratedClocks(false), params)
	k := &kernel.Kernel{Platform: testDummyPlatform{}}
	k.SetMemoryFile(mf)
	if err := k.Init(kernel.InitKernelArgs{
		ApplicationCores:  1,
		FeatureSet:        cpuid.HostFeatureSet(),
		Timekeeper:        tk,
		RootUserNamespace: userns,
		Vdso:              vdso,
		VdsoParams:        params,
		RootUTSNamespace:  kernel.NewUTSNamespace("host", "domain", userns),
		RootIPCNamespace:  kernel.NewIPCNamespace(userns),
		RootPIDNamespace:  kernel.NewRootPIDNamespace(userns),
		Cgroup2FSInit:     cgroup2fs.NewFilesystem,
	}); err != nil {
		tk.Destroy()
		vdso.Release(k.SupervisorContext())
		mf.Destroy()
		t.Fatalf("k.Init: %v", err)
	}
	hostFS, err := host.NewFilesystem(k.VFS())
	if err != nil {
		ctx := k.SupervisorContext()
		k.VFS().Release(ctx)
		tk.Destroy()
		vdso.Release(ctx)
		mf.Destroy()
		t.Fatalf("host.NewFilesystem: %v", err)
	}
	k.SetHostMount(k.VFS().NewDisconnectedMount(hostFS, nil, &vfs.MountOptions{}))
	hostFS.DecRef(k.SupervisorContext())
	k.VFS().MustRegisterFilesystemType(tmpfs.Name, &tmpfs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
	t.Cleanup(func() {
		ctx := k.SupervisorContext()
		if hm := k.HostMount(); hm != nil {
			hm.DecRef(ctx)
		}
		k.VFS().Release(ctx)
		tk.Destroy()
		vdso.Release(ctx)
		mf.Destroy()
	})
	return k
}

func newTestKernelTask(t *testing.T, k *kernel.Kernel, cid string, origin kernel.TaskOrigin) *kernel.ThreadGroup {
	t.Helper()
	ctx := k.SupervisorContext()
	creds := auth.NewRootCredentials(k.RootUserNamespace())
	mntns, err := k.VFS().NewMountNamespace(ctx, creds, "", tmpfs.Name, &vfs.MountOptions{}, nil)
	if err != nil {
		t.Fatalf("NewMountNamespace: %v", err)
	}
	root := mntns.Root(ctx)
	fsCtx := kernel.NewFSContext(root, root, 0)
	root.DecRef(ctx)
	fdTable := k.NewFDTable()
	tg := k.NewThreadGroup(k.RootPIDNamespace(), kernel.NewSignalHandlers(), linux.SIGCHLD, limits.NewLimitSet())
	utsns := k.RootUTSNamespace()
	ipcns := k.RootIPCNamespace()
	cgns := k.RootCgroupNamespace()
	netns := k.RootNetworkNamespace()
	utsns.IncRef()
	ipcns.IncRef()
	cgns.IncRef()
	netns.IncRef()
	creds.UserNamespace.IncRef()
	taskMM, err := mm.NewMemoryManager(k.Platform, k.MemoryFile(), mm.MemoryManagerOpts{})
	if err != nil {
		t.Fatalf("NewMemoryManager: %v", err)
	}
	cfg := &kernel.TaskConfig{
		Kernel:           k,
		ThreadGroup:      tg,
		TaskImage:        &kernel.TaskImage{Arch: arch.New(arch.Host), MemoryManager: taskMM},
		FSContext:        fsCtx,
		FDTable:          fdTable,
		Credentials:      creds,
		NetworkNamespace: netns,
		AllowedCPUMask:   sched.NewFullCPUSet(1),
		UTSNamespace:     utsns,
		IPCNamespace:     ipcns,
		CgroupNamespace:  cgns,
		MountNamespace:   mntns,
		ContainerID:      cid,
		UserCounters:     k.GetUserCounters(creds.RealKUID),
		Origin:           origin,
	}
	if _, err := k.TaskSet().NewTask(ctx, cfg); err != nil {
		t.Fatalf("NewTask(%s): %v", cid, err)
	}
	return tg
}

func newMembershipLoader(t *testing.T) *Loader {
	t.Helper()
	k := newTestInitializedKernel(t)
	l := &Loader{
		k: k, state: restoringStarted, sandboxID: "root",
		root:         containerInfo{conf: testConfig()},
		processes:    make(map[execID]*execProcess),
		containerIDs: make(map[string]string), containerSpecs: make(map[string]*specs.Spec),
		failedToStart: make(map[string]struct{}),
	}
	t.Cleanup(func() {
		// Drain the test tasks through normal kernel exit before releasing the mounts.
		k.Kill(linux.WaitStatusTerminationSignal(linux.SIGKILL))
		if err := k.Start(); err != nil {
			t.Fatal(err)
		}
		k.WaitExited()
		k.Pause()
	})
	return l
}

func registerTestInit(t *testing.T, l *Loader, cid, explicit string) string {
	t.Helper()
	spec := testSpec()
	if explicit != "" {
		spec.Annotations = map[string]string{"io.kubernetes.cri.container-name": explicit}
	}
	name, err := l.registerContainer(spec, cid)
	if err != nil {
		t.Fatal(err)
	}
	l.k.RegisterContainerName(cid, name)
	tg := newTestKernelTask(t, l.k, cid, kernel.OriginUnknown)
	l.mu.Lock()
	l.processes[execID{cid: cid}] = &execProcess{tg: tg}
	l.mu.Unlock()
	return name
}

func TestStartSubcontainerDuringBackgroundRestore(t *testing.T) {
	for st, want := range map[loaderState]bool{
		created: false, restoringUnstarted: false, restoreFailed: false,
		started: true, restoringStarted: true, restored: true,
	} {
		if st.canStartNewSubcontainer() != want {
			t.Errorf("unexpected readiness for %v", st)
		}
	}
	l := &Loader{state: restoringUnstarted}
	l.restoreDone = sync.NewCond(&l.mu)
	cm := &containerManager{l: l, restorer: &restorer{}}
	if err := l.destroySubcontainer("original"); err == nil || !strings.Contains(err.Error(), "kernel unavailable") {
		t.Fatalf("destroy during kernel replacement: %v", err)
	}
	args := &StartArgs{CID: "original", Conf: testConfig(), Spec: testSpec()}
	if err := cm.StartSubcontainer(args, nil); err == nil || !strings.Contains(err.Error(), "restore arguments must contain") {
		t.Fatalf("original member was not forwarded to restore: %v", err)
	}
}

func TestStartSubcontainerFDCount(t *testing.T) {
	cm := &containerManager{l: &Loader{state: restoringStarted}}
	args := &StartArgs{CID: "extra", Conf: testConfig(), Spec: testSpec()}
	for _, n := range []int{-1, 1} {
		args.NumGoferFilestoreFDs = n
		if err := cm.StartSubcontainer(args, nil); err == nil || !strings.Contains(err.Error(), "FD count") {
			t.Fatalf("accepted invalid FD count %d: %v", n, err)
		}
	}
}

func TestCheckpointMembership(t *testing.T) {
	l := newMembershipLoader(t)
	registerTestInit(t, l, "root", "root")
	if err := l.createSubcontainer("extra", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := l.checkpointSpecs(); err == nil {
		t.Fatal("accepted unstarted container")
	}
	bad := testSpec()
	bad.Process.Terminal = true
	if err := l.startSubcontainer(bad, testConfig(), "extra", []*fd.FD{nil}, nil, nil, nil, nil, nil); err == nil || !strings.Contains(err.Error(), "using TTY") {
		t.Fatalf("unexpected start error: %v", err)
	}
	m, err := l.checkpointSpecs()
	if err != nil || len(m) != 1 || m["root"] == nil || l.k.ContainerName("extra") != "" {
		t.Fatalf("failed registration leaked: %v %v", m, err)
	}
	if err := l.destroySubcontainer("extra"); err != nil {
		t.Fatal(err)
	}
	if _, err := l.registerContainer(m["root"], "other"); err == nil {
		t.Fatal("overwrote root")
	}
	registerTestInit(t, l, "extra", "extra")
	delete(l.GetContainerSpecs(), "root")
	newTestKernelTask(t, l.k, "extra", kernel.OriginExec)
	if m, err := l.checkpointSpecs(); err != nil || len(m) != 2 {
		t.Fatalf("expected root and extra with exec: %v %v", m, err)
	}
	newTestKernelTask(t, l.k, "extra", kernel.OriginUnknown)
	if _, err := l.checkpointSpecs(); err == nil || !strings.Contains(err.Error(), "ambiguous") {
		t.Fatalf("accepted second shared PID init candidate: %v", err)
	}
}

func TestCheckpointAnonymousNames(t *testing.T) {
	l := newMembershipLoader(t)
	registerTestInit(t, l, "root", "__no_name_1")
	if got := registerTestInit(t, l, "sub", ""); got != "__no_name_2" {
		t.Fatalf("automatic name collided: %q", got)
	}
	registerTestInit(t, l, "other", "named")
	if _, err := l.checkpointSpecs(); err != nil {
		t.Fatal(err)
	}
	l.mu.Lock()
	l.unregisterContainerLocked("root", "__no_name_1")
	delete(l.processes, execID{cid: "root"})
	l.mu.Unlock()
	if _, err := l.checkpointSpecs(); err == nil || !strings.Contains(err.Error(), "would restore as") {
		t.Fatalf("accepted hole in registration order: %v", err)
	}
}

func TestSubcontainerLifecycleSerializedWithCheckpoint(t *testing.T) {
	l := newMembershipLoader(t)
	registerTestInit(t, l, "root", "root")
	l.saveMu.Lock()
	done := make(chan error, 1)
	go func() { done <- l.createSubcontainer("extra", nil) }()
	select {
	case err := <-done:
		l.saveMu.Unlock()
		t.Fatalf("create ignored save lock: %v", err)
	case <-time.After(25 * time.Millisecond):
	}
	l.saveMu.Unlock()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := l.destroySubcontainer("extra"); err != nil {
		t.Fatal(err)
	}
	go func() {
		for i := 0; i < 40; i++ {
			if err := l.createSubcontainer("extra", nil); err != nil {
				done <- err
				return
			}
			if err := l.destroySubcontainer("extra"); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	for i := 0; i < 40; i++ {
		l.saveMu.Lock()
		m, err := l.checkpointSpecs()
		l.saveMu.Unlock()
		if err != nil && !strings.Contains(err.Error(), "has not started") {
			t.Error(err)
		}
		if err == nil && (len(m) != 1 || m["root"] == nil) {
			t.Errorf("unexpected membership: %v", m)
		}
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("lifecycle operations deadlocked")
	}
}

func TestStartSubcontainerSandboxPIDNamespace(t *testing.T) {
	l := newMembershipLoader(t)
	l.noRootContainer.enabled = true
	const path = "/sandbox/pid"
	ns := l.k.RootPIDNamespace()
	refs := ns.GetInode().ReadRefs()
	ns.IncRef()
	l.mu.Lock()
	l.processes[execID{cid: l.sandboxID}] = &execProcess{pidnsPath: path, pidns: ns}
	l.mu.Unlock()
	spec := testSpec()
	spec.Linux = &specs.Linux{Namespaces: []specs.LinuxNamespace{{Type: specs.PIDNamespace, Path: path}}}
	spec.Annotations = map[string]string{"io.kubernetes.cri.container-name": "taken"}
	if _, err := l.registerContainer(spec, l.sandboxID); err != nil {
		t.Fatal(err)
	}
	l.k.RegisterContainerName(l.sandboxID, "taken")
	checkRefs := func(want int64) {
		t.Helper()
		if got := ns.GetInode().ReadRefs(); got != want {
			t.Fatalf("sandbox PID namespace refs = %d, want %d", got, want)
		}
	}
	for i := 0; i < 4; i++ {
		if err := l.createSubcontainer("child", nil); err != nil {
			t.Fatal(err)
		}
		if err := l.startSubcontainer(spec, testConfig(), "child", nil, nil, nil, nil, nil, nil); err == nil || !strings.Contains(err.Error(), "already registered") {
			t.Fatalf("duplicate registration: %v", err)
		}
		checkRefs(refs + 1)
		if err := l.destroySubcontainer("child"); err != nil {
			t.Fatal(err)
		}
		checkRefs(refs + 1)
	}
	// Exercise the successful join and normal process-entry teardown without
	// creating a task, which would take additional namespace references.
	if err := l.createSubcontainer("child", nil); err != nil {
		t.Fatal(err)
	}
	l.mu.Lock()
	ep := l.processes[execID{cid: "child"}]
	joined := l.acquirePIDNamespaceLocked(path)
	ep.pidns, ep.pidnsPath = joined, path
	l.mu.Unlock()
	if joined != ns {
		t.Fatal("child joined a different PID namespace")
	}
	checkRefs(refs + 2)
	if err := l.destroySubcontainer("child"); err != nil {
		t.Fatal(err)
	}
	checkRefs(refs + 1)
	if err := l.destroySubcontainer(l.sandboxID); err != nil {
		t.Fatal(err)
	}
	checkRefs(refs)
}
