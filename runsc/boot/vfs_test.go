// Copyright 2021 The gVisor Authors.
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
	"os"
	"slices"
	"strings"
	"testing"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/fd"
	"gvisor.dev/gvisor/pkg/sentry/checkpoint"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/runsc/config"
	"gvisor.dev/gvisor/runsc/specutils"
)

func TestGetMountAccessType(t *testing.T) {
	const source = "foo"
	for _, tst := range []struct {
		name        string
		annotations map[string]string
		want        config.FileAccessType
	}{
		{
			name: "container=exclusive",
			annotations: map[string]string{
				MountPrefix + "mount1.source": source,
				MountPrefix + "mount1.type":   "bind",
				MountPrefix + "mount1.share":  "container",
			},
			want: config.FileAccessExclusive,
		},
		{
			name: "pod=shared",
			annotations: map[string]string{
				MountPrefix + "mount1.source": source,
				MountPrefix + "mount1.type":   "bind",
				MountPrefix + "mount1.share":  "pod",
			},
			want: config.FileAccessShared,
		},
		{
			name: "share=shared",
			annotations: map[string]string{
				MountPrefix + "mount1.source": source,
				MountPrefix + "mount1.type":   "bind",
				MountPrefix + "mount1.share":  "shared",
			},
			want: config.FileAccessShared,
		},
		{
			name: "default=shared",
			annotations: map[string]string{
				MountPrefix + "mount1.source": source + "mismatch",
				MountPrefix + "mount1.type":   "bind",
				MountPrefix + "mount1.share":  "container",
			},
			want: config.FileAccessShared,
		},
		{
			name: "tmpfs+container=exclusive",
			annotations: map[string]string{
				MountPrefix + "mount1.source": source,
				MountPrefix + "mount1.type":   "tmpfs",
				MountPrefix + "mount1.share":  "container",
			},
			want: config.FileAccessExclusive,
		},
		{
			name: "tmpfs+pod=exclusive",
			annotations: map[string]string{
				MountPrefix + "mount1.source": source,
				MountPrefix + "mount1.type":   "tmpfs",
				MountPrefix + "mount1.share":  "pod",
			},
			want: config.FileAccessExclusive,
		},
	} {
		t.Run(tst.name, func(t *testing.T) {
			spec := &specs.Spec{Annotations: tst.annotations}
			podHints, err := NewPodMountHints(spec)
			if err != nil {
				t.Fatalf("newPodMountHints failed: %v", err)
			}
			conf := &config.Config{FileAccessMounts: config.FileAccessShared}
			if got := getMountAccessType(conf, podHints.FindMount(source)); got != tst.want {
				t.Errorf("getMountAccessType(), got: %v, want: %v", got, tst.want)
			}
		})
	}
}

func TestGoferMountDataDirectFS(t *testing.T) {
	for _, tc := range []struct {
		name             string
		directFS         bool
		suppressDirectFS bool
		wantEnabled      bool
	}{
		{
			name:        "global on, not suppressed",
			directFS:    true,
			wantEnabled: true,
		},
		{
			name:             "global on, suppressed",
			directFS:         true,
			suppressDirectFS: true,
			wantEnabled:      false,
		},
		{
			name:             "global off, suppressed",
			directFS:         false,
			suppressDirectFS: true,
			wantEnabled:      false,
		},
		{
			name:        "global off, not suppressed",
			directFS:    false,
			wantEnabled: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conf := &config.Config{DirectFS: tc.directFS, HostFifo: config.HostFifoOpen}
			opts := goferMountData(7, config.FileAccessExclusive, conf, tc.suppressDirectFS)
			gotEnabled := slices.Contains(opts, "directfs")
			if gotEnabled != tc.wantEnabled {
				t.Errorf("directfs option present = %t, want %t (opts=%v)", gotEnabled, tc.wantEnabled, opts)
			}
		})
	}
}

func TestCgroupfsCPUDefaults(t *testing.T) {
	for _, tc := range []struct {
		name       string
		rawQuota   int64
		rawPeriod  int64
		wantQuota  int64
		wantPeriod int64
	}{
		{
			name:       "finite quota",
			rawQuota:   150000,
			rawPeriod:  100000,
			wantQuota:  150000,
			wantPeriod: 100000,
		},
		{
			name:       "unlimited quota keeps linux default",
			rawQuota:   -1,
			rawPeriod:  100000,
			wantQuota:  -1,
			wantPeriod: 100000,
		},
		{
			name:       "unset period falls back to linux default period",
			rawQuota:   -1,
			rawPeriod:  0,
			wantQuota:  -1,
			wantPeriod: 100000,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			defaults := cgroupfsCPUDefaults(tc.rawQuota, tc.rawPeriod)
			if got := defaults["cpu.cfs_quota_us"]; got != tc.wantQuota {
				t.Errorf("quota = %d, want %d", got, tc.wantQuota)
			}
			if got := defaults["cpu.cfs_period_us"]; got != tc.wantPeriod {
				t.Errorf("period = %d, want %d", got, tc.wantPeriod)
			}
		})
	}
}

func TestFindByResourceID(t *testing.T) {
	type testItem struct {
		id checkpoint.ResourceID
	}
	getID := func(item testItem) checkpoint.ResourceID {
		return item.id
	}

	m := map[checkpoint.ResourceID]testItem{
		{ContainerName: "c1", Path: "/data"}: {id: checkpoint.ResourceID{ContainerName: "c1", Path: "/data"}},
		{ContainerName: "", Path: "/shared"}: {id: checkpoint.ResourceID{ContainerName: "", Path: "/shared"}},
	}

	// Exact match.
	if got, ok, err := findByResourceID(m, checkpoint.ResourceID{ContainerName: "c1", Path: "/data"}, getID, "Test"); err != nil || !ok || got.id.Path != "/data" {
		t.Errorf("findByResourceID exact match got (%v, %v, %v), want ({c1, /data}, true, nil)", got, ok, err)
	}

	// Fallback match: query has empty container name, matches c1:/data unambiguously.
	if got, ok, err := findByResourceID(m, checkpoint.ResourceID{ContainerName: "", Path: "/data"}, getID, "Test"); err != nil || !ok || got.id.Path != "/data" {
		t.Errorf("findByResourceID fallback match got (%v, %v, %v), want ({c1, /data}, true, nil)", got, ok, err)
	}

	// Fallback match: query has container name c2, matches :/shared unambiguously.
	if got, ok, err := findByResourceID(m, checkpoint.ResourceID{ContainerName: "c2", Path: "/shared"}, getID, "Test"); err != nil || !ok || got.id.Path != "/shared" {
		t.Errorf("findByResourceID fallback match got (%v, %v, %v), want ({, /shared}, true, nil)", got, ok, err)
	}

	// Conflicting container names: query has c2 for /data, map only has c1. Should not match.
	if got, ok, err := findByResourceID(m, checkpoint.ResourceID{ContainerName: "c2", Path: "/data"}, getID, "Test"); err != nil || ok {
		t.Errorf("findByResourceID conflicting container got (%v, %v, %v), want zero, false, nil", got, ok, err)
	}

	// Ambiguous match: two containers have /multi, query has empty container name. Should error.
	ambiguousMap := map[checkpoint.ResourceID]testItem{
		{ContainerName: "c1", Path: "/multi"}: {id: checkpoint.ResourceID{ContainerName: "c1", Path: "/multi"}},
		{ContainerName: "c2", Path: "/multi"}: {id: checkpoint.ResourceID{ContainerName: "c2", Path: "/multi"}},
	}
	if got, ok, err := findByResourceID(ambiguousMap, checkpoint.ResourceID{ContainerName: "", Path: "/multi"}, getID, "Test"); err == nil || ok {
		t.Errorf("findByResourceID ambiguous match got (%v, %v, %v), want zero, false, error", got, ok, err)
	}
}

func TestRestoreMemberFilestores(t *testing.T) {
	for _, tc := range []struct {
		name                        string
		rootLazy, childLazy, donate bool
		extra                       int
		mount                       string
	}{
		{name: "lazy-root-adopt-child", rootLazy: true},
		{name: "adopt-root-lazy-child", childLazy: true},
		{name: "donated-root-no-clone-child", donate: true},
		{name: "donated-root-and-data", donate: true, mount: "/data"},
		{name: "wrong-data-resource", donate: true, mount: "/other"},
		{name: "missing-baseline", childLazy: true, extra: -1},
		{name: "extra-filestore", donate: true, extra: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			const contents = "original writable artifact"
			var raw []int
			open := func(path string, flags int) *fd.FD {
				n, err := unix.Open(path, flags|unix.O_CLOEXEC, 0600)
				if err != nil {
					t.Fatal(err)
				}
				raw = append(raw, n)
				return fd.New(n)
			}
			baseline := func() *fd.FD {
				return open(dir+"/base", unix.O_CREAT|unix.O_RDONLY)
			}
			member := func(name string, lazy bool) containerInfo {
				conf := testConfig()
				conf.FilestoreAdoptDir = dir
				conf.FilestoreLazyRestore = config.RestoreStandard
				if err := os.WriteFile(dir+"/"+name, []byte(contents), 0600); err != nil {
					t.Fatal(err)
				}
				stores := []*fd.FD{open(dir+"/"+name, unix.O_RDWR)}
				if lazy {
					conf.FilestoreLazyRestore = config.RestoreLazy
					stores = append(stores, baseline())
				}
				return containerInfo{
					cid: name, containerName: name, spec: &specs.Spec{Root: &specs.Root{}}, conf: conf,
					goferMountConfs: []specutils.GoferMountConf{{Lower: specutils.Lisafs, Upper: specutils.AnonOverlay}},
					goferFDs:        []*fd.FD{open("/dev/null", unix.O_RDONLY)}, goferFilestoreFDs: stores,
				}
			}
			l := &Loader{mountHints: &PodMountHints{}, root: member("root", tc.rootLazy)}
			child := member("child", tc.childLazy)
			r := restorer{containers: []*containerInfo{&l.root, &child}}
			if tc.donate {
				l.root.conf.FilestoreAdoptDir = ""
				r.filestoreBaselines = filestoreBaselines{{ContainerName: "root", Path: "/"}: baseline().ReleaseToFile("donated")}
			}
			if tc.mount != "" {
				root := &l.root
				root.spec.Mounts = []specs.Mount{{Destination: "/data", Source: dir, Type: "bind", Options: []string{"rbind", "rw"}}}
				root.goferMountConfs = append(root.goferMountConfs, specutils.GoferMountConf{Lower: specutils.NoneLower, Upper: specutils.AnonOverlay})
				root.goferFilestoreFDs = append(root.goferFilestoreFDs, open(dir+"/data", unix.O_CREAT|unix.O_RDWR))
				r.filestoreBaselines[checkpoint.ResourceID{ContainerName: "root", Path: tc.mount}] = open(dir+"/data-base", unix.O_CREAT|unix.O_RDONLY).ReleaseToFile("data-base")
			}
			switch tc.extra {
			case -1:
				child.goferFilestoreFDs[1].Close()
				child.goferFilestoreFDs = child.goferFilestoreFDs[:1]
			case 1:
				child.goferFilestoreFDs = append(child.goferFilestoreFDs, baseline())
			}
			rm := restoreMounts{fdmap: make(map[checkpoint.ResourceID]int), mfmap: make(map[checkpoint.ResourceID]*pgalloc.MemoryFile)}
			defer func() {
				for _, mf := range rm.mfmap {
					mf.Destroy()
				}
				for _, n := range rm.fdmap {
					unix.Close(n)
				}
			}()
			l.mu.Lock()
			err := r.configureRestoreMounts(l, &rm)
			l.mu.Unlock()
			if tc.extra != 0 || tc.mount == "/other" {
				want := "filestore FDs"
				if tc.mount == "/other" {
					want = "filestore baseline"
				}
				if err == nil || !strings.Contains(err.Error(), want) || len(rm.fdmap)+len(rm.mfmap) != 0 {
					t.Fatalf("expected rejection before transfer, got %v, %s", err, &rm)
				}
				for _, n := range raw {
					if _, err := unix.FcntlInt(uintptr(n), unix.F_GETFD, 0); err != unix.EBADF {
						t.Errorf("FD %d not closed: %v", n, err)
					}
				}
			} else if err != nil {
				t.Fatal(err)
			}
			if tc.mount == "/data" {
				mf := rm.mfmap[checkpoint.ResourceID{ContainerName: "root", Path: tc.mount}]
				if mf == nil || !mf.UsesLazyFilestore() || len(r.filestoreBaselines) != 0 {
					t.Fatal("missing lazy private data layer")
				}
			}
			for name, lazy := range map[string]bool{"root": tc.rootLazy || tc.donate, "child": tc.childLazy} {
				if tc.extra == 0 && tc.mount != "/other" {
					mf := rm.mfmap[checkpoint.ResourceID{ContainerName: name, Path: "/"}]
					if mf == nil || mf.UsesLazyFilestore() != lazy {
						t.Fatalf("%s: expected lazy=%t", name, lazy)
					}
					if lazy {
						continue
					}
				}
				if got, err := os.ReadFile(dir + "/" + name); err != nil || string(got) != contents {
					t.Errorf("%s artifact changed: %q, %v", name, got, err)
				}
			}
		})
	}
}

func TestGuestMemoryLimit(t *testing.T) {
	const key = specutils.AnnotationGuestMemoryLimit
	spec := &specs.Spec{Annotations: map[string]string{key: "8388608"}}
	if got, err := guestMemoryLimit(spec); err != nil || got != 8<<20 {
		t.Fatalf("annotation without OCI resources: got %d, %v", got, err)
	}
	host := int64(64 << 20)
	spec.Linux = &specs.Linux{Resources: &specs.LinuxResources{Memory: &specs.LinuxMemory{Limit: &host}}}
	if got, err := guestMemoryLimit(spec); err != nil || got != 8<<20 || host != 64<<20 {
		t.Fatalf("guest=%d, host=%d, err=%v", got, host, err)
	}
	for _, raw := range []string{"", "0", "1", "-1", "8MiB", "max", "9223372036854775807", "9223372036854775808"} {
		spec.Annotations[key] = raw
		if _, err := guestMemoryLimit(spec); err == nil {
			t.Errorf("accepted invalid guest limit %q", raw)
		}
	}
	delete(spec.Annotations, key)
	for _, limit := range []int64{-1, 0, 1, 8 << 20, 1 << 30} {
		host = limit
		got, err := guestMemoryLimit(spec)
		wantErr := limit == 1 // A positive limit smaller than one page is invalid.
		if (err != nil) != wantErr || (!wantErr && got != max(limit, 0)) {
			t.Errorf("OCI limit %d: got %d, %v", limit, got, err)
		}
	}
}
