// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package container

import (
	"encoding/json"
	"fmt"
	"os"
	"path"

	"gvisor.dev/gvisor/pkg/sentry/checkpoint"
	"gvisor.dev/gvisor/runsc/config"
	"gvisor.dev/gvisor/runsc/specutils"
)

// filestoresSidecarName is the name of the artifact manifest written by
// `runsc checkpoint --filestore-snapshot-dir` into the snapshot directory.
const filestoresSidecarName = "filestores.json"

// filestoreResourceID returns the checkpoint resource ID that identifies the
// filestore backing the mount at destination dest ("/" for the rootfs). It
// mirrors how the sentry names private MemoryFiles (boot/vfs.go
// configureRestore), so that sidecar entries can be matched to mounts by
// identity rather than by position.
//
// NOTE: for specs without an explicit container name, the sentry falls back
// to creation-order names ("__no_name_<n>"); only the first container of a
// sandbox is supported by this helper.
func (c *Container) filestoreResourceID(dest string) checkpoint.ResourceID {
	name := specutils.ContainerName(c.Spec)
	if len(name) == 0 {
		name = "__no_name_0"
	}
	return checkpoint.ResourceID{ContainerName: name, Path: dest}
}

// filestoreAdopter matches immutable artifacts to mounts by resource ID.
type filestoreAdopter struct {
	dir     string
	entries map[checkpoint.ResourceID]*checkpoint.FilestoreSidecarEntry
}

func newFilestoreAdopter(conf *config.Config, c *Container) (*filestoreAdopter, error) {
	a := &filestoreAdopter{
		dir: conf.FilestoreAdoptDir,
	}
	if !path.IsAbs(a.dir) {
		return nil, fmt.Errorf("filestore adopt directory %q must be an absolute path", a.dir)
	}
	data, err := os.ReadFile(path.Join(a.dir, filestoresSidecarName))
	if err != nil {
		return nil, fmt.Errorf("read filestore sidecar in %q: %w", a.dir, err)
	}
	var sc checkpoint.FilestoreSidecar
	if err := json.Unmarshal(data, &sc); err != nil {
		return nil, fmt.Errorf("failed to parse filestore sidecar %q: %w", path.Join(a.dir, filestoresSidecarName), err)
	}
	a.entries = make(map[checkpoint.ResourceID]*checkpoint.FilestoreSidecarEntry, len(sc.Filestores))
	for i := range sc.Filestores {
		e := &sc.Filestores[i]
		if e.Delta != nil {
			return nil, fmt.Errorf("filestore sidecar in %q describes a local delta; compose the complete artifact before restore", a.dir)
		}
		rid := checkpoint.ResourceID{ContainerName: e.ResourceContainer, Path: e.ResourcePath}
		if _, dup := a.entries[rid]; dup {
			return nil, fmt.Errorf("filestore sidecar in %q has duplicate entry for resource %+v", a.dir, rid)
		}
		a.entries[rid] = e
	}
	return a, nil
}

// adopt returns a verified, read-only descriptor. Only the caller's fresh
// anonymous overlay may be opened for writes.
func (a *filestoreAdopter) adopt(c *Container, dest string) (*os.File, error) {
	rid := c.filestoreResourceID(dest)
	e := a.entries[rid]
	if e == nil {
		return nil, fmt.Errorf("filestore sidecar in %q has no artifact for mount %q (resource %+v)", a.dir, dest, rid)
	}
	name := path.Join(a.dir, e.File)
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			f.Close()
		}
	}()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("filestore artifact %q is not a regular file", name)
	}
	if uint64(info.Size()) != e.SizeBytes {
		return nil, fmt.Errorf("filestore artifact %q has size %d, sidecar records %d", name, info.Size(), e.SizeBytes)
	}
	if e.Fingerprint != "" {
		fp, err := checkpoint.FingerprintFile(f)
		if err != nil {
			return nil, err
		}
		if fp != e.Fingerprint {
			return nil, fmt.Errorf("filestore artifact %q fingerprint mismatch", name)
		}
	}
	ok = true
	return f, nil
}

// filestoreSnapshotTargets returns the private backing files in FD order.
func (c *Container) filestoreSnapshotTargets() ([]checkpoint.ResourceID, error) {
	// Enumerate filestore mounts in the same order as createGoferFilestores
	// (root first, then spec mount order). Self-overlay filestores are a
	// named file inside the mount source, not an anonymous artifact; they
	// can be neither snapshotted as an artifact nor adopted, so reject at
	// checkpoint time (mirroring the restore-side guard) instead of
	// producing a snapshot directory that can never be restored.
	dests := []string{"/"}
	if rootfsConf := c.GoferMountConfs[0]; !rootfsConf.IsFilestorePresent() {
		dests = nil
	} else if rootfsConf.IsSelfBacked() {
		return nil, fmt.Errorf("--filestore-snapshot-dir supports anonymous filestores only (overlay2 'dir=' medium); the root mount uses the self overlay medium and its named filestore cannot be snapshotted for adoption")
	}
	mountIdx := 1 // first one is the root
	for _, m := range c.Spec.Mounts {
		if !specutils.HasMountConfig(m) {
			continue
		}
		if c.GoferMountConfs[mountIdx].IsFilestorePresent() {
			if c.GoferMountConfs[mountIdx].IsSelfBacked() {
				return nil, fmt.Errorf("--filestore-snapshot-dir supports anonymous filestores only (overlay2 'dir=' medium); mount %q uses the self overlay medium and its named filestore cannot be snapshotted for adoption", m.Destination)
			}
			dests = append(dests, m.Destination)
		}
		mountIdx++
	}
	targets := make([]checkpoint.ResourceID, 0, len(dests))
	for _, dest := range dests {
		targets = append(targets, c.filestoreResourceID(dest))
	}
	return targets, nil
}
