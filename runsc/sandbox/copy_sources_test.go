// Copyright 2026 The gVisor Authors.
// SPDX-License-Identifier: Apache-2.0

package sandbox

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"gvisor.dev/gvisor/runsc/boot"
)

func TestCopySources(t *testing.T) {
	dir, work := t.TempDir(), t.TempDir()
	write := func(name, s string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(s), 0600); err != nil {
			t.Fatal(err)
		}
	}
	open := func(name string) *os.File {
		t.Helper()
		f, err := os.Open(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.Close() })
		return f
	}
	write("manifest.json", "manifest")
	digest := fmt.Sprintf("%x", sha256.Sum256([]byte("manifest")))
	h := boot.CheckpointHead{Generation: "G2", OriginGeneration: "G0", Digest: digest, OriginDigest: digest, Origin: true, Root: true}
	var spec = sourceSpec{Version: 1}
	d := open(".")
	for i, name := range []string{"pages.img", "filestore-0"} {
		write(name, "copy")
		write(name+".reader", "read")
		reader := open(name + ".reader")
		h.Files = append(h.Files, reader)
		rid, err := sourceIdentity(reader)
		if err != nil {
			t.Fatal(err)
		}
		cid, err := sourceIdentity(open(name))
		if err != nil {
			t.Fatal(err)
		}
		spec.Candidates = append(spec.Candidates, sourceCandidate{DirFD: int(d.Fd()), sourceBinding: sourceBinding{Role: name, Generation: []string{"G2", "G0"}[i], Digest: digest, Reader: rid, Copier: cid}})
	}
	h.Files = append(h.Files, h.Files[1])
	raw := func(s sourceSpec) string {
		b, err := json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	for _, bad := range []func(*sourceCandidate){
		func(c *sourceCandidate) { c.Role = "other" },
		func(c *sourceCandidate) { c.Generation = "G1" },
		func(c *sourceCandidate) { c.Digest = "bogus" },
		func(c *sourceCandidate) { c.Copier.Ino++ },
		func(c *sourceCandidate) { c.Reader.Dev++ },
		func(c *sourceCandidate) { c.DirFD = 2 },
		func(c *sourceCandidate) { c.DirFD = int(h.Files[0].Fd()) },
	} {
		s := sourceSpec{Version: 1, Candidates: append([]sourceCandidate(nil), spec.Candidates...)}
		bad(&s.Candidates[1])
		if _, _, err := bindSources(raw(s), dir, &h, nil); err == nil {
			t.Errorf("accepted invalid candidate %+v", s)
		}
	}
	receipts, aliases, err := bindSources(raw(spec), dir, &h, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range aliases {
		defer f.Close()
	}
	if len(aliases) != 2 {
		t.Fatalf("got %d aliases", len(aliases))
	}
	c := imageCopier{sources: aliases, stats: &copyStats{}}
	if err := writeImageFile(work, "out", func(dst *os.File) error { return c.copyAt(dst, h.Files[0], 0, 0, 4) }); err != nil {
		t.Fatal(err)
	}
	check := func(f *os.File, want string) {
		t.Helper()
		buf := make([]byte, 4)
		if _, err := f.ReadAt(buf, 0); err != nil || string(buf) != want {
			t.Fatalf("got %q %v, want %q", buf, err, want)
		}
	}
	check(h.Files[0], "read")
	out, err := os.ReadFile(filepath.Join(work, "out"))
	if err != nil || string(out) != "copy" {
		t.Fatalf("got %q %v", out, err)
	}
	if err := prepareStop(work, &h, "G3", receipts); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"origin", "parent"} {
		if _, err := os.Stat(filepath.Join(work, name)); !os.IsNotExist(err) {
			t.Fatalf("unexpected cold materialization: %s", name)
		}
	}
	if err := os.Mkdir(filepath.Join(work, "frozen"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(work, "frozen", "filestores.json"), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	s := Sandbox{}
	var restored boot.CheckpointHead
	defer restored.Close()
	opts := CheckpointOpts{CopySources: raw(spec)}
	if _, err := s.resumeStop(work, "id", dir, &opts, &restored); err != nil {
		t.Fatal(err)
	}
	if len(restored.Files) != 2 || opts.MemoryParent != "G2" || opts.MemoryGeneration != "G3" {
		t.Fatal("bad replay")
	}
	check(restored.Files[1], "copy")
	write("manifest.json", "replaced")
	if _, err := s.resumeStop(work, "id", dir, &opts, &boot.CheckpointHead{}); err == nil {
		t.Fatal("replayed from a replaced manifest")
	}
}
