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

	"gvisor.dev/gvisor/pkg/sentry/checkpoint"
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
	h := boot.CheckpointHead{Generation: "G2", OriginGeneration: "G0", Digest: digest, OriginDigest: digest, Filestores: []checkpoint.ResourceID{{ContainerName: "c", Path: "/"}, {ContainerName: "c", Path: "/data"}}, OriginData: [][]checkpoint.FilestoreExtent{{}, {}}}
	var spec = sourceSpec{Version: 1}
	d := open(".")
	for i, name := range []string{"pages.img", "filestore-0", "filestore-1"} {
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
		spec.Candidates = append(spec.Candidates, sourceCandidate{DirFD: int(d.Fd()), sourceBinding: sourceBinding{Role: name, Generation: []string{"G2", "G0", "G0"}[i], Digest: digest, Reader: rid, Copier: cid}})
	}
	h.Files = append(h.Files, h.Files[1:]...)
	raw := func(s sourceSpec) string {
		b, err := json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	newAliases := func() map[*os.File]*os.File {
		files := make(map[*os.File]*os.File)
		t.Cleanup(func() {
			for _, f := range files {
				f.Close()
			}
		})
		return files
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
		candidate, err := parseSources(raw(s))
		if err != nil {
			continue
		}
		if _, err := candidate.bind(dir, &h, nil, newAliases()); err == nil {
			t.Errorf("accepted invalid candidate %+v", s)
		}
	}
	decoded, err := parseSources(raw(spec))
	if err != nil {
		t.Fatal(err)
	}
	aliases := newAliases()
	receipts, err := decoded.bind(dir, &h, nil, aliases)
	if err != nil {
		t.Fatal(err)
	}
	if len(aliases) != 3 {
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
	for _, name := range []string{"origin-0", "origin-1", "parent"} {
		if _, err := os.Stat(filepath.Join(work, name)); !os.IsNotExist(err) {
			t.Fatalf("unexpected cold materialization: %s", name)
		}
	}
	if err := armStop(work); err != nil {
		t.Fatal(err)
	}
	intent, err := pendingStop(work)
	if err != nil || intent == nil {
		t.Fatalf("read stop intent: %v, %v", intent, err)
	}
	var restored boot.CheckpointHead
	defer restored.Close()
	if err := intent.bind(work, dir, decoded, &restored, aliases); err != nil {
		t.Fatal(err)
	}
	if len(restored.Files) != 3 || restored.Generation != "G2" || intent.Generation != "G3" {
		t.Fatal("bad replay")
	}
	check(restored.Files[1], "copy")
	check(restored.Files[2], "copy")
	intent.Sources[1], intent.Sources[2] = intent.Sources[2], intent.Sources[1]
	if err := intent.bind(work, dir, decoded, &boot.CheckpointHead{}, newAliases()); err == nil {
		t.Fatal("accepted reordered stopping inputs")
	}
	intent.Sources[1], intent.Sources[2] = intent.Sources[2], intent.Sources[1]
	write("manifest.json", "replaced")
	if err := intent.bind(work, dir, decoded, &boot.CheckpointHead{}, newAliases()); err == nil {
		t.Fatal("replayed from a replaced manifest")
	}
}

func TestParentPageViews(t *testing.T) {
	// An advanced head is a file on the destination mount. Ordinary
	// reads must use the same generation in the separate read view.
	out, view := t.TempDir(), t.TempDir()
	const manifest = "published"
	id := func(f *os.File) sourceID {
		v, err := sourceIdentity(f)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	open := func(path string) *os.File {
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.Close() })
		return f
	}
	for dir, data := range map[string]string{out: "copy", view: "read"} {
		for name, content := range map[string]string{"pages.img": data, "manifest.json": manifest} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	old := open(filepath.Join(out, "pages.img"))
	ro := open(filepath.Join(view, "pages.img"))
	digest := fmt.Sprintf("%x", sha256.Sum256([]byte(manifest)))
	b := sourceBinding{Role: "pages.img", Generation: "G1", Digest: digest, Reader: id(old), Copier: id(old)}
	d := int(open(view).Fd())
	s := sourceSpec{Version: 1, VerifyDirFD: d, PageView: &pageView{DirFD: d, File: id(ro)}, Candidates: []sourceCandidate{{sourceBinding: b, DirFD: int(open(out).Fd())}}}
	check := func(replay []sourceBinding, ok bool) []sourceBinding {
		t.Helper()
		var h boot.CheckpointHead
		if replay == nil {
			h.Generation, h.Digest = "G1", digest
			h.Files = []*os.File{open(old.Name())}
		}
		defer h.Close()
		aliases := make(map[*os.File]*os.File)
		receipt, err := s.bind(out, &h, replay, aliases)
		for _, f := range aliases {
			defer f.Close()
		}
		if (err == nil) != ok {
			t.Fatalf("bind: %v, want success %t", err, ok)
		}
		if ok && (len(receipt) != 1 || receipt[0] != b || id(h.Files[0]) != id(ro) || id(aliases[h.Files[0]]) != id(old)) {
			t.Fatal("incorrect read, copy or receipt identity")
		}
		return receipt
	}
	replay := check(nil, true)
	check(replay, true)
	s.PageView.File.Ino++
	check(nil, false)
	s.PageView.File.Ino--
	if err := os.WriteFile(filepath.Join(view, "manifest.json"), []byte("different"), 0600); err != nil {
		t.Fatal(err)
	}
	check(replay, false)
}

func TestVerificationView(t *testing.T) {
	base := t.TempDir()
	dir, err := os.Open(base)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	path, err := os.MkdirTemp(base, ".runsc-publish-")
	if err != nil {
		t.Fatal(err)
	}
	dst, err := os.Create(filepath.Join(path, "filestore-0"))
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()
	if _, err := dst.WriteString("good"); err != nil {
		t.Fatal(err)
	}
	if _, err := parseSources(fmt.Sprintf(`{"Version":1,"VerifyDirFD":%d}`, dst.Fd())); err == nil {
		t.Fatal("accepted file as directory")
	}
	fp, err := checkpoint.FingerprintFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	entry := checkpoint.FilestoreSidecarEntry{File: "filestore-0", SizeBytes: 4, Fingerprint: fp}
	c := imageCopier{verifyDirFD: int(dir.Fd())}
	if err := c.verifyComposedRoot(dst, &entry); err != nil {
		t.Fatal(err)
	}
	if _, err := dst.WriteAt([]byte("oops"), 0); err != nil {
		t.Fatal(err)
	}
	if err := c.verifyComposedRoot(dst, &entry); err == nil {
		t.Fatal("accepted mismatched readback")
	}
	if err := os.Remove(dst.Name()); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/dev/null", dst.Name()); err != nil {
		t.Fatal(err)
	}
	if err := c.verifyComposedRoot(dst, &entry); err == nil {
		t.Fatal("accepted substituted symlink")
	}
}
