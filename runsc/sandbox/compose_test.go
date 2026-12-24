// Copyright 2026 The gVisor Authors.
// SPDX-License-Identifier: Apache-2.0

package sandbox

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/sentry/checkpoint"
	"gvisor.dev/gvisor/runsc/boot"
)

func testImageFile(t *testing.T, data []byte) *os.File {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "img")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	if _, err := f.Write(data); err != nil {
		t.Fatal(err)
	}
	return f
}

func TestComposePages(t *testing.T) {
	page := func(b byte) []byte { return bytes.Repeat([]byte{b}, 4096) }
	head := boot.CheckpointHead{Generation: "parent", MainBytes: 8192}
	head.Files = []*os.File{testImageFile(t, append(page(1), page(2)...))}
	packed := testImageFile(t, append(page(3), page(4)...))
	delta := testImageFile(t, []byte(`{"generation":"next","parent":"parent","main_logical_bytes":12288,"inherited":[{"out_logical_off":0,"parent_pages_off":4096,"length":4096},{"out_logical_off":8192,"parent_pages_off":0,"length":4096}]}`))
	var st copyStats
	c := imageCopier{stats: &st}
	dst := testImageFile(t, nil)
	im := imageManifest{Generation: "next"}
	if err := c.pages(dst, packed, delta, &head, &im); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(dst.Name())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, bytes.Join([][]byte{page(2), page(3), page(1), page(4)}, nil)) || im.MainBytes != 12288 || st.Captured != 8192 || st.Inherited != 8192 {
		t.Fatal("incorrect main page layout or private tail")
	}
	head.MainBytes = 4096
	if err := c.pages(dst, packed, delta, &head, &im); err == nil {
		t.Fatal("accepted parent private tail")
	}
	head.Generation = "wrong"
	if err := c.pages(dst, packed, delta, &head, &im); err == nil {
		t.Fatal("accepted wrong generation")
	}
}

func TestRootOwnedHole(t *testing.T) {
	data := bytes.Repeat([]byte{7}, 3*4096)
	origin := testImageFile(t, data)
	var st unix.Stat_t
	if err := unix.Fstat(int(origin.Fd()), &st); err != nil {
		t.Fatal(err)
	}
	fp, err := checkpoint.FingerprintFile(origin)
	if err != nil {
		t.Fatal(err)
	}
	head := boot.CheckpointHead{Origin: true, OriginData: []checkpoint.FilestoreExtent{{Length: int64(len(data))}}}
	head.Files = []*os.File{origin}
	local := testImageFile(t, nil)
	if err := local.Truncate(st.Size); err != nil {
		t.Fatal(err)
	}
	root := checkpoint.FilestoreSidecarEntry{SizeBytes: uint64(len(data)), Fingerprint: fp, Delta: &checkpoint.FilestoreDelta{Frozen: &checkpoint.FrozenLayer{
		BaseSize: st.Size, BaseInode: st.Ino, BaseFingerprint: fp, SnapshotID: "current", LocalRanges: []checkpoint.FilestoreExtent{{Offset: 4096, Length: 4096}},
	}}}
	dst := testImageFile(t, nil)
	c := imageCopier{stats: &copyStats{}}
	if err := c.root(dst, local, &root, &head); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(dst.Name())
	if err != nil {
		t.Fatal(err)
	}
	clear(data[4096:8192])
	if !bytes.Equal(got, data) || root.Delta != nil {
		t.Fatal("owned hole inherited stale origin data")
	}
	for i := 0; i < 1024; i++ {
		c.recordData(int64(16384+i*8192), int64(20480+i*8192))
	}
	last := c.data[len(c.data)-1]
	if len(c.data) > boot.MaxDataRanges || last.Offset+last.Length != 20480+1023*8192 {
		t.Fatal("sparse range coarsening dropped data")
	}
}

func TestAutomaticPrivateNames(t *testing.T) {
	src := testImageFile(t, []byte("live"))
	pin := filepath.Join(t.TempDir(), "pin")
	if err := retainFiles(pin, []*os.File{src}); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(src.Name()); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(pin, filepath.Base(src.Name())))
	if err != nil || string(data) != "live" {
		t.Fatalf("lost retained content: %s, %v", data, err)
	}
}

func TestOneChangedPageInDenseUpper(t *testing.T) {
	data := bytes.Repeat([]byte{5}, 1024*1024)
	prior := testImageFile(t, data)
	head := boot.CheckpointHead{Root: true, Frozen: true}
	side := testImageFile(t, []byte(`{"filestores":[{"file":"filestore-0","resource_path":"/","size_bytes":1048576}]}`))
	head.Files = []*os.File{nil, prior, prior, side}
	clear(data[17*4096 : 18*4096])
	cur := testImageFile(t, data)
	fp, err := checkpoint.FingerprintFile(cur)
	if err != nil {
		t.Fatal(err)
	}
	root := checkpoint.FilestoreSidecarEntry{SizeBytes: uint64(len(data)), Fingerprint: fp}
	dst := testImageFile(t, nil)
	c := imageCopier{stats: &copyStats{}}
	if err := c.composeRoot(dst, cur, &root, &head); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(dst.Name())
	if err != nil || !bytes.Equal(got, data) {
		t.Fatal("wrong dense upper")
	}
	if c.stats.RootWritten > 4096 || c.stats.RootInherited != int64(len(data))-4096 {
		t.Fatalf("unexpected data movement: %+v", c.stats)
	}
}
