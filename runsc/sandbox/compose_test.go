// Copyright 2026 The gVisor Authors.
// SPDX-License-Identifier: Apache-2.0

package sandbox

import (
	"bytes"
	"encoding/json"
	"math/rand"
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
	out := t.TempDir()
	im := imageManifest{Generation: "next"}
	if err := c.pages(out, packed, delta, &head, &im, true); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(out, "pages.img"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, bytes.Join([][]byte{page(2), page(3), page(1), page(4)}, nil)) || im.MainBytes != 12288 || st.Captured != 8192 || st.Inherited != 8192 {
		t.Fatal("incorrect main page layout or private tail")
	}
	head.MainBytes = 4096
	if err := c.pages(t.TempDir(), packed, delta, &head, &im, true); err == nil {
		t.Fatal("accepted parent private tail")
	}
	head.Generation = "wrong"
	if err := c.pages(t.TempDir(), packed, delta, &head, &im, true); err == nil {
		t.Fatal("accepted wrong generation")
	}
}

func TestPageBatch(t *testing.T) {
	const p = checkpointPageSize
	runs := make([]pageRun, 200)
	for i := range runs {
		off := 2 * int64(i) * p
		runs[i] = pageRun{Out: off, Old: off + p, Size: p}
	}
	check := func(runs []pageRun, want int) {
		t.Helper()
		n, gaps := pageBatch(runs, true)
		if n != want || gaps != int64(want-1)*p {
			t.Errorf("pageBatch = (%d, %d), want %d runs with one-page gaps", n, gaps, want)
		}
	}
	check(runs, 128) // one bounded window, nonzero translation
	check(runs[:63], 1)
	runs[80].Old += p
	check(runs, 128) // source offsets can change within a window
	runs[30].Old -= p
	check(runs, 128)
	for i := range runs {
		off := 16 * int64(i) * p
		runs[i] = pageRun{Out: off, Old: off, Size: 15 * p}
	}
	check(runs, 1) // sparse writes
	if n, _ := pageBatch(runs, false); n != 1 {
		t.Fatalf("batched %d sparse runs across devices", n)
	}
}

// Model a 200 MiB stream using just its offsets. Removing a page range
// every few runs must not split a dense window into short writes.
func TestPageBatchLargeStream(t *testing.T) {
	const p = checkpointPageSize
	runs := make([]pageRun, 3200)
	for i := range runs {
		off := int64(i) * 16 * p
		runs[i] = pageRun{Out: off, Old: off, Size: 8 * p}
		if i%32 == 8 {
			runs[i].Out -= 8 * p
		}
	}
	for len(runs) > 0 {
		n, gaps := pageBatch(runs, false)
		if n != 64 || gaps != 63*8*p {
			t.Fatalf("batch at %d = (%d, %d), want 64 runs and %d packed bytes", runs[0].Out, n, gaps, 63*8*p)
		}
		runs = runs[n:]
	}
}

func TestPageBatchDensity(t *testing.T) {
	const p = checkpointPageSize
	// One leading packed page and eight clean pages. Two adjacent
	// output pages come from non-contiguous locations in the parent.
	var runs []pageRun
	for i, off := range []int64{1, 10, 19, 28, 29, 38, 47, 56} {
		runs = append(runs, pageRun{Out: off * p, Old: int64(7-i) * p, Size: p})
	}
	if n, _ := pageBatch(runs[:7], false); n != 1 {
		t.Fatalf("batched %d isolated runs", n)
	}
	if n, _ := pageBatch(runs, true); n != 1 {
		t.Fatalf("batched %d same-device runs", n)
	}
	// Adding a long clean suffix must not dilute an eligible prefix.
	runs = append(runs, pageRun{Out: 65 * p, Old: 8 * p, Size: 512 * p})
	n, gaps := pageBatch(runs, false)
	if n != 8 || gaps != 48*p {
		t.Fatalf("batch = (%d, %d)", n, gaps)
	}
	old := make([]byte, 8*p)
	changes := make([]byte, gaps+2*p)
	rng := rand.New(rand.NewSource(777))
	rng.Read(old)
	rng.Read(changes)
	src := testImageFile(t, old)
	dst := testImageFile(t, nil)
	c := imageCopier{stats: &copyStats{}}
	if err := c.writePageBatch(dst, src, testImageFile(t, changes), runs[:n], 0, p, gaps+p); err != nil {
		t.Fatal(err)
	}
	want := append([]byte(nil), changes[p:2*p]...)
	off := 2 * p
	for i, r := range runs[:n] {
		if i > 0 && i != 4 {
			want = append(want, changes[off:off+8*p]...)
			off += 8 * p
		}
		want = append(want, old[r.Old:r.Old+p]...)
	}
	got, err := os.ReadFile(dst.Name())
	if err != nil || !bytes.Equal(got, want) || len(c.buf) != len(want) {
		t.Fatalf("incorrect in-place assembly, length %d, buffer %d, error %v", len(got), len(c.buf), err)
	}
}

// Exercise both ordinary range copies and dense windows, including a
// translation change, unequal gaps and a private tail outside the main stream.
func TestComposeFragmentedPages(t *testing.T) {
	const p = checkpointPageSize
	old := make([]byte, 1024*p)
	want := make([]byte, len(old)+2*p)
	rng := rand.New(rand.NewSource(269))
	rng.Read(old)
	rng.Read(want)
	d := pageDelta{Generation: "next", Parent: "prev", Main: int64(len(old))}
	var packed []byte
	var end int64
	add := func(out, src, size int64) {
		d.Runs = append(d.Runs, pageRun{Out: out, Old: src, Size: size})
		packed = append(packed, want[end:out]...)
		copy(want[out:out+size], old[src:src+size])
		end = out + size
	}
	add(p, 0, 100*p)
	for i := int64(0); i < 256; i++ {
		off := (128 + 3*i) * p
		add(off, off+(1-i/128)*p, (1+i%2)*p)
	}
	add(900*p, 910*p, 100*p)
	packed = append(packed, want[end:]...)
	raw, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	side := testImageFile(t, raw)
	input := testImageFile(t, packed)
	reader := testImageFile(t, old)
	parent := testImageFile(t, old[:100*p])
	head := boot.CheckpointHead{Generation: "prev", MainBytes: d.Main, Files: []*os.File{reader}}
	compose := func(dir string) (*imageManifest, error) {
		im := &imageManifest{Generation: d.Generation}
		c := imageCopier{sources: map[*os.File]*os.File{reader: parent}, stats: &im.Stats}
		return im, c.pages(dir, input, side, &head, im, false)
	}
	// A failed parent read must not consume the packed stream.
	if err := reader.Truncate(200 * p); err != nil {
		t.Fatal(err)
	}
	if _, err := compose(t.TempDir()); err == nil {
		t.Fatal("accepted truncated parent")
	}
	if _, err := reader.WriteAt(old, 0); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	im, err := compose(dir)
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(dir, "pages.img"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) || im.PagesBytes != int64(len(want)) || im.Stats.Captured != int64(len(packed)) || im.Stats.Inherited != int64(len(want)-len(packed)) {
		t.Fatalf("incorrect page layout or accounting: %+v", im)
	}
}

// root exercises the one-mount case of the same composition path.
func (c *imageCopier) root(dst, local *os.File, entry *checkpoint.FilestoreSidecarEntry, head *boot.CheckpointHead) error {
	bases, err := previousRoots(head, []checkpoint.ResourceID{{ContainerName: "c", Path: "/"}})
	if err != nil {
		return err
	}
	return c.composeRoot(dst, local, entry, bases[0])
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
	head := boot.CheckpointHead{OriginData: [][]checkpoint.FilestoreExtent{{{Length: int64(len(data))}}}}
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

func TestFrozenMountIdentity(t *testing.T) {
	targets := []checkpoint.ResourceID{{ContainerName: "c", Path: "/"}, {ContainerName: "c", Path: "/data"}}
	// Resource order can differ from the order in the sidecar.
	entries := []checkpoint.FilestoreSidecarEntry{
		{File: "filestore-1", ResourcePath: "/data", ResourceContainer: "c"},
		{File: "filestore-0", ResourcePath: "/", ResourceContainer: "c"},
	}
	load := func() ([]checkpoint.FilestoreSidecarEntry, error) {
		data, err := checkpoint.MarshalFilestoreSidecar(entries)
		if err != nil {
			t.Fatal(err)
		}
		return readFrozen(testImageFile(t, data), targets)
	}
	if got, err := load(); err != nil || got[0].ResourcePath != "/" || got[1].ResourcePath != "/data" {
		t.Fatalf("read frozen mounts: %v, %v", got, err)
	}
	for _, bad := range []checkpoint.FilestoreSidecarEntry{
		entries[1],
		{File: "filestore-1", ResourcePath: "/data", ResourceContainer: "other"},
		{File: "filestore-1", ResourcePath: "/wrong", ResourceContainer: "c"},
		{File: "filestore-0", ResourcePath: "/data", ResourceContainer: "c"},
		{File: "../filestore-1", ResourcePath: "/data", ResourceContainer: "c"},
	} {
		entries[0] = bad
		if _, err := load(); err == nil {
			t.Fatalf("accepted %+v", bad)
		}
	}
}

func TestRootCopySourceAfterLazyRestore(t *testing.T) {
	const page = 4096
	base := bytes.Repeat([]byte{7}, 6*page)
	origin := testImageFile(t, base)
	var st unix.Stat_t
	if err := unix.Fstat(int(origin.Fd()), &st); err != nil {
		t.Fatal(err)
	}
	fingerprint := func(f *os.File) string {
		t.Helper()
		fp, err := checkpoint.FingerprintFile(f)
		if err != nil {
			t.Fatal(err)
		}
		return fp
	}
	entry := func(data []byte, local ...checkpoint.FilestoreExtent) checkpoint.FilestoreSidecarEntry {
		return checkpoint.FilestoreSidecarEntry{
			File: "filestore-0", ResourceContainer: "c", ResourcePath: "/", SizeBytes: uint64(len(data)),
			Fingerprint: fingerprint(testImageFile(t, data)),
			Delta: &checkpoint.FilestoreDelta{Frozen: &checkpoint.FrozenLayer{
				SnapshotID: "frozen", BaseInode: st.Ino, BaseSize: st.Size,
				BaseFingerprint: fingerprint(origin), LocalRanges: local,
			}},
		}
	}
	// The previous upper owns one data page and one cleared page.
	old := bytes.Clone(base)
	old[page] = 42
	clear(old[3*page : 4*page])
	upper := testImageFile(t, nil)
	if err := upper.Truncate(st.Size); err != nil {
		t.Fatal(err)
	}
	if _, err := upper.WriteAt(old[page:2*page], page); err != nil {
		t.Fatal(err)
	}
	data := checkpoint.FilestoreExtent{Offset: page, Length: page}
	hole := checkpoint.FilestoreExtent{Offset: 3 * page, Length: page}
	head := boot.CheckpointHead{
		Filestores: []checkpoint.ResourceID{{ContainerName: "c", Path: "/"}}, Frozen: true,
		Generation: "G1", OriginGeneration: "G0",
		OriginData: [][]checkpoint.FilestoreExtent{{{Length: st.Size}}},
	}
	setHead := func(image []byte) {
		t.Helper()
		side, err := checkpoint.MarshalFilestoreSidecar([]checkpoint.FilestoreSidecarEntry{entry(image, data, hole)})
		if err != nil {
			t.Fatal(err)
		}
		head.Files = []*os.File{testImageFile(t, nil), testImageFile(t, image), upper, testImageFile(t, side), origin}
	}
	setHead(old)
	check := func(path string, want []byte) {
		t.Helper()
		got, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("incorrect root %s: %v", path, err)
		}
	}
	t.Run("head-for-all-shared-gaps", func(t *testing.T) {
		// The origin remains readable for validation, but any attempt to
		// copy from its publication alias will fail with a short read.
		c := imageCopier{stats: &copyStats{}, sources: map[*os.File]*os.File{origin: testImageFile(t, nil)}}
		next := bytes.Clone(old)
		next[page]++
		cur := testImageFile(t, nil)
		if err := cur.Truncate(st.Size); err != nil {
			t.Fatal(err)
		}
		if _, err := cur.WriteAt(next[page:2*page], page); err != nil {
			t.Fatal(err)
		}
		dst := testImageFile(t, nil)
		e := entry(next, data, hole)
		if err := c.root(dst, cur, &e, &head); err != nil {
			t.Fatal(err)
		}
		check(dst.Name(), next)
		if c.stats.RootInherited != 4*page || c.stats.RootWritten != page {
			t.Fatalf("unexpected source accounting: %+v", c.stats)
		}
	})
	t.Run("old-ownership-and-growth", func(t *testing.T) {
		// G1 was shorter. Neither its private data, its cleared page nor
		// its missing tail can supply the original bytes.
		setHead(old[:5*page])
		dst := testImageFile(t, nil)
		e := entry(base)
		c := imageCopier{stats: &copyStats{}}
		if err := c.root(dst, testImageFile(t, make([]byte, len(base))), &e, &head); err != nil {
			t.Fatal(err)
		}
		check(dst.Name(), base)
		work := t.TempDir()
		if err := prepareStop(work, &head, "G2", nil); err != nil {
			t.Fatal(err)
		}
		check(filepath.Join(work, "origin-0"), base)
	})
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

func TestStandaloneStopInputs(t *testing.T) {
	for _, unlinked := range []bool{false, true} {
		work := t.TempDir()
		parent := testImageFile(t, bytes.Repeat([]byte{1}, 8192))
		origin := testImageFile(t, bytes.Repeat([]byte{2}, 4096))
		head := boot.CheckpointHead{Generation: "G1", MainBytes: 4096, Filestores: []checkpoint.ResourceID{{ContainerName: "c", Path: "/"}},
			OriginData: [][]checkpoint.FilestoreExtent{{{Length: 4096}}}}
		head.Files = []*os.File{parent, origin, origin}
		replace := func() {
			t.Helper()
			for _, f := range []*os.File{parent, origin} {
				if err := os.Remove(f.Name()); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(f.Name(), []byte("reused"), 0600); err != nil {
					t.Fatal(err)
				}
			}
		}
		if unlinked {
			replace()
		}
		if err := prepareStop(work, &head, "G2", nil); err != nil {
			t.Fatal(err)
		}
		if err := armStop(work); err != nil {
			t.Fatal(err)
		}
		if !unlinked {
			replace()
		}
		intent, err := pendingStop(work)
		if err != nil || intent == nil || (intent.ParentLink == nil) != unlinked || (intent.Origins[0].Link == nil) != unlinked {
			t.Fatalf("unlinked=%t: intent=%+v err=%v", unlinked, intent, err)
		}
		var replay boot.CheckpointHead
		defer replay.Close()
		if err := intent.bind(work, "", sourceSpec{}, &replay, nil); err != nil {
			t.Fatal(err)
		}
		for i, f := range replay.Files {
			b := make([]byte, 4096)
			if _, err := f.ReadAt(b, 0); err != nil || !bytes.Equal(b, bytes.Repeat([]byte{byte(i + 1)}, len(b))) {
				t.Fatalf("wrong input %d after replay: %v", i, err)
			}
		}
		if !unlinked {
			path := filepath.Join(work, "parent")
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, make([]byte, 8192), 0600); err != nil {
				t.Fatal(err)
			}
			if err := intent.bind(work, "", sourceSpec{}, &boot.CheckpointHead{}, nil); err == nil {
				t.Fatal("accepted replacement link with same size")
			}
		}
	}
}

func TestOneChangedPageInDenseUpper(t *testing.T) {
	data := bytes.Repeat([]byte{5}, 1024*1024)
	prior := testImageFile(t, data)
	head := boot.CheckpointHead{Frozen: true}
	side := testImageFile(t, []byte(`{"filestores":[{"file":"filestore-0","resource_path":"/","resource_container":"c","size_bytes":1048576}]}`))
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
	if err := c.root(dst, cur, &root, &head); err != nil {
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

func TestFragmentedRootOverlay(t *testing.T) {
	// More alternating runs than fit in one batch. The read descriptor
	// must not be used in place of the publication alias.
	const page = 4096
	data := bytes.Repeat([]byte{7}, 1027*page)
	parent := testImageFile(t, data)
	alias := testImageFile(t, nil)
	local := testImageFile(t, nil)
	for i := 1; i < 1027; i += 2 {
		data[i*page] = 42
	}
	if _, err := local.Write(data); err != nil {
		t.Fatal(err)
	}
	side := testImageFile(t, []byte(`{"filestores":[{"file":"filestore-0","resource_path":"/","resource_container":"c","size_bytes":4206592}]}`))
	head := boot.CheckpointHead{Frozen: true}
	head.Files = []*os.File{nil, alias, parent, side}
	c := imageCopier{stats: &copyStats{}, sources: map[*os.File]*os.File{alias: parent}}
	fp, err := checkpoint.FingerprintFile(local)
	if err != nil {
		t.Fatal(err)
	}
	e := checkpoint.FilestoreSidecarEntry{SizeBytes: uint64(len(data)), Fingerprint: fp}
	dst := testImageFile(t, nil)
	if err := c.root(dst, local, &e, &head); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(dst.Name())
	if err != nil || !bytes.Equal(got, data) || c.stats.RootWritten != 513*page || c.stats.RootInherited != 514*page {
		t.Fatalf("wrong fragmented root: stats=%+v, err=%v", c.stats, err)
	}
}

func TestRootRunsRespectHolesAndSourceChanges(t *testing.T) {
	const page = 4096
	head := testImageFile(t, bytes.Repeat([]byte{1}, 7*page))
	origin := testImageFile(t, bytes.Repeat([]byte{2}, 7*page))
	local := testImageFile(t, bytes.Repeat([]byte{3}, 7*page))
	dst := testImageFile(t, nil)
	c := imageCopier{stats: &copyStats{}}
	runs := []rootRun{
		{head, 0, page}, {local, page, 2 * page}, {head, 2 * page, 3 * page},
		{head, 4 * page, 5 * page}, {local, 5 * page, 6 * page}, {origin, 6 * page, 7 * page},
	}
	if err := c.copyRootRuns(dst, local, runs); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, page)
	for i, b := range []byte{1, 3, 1, 0, 1, 3, 2} {
		if _, err := dst.ReadAt(buf, int64(i*page)); err != nil || !bytes.Equal(buf, bytes.Repeat([]byte{b}, page)) {
			t.Fatalf("wrong data at page %d: %v", i, err)
		}
	}
	if err := origin.Truncate(6 * page); err != nil {
		t.Fatal(err)
	}
	if err := c.copyRootRuns(testImageFile(t, nil), local, runs); err == nil {
		t.Fatal("accepted truncated origin")
	}
}

func TestFrozenMapAcrossBatches(t *testing.T) {
	// Force holes between written pages, even with contiguous allocation.
	const stride = 128 << 10
	f := testImageFile(t, nil)
	written := 0
	for _, count := range []int{511, 512, 513, 1025} {
		for ; written < count; written++ {
			if _, err := f.WriteAt([]byte{1}, int64(written*stride)); err != nil {
				t.Fatal(err)
			}
		}
		next := frozenMap(f)
		seen := 0
		for e, ok := next(); ok; e, ok = next() {
			if e.Logical <= uint64(seen*stride) && uint64(seen*stride) < e.Logical+e.Length {
				seen++
			}
		}
		if count == 511 && seen == 0 {
			t.Skip("FIEMAP unavailable")
		}
		if seen != count {
			t.Fatalf("FIEMAP covered %d of %d separated writes", seen, count)
		}
	}
}

func TestIntersectFrozen(t *testing.T) {
	cursor := func(extents []frozenExtent) nextExtent {
		return func() (frozenExtent, bool) {
			if len(extents) == 0 {
				return frozenExtent{}, false
			}
			e := extents[0]
			extents = extents[1:]
			return e, true
		}
	}
	a := []frozenExtent{{Logical: 0, Physical: 8192, Length: 16384, Flags: extentShared | extentLast}}
	b := []frozenExtent{{Logical: 4096, Physical: 12288, Length: 4096, Flags: extentShared}, {Logical: 8192, Physical: 32768, Length: 4096, Flags: extentShared}, {Logical: 12288, Physical: 20480, Length: 4096, Flags: extentShared | extentLast}}
	found := intersectFrozen(cursor(a), cursor(b))
	if len(found) != 2 || found[0] != (frozenSpan{4096, 8192}) || found[1] != (frozenSpan{12288, 16384}) {
		t.Fatalf("intersection: %v", found)
	}
	for _, flags := range []uint32{0, extentLast, extentShared | 0x800, extentShared | 0x2, extentShared | 0x80000000} {
		a[0].Flags = flags
		if len(intersectFrozen(cursor(a), cursor(b))) != 0 || len(intersectFrozen(cursor(b), cursor(a))) != 0 {
			t.Errorf("accepted flags %#x", flags)
		}
	}
	a[0].Flags = extentShared
	a[0].Physical = 0
	if len(intersectFrozen(cursor(a), cursor(a))) != 0 {
		t.Error("accepted missing physical address")
	}
}

func TestFrozenCopyAndPrivateWrite(t *testing.T) {
	data := bytes.Repeat([]byte{7}, 1<<20)
	before := testImageFile(t, data)
	after := testImageFile(t, nil)
	if _, _, err := checkpoint.CopySparse(after, before); err != nil {
		t.Fatal(err)
	}
	const changed = 17 * 4096
	if _, err := after.WriteAt([]byte{9}, changed); err != nil {
		t.Fatal(err)
	}
	shared := sharedFrozen(after, before)
	for _, s := range shared {
		if s.start <= changed && s.end > changed {
			t.Fatal("changed page classified as shared")
		}
	}
	fp, err := checkpoint.FingerprintFile(after)
	if err != nil {
		t.Fatal(err)
	}
	side := testImageFile(t, []byte(`{"filestores":[{"file":"filestore-0","resource_path":"/","resource_container":"c","size_bytes":1048576}]}`))
	head := boot.CheckpointHead{Frozen: true}
	head.Files = []*os.File{nil, before, before, side}
	root := checkpoint.FilestoreSidecarEntry{SizeBytes: uint64(len(data)), Fingerprint: fp}
	dst := testImageFile(t, nil)
	c := imageCopier{stats: &copyStats{}}
	if err := c.root(dst, after, &root, &head); err != nil {
		t.Fatal(err)
	}
	if c.stats.RootShared+c.stats.RootCompared != int64(len(data)) || c.stats.RootWritten != 4096 || len(shared) > 0 && c.stats.RootShared == 0 {
		t.Fatalf("wrong reuse accounting: %+v", c.stats)
	}
	data[changed] = 9
	if got, err := os.ReadFile(dst.Name()); err != nil || !bytes.Equal(got, data) {
		t.Fatal("lost private write")
	}
}

func TestFullStreamPublication(t *testing.T) {
	for _, online := range []bool{true, false} {
		data := bytes.Repeat([]byte{7}, 8192)
		stream := testImageFile(t, data)
		delta := testImageFile(t, []byte(`{"generation":"first","main_logical_bytes":4096}`))
		m := imageManifest{Generation: "first"}
		out := t.TempDir()
		c := imageCopier{stats: &m.Stats}
		if err := c.pages(out, stream, delta, &boot.CheckpointHead{}, &m, online); err != nil {
			t.Fatal(err)
		}
		dest := filepath.Join(out, "pages.img")
		got, err := os.ReadFile(dest)
		if err != nil || !bytes.Equal(got, data) || m.PagesBytes != 8192 || m.MainBytes != 4096 {
			t.Fatalf("wrong full stream: %+v", m)
		}
		_, err = os.Stat(stream.Name())
		if !online && (err != nil || m.Stats.Moved != 0) {
			t.Fatal("stopping replay lost its capture")
		}
		if m.Stats.Moved > 0 && (!os.IsNotExist(err) || m.Stats.Moved != 8192) {
			t.Fatal("incorrect online move")
		}
		other := testImageFile(t, []byte("must not overwrite"))
		info, err := other.Stat()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := moveCapture(other, info, dest); err == nil {
			t.Fatal("destination replaced")
		}
	}
}

// Compare against an independent dense byte model. Unowned bytes in the
// upper are deliberately poisoned. An owned hole must hide nonzero base data.
func TestComposeMixedOwnership(t *testing.T) {
	const page = 4096
	const size = 64 * page
	rng := rand.New(rand.NewSource(24))
	for trial := 0; trial < 24; trial++ {
		base := make([]byte, size)
		rng.Read(base)
		origin := testImageFile(t, base)
		info, err := checkpoint.FingerprintFile(origin)
		if err != nil {
			t.Fatal(err)
		}
		var st unix.Stat_t
		if err := unix.Fstat(int(origin.Fd()), &st); err != nil {
			t.Fatal(err)
		}
		expected := bytes.Clone(base)
		local := testImageFile(t, nil)
		if err := local.Truncate(size); err != nil {
			t.Fatal(err)
		}
		layer := &checkpoint.FrozenLayer{BaseSize: size, BaseInode: st.Ino, BaseFingerprint: info, SnapshotID: "current"}
		for off := 0; off < size; off += page {
			chunk := expected[off : off+page]
			switch rng.Intn(3) {
			case 0:
				if _, err := local.WriteAt([]byte{base[off] ^ 0xff}, int64(off)); err != nil {
					t.Fatal(err)
				}
				continue
			case 1:
				clear(chunk)
			case 2:
				rng.Read(chunk)
				if _, err := local.WriteAt(chunk, int64(off)); err != nil {
					t.Fatal(err)
				}
			}
			layer.LocalRanges = append(layer.LocalRanges, checkpoint.FilestoreExtent{Offset: int64(off), Length: page})
		}
		head := boot.CheckpointHead{OriginData: [][]checkpoint.FilestoreExtent{{{Length: size}}}}
		head.Files = []*os.File{origin}
		fp, err := checkpoint.FingerprintFile(testImageFile(t, expected))
		if err != nil {
			t.Fatal(err)
		}
		root := checkpoint.FilestoreSidecarEntry{SizeBytes: size, Fingerprint: fp, Delta: &checkpoint.FilestoreDelta{Frozen: layer}}
		dst := testImageFile(t, nil)
		c := imageCopier{stats: &copyStats{}}
		if err := c.root(dst, local, &root, &head); err != nil {
			t.Fatalf("trial %d: %v", trial, err)
		}
		if got, err := os.ReadFile(dst.Name()); err != nil || !bytes.Equal(got, expected) {
			t.Fatalf("trial %d: composed file differs from model (err=%v)", trial, err)
		}
	}
}

func TestStoppedReplayVerifiesImageBeforeCleanup(t *testing.T) {
	work, dest := t.TempDir(), t.TempDir()
	staged := filepath.Join(dest, ".pending")
	if err := os.Mkdir(staged, 0700); err != nil {
		t.Fatal(err)
	}
	im := imageManifest{Version: boot.ImageVersion, Generation: "new", MainBytes: 4096, PagesBytes: 4096, StateBytes: 1, MetaBytes: 1}
	final := filepath.Join(dest, automaticDir)
	for _, name := range []string{"checkpoint.img", "pages_meta.img", "pages.img"} {
		if err := os.WriteFile(filepath.Join(staged, name), []byte{42}, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := publishImage(staged, final, &im, &boot.CheckpointHead{}); err != nil {
		t.Fatal(err)
	}
	if err := finishStoppedImage(dest, work, "new", nil, 0); err == nil {
		t.Fatal("accepted truncated RAM image")
	}
	if err := os.Truncate(filepath.Join(final, "pages.img"), 4096); err != nil {
		t.Fatal(err)
	}
	if err := finishStoppedImage(dest, work, "previous", nil, 0); err == nil {
		t.Fatal("accepted stale generation")
	}
	// A retained verification FD can still see the original directory
	// after the publisher's path has been reused for another image.
	ro, err := openImageDir(dest)
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	other := t.TempDir()
	if err := os.Mkdir(filepath.Join(other, automaticDir), 0700); err != nil {
		t.Fatal(err)
	}
	if err := finishStoppedImage(other, work, "new", nil, int(ro.Fd())); err == nil {
		t.Fatal("accepted an empty publication through a stale verification view")
	}
	// A complete replacement can have identical file sizes.
	otherImage := filepath.Join(other, automaticDir)
	for _, name := range []string{"checkpoint.img", "pages_meta.img", "pages.img", "manifest.json"} {
		data, err := os.ReadFile(filepath.Join(final, name))
		if err != nil {
			t.Fatal(err)
		}
		if name == "manifest.json" {
			data = bytes.Replace(data, []byte(`"new"`), []byte(`"old"`), 1)
		}
		if err := os.WriteFile(filepath.Join(otherImage, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := finishStoppedImage(other, work, "new", nil, int(ro.Fd())); err == nil {
		t.Fatal("accepted a different publication with the same member sizes")
	}
	manifest, err := os.ReadFile(filepath.Join(final, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(otherImage, "manifest.json"), manifest, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(filepath.Join(otherImage, "pages.img"), 1); err != nil {
		t.Fatal(err)
	}
	if err := finishStoppedImage(other, work, "new", nil, int(ro.Fd())); err == nil {
		t.Fatal("accepted a truncated replacement")
	}
	if _, err := os.Stat(work); err != nil {
		t.Fatalf("lost retry material: %v", err)
	}
	if err := os.Truncate(filepath.Join(otherImage, "pages.img"), 4096); err != nil {
		t.Fatal(err)
	}
	// Independent clients need not expose the same inode numbers.
	if err := finishStoppedImage(other, work, "new", nil, int(ro.Fd())); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(work); !os.IsNotExist(err) {
		t.Fatalf("stale work after recovery: %v", err)
	}
}

func TestStopDispatchBoundary(t *testing.T) {
	for _, stage := range []string{"preparing", "prepared", "armed", "missing-intent"} {
		t.Run(stage, func(t *testing.T) {
			work := t.TempDir()
			raw := filepath.Join(work, "capture")
			if err := os.Mkdir(raw, 0700); err != nil {
				t.Fatal(err)
			}
			if stage != "preparing" {
				if err := prepareStop(work, &boot.CheckpointHead{}, "G0", nil); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(raw, "checkpoint.img"), nil, 0600); err != nil {
					t.Fatal(err)
				}
			}
			switch stage {
			case "armed":
				if err := armStop(work); err != nil {
					t.Fatal(err)
				}
			case "missing-intent":
				if err := os.WriteFile(filepath.Join(raw, "checkpoint.img"), []byte("core"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			intent, err := pendingStop(work)
			if (err != nil) != (stage == "missing-intent") || (intent != nil) != (stage == "armed") {
				t.Fatalf("pendingStop = %+v, %v", intent, err)
			}
			_, err = os.Stat(work)
			if stage == "armed" || stage == "missing-intent" {
				if err != nil {
					t.Fatalf("lost private capture: %v", err)
				}
			} else if !os.IsNotExist(err) {
				t.Fatalf("stale preparation: %v", err)
			}
		})
	}
}
