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

package checkpoint

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

func TestResourceID(t *testing.T) {
	id := ResourceID{ContainerName: "c1", Path: "/data"}
	if !id.Ok() {
		t.Errorf("ResourceID%+v.Ok() = false, want true", id)
	}
	if got, want := id.String(), "c1:/data"; got != want {
		t.Errorf("ResourceID%+v.String() = %q, want %q", id, got, want)
	}

	noContainer := ResourceID{Path: "/data"}
	if !noContainer.Ok() {
		t.Errorf("ResourceID%+v.Ok() = false, want true", noContainer)
	}
	if got, want := noContainer.String(), "/data"; got != want {
		t.Errorf("ResourceID%+v.String() = %q, want %q", noContainer, got, want)
	}

	zero := ResourceID{}
	if zero.Ok() {
		t.Errorf("ResourceID%+v.Ok() = true, want false", zero)
	}
}

func TestPostCoreSidecarSyncOrder(t *testing.T) {
	dir := t.TempDir()
	create := func(name string) *os.File {
		f, err := os.Create(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.Close() })
		return f
	}
	sidecar := create("filestores.json.tmp")
	want, err := MarshalFilestoreSidecar(nil)
	if err != nil {
		t.Fatal(err)
	}
	checkSidecar := func(want []byte) {
		t.Helper()
		if got, err := os.ReadFile(sidecar.Name()); err != nil || !bytes.Equal(got, want) {
			t.Fatalf("sidecar = %q, %v, want %q", got, err, want)
		}
	}
	var order string
	t.Cleanup(SetPostCoreWriteHooksForTest(func(f *os.File) error {
		order += "sync " + filepath.Base(f.Name()) + " "
		return f.Sync()
	}, func(f *os.File) error {
		checkSidecar(nil)
		order += "close " + filepath.Base(f.Name()) + " "
		return f.Close()
	}, func(f *os.File) error {
		checkSidecar(want)
		order += "sync sidecar"
		return f.Sync()
	}))
	if err := WritePostCoreFilestoreMetadata(sidecar, nil, nil); err != nil {
		t.Fatal(err)
	}
	checkSidecar(want)
	if order != "" {
		t.Fatalf("unexpected operations without receipts: %s", order)
	}
	sidecar = create("stopping.tmp")
	imgReceipt := create("image")
	snapReceipt := create("snapshot")
	target := &ResumePublishTarget{ImageReceipt: imgReceipt, SnapshotReceipt: snapReceipt}
	if err := WritePostCoreFilestoreMetadata(sidecar, nil, target); err != nil {
		t.Fatal(err)
	}
	if want := "sync image close image sync snapshot close snapshot sync sidecar"; order != want {
		t.Errorf("operations = %q, want %q", order, want)
	}
	wantSum := sha256.Sum256(want)
	wantSHA256 := hex.EncodeToString(wantSum[:])
	imgRaw, err := os.ReadFile(imgReceipt.Name())
	if err != nil {
		t.Fatal(err)
	}
	var gotReceipt ResumePublishReceipt
	if err := json.Unmarshal(imgRaw, &gotReceipt); err != nil {
		t.Fatal(err)
	}
	sidecarFI, err := sidecar.Stat()
	if err != nil {
		t.Fatal(err)
	}
	sidecarSt := sidecarFI.Sys().(*syscall.Stat_t)
	if gotReceipt.Version != ResumePublishReceiptVersion ||
		gotReceipt.SidecarBytes != int64(len(want)) ||
		gotReceipt.SidecarSHA256 != wantSHA256 ||
		gotReceipt.SidecarDev != sidecarSt.Dev ||
		gotReceipt.SidecarIno != sidecarSt.Ino {
		t.Errorf("receipt sidecar binding = (v%d, %d, %q, %d:%d), want (v%d, %d, %q, %d:%d)",
			gotReceipt.Version, gotReceipt.SidecarBytes, gotReceipt.SidecarSHA256, gotReceipt.SidecarDev, gotReceipt.SidecarIno,
			ResumePublishReceiptVersion, len(want), wantSHA256, sidecarSt.Dev, sidecarSt.Ino)
	}
}

type shortSidecarWriter struct{ err error }

func (w shortSidecarWriter) Write(p []byte) (int, error) { return len(p) - 1, w.err }

func TestPostCoreSidecarWriteFailureWithoutReceipts(t *testing.T) {
	for _, failure := range []error{nil, syscall.ENOSPC, syscall.EIO} {
		err := WritePostCoreFilestoreMetadata(shortSidecarWriter{failure}, nil, nil)
		want := failure
		if want == nil {
			want = io.ErrShortWrite
		}
		var pce *PostCoreSaveError
		if !errors.As(err, &pce) || !errors.Is(err, want) {
			t.Errorf("write failure %v: got %v, want PostCoreSaveError wrapping %v", failure, err, want)
		}
	}
}

func TestWriteResumePublishReceiptsFailures(t *testing.T) {
	for _, receiptNum := range []int{1, 2} {
		for _, op := range []string{"write", "sync", "close"} {
			t.Run(
				"receipt_"+string(rune('0'+receiptNum))+"_"+op+"_fail",
				func(t *testing.T) {
					origSync := syncReceiptFile
					origClose := closeReceiptFile
					t.Cleanup(func() {
						syncReceiptFile = origSync
						closeReceiptFile = origClose
					})

					dir := t.TempDir()
					imgFile, err := os.CreateTemp(dir, "state")
					if err != nil {
						t.Fatal(err)
					}
					defer imgFile.Close()
					_, _ = imgFile.WriteString("state-data")

					sidecarPath := filepath.Join(dir, "filestores.json.tmp")
					sidecarFile, err := os.OpenFile(sidecarPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
					if err != nil {
						t.Fatal(err)
					}
					defer sidecarFile.Close()

					openReceipt := func(name string, readOnly bool) (*os.File, string) {
						p := filepath.Join(dir, name)
						if err := os.WriteFile(p, nil, 0600); err != nil {
							t.Fatal(err)
						}
						flag := os.O_WRONLY
						if readOnly {
							flag = os.O_RDONLY
						}
						f, err := os.OpenFile(p, flag, 0600)
						if err != nil {
							t.Fatal(err)
						}
						return f, p
					}

					r1, r1Path := openReceipt("r1", receiptNum == 1 && op == "write")
					r2, r2Path := openReceipt("r2", receiptNum == 2 && op == "write")
					target := &ResumePublishTarget{
						CaptureID:                  "cap-1",
						SandboxID:                  "sb-1",
						ContainerID:                "c-1",
						ContainerCreatedAtUnixNano: 100,
						SandboxStartTimeUnixNano:   200,
						ImageReceipt:               r1,
						SnapshotReceipt:            r2,
						ImageStatFiles:             map[string]*os.File{"checkpoint.img": imgFile},
						SnapshotStatFiles:          map[string]*os.File{},
					}
					defer func() {
						if target.ImageReceipt != nil {
							_ = target.ImageReceipt.Close()
						}
						if target.SnapshotReceipt != nil {
							_ = target.SnapshotReceipt.Close()
						}
					}()

					var calls int
					if op == "sync" {
						syncReceiptFile = func(f *os.File) error {
							calls++
							if calls == receiptNum {
								return syscall.ENOSPC
							}
							return origSync(f)
						}
					}
					if op == "close" {
						closeReceiptFile = func(f *os.File) error {
							calls++
							_ = origClose(f)
							if calls == receiptNum {
								return syscall.EIO
							}
							return nil
						}
					}

					err = WritePostCoreFilestoreMetadata(sidecarFile, nil, target)
					if err == nil {
						t.Fatalf("WritePostCoreFilestoreMetadata succeeded despite %s failure on receipt %d", op, receiptNum)
					}
					var pce *PostCoreSaveError
					if !errors.As(err, &pce) {
						t.Fatalf("err = %v, want *PostCoreSaveError", err)
					}
					if op == "sync" && !errors.Is(err, syscall.ENOSPC) {
						t.Fatalf("err = %v, want ENOSPC", err)
					}
					if op == "close" && !errors.Is(err, syscall.EIO) {
						t.Fatalf("err = %v, want EIO", err)
					}
					// Production ordering invariant: any receipt failure leaves
					// filestores.json.tmp untouched (0 bytes) on disk.
					fi, serr := os.Stat(sidecarPath)
					if serr != nil || fi.Size() != 0 {
						t.Fatalf("sidecar size after receipt %d %s failure = (%v, %v), want 0 bytes", receiptNum, op, fi, serr)
					}
					if receiptNum == 2 && (op == "sync" || op == "close") {
						b1, err1 := os.ReadFile(r1Path)
						b2, err2 := os.ReadFile(r2Path)
						if err1 != nil || err2 != nil || len(b1) == 0 || !bytes.Equal(b1, b2) {
							t.Fatalf("expected byte-identical receipts on disk for receipt 2 %s failure: len=%d/%d err=%v/%v", op, len(b1), len(b2), err1, err2)
						}
					}
				},
			)
		}
	}

	t.Run("sidecar_sync_failure_truncates_file_to_zero", func(t *testing.T) {
		origSync := syncSidecarFile
		t.Cleanup(func() { syncSidecarFile = origSync })

		dir := t.TempDir()
		imgFile, err := os.CreateTemp(dir, "state")
		if err != nil {
			t.Fatal(err)
		}
		defer imgFile.Close()
		_, _ = imgFile.WriteString("state-data")

		r1, err := os.OpenFile(filepath.Join(dir, "r1"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			t.Fatal(err)
		}
		r2, err := os.OpenFile(filepath.Join(dir, "r2"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			t.Fatal(err)
		}
		sidecarPath := filepath.Join(dir, "filestores.json.tmp")
		f, err := os.OpenFile(sidecarPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()

		target := &ResumePublishTarget{
			CaptureID:         "cap-sidecar-sync",
			SandboxID:         "sb-1",
			ContainerID:       "c-1",
			ImageReceipt:      r1,
			SnapshotReceipt:   r2,
			ImageStatFiles:    map[string]*os.File{"checkpoint.img": imgFile},
			SnapshotStatFiles: map[string]*os.File{},
		}
		defer func() {
			if target.ImageReceipt != nil {
				_ = target.ImageReceipt.Close()
			}
			if target.SnapshotReceipt != nil {
				_ = target.SnapshotReceipt.Close()
			}
		}()

		var syncCalls int
		syncSidecarFile = func(sf *os.File) error {
			syncCalls++
			if syncCalls == 1 {
				return syscall.ENOSPC
			}
			return origSync(sf)
		}
		err = WritePostCoreFilestoreMetadata(f, nil, target)
		var pce *PostCoreSaveError
		if !errors.As(err, &pce) || !errors.Is(err, syscall.ENOSPC) {
			t.Fatalf("WritePostCoreFilestoreMetadata = %v, want *PostCoreSaveError wrapping ENOSPC", err)
		}
		fi, err := os.Stat(sidecarPath)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Size() != 0 {
			t.Fatalf("sidecar size after failed Sync = %d, want 0", fi.Size())
		}
	})

	wrapped := &PostCoreSaveError{Err: syscall.ENOSPC}
	var got *PostCoreSaveError
	if !errors.As(wrapped, &got) || !errors.Is(wrapped, syscall.ENOSPC) {
		t.Fatalf("PostCoreSaveError unwrap failed: %+v", got)
	}
}

func TestCopySparsePrivateView(t *testing.T) {
	file := func() *os.File {
		f, err := os.CreateTemp(t.TempDir(), "layer")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.Close() })
		return f
	}
	src, dst, fresh := file(), file(), file()
	want := make([]byte, (2<<20)+13)
	copy(want[4097:], "before")
	if err := src.Truncate(int64(len(want))); err != nil {
		t.Fatal(err)
	}
	if _, err := src.WriteAt([]byte("before"), 4097); err != nil {
		t.Fatal(err)
	}
	if _, err := dst.WriteAt([]byte("stale"), 1<<20); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := FreezePrivate(src, src); err == nil {
		t.Fatal("accepted aliased files")
	}
	probe := file()
	canClone := unix.IoctlFileClone(int(probe.Fd()), int(src.Fd())) == nil
	for _, out := range []*os.File{fresh, dst} {
		cloned, n, fallback, err := FreezePrivate(out, src)
		if err != nil {
			t.Fatal(err)
		}
		if wantClone := out == fresh && canClone; cloned != wantClone {
			t.Fatalf("fresh=%t cloned=%t, want %t", out == fresh, cloned, wantClone)
		}
		if cloned {
			if n+fallback != 0 {
				t.Fatalf("invalid whole-file clone into %s: range=%d buffered=%d", out.Name(), n, fallback)
			}
		} else if n+fallback < 6 || n+fallback > int64(len(want)) {
			t.Fatalf("range=%d buffered=%d", n, fallback)
		}
		t.Logf("fresh=%t cloned=%t range=%d buffered=%d", out == fresh, cloned, n, fallback)
	}
	if _, err := src.WriteAt([]byte("after!"), 4097); err != nil {
		t.Fatal(err)
	}
	for _, out := range []*os.File{fresh, dst} {
		got, err := os.ReadFile(out.Name())
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("private view differs after resume: size=%d err=%v", len(got), err)
		}
	}
}
