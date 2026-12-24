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

package sandbox

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/sentry/checkpoint"
)

func TestResumeCheckpointPublishValidation(t *testing.T) {
	setupValid := func(t *testing.T, extent bool, deltaJSON string, pagesBytes []byte) (string, string, *checkpoint.ResumePublishReceipt) {
		t.Helper()
		imgDir, snapDir := t.TempDir(), t.TempDir()
		if err := os.WriteFile(filepath.Join(imgDir, "checkpoint.img"), []byte("state"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(imgDir, "pages_meta.img"), []byte("meta"), 0600); err != nil {
			t.Fatal(err)
		}
		if pagesBytes == nil {
			pagesBytes = bytes.Repeat([]byte{'P'}, checkpointPageSize)
		}
		if err := os.WriteFile(filepath.Join(imgDir, "pages.img"), pagesBytes, 0600); err != nil {
			t.Fatal(err)
		}
		imageFiles := map[string]int64{
			"checkpoint.img": 5,
			"pages_meta.img": 4,
			"pages.img":      int64(len(pagesBytes)),
		}
		if deltaJSON != "" {
			if err := os.WriteFile(filepath.Join(imgDir, "memory-delta.json"), []byte(deltaJSON), 0600); err != nil {
				t.Fatal(err)
			}
			imageFiles["memory-delta.json"] = int64(len(deltaJSON))
		}
		fsPath := filepath.Join(snapDir, "filestore-0")
		if err := os.WriteFile(fsPath, []byte("fsdata"), 0600); err != nil {
			t.Fatal(err)
		}
		f, err := os.Open(fsPath)
		if err != nil {
			t.Fatal(err)
		}
		fp, err := checkpoint.FingerprintFile(f)
		f.Close()
		if err != nil {
			t.Fatal(err)
		}
		entry := checkpoint.FilestoreSidecarEntry{
			File:              "filestore-0",
			ResourceContainer: "c",
			ResourcePath:      "/",
			SizeBytes:         6,
			Fingerprint:       fp,
		}
		var snapID string
		if extent {
			snapID = "SNAP-VALID"
			entry.Delta = &checkpoint.FilestoreDelta{
				Frozen: &checkpoint.FrozenLayer{
					SnapshotID:      snapID,
					BaseInode:       1,
					BaseFingerprint: fp,
					BaseSize:        6,
				},
			}
		}
		tmpPath := filepath.Join(snapDir, "filestores.json.tmp")
		tmp, err := os.Create(tmpPath)
		if err != nil {
			t.Fatal(err)
		}
		if err := checkpoint.WriteFilestoreSidecar(tmp, []checkpoint.FilestoreSidecarEntry{entry}); err != nil {
			tmp.Close()
			t.Fatal(err)
		}
		tmp.Close()
		tmpInfo, err := os.Stat(tmpPath)
		if err != nil {
			t.Fatal(err)
		}
		extentPub := ""
		if extent {
			extentPub = "external"
		}
		receipt := &checkpoint.ResumePublishReceipt{
			Version:                    checkpoint.ResumePublishReceiptVersion,
			CaptureID:                  "cap-valid",
			SandboxID:                  "sb-valid",
			ContainerID:                "c-valid",
			ContainerCreatedAtUnixNano: 1700000000111222333,
			SandboxStartTimeUnixNano:   1700000000444555666,
			ExtentMode:                 extent,
			ExtentPublisher:            extentPub,
			SnapshotID:                 snapID,
			ImageFiles:                 imageFiles,
			SnapshotFiles:              map[string]int64{"filestore-0": 6},
			SidecarBytes:               tmpInfo.Size(),
		}
		writeTestReceipts(t, imgDir, snapDir, receipt)
		return imgDir, snapDir, receipt
	}

	cases := []struct {
		name      string
		extent    bool
		deltaJSON string
		pages     []byte
		mutate    func(t *testing.T, imgDir, snapDir string, r *checkpoint.ResumePublishReceipt)
	}{
		{
			name: "missing_image_receipt",
			mutate: func(t *testing.T, imgDir, _ string, _ *checkpoint.ResumePublishReceipt) {
				_ = os.Remove(filepath.Join(imgDir, checkpoint.ImageResumePublishReceiptName))
			},
		},
		{
			name: "missing_snapshot_receipt",
			mutate: func(t *testing.T, _, snapDir string, _ *checkpoint.ResumePublishReceipt) {
				_ = os.Remove(filepath.Join(snapDir, checkpoint.SnapshotResumePublishReceiptName))
			},
		},
		{
			name: "empty_receipt",
			mutate: func(t *testing.T, imgDir, snapDir string, _ *checkpoint.ResumePublishReceipt) {
				_ = os.WriteFile(filepath.Join(imgDir, checkpoint.ImageResumePublishReceiptName), nil, 0600)
				_ = os.WriteFile(filepath.Join(snapDir, checkpoint.SnapshotResumePublishReceiptName), nil, 0600)
			},
		},
		{
			name: "cross_paired_captures",
			mutate: func(t *testing.T, _, snapDir string, r *checkpoint.ResumePublishReceipt) {
				other := *r
				other.CaptureID = "cap-other-capture"
				f, err := os.Create(filepath.Join(snapDir, checkpoint.SnapshotResumePublishReceiptName))
				if err != nil {
					t.Fatal(err)
				}
				_ = checkpoint.WriteResumePublishReceipt(f, &other)
				f.Close()
			},
		},
		{
			name: "missing_split_pages_pair_vs_receipt",
			mutate: func(t *testing.T, imgDir, _ string, _ *checkpoint.ResumePublishReceipt) {
				_ = os.Remove(filepath.Join(imgDir, "pages_meta.img"))
				_ = os.Remove(filepath.Join(imgDir, "pages.img"))
			},
		},
		{
			name:      "missing_expected_memory_delta",
			deltaJSON: `{"generation":"G1","main_logical_bytes":4096}` + "\n",
			mutate: func(t *testing.T, imgDir, _ string, _ *checkpoint.ResumePublishReceipt) {
				_ = os.Remove(filepath.Join(imgDir, "memory-delta.json"))
			},
		},
		{
			name: "truncated_checkpoint_img_vs_receipt",
			mutate: func(t *testing.T, imgDir, _ string, _ *checkpoint.ResumePublishReceipt) {
				_ = os.WriteFile(filepath.Join(imgDir, "checkpoint.img"), []byte("stat"), 0600)
			},
		},
		{
			name: "extra_unexpected_checkpoint_artifact_memory_delta",
			mutate: func(t *testing.T, imgDir, _ string, _ *checkpoint.ResumePublishReceipt) {
				_ = os.WriteFile(filepath.Join(imgDir, "memory-delta.json"), []byte(`{"generation":"G1","main_logical_bytes":4096}`+"\n"), 0600)
			},
		},
		{
			name: "extra_unexpected_checkpoint_artifact_capture_json",
			mutate: func(t *testing.T, imgDir, _ string, _ *checkpoint.ResumePublishReceipt) {
				_ = os.WriteFile(filepath.Join(imgDir, "capture.json"), []byte(`{}`), 0600)
			},
		},
		{
			name: "extra_unexpected_checkpoint_artifact_filestores_dir_disjoint",
			mutate: func(t *testing.T, imgDir, _ string, _ *checkpoint.ResumePublishReceipt) {
				if err := os.Mkdir(filepath.Join(imgDir, "filestores"), 0700); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "missing_tmp",
			mutate: func(t *testing.T, _, snapDir string, _ *checkpoint.ResumePublishReceipt) {
				_ = os.Remove(filepath.Join(snapDir, "filestores.json.tmp"))
			},
		},
		{
			name: "empty_tmp",
			mutate: func(t *testing.T, _, snapDir string, _ *checkpoint.ResumePublishReceipt) {
				_ = os.WriteFile(filepath.Join(snapDir, "filestores.json.tmp"), nil, 0600)
			},
		},
		{
			name: "truncated_json",
			mutate: func(t *testing.T, imgDir, snapDir string, r *checkpoint.ResumePublishReceipt) {
				raw := []byte(`{"filestores":[`)
				_ = os.WriteFile(filepath.Join(snapDir, "filestores.json.tmp"), raw, 0600)
				r.SidecarBytes = int64(len(raw))
				writeTestReceipts(t, imgDir, snapDir, r)
			},
		},
		{
			name: "trailing_json_garbage",
			mutate: func(t *testing.T, imgDir, snapDir string, r *checkpoint.ResumePublishReceipt) {
				b, _ := os.ReadFile(filepath.Join(snapDir, "filestores.json.tmp"))
				b = append(b, []byte(`{"extra":1}`)...)
				_ = os.WriteFile(filepath.Join(snapDir, "filestores.json.tmp"), b, 0600)
				r.SidecarBytes = int64(len(b))
				writeTestReceipts(t, imgDir, snapDir, r)
			},
		},
		{
			name: "duplicate_top_level_filestores_key",
			mutate: func(t *testing.T, imgDir, snapDir string, r *checkpoint.ResumePublishReceipt) {
				raw := []byte(`{"filestores":[{"file":"filestore-0","resource_container":"c","resource_path":"/","size_bytes":6}],"filestores":[]}`)
				_ = os.WriteFile(filepath.Join(snapDir, "filestores.json.tmp"), raw, 0600)
				r.SidecarBytes = int64(len(raw))
				r.SnapshotFiles = map[string]int64{}
				writeTestReceipts(t, imgDir, snapDir, r)
			},
		},
		{
			name: "unknown_top_level_field",
			mutate: func(t *testing.T, imgDir, snapDir string, r *checkpoint.ResumePublishReceipt) {
				raw := []byte(`{"filestores":[],"bogus":1}`)
				_ = os.WriteFile(filepath.Join(snapDir, "filestores.json.tmp"), raw, 0600)
				r.SidecarBytes = int64(len(raw))
				r.SnapshotFiles = map[string]int64{}
				writeTestReceipts(t, imgDir, snapDir, r)
			},
		},
		{
			name: "symlink_tmp",
			mutate: func(t *testing.T, _, snapDir string, _ *checkpoint.ResumePublishReceipt) {
				realTmp := filepath.Join(snapDir, "real.tmp")
				_ = os.Rename(filepath.Join(snapDir, "filestores.json.tmp"), realTmp)
				if err := os.Symlink(realTmp, filepath.Join(snapDir, "filestores.json.tmp")); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "path_traversal_artifact",
			mutate: func(t *testing.T, imgDir, snapDir string, r *checkpoint.ResumePublishReceipt) {
				raw := []byte(`{"filestores":[{"file":"../escape","resource_container":"c","resource_path":"/","size_bytes":1}]}`)
				_ = os.WriteFile(filepath.Join(snapDir, "filestores.json.tmp"), raw, 0600)
				r.SidecarBytes = int64(len(raw))
				r.SnapshotFiles = map[string]int64{"../escape": 1}
				writeTestReceipts(t, imgDir, snapDir, r)
			},
		},
		{
			name: "reserved_artifact_name_filestores_tmp",
			mutate: func(t *testing.T, imgDir, snapDir string, r *checkpoint.ResumePublishReceipt) {
				raw := []byte(`{"filestores":[{"file":"filestores.json.tmp","resource_container":"c","resource_path":"/","size_bytes":100}]}`)
				_ = os.WriteFile(filepath.Join(snapDir, "filestores.json.tmp"), raw, 0600)
				r.SidecarBytes = int64(len(raw))
				r.SnapshotFiles = map[string]int64{"filestores.json.tmp": int64(len(raw))}
				writeTestReceipts(t, imgDir, snapDir, r)
			},
		},
		{
			name: "empty_legacy_delta_bypass",
			mutate: func(t *testing.T, imgDir, snapDir string, r *checkpoint.ResumePublishReceipt) {
				raw := []byte(`{"filestores":[{"file":"filestore-0","resource_container":"c","resource_path":"/","size_bytes":6,"delta":{}}]}`)
				_ = os.WriteFile(filepath.Join(snapDir, "filestores.json.tmp"), raw, 0600)
				r.SidecarBytes = int64(len(raw))
				writeTestReceipts(t, imgDir, snapDir, r)
			},
		},
		{
			name:   "frozen_filestore_truncated_zero_bytes",
			extent: true,
			mutate: func(t *testing.T, imgDir, snapDir string, r *checkpoint.ResumePublishReceipt) {
				_ = os.WriteFile(filepath.Join(snapDir, "filestore-0"), nil, 0600)
				r.SnapshotFiles["filestore-0"] = 0
				writeTestReceipts(t, imgDir, snapDir, r)
			},
		},
		{
			name: "symlink_artifact",
			mutate: func(t *testing.T, _, snapDir string, _ *checkpoint.ResumePublishReceipt) {
				realFS := filepath.Join(snapDir, "real-fs")
				_ = os.Rename(filepath.Join(snapDir, "filestore-0"), realFS)
				if err := os.Symlink(realFS, filepath.Join(snapDir, "filestore-0")); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "missing_artifact",
			mutate: func(t *testing.T, _, snapDir string, _ *checkpoint.ResumePublishReceipt) {
				_ = os.Remove(filepath.Join(snapDir, "filestore-0"))
			},
		},
		{
			name: "artifact_fingerprint_mismatch",
			mutate: func(t *testing.T, _, snapDir string, _ *checkpoint.ResumePublishReceipt) {
				_ = os.WriteFile(filepath.Join(snapDir, "filestore-0"), []byte("XXXXXX"), 0600)
			},
		},
		{
			name: "missing_checkpoint_img",
			mutate: func(t *testing.T, imgDir, _ string, _ *checkpoint.ResumePublishReceipt) {
				_ = os.Remove(filepath.Join(imgDir, "checkpoint.img"))
			},
		},
		{
			name: "zero_byte_checkpoint_img",
			mutate: func(t *testing.T, imgDir, snapDir string, r *checkpoint.ResumePublishReceipt) {
				_ = os.WriteFile(filepath.Join(imgDir, "checkpoint.img"), nil, 0600)
				r.ImageFiles["checkpoint.img"] = 0
				writeTestReceipts(t, imgDir, snapDir, r)
			},
		},
		{
			name: "symlink_checkpoint_img",
			mutate: func(t *testing.T, imgDir, _ string, _ *checkpoint.ResumePublishReceipt) {
				realImg := filepath.Join(imgDir, "real.img")
				_ = os.Rename(filepath.Join(imgDir, "checkpoint.img"), realImg)
				if err := os.Symlink(realImg, filepath.Join(imgDir, "checkpoint.img")); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "pages_meta_without_pages",
			mutate: func(t *testing.T, imgDir, _ string, _ *checkpoint.ResumePublishReceipt) {
				_ = os.Remove(filepath.Join(imgDir, "pages.img"))
			},
		},
		{
			name: "pages_without_pages_meta",
			mutate: func(t *testing.T, imgDir, _ string, _ *checkpoint.ResumePublishReceipt) {
				_ = os.Remove(filepath.Join(imgDir, "pages_meta.img"))
			},
		},
		{
			name:      "corrupt_memory_delta_empty_generation",
			deltaJSON: `{"generation":"","main_logical_bytes":4096}` + "\n",
			mutate:    func(t *testing.T, _, _ string, _ *checkpoint.ResumePublishReceipt) {},
		},
		{
			name:      "corrupt_memory_delta_missing_main_logical_bytes",
			deltaJSON: `{"generation":"G1"}` + "\n",
			mutate:    func(t *testing.T, _, _ string, _ *checkpoint.ResumePublishReceipt) {},
		},
		{
			name:      "corrupt_memory_delta_inherited_without_parent",
			deltaJSON: `{"generation":"G1","main_logical_bytes":4096,"inherited":[{"out_logical_off":0,"parent_pages_off":0,"length":4096}]}` + "\n",
			mutate:    func(t *testing.T, _, _ string, _ *checkpoint.ResumePublishReceipt) {},
		},
		{
			name:      "corrupt_memory_delta_unaligned_range",
			deltaJSON: `{"generation":"G2","parent":"G1","main_logical_bytes":8192,"inherited":[{"out_logical_off":100,"parent_pages_off":0,"length":4096}]}` + "\n",
			mutate:    func(t *testing.T, _, _ string, _ *checkpoint.ResumePublishReceipt) {},
		},
		{
			name:      "corrupt_memory_delta_overlapping_ranges",
			deltaJSON: `{"generation":"G2","parent":"G1","main_logical_bytes":8192,"inherited":[{"out_logical_off":0,"parent_pages_off":0,"length":8192},{"out_logical_off":4096,"parent_pages_off":4096,"length":4096}]}` + "\n",
			mutate:    func(t *testing.T, _, _ string, _ *checkpoint.ResumePublishReceipt) {},
		},
		{
			name:      "corrupt_memory_delta_out_of_bounds",
			deltaJSON: `{"generation":"G2","parent":"G1","main_logical_bytes":4096,"inherited":[{"out_logical_off":4096,"parent_pages_off":0,"length":4096}]}` + "\n",
			mutate:    func(t *testing.T, _, _ string, _ *checkpoint.ResumePublishReceipt) {},
		},
		{
			name:      "corrupt_memory_delta_insufficient_packed_pages",
			deltaJSON: `{"generation":"G2","parent":"G1","main_logical_bytes":12288,"inherited":[{"out_logical_off":0,"parent_pages_off":0,"length":4096}]}` + "\n",
			pages:     bytes.Repeat([]byte{'P'}, 4096), // needs 8192 packed bytes
			mutate:    func(t *testing.T, _, _ string, _ *checkpoint.ResumePublishReceipt) {},
		},
		{
			name: "preexisting_filestores_json",
			mutate: func(t *testing.T, _, snapDir string, _ *checkpoint.ResumePublishReceipt) {
				_ = os.WriteFile(filepath.Join(snapDir, "filestores.json"), []byte("existing-manifest"), 0600)
			},
		},
		{
			name:   "preexisting_capture_json",
			extent: true,
			mutate: func(t *testing.T, _, snapDir string, _ *checkpoint.ResumePublishReceipt) {
				_ = os.WriteFile(filepath.Join(snapDir, "capture.json"), []byte("existing-capture"), 0600)
			},
		},
		{
			name:   "extent_flag_without_frozen_sidecar",
			extent: false,
			mutate: func(t *testing.T, _, _ string, _ *checkpoint.ResumePublishReceipt) {},
		},
		{
			name:   "frozen_sidecar_without_extent_flag",
			extent: true,
			mutate: func(t *testing.T, _, _ string, _ *checkpoint.ResumePublishReceipt) {},
		},
		{
			name: "gcs_checkpoint_dir",
			mutate: func(t *testing.T, imgDir, _ string, _ *checkpoint.ResumePublishReceipt) {
				_ = os.WriteFile(filepath.Join(imgDir, checkpointGCSOptsFileName), []byte("{}"), 0600)
			},
		},
		{
			name: "receipts_not_byte_identical_extra_newline",
			mutate: func(t *testing.T, _, snapDir string, _ *checkpoint.ResumePublishReceipt) {
				p := filepath.Join(snapDir, checkpoint.SnapshotResumePublishReceiptName)
				b, err := os.ReadFile(p)
				if err != nil {
					t.Fatal(err)
				}
				_ = os.WriteFile(p, append(b, '\n'), 0600)
			},
		},
		{
			name: "receipts_not_byte_identical_key_order",
			mutate: func(t *testing.T, _, snapDir string, r *checkpoint.ResumePublishReceipt) {
				raw := fmt.Sprintf(
					`{"sidecar_bytes":%d,"version":2,"capture_id":%q,"sandbox_id":%q,"container_id":%q,"container_created_at_unix_nano":%d,"sandbox_start_time_unix_nano":%d,"extent_mode":false,"image_files":{"checkpoint.img":%d,"pages_meta.img":%d,"pages.img":%d},"snapshot_files":{"filestore-0":6},"sidecar_sha256":%q,"sidecar_dev":%d,"sidecar_ino":%d}`+"\n",
					r.SidecarBytes, r.CaptureID, r.SandboxID, r.ContainerID, r.ContainerCreatedAtUnixNano, r.SandboxStartTimeUnixNano,
					r.ImageFiles["checkpoint.img"], r.ImageFiles["pages_meta.img"], r.ImageFiles["pages.img"], r.SidecarSHA256, r.SidecarDev, r.SidecarIno,
				)
				_ = os.WriteFile(filepath.Join(snapDir, checkpoint.SnapshotResumePublishReceiptName), []byte(raw), 0600)
			},
		},
		{
			name: "receipt_missing_required_snapshot_files_key",
			mutate: func(t *testing.T, imgDir, snapDir string, r *checkpoint.ResumePublishReceipt) {
				raw := fmt.Sprintf(
					`{"version":2,"capture_id":%q,"sandbox_id":%q,"container_id":%q,"container_created_at_unix_nano":%d,"sandbox_start_time_unix_nano":%d,"extent_mode":false,"image_files":{"checkpoint.img":%d,"pages_meta.img":%d,"pages.img":%d},"sidecar_bytes":%d,"sidecar_sha256":%q,"sidecar_dev":%d,"sidecar_ino":%d}`+"\n",
					r.CaptureID, r.SandboxID, r.ContainerID, r.ContainerCreatedAtUnixNano, r.SandboxStartTimeUnixNano,
					r.ImageFiles["checkpoint.img"], r.ImageFiles["pages_meta.img"], r.ImageFiles["pages.img"], r.SidecarBytes, r.SidecarSHA256, r.SidecarDev, r.SidecarIno,
				)
				_ = os.WriteFile(filepath.Join(imgDir, checkpoint.ImageResumePublishReceiptName), []byte(raw), 0600)
				_ = os.WriteFile(filepath.Join(snapDir, checkpoint.SnapshotResumePublishReceiptName), []byte(raw), 0600)
			},
		},
		{
			name: "receipt_null_snapshot_files",
			mutate: func(t *testing.T, imgDir, snapDir string, r *checkpoint.ResumePublishReceipt) {
				raw := fmt.Sprintf(
					`{"version":2,"capture_id":%q,"sandbox_id":%q,"container_id":%q,"container_created_at_unix_nano":%d,"sandbox_start_time_unix_nano":%d,"extent_mode":false,"image_files":{"checkpoint.img":%d,"pages_meta.img":%d,"pages.img":%d},"snapshot_files":null,"sidecar_bytes":%d,"sidecar_sha256":%q,"sidecar_dev":%d,"sidecar_ino":%d}`+"\n",
					r.CaptureID, r.SandboxID, r.ContainerID, r.ContainerCreatedAtUnixNano, r.SandboxStartTimeUnixNano,
					r.ImageFiles["checkpoint.img"], r.ImageFiles["pages_meta.img"], r.ImageFiles["pages.img"], r.SidecarBytes, r.SidecarSHA256, r.SidecarDev, r.SidecarIno,
				)
				_ = os.WriteFile(filepath.Join(imgDir, checkpoint.ImageResumePublishReceiptName), []byte(raw), 0600)
				_ = os.WriteFile(filepath.Join(snapDir, checkpoint.SnapshotResumePublishReceiptName), []byte(raw), 0600)
			},
		},
		{
			name: "receipt_wrong_case_key_Version",
			mutate: func(t *testing.T, imgDir, snapDir string, _ *checkpoint.ResumePublishReceipt) {
				p1 := filepath.Join(imgDir, checkpoint.ImageResumePublishReceiptName)
				b, err := os.ReadFile(p1)
				if err != nil {
					t.Fatal(err)
				}
				bad := bytes.Replace(b, []byte(`"version"`), []byte(`"Version"`), 1)
				_ = os.WriteFile(p1, bad, 0600)
				_ = os.WriteFile(filepath.Join(snapDir, checkpoint.SnapshotResumePublishReceiptName), bad, 0600)
			},
		},
		{
			name: "sidecar_wrong_case_key_Filestores",
			mutate: func(t *testing.T, _, snapDir string, _ *checkpoint.ResumePublishReceipt) {
				p := filepath.Join(snapDir, "filestores.json.tmp")
				b, err := os.ReadFile(p)
				if err != nil {
					t.Fatal(err)
				}
				bad := bytes.Replace(b, []byte(`"filestores"`), []byte(`"Filestores"`), 1)
				_ = os.WriteFile(p, bad, 0600)
			},
		},
		{
			name:      "memory_delta_wrong_case_key_Generation",
			deltaJSON: `{"Generation":"G1","main_logical_bytes":4096}` + "\n",
			mutate:    func(t *testing.T, _, _ string, _ *checkpoint.ResumePublishReceipt) {},
		},
		{
			name: "unexpected_extra_filestore_artifact_in_snapshot_dir",
			mutate: func(t *testing.T, _, snapDir string, _ *checkpoint.ResumePublishReceipt) {
				_ = os.WriteFile(filepath.Join(snapDir, "filestore-99"), []byte("extra-data"), 0600)
			},
		},
		{
			name: "fifo_filestore_artifact",
			mutate: func(t *testing.T, _, snapDir string, _ *checkpoint.ResumePublishReceipt) {
				p := filepath.Join(snapDir, "filestore-0")
				_ = os.Remove(p)
				if err := unix.Mkfifo(p, 0600); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name:   "mismatched_container_created_at_timestamp",
			mutate: func(t *testing.T, _, _ string, _ *checkpoint.ResumePublishReceipt) {},
		},
		{
			name:   "mismatched_sandbox_start_time_timestamp",
			mutate: func(t *testing.T, _, _ string, _ *checkpoint.ResumePublishReceipt) {},
		},
		{
			name:   "invalid_extent_publisher_bogus",
			extent: true,
			mutate: func(t *testing.T, imgDir, snapDir string, r *checkpoint.ResumePublishReceipt) {
				bad := *r
				bad.ExtentPublisher = "bogus"
				writeTestReceipts(t, imgDir, snapDir, &bad)
			},
		},
		{
			name:   "non_extent_with_extent_publisher_standalone",
			extent: false,
			mutate: func(t *testing.T, imgDir, snapDir string, r *checkpoint.ResumePublishReceipt) {
				bad := *r
				bad.ExtentPublisher = "standalone"
				writeTestReceipts(t, imgDir, snapDir, &bad)
			},
		},
		{
			name:   "non_extent_with_extent_publisher_external",
			extent: false,
			mutate: func(t *testing.T, imgDir, snapDir string, r *checkpoint.ResumePublishReceipt) {
				bad := *r
				bad.ExtentPublisher = "external"
				writeTestReceipts(t, imgDir, snapDir, &bad)
			},
		},
		{
			name:   "receipt_null_extent_publisher",
			extent: true,
			mutate: func(t *testing.T, imgDir, snapDir string, _ *checkpoint.ResumePublishReceipt) {
				p1 := filepath.Join(imgDir, checkpoint.ImageResumePublishReceiptName)
				b, err := os.ReadFile(p1)
				if err != nil {
					t.Fatal(err)
				}
				bad := bytes.Replace(b, []byte(`"extent_publisher":"external"`), []byte(`"extent_publisher":null`), 1)
				if bytes.Equal(b, bad) {
					t.Fatal("failed to replace extent_publisher in receipt")
				}
				_ = os.WriteFile(p1, bad, 0600)
				_ = os.WriteFile(filepath.Join(snapDir, checkpoint.SnapshotResumePublishReceiptName), bad, 0600)
			},
		},
		{
			name:   "receipt_wrong_case_key_Extent_Publisher",
			extent: true,
			mutate: func(t *testing.T, imgDir, snapDir string, _ *checkpoint.ResumePublishReceipt) {
				p1 := filepath.Join(imgDir, checkpoint.ImageResumePublishReceiptName)
				b, err := os.ReadFile(p1)
				if err != nil {
					t.Fatal(err)
				}
				bad := bytes.Replace(b, []byte(`"extent_publisher"`), []byte(`"Extent_Publisher"`), 1)
				if bytes.Equal(b, bad) {
					t.Fatal("failed to replace extent_publisher key case in receipt")
				}
				_ = os.WriteFile(p1, bad, 0600)
				_ = os.WriteFile(filepath.Join(snapDir, checkpoint.SnapshotResumePublishReceiptName), bad, 0600)
			},
		},
		{
			name:      "standalone_extent_with_memory_delta",
			extent:    true,
			deltaJSON: `{"generation":"G1","main_logical_bytes":4096}` + "\n",
			mutate: func(t *testing.T, imgDir, snapDir string, r *checkpoint.ResumePublishReceipt) {
				bad := *r
				bad.ExtentPublisher = "standalone"
				writeTestReceipts(t, imgDir, snapDir, &bad)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resetCheckpointTestHooks(t)
			imgDir, snapDir, receipt := setupValid(t, tc.extent, tc.deltaJSON, tc.pages)
			tc.mutate(t, imgDir, snapDir, receipt)
			optExtent := tc.extent
			switch tc.name {
			case "extent_flag_without_frozen_sidecar":
				optExtent = true
			case "frozen_sidecar_without_extent_flag":
				optExtent = false
			}
			opts := CheckpointOpts{
				FilestoreSnapshotDir:       snapDir,
				ExtentSnapshot:             optExtent,
				ExpectedSandboxID:          "sb-valid",
				ExpectedContainerID:        "c-valid",
				ExpectedContainerCreatedAt: time.Unix(0, receipt.ContainerCreatedAtUnixNano),
				ExpectedSandboxStartTime:   time.Unix(0, receipt.SandboxStartTimeUnixNano),
			}
			switch tc.name {
			case "mismatched_container_created_at_timestamp":
				opts.ExpectedContainerCreatedAt = opts.ExpectedContainerCreatedAt.Add(time.Second)
			case "mismatched_sandbox_start_time_timestamp":
				opts.ExpectedSandboxStartTime = opts.ExpectedSandboxStartTime.Add(time.Second)
			}
			published, err := ResumeCheckpointPublish(imgDir, opts)
			if err == nil || published {
				t.Fatalf("ResumeCheckpointPublish(%s) = (published=%t, err=%v), want (false, non-nil)", tc.name, published, err)
			}
			if tc.name == "unexpected_extra_filestore_artifact_in_snapshot_dir" {
				if b, rerr := os.ReadFile(filepath.Join(snapDir, "filestore-99")); rerr != nil || string(b) != "extra-data" {
					t.Fatalf("unexpected filestore-99 was deleted or modified: %q %v", b, rerr)
				}
			}
			if tc.name == "preexisting_filestores_json" {
				if b, rerr := os.ReadFile(filepath.Join(snapDir, "filestores.json")); rerr != nil || string(b) != "existing-manifest" {
					t.Fatalf("preexisting filestores.json overwritten: %q %v", b, rerr)
				}
			}
			if tc.name == "preexisting_capture_json" {
				if b, rerr := os.ReadFile(filepath.Join(snapDir, "capture.json")); rerr != nil || string(b) != "existing-capture" {
					t.Fatalf("preexisting capture.json overwritten: %q %v", b, rerr)
				}
			}
		})
	}

	t.Run("rejects_symlink_directories", func(t *testing.T) {
		resetCheckpointTestHooks(t)
		imgDir, snapDir, _ := setupValid(t, false, "", nil)
		linkDir := t.TempDir()
		imgLink := filepath.Join(linkDir, "img-link")
		snapLink := filepath.Join(linkDir, "snap-link")
		if err := os.Symlink(imgDir, imgLink); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(snapDir, snapLink); err != nil {
			t.Fatal(err)
		}
		if published, err := ResumeCheckpointPublish(imgLink, CheckpointOpts{FilestoreSnapshotDir: snapDir}); err == nil || published {
			t.Fatalf("ResumeCheckpointPublish accepted symlink image dir: (%t, %v)", published, err)
		}
		if published, err := ResumeCheckpointPublish(imgDir, CheckpointOpts{FilestoreSnapshotDir: snapLink}); err == nil || published {
			t.Fatalf("ResumeCheckpointPublish accepted symlink snapshot dir: (%t, %v)", published, err)
		}
	})

	t.Run("rejects_overlapping_directories", func(t *testing.T) {
		resetCheckpointTestHooks(t)
		baseDir := t.TempDir()
		nestedSnap := filepath.Join(baseDir, "snap")
		if err := os.Mkdir(nestedSnap, 0755); err != nil {
			t.Fatal(err)
		}
		if published, err := ResumeCheckpointPublish(baseDir, CheckpointOpts{FilestoreSnapshotDir: nestedSnap}); err == nil || published {
			t.Fatalf("ResumeCheckpointPublish accepted nested snapshot dir: (%t, %v)", published, err)
		}
		if published, err := ResumeCheckpointPublish(baseDir, CheckpointOpts{FilestoreSnapshotDir: baseDir}); err == nil || published {
			t.Fatalf("ResumeCheckpointPublish accepted equal directories: (%t, %v)", published, err)
		}
	})

	t.Run("positive_zero_mount_null_filestores", func(t *testing.T) {
		resetCheckpointTestHooks(t)
		imgDir, snapDir := t.TempDir(), t.TempDir()
		if err := os.WriteFile(filepath.Join(imgDir, "checkpoint.img"), []byte("state"), 0600); err != nil {
			t.Fatal(err)
		}
		tmpPath := filepath.Join(snapDir, "filestores.json.tmp")
		raw := []byte("{\"filestores\":null}\n")
		if err := os.WriteFile(tmpPath, raw, 0600); err != nil {
			t.Fatal(err)
		}
		writeTestReceipts(t, imgDir, snapDir, &checkpoint.ResumePublishReceipt{
			Version:       checkpoint.ResumePublishReceiptVersion,
			CaptureID:     "cap-zero",
			SandboxID:     "sb-zero",
			ContainerID:   "c-zero",
			ImageFiles:    map[string]int64{"checkpoint.img": 5},
			SnapshotFiles: map[string]int64{},
			SidecarBytes:  int64(len(raw)),
		})
		published, err := ResumeCheckpointPublish(imgDir, CheckpointOpts{
			FilestoreSnapshotDir: snapDir,
			ExpectedSandboxID:    "sb-zero",
			ExpectedContainerID:  "c-zero",
		})
		if err != nil || !published {
			t.Fatalf("ResumeCheckpointPublish(zero-mount null) = (%t, %v), want (true, nil)", published, err)
		}
		if b, rerr := os.ReadFile(filepath.Join(snapDir, "filestores.json")); rerr != nil || string(b) != string(raw) {
			t.Fatalf("published zero-mount manifest = %q, %v", b, rerr)
		}
	})

	t.Run("zero_mount_missing_and_null_snapshot_files_schema_errors", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			receiptJSON string
			wantErr     string
		}{
			{
				name:        "missing_snapshot_files_key",
				receiptJSON: `{"version":2,"capture_id":"cap-zero","sandbox_id":"sb-zero","container_id":"c-zero","container_created_at_unix_nano":0,"sandbox_start_time_unix_nano":0,"extent_mode":false,"image_files":{"checkpoint.img":5},"sidecar_bytes":20,"sidecar_sha256":"0000000000000000000000000000000000000000000000000000000000000000","sidecar_dev":1,"sidecar_ino":1}` + "\n",
				wantErr:     `missing required JSON key "snapshot_files"`,
			},
			{
				name:        "null_snapshot_files",
				receiptJSON: `{"version":2,"capture_id":"cap-zero","sandbox_id":"sb-zero","container_id":"c-zero","container_created_at_unix_nano":0,"sandbox_start_time_unix_nano":0,"extent_mode":false,"image_files":{"checkpoint.img":5},"snapshot_files":null,"sidecar_bytes":20,"sidecar_sha256":"0000000000000000000000000000000000000000000000000000000000000000","sidecar_dev":1,"sidecar_ino":1}` + "\n",
				wantErr:     `field "snapshot_files": unexpected JSON null`,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				resetCheckpointTestHooks(t)
				imgDir, snapDir := t.TempDir(), t.TempDir()
				if err := os.WriteFile(filepath.Join(imgDir, "checkpoint.img"), []byte("state"), 0600); err != nil {
					t.Fatal(err)
				}
				rawSidecar := []byte("{\"filestores\":null}\n")
				if len(rawSidecar) != 20 {
					t.Fatalf("unexpected rawSidecar length %d", len(rawSidecar))
				}
				if err := os.WriteFile(filepath.Join(snapDir, "filestores.json.tmp"), rawSidecar, 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(imgDir, checkpoint.ImageResumePublishReceiptName), []byte(tc.receiptJSON), 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(snapDir, checkpoint.SnapshotResumePublishReceiptName), []byte(tc.receiptJSON), 0600); err != nil {
					t.Fatal(err)
				}
				published, err := ResumeCheckpointPublish(imgDir, CheckpointOpts{
					FilestoreSnapshotDir: snapDir,
					ExpectedSandboxID:    "sb-zero",
					ExpectedContainerID:  "c-zero",
				})
				if published || err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("ResumeCheckpointPublish(%s) = (%t, %v), want (false, containing %q)", tc.name, published, err, tc.wantErr)
				}
				if _, serr := os.Lstat(filepath.Join(snapDir, "filestores.json")); !errors.Is(serr, fs.ErrNotExist) {
					t.Fatalf("filestores.json created despite schema error: %v", serr)
				}
			})
		}
	})

	t.Run("positive_fully_inherited_zero_byte_pages_img", func(t *testing.T) {
		resetCheckpointTestHooks(t)
		deltaJSON := `{"generation":"G2","parent":"G1","main_logical_bytes":4096,"inherited":[{"out_logical_off":0,"parent_pages_off":0,"length":4096}]}` + "\n"
		imgDir, snapDir, _ := setupValid(t, true, deltaJSON, []byte{})
		published, err := ResumeCheckpointPublish(imgDir, CheckpointOpts{
			FilestoreSnapshotDir: snapDir,
			ExtentSnapshot:       true,
			ExpectedSandboxID:    "sb-valid",
			ExpectedContainerID:  "c-valid",
		})
		if err != nil || !published {
			t.Fatalf("ResumeCheckpointPublish(100%% inherited 0-byte pages.img) = (%t, %v), want (true, nil)", published, err)
		}
		assertCaptureJSONMatchesDisk(t, snapDir, imgDir, true)
	})
}
