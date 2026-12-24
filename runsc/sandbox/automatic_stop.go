// Copyright 2026 The gVisor Authors.
// SPDX-License-Identifier: Apache-2.0

package sandbox

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/sentry/checkpoint"
	"gvisor.dev/gvisor/runsc/boot"
)

// A stopping save loses the Sentry and all its open references. Keep just
// the inputs needed for replay before asking the Sentry to stop. The previous
// frozen upper is a comparison optimization, never an input to correctness.
type stopIntent struct {
	Generation  string
	Parent      string
	MainBytes   int64
	OriginInode uint64
	Data        []checkpoint.FilestoreExtent
}

func prepareStop(work string, head *boot.CheckpointHead, gen string) error {
	intent := stopIntent{Generation: gen, Parent: head.Generation, MainBytes: head.MainBytes, Data: head.OriginData}
	c := imageCopier{stats: &copyStats{}}
	if head.Generation != "" {
		if err := writeImageFile(work, "parent", func(dst *os.File) error {
			return c.copyAt(dst, head.Files[0], 0, 0, head.MainBytes)
		}); err != nil {
			return err
		}
	}
	if head.Origin {
		origin := head.Files[len(head.Files)-1]
		var st unix.Stat_t
		if err := unix.Fstat(int(origin.Fd()), &st); err != nil {
			return err
		}
		if st.Ino == 0 {
			return fmt.Errorf("invalid filestore inode")
		}
		intent.OriginInode = st.Ino
		if err := writeImageFile(work, "origin", func(dst *os.File) error {
			if err := dst.Truncate(st.Size); err != nil {
				return err
			}
			for _, r := range head.OriginData {
				if err := c.copyAt(dst, origin, r.Offset, r.Offset, r.Length); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			return err
		}
	}
	if err := writeImageFile(work, "intent.tmp", func(f *os.File) error { return json.NewEncoder(f).Encode(intent) }); err != nil {
		return err
	}
	if err := os.Rename(filepath.Join(work, "intent.tmp"), filepath.Join(work, "intent")); err != nil {
		return err
	}
	if err := syncImageDir(work); err != nil {
		return err
	}
	return syncImageDir(filepath.Dir(work))
}

// resumeStop never re-enters Save. Recovery requires either the completed
// private sidecar or the original paired, instance-bound completion receipts.
func (s *Sandbox) resumeStop(work, cid string, opts *CheckpointOpts, head *boot.CheckpointHead) (uint64, error) {
	var intent stopIntent
	data, err := os.ReadFile(filepath.Join(work, "intent"))
	if err != nil {
		return 0, err
	}
	if err := json.Unmarshal(data, &intent); err != nil {
		return 0, err
	}
	if intent.Generation == "" || intent.MainBytes < 0 {
		return 0, fmt.Errorf("invalid stopping checkpoint intent")
	}
	opts.MemoryGeneration = intent.Generation
	opts.MemoryParent = intent.Parent
	opts.FilestoreSnapshotDir = filepath.Join(work, "frozen")
	opts.ExtentSnapshot = intent.OriginInode != 0
	if _, err := os.Lstat(filepath.Join(opts.FilestoreSnapshotDir, "filestores.json")); errors.Is(err, os.ErrNotExist) {
		opts.ExpectedSandboxID = s.ID
		opts.ExpectedContainerID = cid
		opts.ExpectedContainerCreatedAt = opts.ContainerCreatedAt
		opts.ExpectedSandboxStartTime = s.StartTime
		if _, err := ResumeCheckpointPublish(filepath.Join(work, "capture"), *opts); err != nil {
			return 0, err
		}
	} else if err != nil {
		return 0, err
	}
	head.Generation = intent.Parent
	head.MainBytes = intent.MainBytes
	if intent.Parent != "" {
		f, err := os.Open(filepath.Join(work, "parent"))
		if err != nil {
			return 0, err
		}
		head.Files = append(head.Files, f)
		st, err := f.Stat()
		if err != nil {
			return 0, err
		}
		if st.Size() != head.MainBytes {
			return 0, fmt.Errorf("stopping parent size changed")
		}
	}
	if opts.ExtentSnapshot {
		f, err := os.Open(filepath.Join(work, "origin"))
		if err != nil {
			return 0, err
		}
		head.Origin = true
		head.OriginData = intent.Data
		head.Files = append(head.Files, f)
	}
	return intent.OriginInode, nil
}
