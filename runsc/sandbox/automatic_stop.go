// Copyright 2026 The gVisor Authors.
// SPDX-License-Identifier: Apache-2.0

package sandbox

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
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
	// Sources records immutable identities, never process-local descriptor numbers.
	Sources     []sourceBinding
	Generation  string
	Parent      string
	MainBytes   int64
	OriginInode uint64
	Data        []checkpoint.FilestoreExtent
	ParentLink  *sourceID
	OriginLink  *sourceID
}

// armStop syncs these directory entries before Save. An unlinked or
// cross-device input still needs a private synchronized replay copy.
func stageStopInput(work, name string, src *os.File, copyInput func(*os.File) error) (*sourceID, error) {
	id, err := linkInput(src, filepath.Join(work, name))
	if err != nil || id != nil {
		return id, err
	}
	return nil, writeImageFile(work, name, copyInput)
}

func prepareStop(work string, head *boot.CheckpointHead, gen string, sources []sourceBinding) error {
	intent := stopIntent{Sources: sources, Generation: gen, Parent: head.Generation, MainBytes: head.MainBytes, Data: head.OriginData}
	c := imageCopier{stats: &copyStats{}}
	if sources == nil && head.Generation != "" {
		var err error
		intent.ParentLink, err = stageStopInput(work, "parent", head.Files[0], func(dst *os.File) error {
			return c.copyAt(dst, head.Files[0], 0, 0, head.MainBytes)
		})
		if err != nil {
			return err
		}
	}
	if sources != nil && head.Origin {
		intent.OriginInode = sources[len(sources)-1].Reader.Ino
	}
	if sources == nil && head.Origin {
		// Stage an exact origin for standalone replay, using the private
		// generation for every range proven identical to the origin.
		base, err := previousRoot(head)
		if err != nil {
			return err
		}
		var st unix.Stat_t
		if err := unix.Fstat(int(base.origin.Fd()), &st); err != nil {
			return err
		}
		if st.Ino == 0 {
			return fmt.Errorf("invalid filestore inode")
		}
		intent.OriginInode = st.Ino
		intent.OriginLink, err = stageStopInput(work, "origin", base.origin, func(dst *os.File) error {
			if err := dst.Truncate(st.Size); err != nil {
				return err
			}
			copyGap := func(src *os.File, start, end int64) error {
				return c.copyAt(dst, src, start, start, end-start)
			}
			for _, r := range head.OriginData {
				if err := base.walkGap(r.Offset, r.Offset+r.Length, copyGap); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			return err
		}
	}
	return writeImageFile(work, "intent.tmp", func(f *os.File) error { return json.NewEncoder(f).Encode(intent) })
}

// armStop is the last step before sending Save. The container lock excludes
// another CLI inspecting our workspace. After the rename even an empty capture
// may belong to an in-flight RPC, so a retry must never issue another Save.
func armStop(work string) error {
	if err := os.Rename(filepath.Join(work, "intent.tmp"), filepath.Join(work, "intent")); err != nil {
		return err
	}
	if err := syncImageDir(work); err != nil {
		return err
	}
	return syncImageDir(filepath.Dir(work))
}

// pendingStop runs under the root state lock. Only a private preparation
// without an armed intent may be discarded. Never assume that the absence
// of receipts, or a live Sentry, means Save was not sent.
func pendingStop(work string) (*stopIntent, error) {
	st, err := os.Lstat(work)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !st.IsDir() {
		return nil, fmt.Errorf("invalid stopping checkpoint directory %q", work)
	}
	name := filepath.Join(work, "intent")
	f, _, err := openRegularAtNoFollow(unix.AT_FDCWD, name, name)
	if errors.Is(err, os.ErrNotExist) {
		// Even if the intent was lost, refuse to remove a nonempty capture.
		for _, name := range []string{"capture", "frozen"} {
			files, err := os.ReadDir(filepath.Join(work, name))
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				return nil, err
			}
			for _, file := range files {
				info, err := file.Info()
				if err != nil || !info.Mode().IsRegular() || info.Size() != 0 {
					return nil, fmt.Errorf("stopping checkpoint at %q has capture artifacts but no intent", work)
				}
			}
		}
		return nil, os.RemoveAll(work)
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var intent stopIntent
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&intent); err != nil {
		return nil, err
	}
	if dec.Decode(new(any)) != io.EOF || intent.Generation == "" || intent.MainBytes < 0 || intent.MainBytes%checkpointPageSize != 0 {
		return nil, fmt.Errorf("invalid stopping checkpoint intent")
	}
	return &intent, nil
}

func openStopInput(path string, linked *sourceID) (*os.File, error) {
	f, _, err := openRegularAtNoFollow(unix.AT_FDCWD, path, path)
	if err != nil {
		return nil, err
	}
	if linked != nil {
		if id, err := sourceIdentity(f); err != nil || id != *linked {
			f.Close()
			return nil, fmt.Errorf("stopping input changed: %s", path)
		}
	}
	return f, nil
}

// bind restores the exact sources selected before stopping. It never
// contacts the Sentry and is not needed once the output is committed.
func (intent *stopIntent) bind(work, path string, provider sourceSpec, head *boot.CheckpointHead) error {
	if intent.Sources != nil {
		n := 0
		if intent.Parent != "" {
			n++
			if len(intent.Sources) == 0 || intent.Sources[0].Role != "pages.img" || intent.Sources[0].Generation != intent.Parent || intent.Sources[0].Reader.Size < intent.MainBytes {
				return fmt.Errorf("invalid stopping memory receipt")
			}
		}
		if intent.OriginInode != 0 {
			n++
			if len(intent.Sources) != 2 || intent.Sources[1].Role != "filestore-0" || intent.Sources[1].Reader.Ino != intent.OriginInode {
				return fmt.Errorf("invalid stopping root receipt")
			}
		}
		if len(intent.Sources) != n {
			return fmt.Errorf("invalid stopping receipt count")
		}
		if _, _, err := provider.bind(path, head, intent.Sources); err != nil {
			return err
		}
	} else if provider.Version != 0 {
		return fmt.Errorf("unexpected copy sources on stopping replay")
	}
	head.Generation = intent.Parent
	head.MainBytes = intent.MainBytes
	if intent.Sources != nil {
		head.Origin = intent.OriginInode != 0
		head.OriginData = intent.Data
		return nil
	}
	if intent.Parent != "" {
		f, err := openStopInput(filepath.Join(work, "parent"), intent.ParentLink)
		if err != nil {
			return err
		}
		head.Files = append(head.Files, f)
		st, err := f.Stat()
		if err != nil {
			return err
		}
		// A linked pages.img can include trailing private MemoryFiles.
		// Only the main stream is eligible for inheritance.
		if st.Size() < head.MainBytes || (intent.ParentLink == nil && st.Size() != head.MainBytes) {
			return fmt.Errorf("stopping parent size changed")
		}
	}
	if intent.OriginInode != 0 {
		f, err := openStopInput(filepath.Join(work, "origin"), intent.OriginLink)
		if err != nil {
			return err
		}
		head.Origin = true
		head.OriginData = intent.Data
		head.Files = append(head.Files, f)
	}
	return nil
}

// A previous invocation may have died after rename or before a successful
// directory sync. A matching generation string alone is insufficient.
func finishStoppedImage(path, work, generation string, verifyDirFD int) error {
	var published, verify boot.RestoreOpts
	defer published.Close()
	if err := restoreImage(path, "", &published); err != nil {
		return err
	}
	// A pinned verification directory can outlive a replacement of path.
	// Verify the fingerprint on the reader, and bind it to the actual output.
	reader := &published
	if verifyDirFD != 0 {
		defer verify.Close()
		if err := restoreImage(fmt.Sprintf("/proc/self/fd/%d", verifyDirFD), "", &verify); err != nil {
			return err
		}
		reader = &verify
	}
	if err := reader.VerifyPublishedImage(generation, &published); err != nil {
		return fmt.Errorf("invalid existing stopped image: %w", err)
	}
	if err := syncImageDir(path); err != nil {
		return err
	}
	return os.RemoveAll(work)
}
