// Copyright 2026 The gVisor Authors.
// SPDX-License-Identifier: Apache-2.0

package sandbox

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/sentry/checkpoint"
	"gvisor.dev/gvisor/runsc/boot"
)

// A trusted retention provider vouches for immutable aliases of the same
// image. File identities are local to each view. Neither the provider nor
// descriptor order chooses which generation the Sentry uses.
type sourceID struct {
	Dev, Ino uint64
	Size     int64
}
type sourceBinding struct {
	Role, Generation, Digest string
	Reader, Copier           sourceID
}
type sourceCandidate struct {
	sourceBinding
	DirFD int
}

// A published head may still be open on the destination mount. A provider
// can supply a second view for ordinary reads. Its FDs are never persisted.
type pageView struct {
	DirFD int
	File  sourceID
}

type sourceSpec struct {
	PageView    *pageView `json:",omitempty"`
	Version     int
	VerifyDirFD int
	Candidates  []sourceCandidate
}

func sourceIdentity(f *os.File) (sourceID, error) {
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil {
		return sourceID{}, err
	}
	flags, err := unix.FcntlInt(f.Fd(), unix.F_GETFL, 0)
	if err != nil {
		return sourceID{}, err
	}
	if flags&(unix.O_ACCMODE|unix.O_PATH) != unix.O_RDONLY || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Ino == 0 {
		return sourceID{}, fmt.Errorf("expected read-only regular copy source")
	}
	return sourceID{uint64(st.Dev), st.Ino, st.Size}, nil
}

func (s sourceCandidate) open(dev uint64) (*os.File, error) {
	if s.DirFD < 3 || s.Reader.Size != s.Copier.Size || s.Copier.Dev != dev || s.Reader.Ino == 0 {
		return nil, fmt.Errorf("invalid %s copy source", s.Role)
	}
	flags, err := unix.FcntlInt(uintptr(s.DirFD), unix.F_GETFL, 0)
	if err != nil || flags&(unix.O_ACCMODE|unix.O_PATH) != unix.O_RDONLY {
		return nil, fmt.Errorf("expected readable source directory")
	}
	open := func(name string) (*os.File, error) {
		fd, err := unix.Openat(s.DirFD, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if err != nil {
			return nil, err
		}
		return os.NewFile(uintptr(fd), name), nil
	}
	m, err := open("manifest.json")
	if err != nil {
		return nil, err
	}
	defer m.Close()
	st, err := sourceIdentity(m)
	if err != nil || st.Dev != dev || st.Size <= 0 || st.Size > 1<<20 {
		return nil, fmt.Errorf("invalid copy manifest")
	}
	sum := sha256.New()
	if _, err := io.CopyN(sum, m, st.Size); err != nil {
		return nil, err
	}
	if fmt.Sprintf("%x", sum.Sum(nil)) != s.Digest {
		return nil, fmt.Errorf("copy manifest changed for %s", s.Role)
	}
	f, err := open(s.Role)
	if err != nil {
		return nil, err
	}
	if id, err := sourceIdentity(f); err != nil || id != s.Copier {
		f.Close()
		return nil, fmt.Errorf("wrong copy identity for %s", s.Role)
	}
	return f, nil
}

func parseSources(raw string) (sourceSpec, error) {
	var spec sourceSpec
	if raw == "" {
		return spec, nil
	}
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&spec); err != nil {
		return sourceSpec{}, err
	}
	if spec.VerifyDirFD != 0 {
		var st unix.Stat_t
		if spec.VerifyDirFD < 3 || unix.Fstat(spec.VerifyDirFD, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR {
			return sourceSpec{}, fmt.Errorf("invalid verification directory")
		}
	}
	if dec.Decode(new(any)) != io.EOF || spec.Version != 1 || len(spec.Candidates) > 128 {
		return sourceSpec{}, fmt.Errorf("invalid copy source specification")
	}
	seen := make(map[[2]string]bool)
	for _, c := range spec.Candidates {
		key := [2]string{c.Role, c.Generation}
		if seen[key] || c.Generation == "" || len(c.Digest) != 64 || (c.Role != "pages.img" && !checkpoint.IsValidFilestoreArtifactName(c.Role)) {
			return sourceSpec{}, fmt.Errorf("invalid or duplicate copy candidate")
		}
		seen[key] = true
	}
	return spec, nil
}

// Bind before pausing. Only the CLI borrows the new descriptors. A stopping
// replay has no Sentry, so bind fresh descriptors to the saved receipt.
func (spec sourceSpec) bind(dir string, head *boot.CheckpointHead, replay []sourceBinding, aliases map[*os.File]*os.File) ([]sourceBinding, error) {
	if spec.Version == 0 {
		if replay != nil {
			return nil, fmt.Errorf("stopping checkpoint requires retained copy sources")
		}
		return nil, nil
	}
	candidates := spec.Candidates
	var err error
	var st unix.Stat_t
	if err := unix.Stat(dir, &st); err != nil {
		return nil, err
	}
	var readers []*os.File
	want := replay
	if replay == nil {
		want = make([]sourceBinding, 0, 1+len(head.OriginData))
		if head.Generation != "" {
			readers = append(readers, head.Files[0])
			want = append(want, sourceBinding{Role: "pages.img", Generation: head.Generation, Digest: head.Digest})
		}
		for i, f := range head.Origins() {
			readers = append(readers, f)
			want = append(want, sourceBinding{Role: fmt.Sprintf("filestore-%d", i), Generation: head.OriginGeneration, Digest: head.OriginDigest})
		}
	}
	if spec.PageView != nil && (len(want) == 0 || want[0].Role != "pages.img") {
		return nil, fmt.Errorf("unexpected page read view")
	}
	for i, b := range want {
		if replay == nil {
			b.Reader, err = sourceIdentity(readers[i])
			if err != nil {
				return nil, err
			}
		}
		var selected *sourceCandidate
		for j := range candidates {
			c := &candidates[j]
			if c.Role == b.Role && c.Generation == b.Generation && c.Digest == b.Digest && c.Reader == b.Reader && (replay == nil || c.Copier == b.Copier) {
				selected = c
				break
			}
		}
		if selected == nil {
			return nil, fmt.Errorf("missing matching %s copy source for generation %q", b.Role, b.Generation)
		}
		f, err := selected.open(uint64(st.Dev))
		if err != nil {
			return nil, err
		}
		if i == 0 && spec.PageView != nil {
			reader, err := spec.openPages(*selected)
			if err != nil {
				f.Close()
				return nil, err
			}
			if replay != nil {
				head.Files = append(head.Files, reader)
			} else {
				// Replace only the CLI's borrowed descriptor, keeping the
				// Sentry identity in the receipt for stopping retries.
				head.Files[0].Close()
				head.Files[0] = reader
			}
			aliases[reader] = f
		} else if replay == nil {
			aliases[readers[i]] = f
		} else {
			head.Files = append(head.Files, f)
		}
		want[i] = selected.sourceBinding
	}
	return want, nil
}

// Validate the same manifest on the read mount using its own file identity.
func (spec sourceSpec) openPages(source sourceCandidate) (*os.File, error) {
	var st unix.Stat_t
	if spec.VerifyDirFD < 3 || unix.Fstat(spec.VerifyDirFD, &st) != nil {
		return nil, fmt.Errorf("missing verification mount for page reads")
	}
	source.DirFD, source.Copier = spec.PageView.DirFD, spec.PageView.File
	return source.open(uint64(st.Dev))
}
