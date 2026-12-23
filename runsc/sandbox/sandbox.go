// Copyright 2018 The gVisor Authors.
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

// Package sandbox creates and manipulates sandboxes.
package sandbox

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/moby/sys/capability"
	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/cleanup"
	"gvisor.dev/gvisor/pkg/control/client"
	"gvisor.dev/gvisor/pkg/control/server"
	"gvisor.dev/gvisor/pkg/coverage"
	"gvisor.dev/gvisor/pkg/fd"
	"gvisor.dev/gvisor/pkg/hostos"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/pinring"
	"gvisor.dev/gvisor/pkg/prometheus"
	"gvisor.dev/gvisor/pkg/sentry/checkpoint"
	"gvisor.dev/gvisor/pkg/sentry/control"
	"gvisor.dev/gvisor/pkg/sentry/devices/nvproxy/nvconf"
	"gvisor.dev/gvisor/pkg/sentry/fscheckpoint"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/erofs"
	"gvisor.dev/gvisor/pkg/sentry/platform"
	"gvisor.dev/gvisor/pkg/sentry/seccheck"
	"gvisor.dev/gvisor/pkg/sentry/state/checkpointfiles"
	"gvisor.dev/gvisor/pkg/state/statefile"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/urpc"
	"gvisor.dev/gvisor/runsc/boot"
	"gvisor.dev/gvisor/runsc/boot/procfs"
	"gvisor.dev/gvisor/runsc/cgroup"
	"gvisor.dev/gvisor/runsc/config"
	"gvisor.dev/gvisor/runsc/console"
	"gvisor.dev/gvisor/runsc/donation"
	"gvisor.dev/gvisor/runsc/gvisorbinaries"
	"gvisor.dev/gvisor/runsc/hostsettings"
	"gvisor.dev/gvisor/runsc/profile"
	"gvisor.dev/gvisor/runsc/specutils"
	"gvisor.dev/gvisor/runsc/starttime"

	metricpb "gvisor.dev/gvisor/pkg/metric/metric_go_proto"
)

const (
	// namespaceAnnotation is a pod annotation populated by containerd.
	// It contains the name of the pod that a sandbox is in when running in Kubernetes.
	podNameAnnotation = "io.kubernetes.cri.sandbox-name"

	// namespaceAnnotation is a pod annotation populated by containerd.
	// It contains the namespace of the pod that a sandbox is in when running in Kubernetes.
	namespaceAnnotation = "io.kubernetes.cri.sandbox-namespace"

	// checkpointGCSOptsFileName is a file that may exist in an image-path
	// directory that specifies options for storing checkpoint files in GCS.
	checkpointGCSOptsFileName = "gcs_opts.json"
)

func controlSocketName(id string) string {
	return fmt.Sprintf("runsc-%s.sock", id)
}

// createControlSocket finds a location and creates the socket used to
// communicate with the sandbox. The socket is a UDS on the host filesystem.
//
// Note that abstract sockets are *not* used, because any user can connect to
// them. There is no file mode protecting abstract sockets.
func createControlSocket(rootDir, id string) (string, int, error) {
	name := controlSocketName(id)

	// Only use absolute paths to guarantee resolution from anywhere.
	for _, dir := range []string{rootDir, "/var/run", "/run", "/tmp"} {
		path := filepath.Join(dir, name)
		log.Debugf("Attempting to create socket file %q", path)
		fd, err := server.CreateSocket(path)
		if err == nil {
			log.Debugf("Using socket file %q", path)
			return path, fd, nil
		}
		log.Debugf("Failed to create socket file %q: %v", path, err)
	}
	return "", -1, fmt.Errorf("unable to find location to write socket file")
}

// Pid is an atomic type that implements JSON marshal/unmarshal interfaces.
type Pid struct {
	val atomicbitops.Int64
}

// Store stores the PID in p.
func (p *Pid) Store(pid int) {
	p.val.Store(int64(pid))
}

// Load loads the PID from p.
func (p *Pid) Load() int {
	return int(p.val.Load())
}

// UnmarshalJSON implements json.Unmarshaler.UnmarshalJSON.
func (p *Pid) UnmarshalJSON(b []byte) error {
	var pid int

	if err := json.Unmarshal(b, &pid); err != nil {
		return err
	}
	p.Store(pid)
	return nil
}

// MarshalJSON implements json.Marshaler.MarshalJSON
func (p *Pid) MarshalJSON() ([]byte, error) {
	return json.Marshal(p.Load())
}

// Sandbox wraps a sandbox process.
//
// It is used to start/stop sandbox process (and associated processes like
// gofers), as well as for running and manipulating containers inside a running
// sandbox.
//
// A copy is saved for each container; configuration changes are not
// synchronized across copies. Mutable caches such as restore-time savings
// are synchronized within each instance. Saving or loading an instance
// requires exclusive access to its serialized fields.
type Sandbox struct {
	// CheckpointPins is private to this instance, independent of public images.
	CheckpointPins string `json:"checkpointPins,omitempty"`

	// CheckpointRecovery is the instance-private stopping capture directory.
	CheckpointRecovery string `json:"checkpointRecovery,omitempty"`

	// CheckpointWork is the private capture location for automatic mode.
	CheckpointWork string `json:"checkpointWork,omitempty"`

	// ID is the id of the sandbox (immutable). By convention, this is the same
	// ID as the first container run in the sandbox.
	ID string `json:"id"`

	// PodName is the name of the Kubernetes Pod (if any) that this sandbox
	// represents. Unset if not running under containerd or Kubernetes.
	PodName string `json:"podName"`

	// Namespace is the Kubernetes namespace (if any) of the pod that this
	// sandbox represents. Unset if not running under containerd or Kubernetes.
	Namespace string `json:"namespace"`

	// Pid is the pid of the running sandbox. May be 0 if the sandbox
	// is not running.
	Pid Pid `json:"pid"`

	// PidIdentity is the specutils.ProcessIdentity of the sandbox process,
	// which distinguishes it from processes that later reuse its PID.
	// Zero if unknown.
	PidIdentity uint64 `json:"pidIdentity,omitempty"`

	// UID is the user ID in the parent namespace that the sandbox is running as.
	UID int `json:"uid"`
	// GID is the group ID in the parent namespace that the sandbox is running as.
	GID int `json:"gid"`

	// CgroupJSON contains the cgroup configuration that the sandbox is part of
	// and allow serialization of the configuration into json
	CgroupJSON cgroup.CgroupJSON `json:"cgroup"`

	// OriginalOOMScoreAdj stores the value of oom_score_adj when the sandbox
	// started, before it may be modified.
	OriginalOOMScoreAdj int `json:"originalOomScoreAdj"`

	// RegisteredMetrics is the set of metrics registered in the sandbox.
	// Used for verifying metric data integrity after containers are started.
	// Only populated if exporting metrics was requested when the sandbox was
	// created.
	RegisteredMetrics *metricpb.MetricRegistration `json:"registeredMetrics"`

	// MetricMetadata are key-value pairs that are useful to export about this
	// sandbox, but not part of the set of labels that uniquely identify it.
	// They are static once initialized, and typically contain high-level
	// configuration information about the sandbox.
	MetricMetadata map[string]string `json:"metricMetadata"`

	// MetricServerAddress is the address of the metric server that this sandbox
	// intends to export metrics for.
	// Only populated if exporting metrics was requested when the sandbox was
	// created.
	MetricServerAddress string `json:"metricServerAddress"`

	// ControlSocketPath is the path to the sandbox's uRPC server socket.
	// Connections to the sandbox are made through this.
	// DO NOT access this directly, use getControlSocketPath() instead.
	ControlSocketPath string `json:"controlSocketPath"`

	// MountHints provides extra information about container mounts that apply
	// to the entire pod.
	MountHints *boot.PodMountHints `json:"mountHints"`

	// FSRestore indicates whether filesystem restore files were donated to the
	// sandbox during creation.
	FSRestore bool `json:"fsRestore"`

	// StartTime is the time the sandbox was started.
	StartTime time.Time `json:"startTime"`

	// NoRootContainer records how the sandbox was booted. See
	// Args.NoRootContainer.
	NoRootContainer bool `json:"noRootContainer"`

	// rootDir is the same as config.Config.RootDir. It represents the runtime
	// root directory being used by the current runsc invocation. It's not saved
	// to json, because the RootDir can change across runsc invocations.
	// Depending on the caller's mount namespace, the path can vary.
	rootDir string `nojson:"true"`

	// child is set if a sandbox process is a child of the current process.
	//
	// This field isn't saved to json, because only a creator of sandbox
	// will have it as a child process.
	child bool `nojson:"true"`

	// statusMu protects status.
	statusMu sync.Mutex `nojson:"true"`

	// status is the exit status of a sandbox process. It's only set if the
	// child==true and the sandbox was waited on. This field allows for multiple
	// threads to wait on sandbox and get the exit code, since Linux will return
	// WaitStatus to one of the waiters only.
	status unix.WaitStatus `nojson:"true"`

	// Checkpointed will be true when the sandbox has been checkpointed.
	Checkpointed bool `json:"checkpointed"`

	// Restored will be true when the sandbox has been restored.
	Restored bool `json:"restored"`

	// FlatFilestoreOrigin records the restore-time baseline, which may
	// differ from the configuration of a subsequent checkpoint command.
	FlatFilestoreOrigin bool `json:"flatFilestoreOrigin,omitempty"`

	// savingsMu protects the cached time saved by restoration.
	savingsMu sync.Mutex `nojson:"true"`

	// CPUTimeSaved contains the CPU time saved when the sandbox has been restored.
	//
	// +checklocks:savingsMu
	CPUTimeSaved time.Duration `json:"cpuTimeSaved"`

	// WallTimeSaved contains the wall time saved when the sandbox has been restored.
	//
	// +checklocks:savingsMu
	WallTimeSaved time.Duration `json:"wallTimeSaved"`
}

// Getpid returns the process ID of the sandbox process.
func (s *Sandbox) Getpid() int {
	return s.Pid.Load()
}

// Args is used to configure a new sandbox.
type Args struct {
	// ID is the sandbox unique identifier.
	ID string

	// Spec is the OCI spec that describes the container.
	Spec *specs.Spec

	// BundleDir is the directory containing the container bundle.
	BundleDir string

	// ConsoleSocket is the path to a unix domain socket that will receive
	// the console FD. It may be empty.
	ConsoleSocket string

	// UserLog is the filename to send user-visible logs to. It may be empty.
	UserLog string

	// IOFiles is the list of image files and/or socket files that connect to
	// a gofer endpoint for the mount points using Gofers. They must be in the
	// same order as mounts appear in the spec.
	IOFiles []*os.File

	// File that connects to a gofer endpoint for a device mount point at /dev.
	DevIOFile *os.File

	// GoferFilestoreFiles are the regular files that will back the overlayfs or
	// tmpfs mount if a gofer mount is to be overlaid.
	GoferFilestoreFiles []*os.File

	// GoferMountConfs contains information about how the gofer mounts have been
	// configured. The first entry is for rootfs and the following entries are
	// for bind mounts in Spec.Mounts (in the same order).
	GoferMountConfs specutils.GoferMountConfFlags

	// MountHints provides extra information about containers mounts that apply
	// to the entire pod.
	MountHints *boot.PodMountHints

	// MountsFile is a file container mount information from the spec. It's
	// equivalent to the mounts from the spec, except that all paths have been
	// resolved to their final absolute location.
	MountsFile *os.File

	// Gcgroup is the cgroup that the sandbox is part of.
	Cgroup cgroup.Cgroup

	// CloneIntoCgroupFD, when non-nil, is an FD to `Cgroup`'s directory. The
	// sandbox process is created inside the cgroup via `CLONE_INTO_CGROUP`.
	CloneIntoCgroupFD *os.File

	// Attached indicates that the sandbox lifecycle is attached with the caller.
	// If the caller exits, the sandbox should exit too.
	Attached bool

	// SinkFiles is the an ordered array of files to be used by seccheck sinks
	// configured from the --pod-init-config file.
	SinkFiles []*os.File

	// PassFiles are user-supplied files from the host to be exposed to the
	// sandboxed app.
	PassFiles map[int]*os.File

	// ExecFile is the file from the host used for program execution.
	ExecFile *os.File

	// If FSRestoreImagePath is non-empty, it is a path to a filesystem
	// checkpoint that should be restored. If FSRestoreDirect is true,
	// open filesystem checkpoint files using O_DIRECT.
	FSRestoreImagePath string
	FSRestoreDirect    bool

	// NoRootContainer boots without a root container: no gofer FDs, no root
	// process. See container.Args.NoRootContainer.
	NoRootContainer bool
}

// New creates the sandbox process. The caller must call Destroy() on the
// sandbox.
func New(conf *config.Config, args *Args) (*Sandbox, error) {
	s := &Sandbox{
		ID: args.ID,
		CgroupJSON: cgroup.CgroupJSON{
			Cgroup: args.Cgroup,
		},
		UID:                 -1, // prevent usage before it's set.
		GID:                 -1, // prevent usage before it's set.
		MetricMetadata:      conf.MetricMetadata(),
		MetricServerAddress: conf.MetricServer,
		MountHints:          args.MountHints,
		StartTime:           starttime.Get(),
		NoRootContainer:     args.NoRootContainer,
	}
	if conf.CheckpointMode == "auto" {
		s.CheckpointWork = conf.RootDir
		o := conf.GetOverlay2()
		if m := o.RootOverlayMedium(); m.IsBackedByAnon() {
			s.CheckpointWork = m.HostFileDir()
		}
		s.CheckpointRecovery = filepath.Join(s.CheckpointWork, ".runsc-stop-"+rand.Text())
	}
	if args.Spec != nil && args.Spec.Annotations != nil {
		s.PodName = args.Spec.Annotations[podNameAnnotation]
		s.Namespace = args.Spec.Annotations[namespaceAnnotation]
	}

	// The Cleanup object cleans up partially created sandboxes when an error
	// occurs. Any errors occurring during cleanup itself are ignored.
	c := cleanup.Make(func() {
		if err := s.destroy(); err != nil {
			log.Warningf("error destroying sandbox: %v", err)
		}
	})
	defer c.Clean()

	if s.CheckpointWork != "" && conf.CheckpointPinDir != "" {
		if err := os.MkdirAll(conf.CheckpointPinDir, 0700); err != nil {
			return nil, err
		}
		pins, err := os.MkdirTemp(conf.CheckpointPinDir, ".runsc-")
		if err != nil {
			return nil, err
		}
		s.CheckpointPins = pins
	}

	if len(conf.PodInitConfig) > 0 {
		initConf, err := boot.LoadInitConfig(conf.PodInitConfig)
		if err != nil {
			return nil, fmt.Errorf("loading init config file: %w", err)
		}
		args.SinkFiles, err = initConf.Setup()
		if err != nil {
			return nil, fmt.Errorf("cannot init config: %w", err)
		}
	}

	// Create pipe to synchronize when sandbox process has been booted.
	clientSyncFile, sandboxSyncFile, err := os.Pipe()
	if err != nil {
		return nil, fmt.Errorf("creating pipe for sandbox %q: %v", s.ID, err)
	}
	defer clientSyncFile.Close()

	// Create the sandbox process.
	err = s.createSandboxProcess(conf, args, sandboxSyncFile)
	// sandboxSyncFile has to be closed to be able to detect when the sandbox
	// process exits unexpectedly.
	sandboxSyncFile.Close()
	if err != nil {
		return nil, fmt.Errorf("cannot create sandbox process: %w", err)
	}

	// Wait until the sandbox has booted.
	b := make([]byte, 1)
	if l, err := clientSyncFile.Read(b); err != nil || l != 1 {
		err := fmt.Errorf("waiting for sandbox to start: %v", err)
		// If the sandbox failed to start, it may be because the binary
		// permissions were incorrect. Check the bits and return a more helpful
		// error message.
		//
		// NOTE: The error message is checked because error types are lost over
		// rpc calls.
		if strings.Contains(err.Error(), io.EOF.Error()) {
			if permsErr := checkBinaryPermissions(conf); permsErr != nil {
				return nil, fmt.Errorf("%v: %v", err, permsErr)
			}
		}
		return nil, fmt.Errorf("cannot read client sync file: %w", err)
	}

	if conf.MetricServer != "" {
		// The control server is up and the sandbox was configured to export metrics.
		// We must gather data about registered metrics prior to any process starting in the sandbox.
		log.Debugf("Getting metric registration information from sandbox %q", s.ID)
		var registeredMetrics control.MetricsRegistrationResponse
		if err := s.call(boot.MetricsGetRegistered, nil, &registeredMetrics); err != nil {
			return nil, fmt.Errorf("cannot get registered metrics: %v", err)
		}
		s.RegisteredMetrics = registeredMetrics.RegisteredMetrics
	}

	c.Release()
	return s, nil
}

// CreateSubcontainer creates a container inside the sandbox.
func (s *Sandbox) CreateSubcontainer(conf *config.Config, cid string, tty *os.File) error {
	log.Debugf("Create sub-container %q in sandbox %q, PID: %d", cid, s.ID, s.Pid.Load())

	var files []*os.File
	if tty != nil {
		files = []*os.File{tty}
	}
	if err := s.configureStdios(conf, files); err != nil {
		return err
	}

	args := boot.CreateArgs{
		CID:         cid,
		FilePayload: urpc.FilePayload{Files: files},
	}
	if err := s.call(boot.ContMgrCreateSubcontainer, &args, nil); err != nil {
		return fmt.Errorf("creating sub-container %q: %w", cid, err)
	}
	return nil
}

func getDisableIPv6(spec *specs.Spec) (bool, error) {
	if spec.Linux == nil || spec.Linux.Sysctl == nil {
		return false, nil
	}
	val, ok := spec.Linux.Sysctl["net.ipv6.conf.all.disable_ipv6"]
	if !ok {
		return false, nil
	}
	valInt, err := strconv.Atoi(val)
	if err != nil {
		return false, fmt.Errorf("getting net.ipv6.conf.all.disable_ipv6=%s: %w", val, err)
	}
	return valInt != 0, nil
}

// StartRoot starts running the root container process inside the sandbox.
func (s *Sandbox) StartRoot(conf *config.Config, spec *specs.Spec) error {
	if err := hostsettings.Handle(conf); err != nil {
		return fmt.Errorf("host settings: %w (use --host-settings=ignore to bypass)", err)
	}
	pid := s.Pid.Load()
	log.Debugf("Start root sandbox %q, PID: %d", s.ID, pid)
	conn, err := s.sandboxConnect()
	if err != nil {
		return err
	}
	defer conn.Close()

	var disableIPv6 bool
	disableIPv6, err = getDisableIPv6(spec)
	if err != nil {
		return err
	}
	// Configure the network.
	if err := setupNetwork(conn, pid, conf, disableIPv6, false); err != nil {
		return fmt.Errorf("setting up network: %w", err)
	}

	// Send a message to the sandbox control server to start the root container.
	if err := conn.Call(boot.ContMgrRootContainerStart, &s.ID, nil); err != nil {
		return fmt.Errorf("starting root container: %w", err)
	}

	return nil
}

// StartSubcontainer starts running a sub-container inside the sandbox.
func (s *Sandbox) StartSubcontainer(spec *specs.Spec, conf *config.Config, cid string, stdios, goferFiles, goferFilestores []*os.File, devIOFile *os.File, goferConfs []specutils.GoferMountConf) error {
	log.Debugf("Start sub-container %q in sandbox %q, PID: %d", cid, s.ID, s.Pid.Load())

	if err := s.configureStdios(conf, stdios); err != nil {
		return err
	}
	s.fixPidns(spec)

	var rootfsUpperTarFile *os.File
	if path := specutils.RootfsTarUpperPath(spec); path != "" {
		var err error
		rootfsUpperTarFile, err = os.OpenFile(path, os.O_RDONLY, 0644)
		if err != nil {
			return fmt.Errorf("opening rootfs upper tar file: %v", err)
		}
	}
	if rootfsUpperTarFile != nil {
		defer rootfsUpperTarFile.Close()
	}

	// The payload contains (in this specific order):
	// * stdin/stdout/stderr (optional: only present when not using TTY)
	// * The subcontainer's gofer filestore files (optional)
	// * The subcontainer's dev gofer file (optional)
	// * The TAR file that contains the upper layer changes of the overlay rootfs.
	// * Gofer files.
	payload := urpc.FilePayload{}
	payload.Files = append(payload.Files, stdios...)
	payload.Files = append(payload.Files, goferFilestores...)
	if devIOFile != nil {
		payload.Files = append(payload.Files, devIOFile)
	}
	if rootfsUpperTarFile != nil {
		payload.Files = append(payload.Files, rootfsUpperTarFile)
	}
	payload.Files = append(payload.Files, goferFiles...)

	// Start running the container.
	args := boot.StartArgs{
		Spec:                        spec,
		Conf:                        conf,
		CID:                         cid,
		NumGoferFilestoreFDs:        len(goferFilestores),
		IsDevIoFilePresent:          devIOFile != nil,
		GoferMountConfs:             goferConfs,
		IsRootfsUpperTarFilePresent: rootfsUpperTarFile != nil,
		FilePayload:                 payload,
	}
	if err := s.call(boot.ContMgrStartSubcontainer, &args, nil); err != nil {
		return fmt.Errorf("starting sub-container %v: %w", spec.Process.Args, err)
	}
	return nil
}

// RestoreFiles identifies the immutable published artifacts used by a local
// restore.
type RestoreFiles struct {
	MemoryGeneration  string
	FilestoreBaseline string
}

// Restore sends the restore call for a container in the sandbox.
func (s *Sandbox) Restore(conf *config.Config, spec *specs.Spec, cid string, imagePath string, direct, background bool, networkArgs *boot.CreateLinksAndRoutesArgs) error {
	return s.RestoreWithFiles(conf, spec, cid, imagePath, direct, background, networkArgs, RestoreFiles{})
}

// RestoreWithFiles restores a published image.
func (s *Sandbox) RestoreWithFiles(conf *config.Config, spec *specs.Spec, cid string, imagePath string, direct, background bool, networkArgs *boot.CreateLinksAndRoutesArgs, files RestoreFiles) error {
	if err := hostsettings.Handle(conf); err != nil {
		return fmt.Errorf("host settings: %w (use --host-settings=ignore to bypass)", err)
	}

	log.Debugf("Restore sandbox %q from path %q", s.ID, imagePath)

	if !s.FSRestore && HasFSCheckpointManifest(imagePath) {
		return fmt.Errorf("cannot restore split filesystem checkpoint: sandbox was created without filesystem restore support")
	}

	opt := boot.RestoreOpts{
		Background:       background,
		MemoryGeneration: files.MemoryGeneration,
		SplitFSRestore:   s.FSRestore,
	}
	defer func() {
		for _, f := range opt.FilePayload.Files {
			_ = f.Close()
		}
	}()
	if s.CheckpointWork != "" {
		if files.MemoryGeneration != "" || files.FilestoreBaseline != "" || s.FSRestore {
			return fmt.Errorf("automatic restore cannot use external capture options")
		}
		if err := restoreImage(imagePath, s.CheckpointPins, &opt); err != nil {
			return err
		}
	} else if err := s.setRestoreOpts(conf, imagePath, direct, files, &opt); err != nil {
		return err
	}

	// If the platform needs a device FD we must pass it in.
	if deviceFile, err := deviceFileForPlatform(conf.Platform, conf.PlatformDeviceFor(conf.Platform)); err != nil {
		return err
	} else if deviceFile != nil {
		defer deviceFile.Close()
		opt.HaveDeviceFile = true
		opt.FilePayload.Files = append(opt.FilePayload.Files, deviceFile.ReleaseToFile("device file"))
	}

	conn, err := s.sandboxConnect()
	if err != nil {
		return err
	}
	defer conn.Close()

	if networkArgs == nil {
		var disableIPv6 bool
		disableIPv6, err = getDisableIPv6(spec)
		if err != nil {
			return err
		}
		// Scrape the host network to get the network config and store it in the
		// loader. The kernel will restore loaded network stack with this config.
		if err := setupNetwork(conn, s.Pid.Load(), conf, disableIPv6, true); err != nil {
			return fmt.Errorf("setting up network: %w", err)
		}
	} else {
		// When network args is not nil, set it in the loader which will be used
		// during restore to configure the loaded stack.
		log.Debugf("Setting up network args, config: %+v", networkArgs)
		if err := conn.Call(boot.ContMgrSetNetworkArgs, networkArgs, nil); err != nil {
			return fmt.Errorf("setting network args: %w", err)
		}
	}

	// Restore the container and start the root container.
	if err := conn.Call(boot.ContMgrRestore, &opt, nil); err != nil {
		if opt.UseCheckpointGofer {
			if target := getGCSURIFromImagePath(imagePath); target != "" {
				return fmt.Errorf("restoring container %q from %s: %w", cid, target, err)
			}
		}
		return fmt.Errorf("restoring container %q: %w", cid, err)
	}
	s.FlatFilestoreOrigin = opt.FilestoreBaselineFile || conf.FilestoreLazyRestore == config.RestoreLazy
	s.Restored = true
	return nil
}

func (s *Sandbox) setRestoreOpts(conf *config.Config, imagePath string, direct bool, files RestoreFiles, opt *boot.RestoreOpts) error {
	clientSockFile, err := s.maybeStartCheckpointGoferAndGetSocket(conf, s.CgroupJSON.Cgroup, imagePath, "-allow-checkpoint-reads")
	if err != nil {
		return err
	}
	if clientSockFile == nil {
		return s.setRestoreOptsForLocalCheckpointFiles(conf, imagePath, direct, files, opt)
	}
	log.Infof("Restoring from GCS via checkpoint gofer")
	opt.FilePayload.Files = append(opt.FilePayload.Files, clientSockFile)
	opt.UseCheckpointGofer = true
	if files.FilestoreBaseline != "" || files.MemoryGeneration != "" {
		return fmt.Errorf("filestore baselines and memory generations require a local image")
	}
	return nil
}

func (s *Sandbox) setRestoreOptsForLocalCheckpointFiles(conf *config.Config, imagePath string, direct bool, files RestoreFiles, opt *boot.RestoreOpts) error {
	if _, err := os.Stat(filepath.Join(imagePath, "memory-delta.json")); err == nil {
		return fmt.Errorf("tracked memory capture must be published before restore")
	} else if !os.IsNotExist(err) {
		return err
	}

	if files.FilestoreBaseline != "" && conf.Platform != "systrap" {
		return fmt.Errorf("a donated filestore baseline requires systrap")
	}
	if files.FilestoreBaseline != "" && conf.FilestoreAdoptDir != "" {
		return fmt.Errorf("a donated filestore baseline requires a fresh local root filestore")
	}
	stateFileName := path.Join(imagePath, checkpointfiles.StateFileName)
	sf, err := os.Open(stateFileName)
	if err != nil {
		return fmt.Errorf("opening state file %q failed: %w", stateFileName, err)
	}
	opt.FilePayload.Files = append(opt.FilePayload.Files, sf)

	// If either the pages metadata file or pages file exist, both must exist,
	// and we must pass them in.
	pagesMetadataFileName := path.Join(imagePath, checkpointfiles.PagesMetadataFileName)
	if pmf, err := os.Open(pagesMetadataFileName); err == nil {
		opt.FilePayload.Files = append(opt.FilePayload.Files, pmf)
		pagesFileName := path.Join(imagePath, checkpointfiles.PagesFileName)
		pagesReadFlags := os.O_RDONLY
		if direct {
			// The contents are page-aligned, so it can be opened with O_DIRECT.
			pagesReadFlags |= syscall.O_DIRECT
		}
		pf, err := os.OpenFile(pagesFileName, pagesReadFlags, 0)
		if err != nil {
			return fmt.Errorf("opening pages file %q failed: %w", pagesFileName, err)
		}
		opt.FilePayload.Files = append(opt.FilePayload.Files, pf)
		opt.HavePagesFile = true
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("opening pages metadata file %q failed: %w", pagesMetadataFileName, err)
	} else {
		if files.MemoryGeneration != "" {
			return fmt.Errorf("memory generations require pages metadata")
		}
		log.Infof("Using single checkpoint file for sandbox %q", s.ID)
	}
	if files.FilestoreBaseline != "" {
		base, err := os.Open(files.FilestoreBaseline)
		if err != nil {
			return err
		}
		opt.Files = append(opt.Files, base)
		opt.FilestoreBaselineFile = true
	}
	return nil
}

// RestoreSubcontainer sends the restore call for a sub-container in the sandbox.
func (s *Sandbox) RestoreSubcontainer(spec *specs.Spec, conf *config.Config, cid string, stdios, goferFiles, goferFilestoreFiles []*os.File, devIOFile *os.File, goferMountConf []specutils.GoferMountConf) error {
	log.Debugf("Restore sub-container %q in sandbox %q, PID: %d", cid, s.ID, s.Pid.Load())

	if err := s.configureStdios(conf, stdios); err != nil {
		return err
	}
	s.fixPidns(spec)

	// The payload contains (in this specific order):
	// * stdin/stdout/stderr (optional: only present when not using TTY)
	// * The subcontainer's overlay filestore files (optional: only present when
	//   host file backed overlay is configured)
	// * Gofer files.
	payload := urpc.FilePayload{}
	payload.Files = append(payload.Files, stdios...)
	payload.Files = append(payload.Files, goferFilestoreFiles...)
	if devIOFile != nil {
		payload.Files = append(payload.Files, devIOFile)
	}
	payload.Files = append(payload.Files, goferFiles...)

	// Start running the container.
	args := boot.StartArgs{
		Spec:                 spec,
		Conf:                 conf,
		CID:                  cid,
		NumGoferFilestoreFDs: len(goferFilestoreFiles),
		IsDevIoFilePresent:   devIOFile != nil,
		GoferMountConfs:      goferMountConf,
		FilePayload:          payload,
	}
	if err := s.call(boot.ContMgrRestoreSubcontainer, &args, nil); err != nil {
		return fmt.Errorf("starting sub-container %v: %w", spec.Process.Args, err)
	}
	return nil
}

// Processes retrieves the list of processes and associated metadata for a
// given container in this sandbox.
func (s *Sandbox) Processes(cid string) ([]*control.Process, error) {
	log.Debugf("Getting processes for container %q in sandbox %q", cid, s.ID)
	var pl []*control.Process
	if err := s.call(boot.ContMgrProcesses, &cid, &pl); err != nil {
		return nil, fmt.Errorf("retrieving process data from sandbox: %v", err)
	}
	return pl, nil
}

// CreateTraceSession creates a new trace session.
func (s *Sandbox) CreateTraceSession(config *seccheck.SessionConfig, force bool) error {
	log.Debugf("Creating trace session in sandbox %q", s.ID)

	sinkFiles, err := seccheck.SetupSinks(config.Sinks)
	if err != nil {
		return err
	}
	defer func() {
		for _, f := range sinkFiles {
			_ = f.Close()
		}
	}()

	arg := boot.CreateTraceSessionArgs{
		Config: *config,
		Force:  force,
		FilePayload: urpc.FilePayload{
			Files: sinkFiles,
		},
	}
	if err := s.call(boot.ContMgrCreateTraceSession, &arg, nil); err != nil {
		return fmt.Errorf("creating trace session: %w", err)
	}
	return nil
}

// DeleteTraceSession deletes an existing trace session.
func (s *Sandbox) DeleteTraceSession(name string) error {
	log.Debugf("Deleting trace session %q in sandbox %q", name, s.ID)
	if err := s.call(boot.ContMgrDeleteTraceSession, name, nil); err != nil {
		return fmt.Errorf("deleting trace session: %w", err)
	}
	return nil
}

// ListTraceSessions lists all trace sessions.
func (s *Sandbox) ListTraceSessions() ([]seccheck.SessionConfig, error) {
	log.Debugf("Listing trace sessions in sandbox %q", s.ID)
	var sessions []seccheck.SessionConfig
	if err := s.call(boot.ContMgrListTraceSessions, nil, &sessions); err != nil {
		return nil, fmt.Errorf("listing trace session: %w", err)
	}
	return sessions, nil
}

// ProcfsDump collects and returns a procfs dump for the sandbox.
func (s *Sandbox) ProcfsDump() ([]procfs.ProcessProcfsDump, error) {
	log.Debugf("Procfs dump %q", s.ID)
	var procfsDump []procfs.ProcessProcfsDump
	if err := s.call(boot.ContMgrProcfsDump, nil, &procfsDump); err != nil {
		return nil, fmt.Errorf("getting sandbox %q stacks: %w", s.ID, err)
	}
	return procfsDump, nil
}

// NewCGroup returns the sandbox's Cgroup, or an error if it does not have one.
func (s *Sandbox) NewCGroup() (cgroup.Cgroup, error) {
	return cgroup.NewFromPid(s.Pid.Load(), false /* useSystemd */)
}

// Execute runs the specified command in the container. It returns the PID of
// the newly created process.
func (s *Sandbox) Execute(conf *config.Config, args *control.ExecArgs) (int32, error) {
	log.Debugf("Executing new process in container %q in sandbox %q", args.ContainerID, s.ID)

	// Stdios are those files which have an FD <= 2 in the process. We do not
	// want the ownership of other files to be changed by configureStdios.
	var stdios []*os.File
	for i, fd := range args.GuestFDs {
		if fd > 2 || i >= len(args.Files) {
			continue
		}
		stdios = append(stdios, args.Files[i])
	}

	if err := s.configureStdios(conf, stdios); err != nil {
		return 0, err
	}

	// Send a message to the sandbox control server to start the container.
	var pid int32
	if err := s.call(boot.ContMgrExecuteAsync, args, &pid); err != nil {
		return 0, fmt.Errorf("executing command %q in sandbox: %w", args, err)
	}
	return pid, nil
}

// Event retrieves stats about the sandbox such as memory and CPU utilization.
func (s *Sandbox) Event(cid string) (*boot.EventOut, error) {
	log.Debugf("Getting events for container %q in sandbox %q", cid, s.ID)
	var e boot.EventOut
	if err := s.call(boot.ContMgrEvent, &cid, &e); err != nil {
		return nil, fmt.Errorf("retrieving event data from sandbox: %w", err)
	}
	return &e, nil
}

// PortForward starts port forwarding to the sandbox.
func (s *Sandbox) PortForward(opts *boot.PortForwardOpts) error {
	log.Debugf("Requesting port forward for container %q in sandbox %q: %+v", opts.ContainerID, s.ID, opts)
	conn, err := s.sandboxConnect()
	if err != nil {
		return err
	}
	defer conn.Close()

	if err := conn.Call(boot.ContMgrPortForward, opts, nil); err != nil {
		return fmt.Errorf("port forwarding to sandbox: %v", err)
	}

	return nil
}

// SetRootDir sets the root directory from the current runsc invocation.
func (s *Sandbox) SetRootDir(rootDir string) {
	s.rootDir = rootDir
}

// GetControlSocketPath returns the control socket path for the sandbox.
func (s *Sandbox) GetControlSocketPath() string {
	return s.getControlSocketPath()
}

// getControlSocketPath gets the control socket path for the sandbox.
func (s *Sandbox) getControlSocketPath() string {
	err := unix.Access(s.ControlSocketPath, unix.F_OK)
	if err == nil {
		return s.ControlSocketPath
	}
	log.Infof("Failed to stat Sandbox.ControlSocketPath=%q: %v", s.ControlSocketPath, err)

	// Try to find the control socket in s.RootDir (in case RootDir has changed).
	if s.rootDir != "" {
		path := filepath.Join(s.rootDir, controlSocketName(s.ID))
		if unix.Access(path, unix.F_OK) == nil {
			log.Infof("Found a control socket in RootDir=%q", s.rootDir)
			return path
		}
	}

	// No control socket found.
	return ""
}

func (s *Sandbox) sandboxConnect() (*urpc.Client, error) {
	log.Debugf("Connecting to sandbox %q", s.ID)
	path := s.getControlSocketPath()
	if path == "" {
		return nil, fmt.Errorf("no control socket found for sandbox %q", s.ID)
	}
	if len(path) >= linux.UnixPathMax {
		// This is not an abstract socket path. It is a filesystem path.
		// UDS connect fails when the len(socket path) >= UNIX_PATH_MAX. Instead
		// open the socket using open(2) and use /proc to refer to the open FD.
		sockFD, err := unix.Open(path, unix.O_PATH, 0)
		if err != nil {
			return nil, fmt.Errorf("failed to open socket at %q", path)
		}
		defer unix.Close(sockFD)
		path = filepath.Join("/proc/self/fd", fmt.Sprintf("%d", sockFD))
	}
	conn, err := client.ConnectTo(path)
	if err != nil {
		return nil, s.connError(err)
	}
	return conn, nil
}

func (s *Sandbox) call(method string, arg, result any) error {
	conn, err := s.sandboxConnect()
	if err != nil {
		return err
	}
	defer conn.Close()

	return conn.Call(method, arg, result)
}

func (s *Sandbox) connError(err error) error {
	return fmt.Errorf("connecting to control server at PID %d: %v", s.Pid.Load(), err)
}

type sandboxProcessEnvOptions struct {
	sentryUsesCgo bool
	// startupCPUs is the same CPU hint passed to boot. Applying it before
	// exec avoids initializing a many-core Go scheduler before Loader.New
	// applies the sandbox's much smaller scheduler base.
	startupCPUs int
}

func sandboxProcessEnv(conf *config.Config, opts sandboxProcessEnvOptions) []string {
	var env []string
	if conf.TestOnlyAllowRunAsCurrentUserWithoutChroot {
		// --TESTONLY-unsafe-nonroot is set, so keep env.
		env = os.Environ()
	} else {
		// Setting cmd.Env = nil causes cmd to inherit the current process's env.
		// Clear it, except for TMPDIR which must match the parent runsc process
		// because the sandbox uses os.TempDir() to set up its chroot.
		env = []string{}
		if tmpDir := os.Getenv("TMPDIR"); tmpDir != "" {
			env = append(env, "TMPDIR="+tmpDir)
		}
	}
	env = gvisorbinaries.WithEnforceRelease(env)
	if opts.startupCPUs > 0 && !conf.TestOnlyAllowRunAsCurrentUserWithoutChroot {
		env = append(env, "GOMAXPROCS="+strconv.Itoa(opts.startupCPUs))
	}
	var debug []string
	// TODO(b/151157106): syscall tests time out without asyncpreemptoff.
	if conf.Platform == "kvm" || conf.Platform == "slimvm" {
		debug = append(debug, "asyncpreemptoff=1")
	}
	if conf.Network == config.NetworkPlugin {
		debug = append(debug, "cgocheck=0")
	}
	if len(debug) != 0 {
		if conf.TestOnlyAllowRunAsCurrentUserWithoutChroot {
			env = slices.DeleteFunc(env, func(e string) bool { return strings.HasPrefix(e, "GODEBUG=") })
			if inherited := os.Getenv("GODEBUG"); inherited != "" {
				debug = append([]string{inherited}, debug...)
			}
		}
		env = append(env, "GODEBUG="+strings.Join(debug, ","))
	}
	if opts.sentryUsesCgo {
		// Platforms that use stub processes are not compatible with
		// the glibc rseq, because they unmap everything from a process
		// address space.
		env = append(env, "GLIBC_TUNABLES=glibc.pthread.rseq=0")
	}
	return env
}

// sentryExeFD is the FD at which the prewarmer inherits the Sentry binary.
// Must match `SENTRY_EXE_FD` in `runsc/prewarmer/prewarmer.c`.
// LINT.IfChange
const sentryExeFD = 3

// LINT.ThenChange(../prewarmer/prewarmer.c)

// createSandboxProcess starts the sandbox as a subprocess by running the "boot"
// command, passing in the bundle dir.
func (s *Sandbox) createSandboxProcess(conf *config.Config, args *Args, startSyncFile *os.File) error {
	// Ensure we don't leak FDs to the sandbox process.
	if err := SetCloExeOnAllFDs(); err != nil {
		return fmt.Errorf("setting CLOEXEC on all FDs: %w", err)
	}

	donations := donation.Agency{}
	defer donations.Close()

	// pgalloc.MemoryFile (which provides application memory) sometimes briefly
	// mlock(2)s ranges of memory in order to fault in a large number of pages at
	// a time. Try to make RLIMIT_MEMLOCK unlimited so that it can do so. runsc
	// expects to run in a memory cgroup that limits its memory usage as
	// required.
	// This needs to be done before exec'ing `runsc boot`, as that subcommand
	// runs as an unprivileged user that will not be able to call `setrlimit`
	// by itself. Calling `setrlimit` here will have the side-effect of setting
	// the limit on the currently-running `runsc` process as well, but that
	// should be OK too.
	var rlim unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_MEMLOCK, &rlim); err != nil {
		log.Warningf("Failed to get RLIMIT_MEMLOCK: %v", err)
	} else if rlim.Cur != unix.RLIM_INFINITY || rlim.Max != unix.RLIM_INFINITY {
		rlim.Cur = unix.RLIM_INFINITY
		rlim.Max = unix.RLIM_INFINITY
		if err := unix.Setrlimit(unix.RLIMIT_MEMLOCK, &rlim); err != nil {
			// We may not have CAP_SYS_RESOURCE, so this failure may be expected.
			log.Infof("Failed to set RLIMIT_MEMLOCK: %v", err)
		}
	}

	//
	// These flags must come BEFORE the "boot" command in cmd.Args.
	//

	// Open the log files to pass to the sandbox as FDs.
	if err := donations.DonateLogFile("log-fd", conf.LogFilename, os.O_CREATE|os.O_WRONLY|os.O_APPEND, &log.DefaultFileOpts{}); err != nil {
		return fmt.Errorf("failed to opening or donating log file %q: %w", conf.LogFilename, err)
	}
	lfOpts := &specutils.LogFileOpts{
		SandboxID: s.ID,
		CID:       s.ID,
		Command:   "boot",
		Timestamp: s.StartTime,
		Test:      specutils.TestName(conf, args.Spec),
	}
	if specutils.IsDebugCommand(conf, "boot") {
		if err := donations.DonateDebugLogFile("debug-log-fd", conf.DebugLog, lfOpts); err != nil {
			return fmt.Errorf("donating debug log file: %w", err)
		}
	}
	lfOpts.Command = "panic"
	if err := donations.DonateDebugLogFile("panic-log-fd", conf.PanicLog, lfOpts); err != nil {
		return fmt.Errorf("donating panic log file: %w", err)
	}
	covFilename := conf.CoverageReport
	if covFilename == "" {
		covFilename = os.Getenv("GO_COVERAGE_FILE")
	}
	if covFilename != "" && coverage.Available() {
		lfOpts.Command = "cov"
		if err := donations.DonateDebugLogFile("coverage-fd", covFilename, lfOpts); err != nil {
			return fmt.Errorf("donating coverage log file: %w", err)
		}
	}
	lfOpts.Command = "boot" // Revert command to "boot".

	sentryBin := &gvisorbinaries.GvisorSentry
	// runsc cannot tell whether the Sentry sidecar uses cgo, so assume it
	// does if runsc does: race builds pair a race runsc with a race Sentry.
	// Caveats: a cgo runsc booting a pure Sentry (e.g. a cgo test binary)
	// sets GLIBC_TUNABLES needlessly, which is harmless. A pure runsc
	// booting a cgo Sentry other than the plugin stack does not set it,
	// so that Sentry's stubs would crash; no build pairs them today.
	sentryUsesCgo := config.CgoEnabled
	if conf.Network == config.NetworkPlugin {
		sentryBin = &gvisorbinaries.GvisorSentryPluginStack
		sentryUsesCgo = true
	}
	bootBinPath, err := sentryBin.Path()
	if err != nil {
		return fmt.Errorf("sidecar %q not usable: %w", sentryBin.Name, err)
	}
	log.Infof("Sidecar %q found: booting sandbox with %s", sentryBin.Name, bootBinPath)
	// Open with `O_PATH`, which is sufficient for exec and makes the FD
	// effectively execute-only (no read/write).
	bootBin, err := os.OpenFile(bootBinPath, unix.O_PATH, 0)
	if err != nil {
		return fmt.Errorf("cannot open boot binary %q: %w", bootBinPath, err)
	}
	defer bootBin.Close()
	prewarmerPath, err := gvisorbinaries.GvisorSentryPrewarmer.Path()
	if err != nil {
		return fmt.Errorf("sidecar %q not usable: %w", gvisorbinaries.GvisorSentryPrewarmer.Name, err)
	}
	log.Infof("Sidecar %q found: prepending Sentry boot command with %s", gvisorbinaries.GvisorSentryPrewarmer.Name, prewarmerPath)

	// Relay all the config flags to the sandbox process.
	cmd := exec.Command(prewarmerPath, conf.ToFlags()...)
	cmd.ExtraFiles = []*os.File{bootBin} // Gets FD number `sentryExeFD`.
	cmd.SysProcAttr = &unix.SysProcAttr{
		// Detach from this session, otherwise cmd will get SIGHUP and SIGCONT
		// when re-parented.
		Setsid: true,
	}
	if args.CloneIntoCgroupFD != nil {
		cmd.SysProcAttr.UseCgroupFD = true
		cmd.SysProcAttr.CgroupFD = int(args.CloneIntoCgroupFD.Fd())
	}

	// Set Args[0] to make easier to spot the sandbox process.
	cmd.Args[0] = "runsc-sandbox"

	// Transfer FDs that need to be present before the "boot" command.
	nextFD := donations.Transfer(cmd, sentryExeFD+1)

	// Add the "boot" command to the args.
	//
	// All flags after this must be for the boot command
	cmd.Args = append(cmd.Args, "boot", "--bundle="+args.BundleDir)
	if args.NoRootContainer {
		cmd.Args = append(cmd.Args, "--no-root-container")
	}

	cmd.Env = sandboxProcessEnv(conf, sandboxProcessEnvOptions{
		sentryUsesCgo: sentryUsesCgo,
	})

	// If there is a gofer, sends all socket ends to the sandbox.
	donations.DonateAndClose("io-fds", args.IOFiles...)
	donations.DonateAndClose("dev-io-fd", args.DevIOFile)
	donations.DonateAndClose("gofer-filestore-fds", args.GoferFilestoreFiles...)
	donations.DonateAndClose("mounts-fd", args.MountsFile)
	donations.Donate("start-sync-fd", startSyncFile)
	var pinRing *os.File
	if _, err := gvisorbinaries.FDParking.Path(); err != nil {
		log.Warningf("Sidecar %q not found or usable (%v). This slows down gVisor sandbox teardown.", gvisorbinaries.FDParking.Name, err)
	} else if ring, err := pinring.NewDisabledIOURing(); err != nil {
		log.Warningf("Cannot create disabled io_uring ring: %v. This slows down gVisor sandbox teardown.", err)
	} else {
		pinRing = ring
		defer pinRing.Close()
		donations.Donate("pin-ring-fd", pinRing)
	}
	if err := donations.DonateLogFile("user-log-fd", args.UserLog, os.O_CREATE|os.O_WRONLY|os.O_APPEND, lfOpts); err != nil {
		return err
	}
	if err := profile.DonateProfileFDs(conf, &donations, false /* isGofer */, lfOpts); err != nil {
		return fmt.Errorf("donating profile FDs: %w", err)
	}
	if err := donations.DonateLogFile("final-metrics-log-fd", conf.FinalMetricsLog, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, lfOpts); err != nil {
		return fmt.Errorf("donating final metrics log file: %w", err)
	}
	if err := donations.DonateLogFile("rootfs-upper-tar-fd", specutils.RootfsTarUpperPath(args.Spec), os.O_RDONLY, lfOpts); err != nil {
		return fmt.Errorf("donating rootfs tar file: %w", err)
	}

	// Pass gofer mount configs.
	if len(args.GoferMountConfs) > 0 {
		cmd.Args = append(cmd.Args, "--gofer-mount-confs="+args.GoferMountConfs.String())
	}

	// Create a socket for the control server and donate it to the sandbox.
	controlSocketPath, sockFD, err := createControlSocket(conf.RootDir, s.ID)
	if err != nil {
		return fmt.Errorf("failed to create control socket: %v", err)
	}
	s.ControlSocketPath = controlSocketPath
	log.Infof("Control socket path: %q", s.ControlSocketPath)
	donations.DonateAndClose("controller-fd", os.NewFile(uintptr(sockFD), "control_server_socket"))

	specFile, err := specutils.OpenSpec(args.BundleDir)
	if err != nil {
		return fmt.Errorf("cannot open spec file in bundle dir %v: %w", args.BundleDir, err)
	}
	donations.DonateAndClose("spec-fd", specFile)

	if err := donations.DonateLogFile("pod-init-config-fd", conf.PodInitConfig, os.O_RDONLY, lfOpts); err != nil {
		return err
	}
	donations.DonateAndClose("sink-fds", args.SinkFiles...)

	if len(conf.TestOnlyAutosaveImagePath) != 0 {
		files, err := createSaveFiles(conf.TestOnlyAutosaveImagePath, false, statefile.CompressionLevelFlateBestSpeed)
		if err != nil {
			return fmt.Errorf("failed to create auto save files: %w", err)
		}
		donations.DonateAndClose("save-fds", files...)
	}

	if args.FSRestoreImagePath != "" {
		s.FSRestore = true
		files, err := s.openFSRestoreFiles(conf, args.FSRestoreImagePath, args.FSRestoreDirect, cmd)
		if err != nil {
			return fmt.Errorf("failed to open filesystem checkpoint files: %w", err)
		}
		donations.DonateAndClose("fs-restore-fds", files...)
	}

	if err := s.maybeConfigureSandboxProcessForWorkloadTriggerSave(conf, args, cmd, &donations); err != nil {
		return err
	}
	if err := s.maybeConfigureSandboxProcessForWorkloadTriggerFSSave(conf, args, cmd, &donations); err != nil {
		return err
	}

	gPlatform, err := platform.Lookup(conf.Platform)
	if err != nil {
		return fmt.Errorf("cannot look up platform: %w", err)
	}
	if deviceFile, err := gPlatform.OpenDevice(conf.PlatformDeviceFor(conf.Platform)); err != nil {
		return fmt.Errorf("opening device file for platform %q: %v", conf.Platform, err)
	} else if deviceFile != nil {
		donations.DonateAndClose("device-fd", deviceFile.ReleaseToFile("device file"))
	}

	// nss is the set of namespaces to join or create before starting the sandbox
	// process. Mount, IPC and UTS namespaces from the host are not used as they
	// are virtualized inside the sandbox. Be paranoid and run inside an empty
	// namespace for these. Don't unshare cgroup because sandbox is added to a
	// cgroup in the caller's namespace.
	log.Infof("Sandbox will be started in new mount, IPC and UTS namespaces")
	nss := []specs.LinuxNamespace{
		{Type: specs.IPCNamespace},
		{Type: specs.MountNamespace},
		{Type: specs.UTSNamespace},
		{Type: specs.PIDNamespace},
	}

	if specutils.NVProxyEnabled(args.Spec, conf) {
		version, err := getNvproxyDriverVersion(conf)
		if err != nil {
			return fmt.Errorf("failed to get Nvidia driver version: %w", err)
		}
		cmd.Args = append(cmd.Args, "--nvidia-driver-version="+version)
	}

	// Joins the network namespace if network is enabled. the sandbox talks
	// directly to the host network, which may have been configured in the
	// namespace.
	if ns, ok := specutils.GetNS(specs.NetworkNamespace, args.Spec); ok && conf.Network != config.NetworkNone {
		log.Infof("Sandbox will be started in the container's network namespace: %+v", ns)
		nss = append(nss, ns)
	} else if conf.Network == config.NetworkHost {
		log.Infof("Sandbox will be started in the host network namespace")
	} else {
		log.Infof("Sandbox will be started in new network namespace")
		nss = append(nss, specs.LinuxNamespace{Type: specs.NetworkNamespace})
	}

	// These are set to the uid/gid that the sandbox process will use. May be
	// overridden below.
	s.UID = os.Getuid()
	s.GID = os.Getgid()

	// User namespace depends on the network type or whether access to the host
	// filesystem is required. These features require to run inside the user
	// namespace specified in the spec or the current namespace if none is
	// configured.
	rootlessEUID := unix.Geteuid() != 0
	setUserMappings := false
	if conf.Network == config.NetworkHost || conf.DirectFS {
		if userns, ok := specutils.GetNS(specs.UserNamespace, args.Spec); ok {
			log.Infof("Sandbox will be started in container's user namespace: %+v", userns)
			nss = append(nss, userns)
			if rootlessEUID {
				if CanUseUnprivilegedMapping(args.Spec) {
					specutils.SetUIDGIDMappings(cmd, args.Spec)
					cmd.SysProcAttr.GidMappingsEnableSetgroups = false
				} else {
					setUserMappings = true
				}
				syncFile, err := ConfigureCmdForRootless(cmd, &donations)
				if err != nil {
					return err
				}
				defer syncFile.Close()
				uid, gid := SandboxUserGroupIDs(args.Spec)
				if uid != 0 {
					cmd.Args = append(cmd.Args, fmt.Sprintf("--uid=%d", uid))
				}
				if gid != 0 {
					cmd.Args = append(cmd.Args, fmt.Sprintf("--gid=%d", gid))
				}
			} else {
				specutils.SetUIDGIDMappings(cmd, args.Spec)
				// We need to set UID and GID to have capabilities in a new user namespace.
				cmd.SysProcAttr.Credential = &syscall.Credential{Uid: 0, Gid: 0}
			}
		} else {
			if rootlessEUID {
				return fmt.Errorf("unable to run a rootless container without userns")
			}
			log.Infof("Sandbox will be started in the current user namespace")
		}
		// When running in the caller's defined user namespace, apply the same
		// capabilities to the sandbox process to ensure it abides to the same
		// rules.
		cmd.Args = append(cmd.Args, "--apply-caps=true")

		// If we have CAP_SYS_ADMIN, we can create an empty chroot and
		// bind-mount the executable inside it.
		if conf.TestOnlyAllowRunAsCurrentUserWithoutChroot {
			log.Warningf("Running sandbox in test mode without chroot. This is only safe in tests!")
		} else if specutils.HasCapabilities(capability.CAP_SYS_ADMIN) || rootlessEUID {
			log.Infof("Sandbox will be started in minimal chroot")
			cmd.Args = append(cmd.Args, "--setup-root")
		} else {
			return fmt.Errorf("can't run sandbox process in minimal chroot since we don't have CAP_SYS_ADMIN")
		}
	} else {
		// If we have CAP_SETUID and CAP_SETGID, then we can also run
		// as user nobody.
		if conf.TestOnlyAllowRunAsCurrentUserWithoutChroot {
			log.Warningf("Running sandbox in test mode as current user (uid=%d gid=%d). This is only safe in tests!", os.Getuid(), os.Getgid())
			log.Warningf("Running sandbox in test mode without chroot. This is only safe in tests!")
		} else if rootlessEUID || specutils.HasCapabilities(capability.CAP_SETUID, capability.CAP_SETGID) {
			log.Infof("Sandbox will be started in new user namespace")
			nss = append(nss, specs.LinuxNamespace{Type: specs.UserNamespace})
			cmd.Args = append(cmd.Args, "--setup-root")

			const nobody = 65534
			if rootlessEUID || conf.Rootless {
				log.Infof("Rootless mode: sandbox will run as nobody inside user namespace, mapped to the current user, uid: %d, gid: %d", os.Getuid(), os.Getgid())
			} else {
				// Map nobody in the new namespace to nobody in the parent namespace.
				s.UID = nobody
				s.GID = nobody
			}

			// Set credentials to run as user and group nobody.
			cmd.SysProcAttr.Credential = &syscall.Credential{Uid: nobody, Gid: nobody}
			cmd.SysProcAttr.UidMappings = []syscall.SysProcIDMap{
				{
					ContainerID: nobody,
					HostID:      s.UID,
					Size:        1,
				},
			}
			cmd.SysProcAttr.GidMappings = []syscall.SysProcIDMap{
				{
					ContainerID: nobody,
					HostID:      s.GID,
					Size:        1,
				},
			}

			// A sandbox process will construct an empty root for itself, so it has
			// to have CAP_SYS_ADMIN and CAP_SYS_CHROOT capabilities.
			cmd.SysProcAttr.AmbientCaps = append(cmd.SysProcAttr.AmbientCaps,
				uintptr(capability.CAP_SYS_ADMIN),
				uintptr(capability.CAP_SYS_CHROOT),
				// CAP_SETPCAP is required to clear the bounding set.
				uintptr(capability.CAP_SETPCAP),
			)
			if gPlatform.Requirements().RequiresCapSysPtrace {
				cmd.SysProcAttr.AmbientCaps = append(cmd.SysProcAttr.AmbientCaps,
					uintptr(capability.CAP_SYS_PTRACE))
			}
		} else {
			return fmt.Errorf("can't run sandbox process as user nobody since we don't have CAP_SETUID or CAP_SETGID")
		}
	}

	// The current process' stdio must be passed to the application via the
	// --stdio-fds flag. The stdio of the sandbox process itself must not
	// be connected to the same FDs, otherwise we risk leaking sandbox
	// errors to the application, so we set the sandbox stdio to nil,
	// causing them to read/write from the null device.
	cmd.Stdin = nil
	cmd.Stdout = nil
	cmd.Stderr = nil
	var stdios [3]*os.File

	// If the console control socket file is provided, then create a new
	// pty master/replica pair and set the TTY on the sandbox process.
	if args.Spec.Process != nil && args.Spec.Process.Terminal && args.ConsoleSocket != "" {
		// console.NewWithSocket will send the master on the given
		// socket, and return the replica.
		tty, err := console.NewWithSocket(args.ConsoleSocket)
		if err != nil {
			return fmt.Errorf("setting up console with socket %q: %v", args.ConsoleSocket, err)
		}
		defer tty.Close()

		// Set the TTY as a controlling TTY on the sandbox process.
		cmd.SysProcAttr.Setctty = true

		// Inconveniently, the Ctty must be the FD in the *child* process's FD
		// table. So transfer all files we have so far and make sure the next file
		// added to donations is stdin.
		//
		// See https://github.com/golang/go/issues/29458.
		nextFD = donations.Transfer(cmd, nextFD)
		cmd.SysProcAttr.Ctty = nextFD

		// Pass the tty as all stdio fds to sandbox.
		stdios[0] = tty
		stdios[1] = tty
		stdios[2] = tty

		if conf.Debug {
			// If debugging, send the boot process stdio to the
			// TTY, so that it is easier to find.
			cmd.Stdin = tty
			cmd.Stdout = tty
			cmd.Stderr = tty
		}
	} else {
		// If not using a console, pass our current stdio as the
		// container stdio via flags.
		stdios[0] = os.Stdin
		stdios[1] = os.Stdout
		stdios[2] = os.Stderr

		if conf.Debug {
			// If debugging, send the boot process stdio to the
			// this process' stdio, so that is is easier to find.
			cmd.Stdin = os.Stdin
			cmd.Stdout = os.Stdout
			cmd.Stderr = os.Stderr
		}
	}
	if err := s.configureStdios(conf, stdios[:]); err != nil {
		return fmt.Errorf("configuring stdios: %w", err)
	}
	// Note: this must be done right after "cmd.SysProcAttr.Ctty" is set above
	// because it relies on stdin being the next FD donated.
	donations.Donate("stdio-fds", stdios[:]...)
	if conf.ProfilingMetricsLog == "-" {
		donations.Donate("profiling-metrics-fd", stdios[1])
		cmd.Args = append(cmd.Args, "--profiling-metrics-fd-lossy=true")
	} else if conf.ProfilingMetricsLog != "" {
		lfOpts.Command = "metrics"
		if err := donations.DonateDebugLogFile("profiling-metrics-fd", conf.ProfilingMetricsLog, lfOpts); err != nil {
			return err
		}
		lfOpts.Command = "boot"
		cmd.Args = append(cmd.Args, "--profiling-metrics-fd-lossy=false")
	}

	totalSysMem, err := hostos.TotalSystemMemory()
	if err != nil {
		return err
	}
	cmd.Args = append(cmd.Args, "--total-host-memory", strconv.FormatUint(totalSysMem, 10))

	mem := totalSysMem
	if s.CgroupJSON.Cgroup != nil {
		cpuNum, cpuQuota, cpuPeriod, err := calculateCPUNum(s.CgroupJSON.Cgroup, conf.CPUNumFromQuota)
		if err != nil {
			return err
		}
		cmd.Args = append(cmd.Args, "--cpu-num", strconv.Itoa(cpuNum))
		cmd.Env = sandboxProcessEnv(conf, sandboxProcessEnvOptions{
			sentryUsesCgo: sentryUsesCgo,
			startupCPUs:   cpuNum,
		})
		if cpuQuota > 0 {
			cmd.Args = append(cmd.Args, "--cpu-quota", strconv.FormatInt(cpuQuota, 10))
		}
		if cpuPeriod > 0 {
			cmd.Args = append(cmd.Args, "--cpu-period", strconv.FormatInt(cpuPeriod, 10))
		}

		memLimit, err := s.CgroupJSON.Cgroup.MemoryLimit()
		if err != nil {
			return fmt.Errorf("getting memory limit from cgroups: %v", err)
		}
		if memLimit < mem {
			mem = memLimit
		}
	}
	cmd.Args = append(cmd.Args, "--total-memory", strconv.FormatUint(mem, 10))

	if args.Attached {
		// Kill sandbox if parent process exits in attached mode.
		cmd.SysProcAttr.Pdeathsig = unix.SIGKILL
		// Tells boot that any process it creates must have pdeathsig set.
		cmd.Args = append(cmd.Args, "--attached")
	}

	if args.ExecFile != nil {
		donations.Donate("exec-fd", args.ExecFile)
	}

	nextFD = donations.Transfer(cmd, nextFD)

	_ = donation.DonateAndTransferCustomFiles(cmd, nextFD, args.PassFiles)

	// Add container ID as the last argument.
	cmd.Args = append(cmd.Args, s.ID)

	donation.LogDonations(cmd)
	log.Debugf("Starting sandbox: %s %v", cmd.Path, cmd.Args)
	log.Debugf("SysProcAttr: %+v", cmd.SysProcAttr)
	if err := specutils.StartInNS(cmd, nss); err != nil {
		err := fmt.Errorf("starting sandbox: %v", err)
		// If the sandbox failed to start, it may be because the binary
		// permissions were incorrect. Check the bits and return a more helpful
		// error message.
		//
		// NOTE: The error message is checked because error types are lost over
		// rpc calls.
		if strings.Contains(err.Error(), unix.EACCES.Error()) {
			if permsErr := checkBinaryPermissions(conf); permsErr != nil {
				return fmt.Errorf("%v: %v", err, permsErr)
			}
		}
		return err
	}
	s.OriginalOOMScoreAdj, err = specutils.GetOOMScoreAdj(cmd.Process.Pid)
	if err != nil {
		return err
	}
	if setUserMappings {
		if err := SetUserMappings(args.Spec, cmd.Process.Pid); err != nil {
			return err
		}
	}

	s.child = true
	s.Pid.Store(cmd.Process.Pid)
	if s.PidIdentity, err = specutils.ProcessIdentity(cmd.Process.Pid); err != nil {
		return err
	}
	log.Infof("Sandbox started, PID: %d", cmd.Process.Pid)

	if pinRing != nil {
		if err := spawnFDParking(pinRing, cmd.Process.Pid); err != nil {
			log.Warningf("Cannot spawn sidecar %q: %v. This slows down gVisor sandbox teardown.", gvisorbinaries.FDParking.Name, err)
		}
	}
	return nil
}

// spawnFDParking starts the runsc-fd-parking sidecar, which holds
// `ring` until the sandbox process `pid` has exited and thus keeps the
// sandbox from being the last ref holder of the FDs pinned into the ring.
// See `//pkg/pinring` and `//runsc/fdparking`.
func spawnFDParking(ring *os.File, pid int) error {
	pidfd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		return fmt.Errorf("pidfd_open(%d): %w", pid, err)
	}
	defer unix.Close(pidfd)
	devNull, err := os.Open(os.DevNull)
	if err != nil {
		return fmt.Errorf("cannot open %s: %w", os.DevNull, err)
	}
	defer devNull.Close()
	parkingPid, err := gvisorbinaries.FDParking.ForkExec(gvisorbinaries.Options{
		// FDs 3 (sandbox pidfd) and 4 (pin ring) are what the
		// `//runsc/fdparking` binary expects.
		Files: []uintptr{devNull.Fd(), devNull.Fd(), devNull.Fd(), uintptr(pidfd), ring.Fd()},
		// The sidecar must outlive this process and not die with its session.
		SysProcAttr: &unix.SysProcAttr{Setsid: true},
	})
	if err != nil {
		return fmt.Errorf("cannot fork/exec: %w", err)
	}
	log.Infof("FD parking sidecar started, PID: %d", parkingPid)
	go func() {
		// Reap in case it does for some reason.
		for {
			if _, err := unix.Wait4(parkingPid, nil, 0, nil); err != unix.EINTR {
				return
			}
		}
	}()
	return nil
}

// calculateCPUNum calculates the number of CPUs to configure for the sandbox,
// along with the cgroup CPU quota and period.
func calculateCPUNum(cg cgroup.Cgroup, cpuNumFromQuota bool) (int, int64, int64, error) {
	cpuNum, err := cg.NumCPU()
	if err != nil {
		log.Warningf("Failed to get cpu count from cgroups: %v. Falling back to runtime.NumCPU()", err)
		cpuNum = runtime.NumCPU()
	}
	cpuQuota, err := cg.CPUQuota()
	if err != nil {
		return 0, 0, 0, fmt.Errorf("getting raw cpu quota from cgroups: %v", err)
	}
	cpuPeriod, err := cg.CPUPeriod()
	if err != nil {
		return 0, 0, 0, fmt.Errorf("getting raw cpu period from cgroups: %v", err)
	}
	if cpuNumFromQuota && cpuQuota > 0 && cpuPeriod > 0 {
		// Dropping below 2 CPUs can trigger application to disable
		// locks that can lead do hard to debug errors, so just
		// leaving two cores as reasonable default.
		const minCPUs = 2

		quota := float64(cpuQuota) / float64(cpuPeriod)
		if n := int(math.Ceil(quota)); n > 0 {
			if n < minCPUs {
				n = minCPUs
			}
			if n < cpuNum {
				// Only lower the cpu number.
				cpuNum = n
			}
		}
	}
	return cpuNum, cpuQuota, cpuPeriod, nil
}

func rootMappedInContainer(IDMap []specs.LinuxIDMapping) bool {
	for _, idMap := range IDMap {
		if idMap.ContainerID == 0 {
			return true
		}
	}
	return false
}

func SandboxUserGroupIDs(spec *specs.Spec) (uint32, uint32) {
	uid := uint32(0)
	gid := uint32(0)

	if spec.Process == nil {
		return uid, gid
	}

	if !rootMappedInContainer(spec.Linux.UIDMappings) {
		uid = spec.Process.User.UID
	}

	if !rootMappedInContainer(spec.Linux.GIDMappings) {
		gid = spec.Process.User.GID
	}

	return uid, gid
}

// Wait waits for the containerized process to exit, and returns its WaitStatus.
func (s *Sandbox) Wait(cid string) (unix.WaitStatus, error) {
	log.Debugf("Waiting for container %q in sandbox %q", cid, s.ID)

	if conn, err := s.sandboxConnect(); err != nil {
		// The sandbox may have exited while before we had a chance to wait on it.
		// There is nothing we can do for subcontainers. For the init container, we
		// can try to get the sandbox exit code.
		if !s.IsRootContainer(cid) {
			return unix.WaitStatus(0), err
		}
		log.Warningf("Wait on container %q failed: %v. Will try waiting on the sandbox process instead.", cid, err)
	} else {
		defer conn.Close()

		// Try the Wait RPC to the sandbox.
		var ws unix.WaitStatus
		err = conn.Call(boot.ContMgrWait, &cid, &ws)
		conn.Close()
		if err == nil {
			if s.IsRootContainer(cid) {
				if err := s.waitForStopped(); err != nil {
					return unix.WaitStatus(0), err
				}
			}
			// It worked!
			return ws, nil
		}
		// See comment above.
		if !s.IsRootContainer(cid) {
			return unix.WaitStatus(0), err
		}

		// The sandbox may have exited after we connected, but before
		// or during the Wait RPC.
		log.Warningf("Wait RPC to container %q failed: %v. Will try waiting on the sandbox process instead.", cid, err)
	}

	// The sandbox may have already exited, or exited while handling the Wait RPC.
	// The best we can do is ask Linux what the sandbox exit status was, since in
	// most cases that will be the same as the container exit status.
	if err := s.waitForStopped(); err != nil {
		return unix.WaitStatus(0), err
	}
	if !s.child {
		if s.NoRootContainer && s.IsRootContainer(cid) {
			return unix.WaitStatus(0), nil
		}
		return unix.WaitStatus(0), fmt.Errorf("sandbox no longer running and its exit status is unavailable")
	}

	s.statusMu.Lock()
	defer s.statusMu.Unlock()
	return s.status, nil
}

// WaitPID waits for process 'pid' in the container's sandbox and returns its
// WaitStatus.
func (s *Sandbox) WaitPID(cid string, pid int32) (unix.WaitStatus, error) {
	log.Debugf("Waiting for PID %d in sandbox %q", pid, s.ID)
	var ws unix.WaitStatus
	args := &boot.WaitPIDArgs{
		PID: pid,
		CID: cid,
	}
	if err := s.call(boot.ContMgrWaitPID, args, &ws); err != nil {
		return ws, fmt.Errorf("waiting on PID %d in sandbox %q: %w", pid, s.ID, err)
	}
	return ws, nil
}

// WaitCheckpoint waits for the Kernel to have been successfully checkpointed.
func (s *Sandbox) WaitCheckpoint() error {
	log.Debugf("Waiting for checkpoint to complete in sandbox %q", s.ID)
	return s.call(boot.ContMgrWaitCheckpoint, nil, nil)
}

// WaitRestore waits for the Kernel to have been successfully restored.
func (s *Sandbox) WaitRestore() error {
	log.Debugf("Waiting for restore to complete in sandbox %q", s.ID)
	return s.call(boot.ContMgrWaitRestore, nil, nil)
}

// WaitFSCheckpoint waits for a filesystem checkpoint to have successfully been
// saved.
func (s *Sandbox) WaitFSCheckpoint() error {
	log.Debugf("Waiting for filesystem checkpoint to complete in sandbox %q", s.ID)
	return s.call(boot.ContMgrWaitFSCheckpoint, nil, nil)
}

// WaitFSRestore waits for filesystems to have been successfully restored from
// checkpoint.
func (s *Sandbox) WaitFSRestore(cid string) error {
	log.Debugf("Waiting for filesystem restore to complete in container %q in sandbox %q", cid, s.ID)
	args := boot.WaitFSRestoreArgs{
		CID: cid,
	}
	return s.call(boot.ContMgrWaitFSRestore, &args, nil)
}

// IsRootContainer returns true if the specified container ID belongs to the
// root container.
func (s *Sandbox) IsRootContainer(cid string) bool {
	return s.ID == cid
}

// Destroy frees all resources associated with the sandbox. It fails fast and
// is idempotent.
func (s *Sandbox) destroy() error {
	log.Debugf("Destroying sandbox %q", s.ID)
	// Only delete the control file if it exists.
	controlSocketPath := s.getControlSocketPath()
	if len(controlSocketPath) > 0 {
		if err := os.Remove(controlSocketPath); err != nil {
			log.Warningf("failed to delete control socket file %q: %v", controlSocketPath, err)
		}
	}
	pid := s.Pid.Load()
	if pid != 0 {
		log.Debugf("Killing sandbox %q", s.ID)
		if err := specutils.KillProcess(pid, s.PidIdentity); err != nil {
			return fmt.Errorf("killing sandbox %q: %w", s.ID, err)
		}
		if err := s.waitForStopped(); err != nil {
			return fmt.Errorf("waiting sandbox %q stop: %w", s.ID, err)
		}
	}

	if s.CheckpointPins != "" {
		return os.RemoveAll(s.CheckpointPins)
	}
	return nil
}

// SignalContainer sends the signal to a container in the sandbox. If all is
// true and signal is SIGKILL, then waits for all processes to exit before
// returning.
func (s *Sandbox) SignalContainer(cid string, sig unix.Signal, all bool) error {
	log.Debugf("Signal sandbox %q", s.ID)
	mode := boot.DeliverToProcess
	if all {
		mode = boot.DeliverToAllProcesses
	}

	args := boot.SignalArgs{
		CID:   cid,
		Signo: int32(sig),
		Mode:  mode,
	}
	if err := s.call(boot.ContMgrSignal, &args, nil); err != nil {
		return fmt.Errorf("signaling container %q: %w", cid, err)
	}
	return nil
}

// SignalProcess sends the signal to a particular process in the container. If
// fgProcess is true, then the signal is sent to the foreground process group
// in the same session that PID belongs to. This is only valid if the process
// is attached to a host TTY.
func (s *Sandbox) SignalProcess(cid string, pid int32, sig unix.Signal, fgProcess bool) error {
	log.Debugf("Signal sandbox %q", s.ID)

	mode := boot.DeliverToProcess
	if fgProcess {
		mode = boot.DeliverToForegroundProcessGroup
	}

	args := boot.SignalArgs{
		CID:   cid,
		Signo: int32(sig),
		PID:   pid,
		Mode:  mode,
	}
	if err := s.call(boot.ContMgrSignal, &args, nil); err != nil {
		return fmt.Errorf("signaling container %q PID %d: %v", cid, pid, err)
	}
	return nil
}

// SignalProcessGroup sends the signal to all processes in the process group
// identified by pgid. pgid is relative to the root PID namespace.
func (s *Sandbox) SignalProcessGroup(cid string, pgid int32, sig unix.Signal) error {
	log.Debugf("Signal sandbox %q process group %d", s.ID, pgid)

	args := boot.SignalArgs{
		CID:   cid,
		Signo: int32(sig),
		PID:   pgid,
		Mode:  boot.DeliverToProcessGroup,
	}
	if err := s.call(boot.ContMgrSignal, &args, nil); err != nil {
		return fmt.Errorf("signaling container %q PGID %d: %v", cid, pgid, err)
	}
	return nil
}

// CheckpointOpts contains the options for checkpointing a sandbox.
type CheckpointOpts struct {
	// CopySources binds immutable publication aliases to the live automatic baseline.
	CopySources string
	// automatic delays epoch commit until the complete image is installed.
	automatic                      bool
	MemoryGeneration, MemoryParent string
	SkipColdPages                  bool
	Compression                    statefile.CompressionLevel
	Resume                         bool
	Direct                         bool
	ExcludeCommittedZeroPages      bool
	CudaCheckpointPath             string
	CudaCheckpointSequential       bool

	// SkipFilestorePages causes private (disk-backed) MemoryFiles to save
	// only segment metadata; their backing host files (gofer filestore files)
	// must be captured out-of-band and adopted on restore.
	SkipFilestorePages bool

	// FilestoreSnapshotDir internalizes the filestore capture: inside the
	// checkpoint's freeze window, each private MemoryFile's backing file is
	// reflink-cloned to FilestoreSnapshotFiles[i] (created by the container
	// process under this directory), and the filestores.json manifest is
	// written to FilestoreSidecarFile and renamed into place on success.
	// Requires SkipFilestorePages.
	ExtentSnapshot           bool
	ExtentPublisher          string
	FilestoreSnapshotDir     string
	FilestoreSnapshotTargets []checkpoint.ResourceID
	FilestoreSnapshotFiles   []*os.File
	FilestoreSidecarFile     *os.File
	snapshotIDs              map[*os.File]fileIdentityRef

	// PinnedImageDir and PinnedSnapshotDir, if non-nil, supply caller-owned
	// directory FDs opened once before artifact preparation so preparation,
	// pre-checks, core writes, publication, and failure rollback all share a
	// single pinned directory pair. Ownership remains with the caller.
	PinnedImageDir    *os.File
	PinnedSnapshotDir *os.File

	// ContainerCreatedAt, if non-zero during Checkpoint, is recorded in
	// stopping-capture completion receipts alongside Sandbox.StartTime to bind
	// the capture to a specific container/sandbox instance.
	ContainerCreatedAt time.Time

	// ExpectedSandboxID, ExpectedContainerID, ExpectedContainerCreatedAt, and
	// ExpectedSandboxStartTime, if non-zero during ResumeCheckpointPublish,
	// require the Sentry completion receipts to match the specified container
	// and sandbox instance identity.
	ExpectedSandboxID          string
	ExpectedContainerID        string
	ExpectedContainerCreatedAt time.Time
	ExpectedSandboxStartTime   time.Time

	// Save/restore exec options.
	SaveRestoreExecArgv        string
	SaveRestoreExecTimeout     time.Duration
	SaveRestoreExecContainerID string
	SplitFSCheckpointPaths     []string
}

// PrepareFilestoreSnapshot creates the targets and temporary sidecar in the
// pinned snapshot directory. Checkpoint takes ownership of the files and
// their identities on success.
func (o *CheckpointOpts) PrepareFilestoreSnapshot(targets []checkpoint.ResourceID) (retErr error) {
	if o.PinnedSnapshotDir == nil {
		return fmt.Errorf("missing pinned filestore snapshot directory")
	}
	dirFD := int(o.PinnedSnapshotDir.Fd())
	ids := make(map[*os.File]fileIdentityRef, len(targets)+1)
	defer func() {
		if retErr != nil {
			for f, id := range ids {
				retErr = errors.Join(retErr, f.Close(), unlinkIfSameIdentityAt(dirFD, filepath.Base(f.Name()), f.Name(), id.dev, id.ino))
			}
		}
	}()
	files := make([]*os.File, len(targets))
	for i := range targets {
		name := "filestore-" + strconv.Itoa(i)
		f, id, err := createCheckpointFileAt(dirFD, name, filepath.Join(o.FilestoreSnapshotDir, name), unix.O_RDWR, 0600)
		if err != nil {
			return fmt.Errorf("creating filestore snapshot artifact: %w", err)
		}
		files[i], ids[f] = f, id
	}
	const tmp = "filestores.json.tmp"
	sidecar, id, err := createCheckpointFileAt(dirFD, tmp, filepath.Join(o.FilestoreSnapshotDir, tmp), unix.O_WRONLY, 0600)
	if err != nil {
		return fmt.Errorf("creating filestore sidecar temp file: %w", err)
	}
	ids[sidecar] = id
	o.snapshotIDs = ids
	o.FilestoreSnapshotTargets = targets
	o.FilestoreSnapshotFiles = files
	o.FilestoreSidecarFile = sidecar
	return nil
}

// Checkpoint sends the checkpoint call for a container in the sandbox.
// The statefile will be written to f.
// Checkpoint saves the sandbox state to imagePath.
//
// Boundary contract for stopping filestore captures (opts.FilestoreSnapshotDir
// != "" and !opts.Resume): the caller exclusively owns both imagePath and
// FilestoreSnapshotDir (and all reserved checkpoint/filestore artifact names
// within them) from initial capture through any --resume-publish retries, with
// no concurrent writers, directory moves, or remounts.
func (s *Sandbox) Checkpoint(conf *config.Config, cid string, imagePath string, opts CheckpointOpts) (retErr error) {
	log.Debugf("Checkpoint sandbox %q, imagePath %q, opts %+v", s.ID, imagePath, opts)

	// The container creates snapshot files with O_EXCL before calling us.
	// Keep cleanup armed across host-side publication for leave-running
	// captures (Resume=true) so pre-publish failures stay retryable in the
	// same directory. For stopping captures (Resume=false), once the Sentry
	// RPC succeeds and stops the source sandbox, preserve the captured files
	// so publication can be resumed via --resume-publish instead of losing
	// both the source and the capture.
	// Direct Sandbox callers may supply their own open files.
	var identityErr error
	snapshotIdentity := func(f *os.File) fileIdentityRef {
		if f == nil {
			return fileIdentityRef{}
		}
		if id, ok := opts.snapshotIDs[f]; ok {
			return id
		}
		dev, ino, err := fileIdentity(f)
		if err != nil {
			identityErr = errors.Join(identityErr, fmt.Errorf("stating snapshot file %q: %w", f.Name(), err))
			return fileIdentityRef{}
		}
		return fileIdentityRef{dev: dev, ino: ino, ok: true}
	}
	snapFileIDs := make([]fileIdentityRef, len(opts.FilestoreSnapshotFiles))
	for i, f := range opts.FilestoreSnapshotFiles {
		snapFileIDs[i] = snapshotIdentity(f)
	}
	sidecarID := snapshotIdentity(opts.FilestoreSidecarFile)

	var (
		snapshotInPayload bool
		pinnedImgDirFD    = -1
		ownsImgDirFD      bool
		pinnedSnapDirFD   = -1
		ownsSnapDirFD     bool
	)
	if opts.PinnedImageDir != nil {
		pinnedImgDirFD = int(opts.PinnedImageDir.Fd())
	}
	if opts.PinnedSnapshotDir != nil {
		pinnedSnapDirFD = int(opts.PinnedSnapshotDir.Fd())
	}
	defer func() {
		if ownsImgDirFD && pinnedImgDirFD >= 0 {
			_ = unix.Close(pinnedImgDirFD)
		}
		if ownsSnapDirFD && pinnedSnapDirFD >= 0 {
			_ = unix.Close(pinnedSnapDirFD)
		}
	}()

	removeSnapshotFile := func(f *os.File, id fileIdentityRef) {
		if !snapshotInPayload {
			retErr = errors.Join(retErr, f.Close())
		}
		if pinnedSnapDirFD >= 0 && id.ok {
			if err := unlinkIfSameIdentityAt(pinnedSnapDirFD, filepath.Base(f.Name()), f.Name(), id.dev, id.ino); err != nil {
				retErr = errors.Join(retErr, err)
			}
			return
		}
		if id.ok {
			if dirFD, err := unix.Open(filepath.Dir(f.Name()), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0); err == nil {
				uerr := unlinkIfSameIdentityAt(dirFD, filepath.Base(f.Name()), f.Name(), id.dev, id.ino)
				_ = unix.Close(dirFD)
				if uerr != nil {
					retErr = errors.Join(retErr, uerr)
				}
				return
			}
		}
		retErr = errors.Join(retErr, fmt.Errorf("refusing to remove %q without verified directory/file identity", f.Name()))
	}
	filestoreFilesCleanup := cleanup.Make(func() {
		for i, f := range opts.FilestoreSnapshotFiles {
			if f != nil {
				removeSnapshotFile(f, snapFileIDs[i])
			}
		}
	})
	defer filestoreFilesCleanup.Clean()
	sidecarTmpCleanup := cleanup.Make(func() {
		if opts.FilestoreSidecarFile != nil {
			removeSnapshotFile(opts.FilestoreSidecarFile, sidecarID)
		}
	})
	defer sidecarTmpCleanup.Clean()
	var captureCleanup cleanup.Cleanup
	defer captureCleanup.Clean()
	var receiptCleanup cleanup.Cleanup
	defer receiptCleanup.Clean()
	var imgReceiptID, snapReceiptID fileIdentityRef

	if identityErr != nil {
		return identityErr
	}
	if err := s.validateExtentPublisher(opts); err != nil {
		return err
	}

	cleanImgPath, err := ValidateConsistentDirPath(imagePath)
	if err != nil {
		return fmt.Errorf("checking image directory %q: %w", imagePath, err)
	}
	imagePath = cleanImgPath

	bundles, err := fscheckpoint.ParseBundles(opts.SplitFSCheckpointPaths)
	if err != nil {
		return fmt.Errorf("parsing filesystem checkpoint paths: %w", err)
	}
	for i := range bundles {
		if bundles[i].Prefix == "" {
			bundles[i].Prefix = checkpointfiles.FSCheckpointDir
		}
	}

	// Pre-check directory layout and preexisting manifests before making any
	// RPC or creating image files so conflicting or non-resumable layouts are
	// rejected without disturbing the sandbox or overwriting existing artifacts.
	if opts.FilestoreSnapshotDir != "" {
		cleanSnapDir, err := ValidateConsistentDirPath(opts.FilestoreSnapshotDir)
		if err != nil {
			return fmt.Errorf("checking filestore snapshot directory %q: %w", opts.FilestoreSnapshotDir, err)
		}
		opts.FilestoreSnapshotDir = cleanSnapDir

		requireNoFollow := !opts.Resume && len(bundles) == 0
		nestedFilestores, imgDirFD, snapDirFD, ownImg, ownSnap, err := validateCheckpointDirLayoutAt(imagePath, opts.FilestoreSnapshotDir, opts.ExtentSnapshot, requireNoFollow, pinnedImgDirFD, pinnedSnapDirFD)
		if err != nil {
			return err
		}
		if ownImg {
			pinnedImgDirFD = imgDirFD
			ownsImgDirFD = true
		}
		if ownSnap {
			pinnedSnapDirFD = snapDirFD
			ownsSnapDirFD = true
		}
		if pinnedImgDirFD < 0 {
			fd, err := unix.Open(imagePath, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
			if err != nil {
				return fmt.Errorf("opening image directory %q: %w", imagePath, err)
			}
			pinnedImgDirFD = fd
			ownsImgDirFD = true
		}
		if pinnedSnapDirFD < 0 {
			fd, err := unix.Open(opts.FilestoreSnapshotDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
			if err != nil {
				return fmt.Errorf("opening filestore snapshot directory %q: %w", opts.FilestoreSnapshotDir, err)
			}
			pinnedSnapDirFD = fd
			ownsSnapDirFD = true
		}

		final := filepath.Join(opts.FilestoreSnapshotDir, "filestores.json")
		if exists, err := existsAtNoFollow(pinnedSnapDirFD, "filestores.json"); err != nil {
			return fmt.Errorf("checking existing filestore snapshot manifest %q: %w", final, err)
		} else if exists {
			return fmt.Errorf("filestore snapshot manifest %q already exists: %w", final, fs.ErrExist)
		}
		capturePath := filepath.Join(opts.FilestoreSnapshotDir, "capture.json")
		if exists, err := existsAtNoFollow(pinnedSnapDirFD, "capture.json"); err != nil {
			return fmt.Errorf("checking existing extent capture manifest %q: %w", capturePath, err)
		} else if exists {
			return fmt.Errorf("extent capture manifest %q already exists: %w", capturePath, fs.ErrExist)
		}
		captureTmpPath := filepath.Join(opts.FilestoreSnapshotDir, "capture.json.tmp")
		if exists, err := existsAtNoFollow(pinnedSnapDirFD, "capture.json.tmp"); err != nil {
			return fmt.Errorf("checking existing extent capture temp manifest %q: %w", captureTmpPath, err)
		} else if exists {
			return fmt.Errorf("extent capture temp manifest %q already exists: %w", captureTmpPath, fs.ErrExist)
		}
		if !opts.Resume && len(bundles) == 0 {
			// Verify snapshotDir contains no undeclared preexisting filestore-N
			// artifacts (only the filestore-0..N-1 files created for this attempt).
			declaredFilestores := make(map[string]int64, len(opts.FilestoreSnapshotFiles))
			for i := range opts.FilestoreSnapshotFiles {
				declaredFilestores[fmt.Sprintf("filestore-%d", i)] = 0
			}
			if err := checkNoUnexpectedFilestoreArtifacts(pinnedSnapDirFD, opts.FilestoreSnapshotDir, declaredFilestores); err != nil {
				return err
			}
			imgReceiptPath := filepath.Join(imagePath, checkpoint.ImageResumePublishReceiptName)
			if exists, err := existsAtNoFollow(pinnedImgDirFD, checkpoint.ImageResumePublishReceiptName); err != nil {
				return fmt.Errorf("checking existing resume-publish receipt %q: %w", imgReceiptPath, err)
			} else if exists {
				return fmt.Errorf("resume-publish receipt %q already exists: %w", imgReceiptPath, fs.ErrExist)
			}
			snapReceiptPath := filepath.Join(opts.FilestoreSnapshotDir, checkpoint.SnapshotResumePublishReceiptName)
			if exists, err := existsAtNoFollow(pinnedSnapDirFD, checkpoint.SnapshotResumePublishReceiptName); err != nil {
				return fmt.Errorf("checking existing resume-publish receipt %q: %w", snapReceiptPath, err)
			} else if exists {
				return fmt.Errorf("resume-publish receipt %q already exists: %w", snapReceiptPath, fs.ErrExist)
			}
			if exists, err := existsAtNoFollow(pinnedImgDirFD, checkpointGCSOptsFileName); err != nil {
				return fmt.Errorf("checking %q: %w", checkpointGCSOptsFileName, err)
			} else if exists {
				return fmt.Errorf("--filestore-snapshot-dir is not supported with the checkpoint gofer")
			}
			if err := checkStoppingImageDirClean(pinnedImgDirFD, imagePath, pinnedSnapDirFD, nestedFilestores, opts.ExtentPublisher == "standalone"); err != nil {
				return err
			}
		} else if opts.ExtentPublisher == "standalone" {
			if exists, err := existsAtNoFollow(pinnedImgDirFD, checkpointGCSOptsFileName); err != nil {
				return fmt.Errorf("checking %q: %w", checkpointGCSOptsFileName, err)
			} else if exists {
				return fmt.Errorf("--filestore-snapshot-dir is not supported with the checkpoint gofer")
			}
			if err := checkStoppingImageDirClean(pinnedImgDirFD, imagePath, pinnedSnapDirFD, false, true); err != nil {
				return err
			}
		}
	}

	if len(bundles) > 0 {
		// Verify we are not using GCS/gofer.
		if pinnedImgDirFD >= 0 {
			if exists, err := existsAtNoFollow(pinnedImgDirFD, checkpointGCSOptsFileName); err != nil {
				return fmt.Errorf("checking %q: %w", checkpointGCSOptsFileName, err)
			} else if exists {
				return fmt.Errorf("split filesystem checkpoint is not supported with GCS/gofer")
			}
		} else if _, err := os.Stat(filepath.Join(imagePath, checkpointGCSOptsFileName)); err == nil {
			return fmt.Errorf("split filesystem checkpoint is not supported with GCS/gofer")
		}
	}

	opt := control.SaveOpts{
		Metadata:                       opts.Compression.ToMetadata(),
		AppMFExcludeCommittedZeroPages: opts.ExcludeCommittedZeroPages,
		PrivateMFExternalContent:       opts.SkipFilestorePages,
		Resume:                         opts.Resume,
		CudaCheckpointPath:             opts.CudaCheckpointPath,
		CudaCheckpointSequential:       opts.CudaCheckpointSequential,
		SplitFSCheckpointPaths:         bundles,
		ExecOpts: control.SaveRestoreExecOpts{
			Argv:        opts.SaveRestoreExecArgv,
			Timeout:     opts.SaveRestoreExecTimeout,
			ContainerID: opts.SaveRestoreExecContainerID,
		},
	}
	defer opt.FilePayload.Close()
	localArtifacts, err := s.setCheckpointOptsFiles(conf, imagePath, pinnedImgDirFD, opts, bundles, &opt)
	if err != nil {
		return err
	}
	defer localArtifacts.close()
	defer func() {
		if retErr != nil {
			if rmErr := localArtifacts.cleanup(); rmErr != nil {
				retErr = errors.Join(retErr, rmErr)
			}
		}
	}()

	if opts.FilestoreSnapshotDir != "" {
		if !opts.SkipFilestorePages {
			return fmt.Errorf("--filestore-snapshot-dir requires --skip-filestore-pages")
		}
		if opt.UseCheckpointGofer {
			return fmt.Errorf("--filestore-snapshot-dir is not supported with the checkpoint gofer")
		}
		base := len(opt.FilePayload.Files)
		for i, dest := range opts.FilestoreSnapshotFiles {
			var snapshotID string
			if opts.ExtentSnapshot {
				snapshotID = rand.Text()
			}
			opt.FilestoreSnapshot = append(opt.FilestoreSnapshot, control.FilestoreSnapshotTarget{
				SnapshotID: snapshotID,
				AllowCopy:  opts.automatic,
				ResourceID: opts.FilestoreSnapshotTargets[i],
				Name:       fmt.Sprintf("filestore-%d", i),
				FDIndex:    base + i,
			})
			opt.FilePayload.Files = append(opt.FilePayload.Files, dest)
		}
		opt.FilestoreSidecarFDIndex = base + len(opts.FilestoreSnapshotFiles)
		opt.FilePayload.Files = append(opt.FilePayload.Files, opts.FilestoreSidecarFile)
		snapshotInPayload = true

		if !opts.Resume && len(bundles) == 0 {
			imgReceiptPath := filepath.Join(imagePath, checkpoint.ImageResumePublishReceiptName)
			imgReceiptFile, imgID, err := createCheckpointFileAt(pinnedImgDirFD, checkpoint.ImageResumePublishReceiptName, imgReceiptPath, unix.O_WRONLY, 0600)
			if err != nil {
				return fmt.Errorf("creating image completion receipt %q: %w", imgReceiptPath, err)
			}
			imgReceiptID = imgID
			receiptCleanup.Add(func() {
				retErr = errors.Join(retErr, unlinkIfSameIdentityAt(pinnedImgDirFD, checkpoint.ImageResumePublishReceiptName, imgReceiptPath, imgID.dev, imgID.ino))
			})
			snapReceiptPath := filepath.Join(opts.FilestoreSnapshotDir, checkpoint.SnapshotResumePublishReceiptName)
			snapReceiptFile, snapID, err := createCheckpointFileAt(pinnedSnapDirFD, checkpoint.SnapshotResumePublishReceiptName, snapReceiptPath, unix.O_WRONLY, 0600)
			if err != nil {
				return errors.Join(fmt.Errorf("creating snapshot completion receipt %q: %w", snapReceiptPath, err), imgReceiptFile.Close())
			}
			snapReceiptID = snapID
			receiptCleanup.Add(func() {
				retErr = errors.Join(retErr, unlinkIfSameIdentityAt(pinnedSnapDirFD, checkpoint.SnapshotResumePublishReceiptName, snapReceiptPath, snapID.dev, snapID.ino))
			})
			imgReceiptIdx := len(opt.FilePayload.Files)
			opt.FilePayload.Files = append(opt.FilePayload.Files, imgReceiptFile)
			snapReceiptIdx := len(opt.FilePayload.Files)
			opt.FilePayload.Files = append(opt.FilePayload.Files, snapReceiptFile)

			var extentSnapshotID string
			var extentPublisher string
			if opts.ExtentSnapshot {
				if len(opt.FilestoreSnapshot) > 0 {
					extentSnapshotID = opt.FilestoreSnapshot[0].SnapshotID
				}
				extentPublisher = opts.ExtentPublisher
				if extentPublisher == "" {
					extentPublisher = "external"
				}
			}
			var createdAtNano, startTimeNano int64
			if !opts.ContainerCreatedAt.IsZero() {
				createdAtNano = opts.ContainerCreatedAt.UnixNano()
			}
			if !s.StartTime.IsZero() {
				startTimeNano = s.StartTime.UnixNano()
			}
			opt.ResumePublish = &control.ResumePublishOpts{
				CaptureID:                  rand.Text(),
				SandboxID:                  s.ID,
				ContainerID:                cid,
				ContainerCreatedAtUnixNano: createdAtNano,
				SandboxStartTimeUnixNano:   startTimeNano,
				ExtentMode:                 opts.ExtentSnapshot,
				ExtentPublisher:            extentPublisher,
				SnapshotID:                 extentSnapshotID,
				ImageReceiptFDIndex:        imgReceiptIdx,
				SnapshotReceiptFDIndex:     snapReceiptIdx,
			}
		}
	}

	if opts.MemoryGeneration != "" {
		if conf.MemoryDirtyTracking != "write-protect" || opt.UseCheckpointGofer || !opt.HavePagesFile || opts.MemoryGeneration == opts.MemoryParent {
			return fmt.Errorf("tracked capture requires a new generation ID and local split pages")
		}
		side, err := localArtifacts.create("memory-delta.json", unix.O_WRONLY, 0600, false)
		if err != nil {
			return err
		}
		opt.MemoryGeneration = opts.MemoryGeneration
		opt.MemoryParent = opts.MemoryParent
		opt.SkipColdPages = opts.SkipColdPages
		opt.DeferMemoryDeltaCommit = opts.FilestoreSnapshotDir != "" && opts.Resume
		opt.FilePayload.Files = append(opt.FilePayload.Files, side)
	}
	var saveRes control.SaveResult
	if err := checkpointCallFn(s, boot.ContMgrCheckpoint, &opt, &saveRes); err != nil {
		if !opts.Resume {
			var (
				notSent   rpcNotSentError
				remoteErr urpc.RemoteError
			)
			if !errors.As(err, &notSent) && !errors.As(err, &remoteErr) {
				localArtifacts.release()
				filestoreFilesCleanup.Release()
				sidecarTmpCleanup.Release()
				receiptCleanup.Release()
				if opt.ResumePublish != nil {
					return fmt.Errorf("checkpointing container %q (stopping checkpoint RPC outcome unknown; captured files preserved on disk; run 'runsc checkpoint --resume-publish' only after container stops if completion receipts were written): %w", cid, err)
				}
				return fmt.Errorf("checkpointing container %q (stopping checkpoint RPC outcome unknown; captured files preserved on disk; --resume-publish is not supported for this capture mode): %w", cid, err)
			}
		}
		if opt.UseCheckpointGofer {
			if target := getGCSURIFromImagePath(imagePath); target != "" {
				return fmt.Errorf("checkpointing container %q to %s: %w", cid, target, err)
			}
		}
		return fmt.Errorf("checkpointing container %q: %w", cid, err)
	}
	if !opts.Resume && saveRes.CoreSaved && saveRes.PostSaveError != "" {
		localArtifacts.release()
		filestoreFilesCleanup.Release()
		if saveRes.SidecarWritten && opts.FilestoreSidecarFile != nil {
			if syncErr := syncFilestoreSidecar(opts.FilestoreSidecarFile); syncErr == nil {
				if closeErr := opts.FilestoreSidecarFile.Close(); closeErr == nil {
					sidecarTmpCleanup.Release()
				}
			}
		}
		return fmt.Errorf("checkpointing container %q (core checkpoint files completed and preserved on disk, but writing auxiliary publish metadata failed so --resume-publish is unavailable): %s", cid, saveRes.PostSaveError)
	}
	if opts.FilestoreSnapshotDir == "" {
		localArtifacts.release()
		s.Checkpointed = true
		return nil
	}

	var discardPending cleanup.Cleanup
	if opt.DeferMemoryDeltaCommit {
		gen := opt.MemoryGeneration
		discardPending.Add(func() {
			if err := checkpointCallFn(s, boot.ContMgrDiscardMemoryDelta, &boot.MemoryDeltaArgs{MemoryGeneration: gen}, nil); err != nil {
				log.Warningf("failed to discard staged dirty memory generation %q after publish failure: %v", gen, err)
			}
		})
	}
	defer discardPending.Clean()

	if !opts.Resume {
		localArtifacts.release()
		filestoreFilesCleanup.Release()
	}

	// Sentry writes the sidecar manifest after closing all required checkpoint
	// writers. Keep a fallback empty-manifest write for zero filestore mounts
	// only if the donated sidecar is still empty.
	if len(opts.FilestoreSnapshotFiles) == 0 {
		if fi, serr := opts.FilestoreSidecarFile.Stat(); serr != nil {
			return fmt.Errorf("stating filestores.json.tmp: %w", serr)
		} else if fi.Size() == 0 {
			if err := checkpoint.WriteFilestoreSidecar(opts.FilestoreSidecarFile, nil); err != nil {
				if !opts.Resume {
					return fmt.Errorf("failed to write empty filestores.json (source container stopped; core checkpoint files preserved, incomplete filestores.json.tmp removed): %w", err)
				}
				return fmt.Errorf("failed to write empty filestores.json: %w", err)
			}
		}
	}
	if err := syncFilestoreSidecar(opts.FilestoreSidecarFile); err != nil {
		if !opts.Resume {
			return fmt.Errorf("failed to fsync filestores.json (source container stopped; core checkpoint files preserved, incomplete filestores.json.tmp removed): %w", err)
		}
		return fmt.Errorf("failed to fsync filestores.json: %w", err)
	}
	if err := opts.FilestoreSidecarFile.Close(); err != nil {
		if !opts.Resume {
			return fmt.Errorf("failed to close filestores.json.tmp (source container stopped; core checkpoint files preserved, incomplete filestores.json.tmp removed): %w", err)
		}
		return fmt.Errorf("failed to close filestores.json.tmp: %w", err)
	}
	if !opts.Resume {
		// filestores.json.tmp and the Sentry completion receipts are now
		// durable on disk; preserve them alongside core capture files for
		// --resume-publish if capture.json creation or final publication fails.
		sidecarTmpCleanup.Release()
		receiptCleanup.Release()
	}

	// The RPC has finished. With --leave-running the guest can write again.
	// Bind the actual memory image bytes before exposing the frozen manifest.
	if opts.ExtentSnapshot {
		capPublished, capID, err := writeExtentImageManifestAtFn(pinnedSnapDirFD, pinnedImgDirFD, opts.FilestoreSnapshotDir, imagePath, opt.FilestoreSnapshot[0].SnapshotID, opt.HavePagesFile, opt.MemoryGeneration != "")
		if capPublished && opts.Resume {
			capturePath := filepath.Join(opts.FilestoreSnapshotDir, "capture.json")
			captureTmpPath := filepath.Join(opts.FilestoreSnapshotDir, "capture.json.tmp")
			captureCleanup.Add(func() {
				if rmErr := unlinkIfSameIdentityAt(pinnedSnapDirFD, "capture.json", capturePath, capID.dev, capID.ino); rmErr != nil {
					retErr = errors.Join(retErr, rmErr)
				}
				if rmErr := unlinkIfSameIdentityAt(pinnedSnapDirFD, "capture.json.tmp", captureTmpPath, capID.dev, capID.ino); rmErr != nil {
					retErr = errors.Join(retErr, rmErr)
				}
			})
		}
		if err != nil {
			if !opts.Resume {
				return fmt.Errorf("binding process image to filestore snapshot (source container stopped; captured files and filestores.json.tmp preserved; retry with 'runsc checkpoint --resume-publish --filestore-extent-snapshot'): %w", err)
			}
			return fmt.Errorf("binding process image to filestore snapshot: %w", err)
		}
	}
	final := filepath.Join(opts.FilestoreSnapshotDir, "filestores.json")
	published, pubErr := publishFileAtFn(pinnedSnapDirFD, "filestores.json.tmp", "filestores.json", opts.FilestoreSidecarFile.Name(), final)
	if !published {
		if !opts.Resume {
			if opt.ResumePublish != nil {
				hint := "runsc checkpoint --resume-publish"
				if opts.ExtentSnapshot {
					hint += " --filestore-extent-snapshot"
				}
				return fmt.Errorf("failed to rename filestores.json into place (source container stopped; captured files and filestores.json.tmp preserved; retry with '%s'): %w", hint, pubErr)
			}
			return fmt.Errorf("failed to rename filestores.json into place (source container stopped; captured files and filestores.json.tmp preserved; --resume-publish is not supported with split filesystem checkpoints): %w", pubErr)
		}
		return fmt.Errorf("failed to rename filestores.json into place: %w", pubErr)
	}

	// The manifest became externally visible (via RENAME_NOREPLACE or hard
	// link); preserve all published artifacts even if temp-name cleanup,
	// post-publish directory fsync, receipt cleanup, or delta commit fails.
	localArtifacts.release()
	filestoreFilesCleanup.Release()
	sidecarTmpCleanup.Release()
	captureCleanup.Release()
	receiptCleanup.Release()
	s.Checkpointed = true

	// Always fsync the snapshot directory once filestores.json is externally
	// visible, even if post-link unlink of filestores.json.tmp returned an
	// error. Preserve completion receipts if temp cleanup or fsync failed so
	// --resume-publish can complete cleanup idempotently.
	if err := syncDirFDFn(pinnedSnapDirFD, opts.FilestoreSnapshotDir); err != nil {
		pubErr = errors.Join(pubErr, err)
	}
	if pubErr != nil {
		return pubErr
	}
	if opt.ResumePublish != nil {
		if err := syncDirFD(pinnedImgDirFD, imagePath); err != nil {
			return err
		}
		if err := cleanupCompletionReceipts(pinnedSnapDirFD, opts.FilestoreSnapshotDir, snapReceiptID, pinnedImgDirFD, imagePath, imgReceiptID); err != nil {
			return err
		}
	}
	if opt.DeferMemoryDeltaCommit {
		discardPending.Release()
		if opts.automatic {
			// The sidecar is only a private capture, not a published image.
			return nil
		}
		if err := checkpointCallFn(s, boot.ContMgrCommitMemoryDelta, &boot.MemoryDeltaArgs{MemoryGeneration: opt.MemoryGeneration}, nil); err != nil {
			// The published manifest and snapshot dir are already durable and
			// visible (e.g. a short-lived container may have exited right after
			// resuming). Preserve the published generation; Sentry retains its
			// previous valid baseline until the next capture.
			log.Warningf("failed to commit dirty memory generation %q after manifest publish: %v", opt.MemoryGeneration, err)
		}
	}
	return nil
}

// ResumeCheckpointPublish completes host-side filestore manifest publication
// for an already-stopped checkpoint capture whose Sentry-authored completion
// receipts, core files, and complete filestores.json(.tmp) were preserved
// across a pre-publish failure, transport error, or hard process exit.
//
// Boundary contract: the caller exclusively owns both imagePath and
// FilestoreSnapshotDir (and all reserved artifact names within them) across
// initial capture and every retry, with no concurrent writers, directory
// moves, or remounts. It does not contact any sandbox and returns
// published=true as soon as filestores.json is externally visible on disk.
func ResumeCheckpointPublish(imagePath string, opts CheckpointOpts) (published bool, retErr error) {
	if imagePath == "" {
		return false, fmt.Errorf("--image-path must be provided for --resume-publish")
	}
	if opts.FilestoreSnapshotDir == "" {
		return false, fmt.Errorf("--filestore-snapshot-dir must be provided for --resume-publish")
	}
	if !filepath.IsAbs(opts.FilestoreSnapshotDir) {
		return false, fmt.Errorf("--filestore-snapshot-dir %q must be an absolute path", opts.FilestoreSnapshotDir)
	}

	cleanImgPath, err := ValidateConsistentDirPath(imagePath)
	if err != nil {
		return false, fmt.Errorf("checking image directory %q: %w", imagePath, err)
	}
	cleanSnapDir, err := ValidateConsistentDirPath(opts.FilestoreSnapshotDir)
	if err != nil {
		return false, fmt.Errorf("checking filestore snapshot directory %q: %w", opts.FilestoreSnapshotDir, err)
	}
	imagePath = cleanImgPath
	opts.FilestoreSnapshotDir = cleanSnapDir

	nestedFilestores, imgDirFD, snapDirFD, err := validateCheckpointDirLayout(imagePath, opts.FilestoreSnapshotDir, opts.ExtentSnapshot, true)
	if err != nil {
		return false, err
	}
	defer unix.Close(imgDirFD)
	defer unix.Close(snapDirFD)

	if exists, err := existsAtNoFollow(imgDirFD, checkpointGCSOptsFileName); err != nil {
		return false, fmt.Errorf("checking %q: %w", checkpointGCSOptsFileName, err)
	} else if exists {
		return false, fmt.Errorf("--resume-publish is not supported for GCS checkpoint directories")
	}

	imgReceiptPath := filepath.Join(imagePath, checkpoint.ImageResumePublishReceiptName)
	snapReceiptPath := filepath.Join(opts.FilestoreSnapshotDir, checkpoint.SnapshotResumePublishReceiptName)
	imgReceiptRaw, imgReceipt, imgReceiptID, err := readOptionalCompletionReceiptAt(imgDirFD, imgReceiptPath, checkpoint.ImageResumePublishReceiptName)
	if err != nil {
		return false, fmt.Errorf("validating image completion receipt: %w", err)
	}
	snapReceiptRaw, snapReceipt, snapReceiptID, err := readOptionalCompletionReceiptAt(snapDirFD, snapReceiptPath, checkpoint.SnapshotResumePublishReceiptName)
	if err != nil {
		return false, fmt.Errorf("validating snapshot completion receipt: %w", err)
	}
	if imgReceipt == nil {
		if snapReceipt != nil {
			return false, fmt.Errorf("image completion receipt %q is missing; refusing single-snapshot-receipt recovery", imgReceiptPath)
		}
		return false, fmt.Errorf("completion receipts missing from %q and %q: %w", imagePath, opts.FilestoreSnapshotDir, fs.ErrNotExist)
	}
	if snapReceipt != nil && !bytes.Equal(imgReceiptRaw, snapReceiptRaw) {
		return false, fmt.Errorf("image and snapshot completion receipts are not byte-identical")
	}

	finalPath := filepath.Join(opts.FilestoreSnapshotDir, "filestores.json")
	tmpPath := filepath.Join(opts.FilestoreSnapshotDir, "filestores.json.tmp")
	var finalSt, tmpSt unix.Stat_t
	finalErr := unix.Fstatat(snapDirFD, "filestores.json", &finalSt, unix.AT_SYMLINK_NOFOLLOW)
	if finalErr != nil && !errors.Is(finalErr, unix.ENOENT) {
		return false, fmt.Errorf("checking existing filestore snapshot manifest %q: %w", finalPath, finalErr)
	}
	finalExists := finalErr == nil
	tmpErr := unix.Fstatat(snapDirFD, "filestores.json.tmp", &tmpSt, unix.AT_SYMLINK_NOFOLLOW)
	if tmpErr != nil && !errors.Is(tmpErr, unix.ENOENT) {
		return false, fmt.Errorf("checking existing filestore snapshot temp manifest %q: %w", tmpPath, tmpErr)
	}
	tmpExists := tmpErr == nil

	// Minimal legal resume state table:
	//   1. (!finalExists && tmpExists): require byte-identical dual receipts.
	//   2. (finalExists && !tmpExists): allow dual receipts or imgReceipt-only.
	//   3. (finalExists && tmpExists):  require dual receipts AND same-inode regular hard-link alias.
	staleHardlinkTmp := false
	switch {
	case !finalExists && tmpExists:
		if snapReceipt == nil {
			return false, fmt.Errorf("snapshot completion receipt %q is required before filestores.json is published", snapReceiptPath)
		}
	case finalExists && !tmpExists:
		// Dual receipts or imgReceipt-only (post-snap-receipt-unlink crash).
	case finalExists && tmpExists:
		if snapReceipt == nil {
			return false, fmt.Errorf("cannot recover coexisting filestores.json and filestores.json.tmp without both completion receipts")
		}
		if (finalSt.Mode&unix.S_IFMT) != unix.S_IFREG || (tmpSt.Mode&unix.S_IFMT) != unix.S_IFREG ||
			finalSt.Dev != tmpSt.Dev || finalSt.Ino != tmpSt.Ino {
			return false, fmt.Errorf("filestores.json %q and filestores.json.tmp %q are distinct files: %w", finalPath, tmpPath, fs.ErrExist)
		}
		staleHardlinkTmp = true
	default:
		return false, fmt.Errorf("neither %q nor %q exists: %w", finalPath, tmpPath, fs.ErrNotExist)
	}

	if err := validateCompletionReceipt(imgReceipt, opts); err != nil {
		return false, err
	}

	// Open and validate the sidecar file (filestores.json.tmp pre-publish,
	// filestores.json post-publish), verifying size, (dev, ino), SHA-256, and schema.
	sidecarName, sidecarPath := "filestores.json.tmp", tmpPath
	if finalExists {
		sidecarName, sidecarPath = "filestores.json", finalPath
	}
	sidecarFile, sidecarStat, err := openRegularAtNoFollow(snapDirFD, sidecarName, sidecarPath)
	if err != nil {
		return false, fmt.Errorf("invalid filestore sidecar %q: %w", sidecarPath, err)
	}
	closeSidecar := cleanup.Make(func() { _ = sidecarFile.Close() })
	defer closeSidecar.Clean()
	if sidecarStat.Size() != imgReceipt.SidecarBytes {
		return false, fmt.Errorf("filestore sidecar %q size %d does not match completion receipt %d", sidecarPath, sidecarStat.Size(), imgReceipt.SidecarBytes)
	}
	sidecarDev, sidecarIno, err := fileIdentity(sidecarFile)
	if err != nil {
		return false, fmt.Errorf("stating filestore sidecar %q: %w", sidecarPath, err)
	}
	if sidecarDev != imgReceipt.SidecarDev || sidecarIno != imgReceipt.SidecarIno {
		return false, fmt.Errorf("filestore sidecar %q identity (%d:%d) does not match completion receipt (%d:%d)", sidecarPath, sidecarDev, sidecarIno, imgReceipt.SidecarDev, imgReceipt.SidecarIno)
	}
	sidecar, err := validateFilestoreSidecarFromFile(snapDirFD, opts.FilestoreSnapshotDir, sidecarFile, sidecarPath, opts.ExtentSnapshot, imgReceipt)
	if err != nil {
		return false, err
	}

	// Open and pin all expected image artifacts via imgDirFD and verify exact
	// file set, sizes, and local memory-delta invariants.
	pinnedImages, closeImages, err := openAndValidateCheckpointImageFiles(imgDirFD, imagePath, snapDirFD, nestedFilestores, imgReceipt.ExtentPublisher == "standalone", imgReceipt)
	if err != nil {
		return false, err
	}
	defer closeImages()

	capturePath := filepath.Join(opts.FilestoreSnapshotDir, "capture.json")
	captureTmpPath := filepath.Join(opts.FilestoreSnapshotDir, "capture.json.tmp")
	if !opts.ExtentSnapshot {
		if exists, err := existsAtNoFollow(snapDirFD, "capture.json"); err != nil {
			return false, fmt.Errorf("checking %q: %w", capturePath, err)
		} else if exists {
			return false, fmt.Errorf("unexpected extent capture manifest %q for non-extent capture: %w", capturePath, fs.ErrExist)
		}
		if exists, err := existsAtNoFollow(snapDirFD, "capture.json.tmp"); err != nil {
			return false, fmt.Errorf("checking %q: %w", captureTmpPath, err)
		} else if exists {
			return false, fmt.Errorf("unexpected extent capture temp manifest %q for non-extent capture: %w", captureTmpPath, fs.ErrExist)
		}
	} else {
		snapshotID := sidecar.Filestores[0].Delta.Frozen.SnapshotID
		digests, err := hashPinnedCheckpointImages(pinnedImages, imgReceipt.ImageFiles)
		if err != nil {
			return false, fmt.Errorf("hashing checkpoint image files: %w", err)
		}
		// Perform all read-only conflict checks on capture.json BEFORE removing
		// any stale capture.json.tmp so conflicts leave the directory untouched.
		captureExists, err := existsAtNoFollow(snapDirFD, "capture.json")
		if err != nil {
			return false, fmt.Errorf("checking existing extent capture manifest %q: %w", capturePath, err)
		}
		if captureExists {
			if err := validateExistingCaptureManifestAt(snapDirFD, capturePath, snapshotID, digests); err != nil {
				return false, err
			}
		} else if finalExists {
			return false, fmt.Errorf("filestores.json %q already exists without valid extent capture manifest %q", finalPath, capturePath)
		}
		if err := removeStaleRegularAtNoFollow(snapDirFD, "capture.json.tmp", captureTmpPath); err != nil {
			return false, fmt.Errorf("cleaning stale capture temp manifest %q: %w", captureTmpPath, err)
		}
		if !captureExists {
			if _, _, err := writeExtentImageManifestFromDigestsAt(snapDirFD, opts.FilestoreSnapshotDir, snapshotID, digests); err != nil {
				return false, fmt.Errorf("binding process image to filestore snapshot: %w", err)
			}
		}
	}

	var pubErr error
	if !finalExists {
		if err := syncFilestoreSidecar(sidecarFile); err != nil {
			return false, fmt.Errorf("failed to fsync filestores.json.tmp: %w", err)
		}
		closeSidecar.Release()
		if err := sidecarFile.Close(); err != nil {
			return false, fmt.Errorf("failed to close filestores.json.tmp: %w", err)
		}
		published, pubErr = publishFileAtFn(snapDirFD, "filestores.json.tmp", "filestores.json", tmpPath, finalPath)
		if !published {
			return false, fmt.Errorf("failed to rename filestores.json into place: %w", pubErr)
		}
	} else {
		closeSidecar.Release()
		_ = sidecarFile.Close()
		published = true
		if staleHardlinkTmp {
			if err := unlinkIfSameIdentityAt(snapDirFD, "filestores.json.tmp", tmpPath, sidecarDev, sidecarIno); err != nil {
				pubErr = errors.Join(pubErr, fmt.Errorf("removing stale hard-linked %q: %w", tmpPath, err))
			}
		}
	}

	// filestores.json is now externally visible; always fsync the snapshot
	// directory and preserve completion receipts if temp cleanup or fsync fails.
	if err := syncDirFDFn(snapDirFD, opts.FilestoreSnapshotDir); err != nil {
		pubErr = errors.Join(pubErr, err)
	}
	if pubErr != nil {
		return true, pubErr
	}
	if err := syncDirFD(imgDirFD, imagePath); err != nil {
		return true, err
	}
	if err := cleanupCompletionReceipts(snapDirFD, opts.FilestoreSnapshotDir, snapReceiptID, imgDirFD, imagePath, imgReceiptID); err != nil {
		return true, err
	}
	return true, nil
}

const (
	checkpointPageSize        = 4096
	nestedFilestoreSubdirName = "filestores"
)

func trimTrailingSlashes(p string) string {
	for len(p) > 1 && p[len(p)-1] == filepath.Separator {
		p = p[:len(p)-1]
	}
	return p
}

func splitRawParent(p string) (parent, base string, ok bool) {
	p = trimTrailingSlashes(p)
	if p == "" || p == "/" {
		return "", "", false
	}
	idx := strings.LastIndexByte(p, filepath.Separator)
	if idx < 0 {
		return ".", p, true
	}
	base = p[idx+1:]
	if idx == 0 {
		return "/", base, true
	}
	return trimTrailingSlashes(p[:idx]), base, true
}

// ValidateConsistentDirPath rejects directory paths where OS symlink/..
// traversal resolves to a different directory object than lexical
// filepath.Clean (e.g. /work/alias/../images when alias -> /data/sub).
// It also works before MkdirAll creates missing trailing directory components
// by verifying that the deepest existing ancestor resolves identically.
func ValidateConsistentDirPath(raw string) (string, error) {
	if raw == "" {
		return "", fmt.Errorf("directory path is empty")
	}
	rawNoSlash := trimTrailingSlashes(raw)
	cleaned := filepath.Clean(raw)
	if rawNoSlash == cleaned {
		return cleaned, nil
	}
	curRaw, curClean := rawNoSlash, cleaned
	for {
		if curRaw == curClean {
			return cleaned, nil
		}
		rawInfo, err := os.Lstat(curRaw)
		if err == nil {
			cleanInfo, cerr := os.Lstat(curClean)
			if cerr != nil {
				return "", fmt.Errorf("path %q resolves differently from cleaned path %q: %w", raw, cleaned, cerr)
			}
			if !os.SameFile(rawInfo, cleanInfo) {
				return "", fmt.Errorf("path %q resolves differently from cleaned path %q; pass a canonical path without symlink/.. traversal", raw, cleaned)
			}
			return cleaned, nil
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return "", fmt.Errorf("path %q (cleaned %q): %w", raw, cleaned, err)
		}
		rawParent, rawBase, ok1 := splitRawParent(curRaw)
		cleanParent, cleanBase, ok2 := splitRawParent(curClean)
		if !ok1 || !ok2 || rawBase != cleanBase || rawBase == "." || rawBase == ".." {
			return "", fmt.Errorf("path %q resolves differently from cleaned path %q: %w", raw, cleaned, err)
		}
		curRaw, curClean = rawParent, cleanParent
	}
}

type fileIdentityRef struct {
	dev uint64
	ino uint64
	ok  bool
}

var checkpointFstat = unix.Fstat

// createCheckpointFileAt never hands an untracked file to the caller. If the
// first stat fails, retry once while the FD is open solely to establish
// ownership for rollback. Never unlink a name whose identity is unknown.
func createCheckpointFileAt(dirFD int, name, displayPath string, flags int, mode uint32) (*os.File, fileIdentityRef, error) {
	raw, err := unix.Openat(dirFD, name, flags|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, mode)
	if err != nil {
		return nil, fileIdentityRef{}, &os.PathError{Op: "open", Path: displayPath, Err: err}
	}
	f := os.NewFile(uintptr(raw), displayPath)
	var st unix.Stat_t
	if err := checkpointFstat(raw, &st); err != nil {
		cause := &os.PathError{Op: "fstat", Path: displayPath, Err: err}
		if retryErr := checkpointFstat(raw, &st); retryErr != nil {
			return nil, fileIdentityRef{}, errors.Join(cause, fmt.Errorf("leaving %q in place: unable to verify ownership: %w", displayPath, retryErr), f.Close())
		}
		return nil, fileIdentityRef{}, errors.Join(cause, unlinkIfSameIdentityAt(dirFD, name, displayPath, st.Dev, st.Ino), f.Close())
	}
	return f, fileIdentityRef{dev: st.Dev, ino: st.Ino, ok: true}, nil
}

func fileIdentity(f *os.File) (uint64, uint64, error) {
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil {
		return 0, 0, err
	}
	return st.Dev, st.Ino, nil
}

func unlinkIfSameIdentityAt(dirFD int, name, displayPath string, wantDev, wantIno uint64) error {
	var st unix.Stat_t
	if err := unix.Fstatat(dirFD, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return &os.PathError{Op: "lstat", Path: displayPath, Err: err}
	}
	if st.Dev != wantDev || st.Ino != wantIno {
		return fmt.Errorf("refusing to remove %q: file identity changed", displayPath)
	}
	if err := unix.Unlinkat(dirFD, name, 0); err != nil && !errors.Is(err, unix.ENOENT) {
		return &os.PathError{Op: "remove", Path: displayPath, Err: err}
	}
	return nil
}

func openDirNoFollow(dirPath string) (int, error) {
	clean, err := ValidateConsistentDirPath(dirPath)
	if err != nil {
		return -1, err
	}
	fd, err := unix.Open(clean, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, &os.PathError{Op: "open", Path: dirPath, Err: err}
	}
	return fd, nil
}

// OpenPinnedCheckpointDirs validates imagePath and snapshotDir consistency and
// directory layout, then returns caller-owned directory handles passed through
// prepareFilestoreSnapshotAt and Sandbox.Checkpoint.
func OpenPinnedCheckpointDirs(imagePath, snapshotDir string, extentSnapshot, requireNoFollow bool) (*os.File, *os.File, error) {
	cleanImg, err := ValidateConsistentDirPath(imagePath)
	if err != nil {
		return nil, nil, fmt.Errorf("checking image directory %q: %w", imagePath, err)
	}
	cleanSnap, err := ValidateConsistentDirPath(snapshotDir)
	if err != nil {
		return nil, nil, fmt.Errorf("checking filestore snapshot directory %q: %w", snapshotDir, err)
	}
	_, imgFD, snapFD, _, _, err := validateCheckpointDirLayoutAt(cleanImg, cleanSnap, extentSnapshot, requireNoFollow, -1, -1)
	if err != nil {
		return nil, nil, err
	}
	closeOnErr := cleanup.Make(func() {
		if imgFD >= 0 {
			_ = unix.Close(imgFD)
		}
		if snapFD >= 0 {
			_ = unix.Close(snapFD)
		}
	})
	defer closeOnErr.Clean()

	if imgFD < 0 {
		imgFD, err = unix.Open(cleanImg, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if err != nil {
			return nil, nil, fmt.Errorf("opening image directory %q: %w", cleanImg, err)
		}
	}
	if snapFD < 0 {
		snapFD, err = unix.Open(cleanSnap, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if err != nil {
			return nil, nil, fmt.Errorf("opening filestore snapshot directory %q: %w", cleanSnap, err)
		}
	}
	var imgSt, snapSt unix.Stat_t
	if err := unix.Fstat(imgFD, &imgSt); err != nil {
		return nil, nil, fmt.Errorf("stating image directory %q: %w", cleanImg, err)
	}
	if err := unix.Fstat(snapFD, &snapSt); err != nil {
		return nil, nil, fmt.Errorf("stating filestore snapshot directory %q: %w", cleanSnap, err)
	}
	if imgSt.Dev == snapSt.Dev && imgSt.Ino == snapSt.Ino {
		return nil, nil, fmt.Errorf("image path %q and --filestore-snapshot-dir %q must be disjoint directories (cannot be equal or nested)", cleanImg, cleanSnap)
	}
	closeOnErr.Release()
	return os.NewFile(uintptr(imgFD), cleanImg), os.NewFile(uintptr(snapFD), cleanSnap), nil
}

func sameDirEntryAtNoFollow(parentDirFD int, name string, targetDirFD int) (bool, error) {
	var childSt, targetSt unix.Stat_t
	if err := unix.Fstatat(parentDirFD, name, &childSt, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return false, err
	}
	if (childSt.Mode & unix.S_IFMT) != unix.S_IFDIR {
		return false, nil
	}
	if err := unix.Fstat(targetDirFD, &targetSt); err != nil {
		return false, err
	}
	return childSt.Dev == targetSt.Dev && childSt.Ino == targetSt.Ino, nil
}

// validateCheckpointDirLayout enforces disjoint imagePath and snapshotDir
// directories, with one strictly validated compatibility exception for
// ordinary (non-extent) reflink checkpoints: snapshotDir may be the direct
// child directory "filestores" inside imagePath (D and D/filestores) when
// neither directory is a symlink and fstatat(imgDirFD, "filestores",
// AT_SYMLINK_NOFOLLOW) matches fstat(snapDirFD) by (dev, ino).
//
// When requireNoFollow is true (stopping captures without split-FS bundles and
// ResumeCheckpointPublish) or when validating the nested D/filestores layout,
// open FDs for both directories are returned to the caller (otherwise -1).
func validateCheckpointDirLayout(imagePath, snapshotDir string, extentSnapshot, requireNoFollow bool) (bool, int, int, error) {
	openedImgFD, openedSnapFD := -1, -1
	defer func() {
		if openedImgFD >= 0 {
			_ = unix.Close(openedImgFD)
		}
		if openedSnapFD >= 0 {
			_ = unix.Close(openedSnapFD)
		}
	}()

	if requireNoFollow {
		var err error
		openedImgFD, err = openDirNoFollow(imagePath)
		if err != nil {
			return false, -1, -1, fmt.Errorf("opening image directory %q: %w", imagePath, err)
		}
		openedSnapFD, err = openDirNoFollow(snapshotDir)
		if err != nil {
			return false, -1, -1, fmt.Errorf("opening filestore snapshot directory %q: %w", snapshotDir, err)
		}
	}

	overlap, err := directoriesOverlap(imagePath, snapshotDir)
	if err != nil {
		return false, -1, -1, fmt.Errorf("checking checkpoint directory layout (%q vs %q): %w", imagePath, snapshotDir, err)
	}
	if !overlap {
		retImgFD, retSnapFD := openedImgFD, openedSnapFD
		openedImgFD, openedSnapFD = -1, -1
		return false, retImgFD, retSnapFD, nil
	}
	if extentSnapshot {
		return false, -1, -1, fmt.Errorf("image path %q and --filestore-snapshot-dir %q must be disjoint directories (cannot be equal or nested)", imagePath, snapshotDir)
	}

	// Only the direct child directory named "filestores" inside imagePath is
	// permitted for non-extent reflink snapshots (matching sandboxd's ordinary
	// reflink artifact layout).
	absImg, err := filepath.Abs(imagePath)
	if err != nil {
		return false, -1, -1, fmt.Errorf("resolving image path %q: %w", imagePath, err)
	}
	absSnap, err := filepath.Abs(snapshotDir)
	if err != nil {
		return false, -1, -1, fmt.Errorf("resolving filestore snapshot directory %q: %w", snapshotDir, err)
	}
	if filepath.Dir(absSnap) != absImg || filepath.Base(absSnap) != nestedFilestoreSubdirName {
		return false, -1, -1, fmt.Errorf("image path %q and --filestore-snapshot-dir %q must be disjoint directories (only direct child %q is allowed for non-extent snapshots)", imagePath, snapshotDir, nestedFilestoreSubdirName)
	}

	// Always verify the nested D/filestores layout without following trailing
	// symlinks on either directory, and bind the child entry identity by
	// (dev, ino) via fstatat(AT_SYMLINK_NOFOLLOW).
	if openedImgFD < 0 {
		openedImgFD, err = openDirNoFollow(imagePath)
		if err != nil {
			return false, -1, -1, fmt.Errorf("opening image directory %q: %w", imagePath, err)
		}
	}
	if openedSnapFD < 0 {
		openedSnapFD, err = openDirNoFollow(snapshotDir)
		if err != nil {
			return false, -1, -1, fmt.Errorf("opening filestore snapshot directory %q: %w", snapshotDir, err)
		}
	}
	var imgSt, snapSt unix.Stat_t
	if err := unix.Fstat(openedImgFD, &imgSt); err != nil {
		return false, -1, -1, fmt.Errorf("stating image directory %q: %w", imagePath, err)
	}
	if err := unix.Fstat(openedSnapFD, &snapSt); err != nil {
		return false, -1, -1, fmt.Errorf("stating filestore snapshot directory %q: %w", snapshotDir, err)
	}
	if imgSt.Dev == snapSt.Dev && imgSt.Ino == snapSt.Ino {
		return false, -1, -1, fmt.Errorf("image path %q and --filestore-snapshot-dir %q must be disjoint directories (cannot be equal or nested)", imagePath, snapshotDir)
	}
	sameChild, err := sameDirEntryAtNoFollow(openedImgFD, nestedFilestoreSubdirName, openedSnapFD)
	if err != nil {
		return false, -1, -1, fmt.Errorf("verifying nested %q subdirectory in %q: %w", nestedFilestoreSubdirName, imagePath, err)
	}
	if !sameChild {
		return false, -1, -1, fmt.Errorf("image path %q and --filestore-snapshot-dir %q must be disjoint directories (%q is not the verified direct subdirectory)", imagePath, snapshotDir, nestedFilestoreSubdirName)
	}
	canonImg, err := filepath.EvalSymlinks(absImg)
	if err != nil {
		return false, -1, -1, fmt.Errorf("resolving canonical image path %q: %w", imagePath, err)
	}
	canonSnap, err := filepath.EvalSymlinks(absSnap)
	if err != nil {
		return false, -1, -1, fmt.Errorf("resolving canonical snapshot path %q: %w", snapshotDir, err)
	}
	if filepath.Dir(filepath.Clean(canonSnap)) != filepath.Clean(canonImg) || filepath.Base(filepath.Clean(canonSnap)) != nestedFilestoreSubdirName {
		return false, -1, -1, fmt.Errorf("image path %q and --filestore-snapshot-dir %q must be disjoint directories (cannot be equal or nested)", imagePath, snapshotDir)
	}
	retImgFD, retSnapFD := openedImgFD, openedSnapFD
	openedImgFD, openedSnapFD = -1, -1
	return true, retImgFD, retSnapFD, nil
}

func validateCheckpointDirLayoutAt(imagePath, snapshotDir string, extentSnapshot, requireNoFollow bool, preImgFD, preSnapFD int) (bool, int, int, bool, bool, error) {
	if preImgFD >= 0 && preSnapFD >= 0 {
		var imgSt, snapSt unix.Stat_t
		if err := unix.Fstat(preImgFD, &imgSt); err != nil {
			return false, -1, -1, false, false, fmt.Errorf("stating pinned image directory %q: %w", imagePath, err)
		}
		if err := unix.Fstat(preSnapFD, &snapSt); err != nil {
			return false, -1, -1, false, false, fmt.Errorf("stating pinned filestore snapshot directory %q: %w", snapshotDir, err)
		}
		if imgSt.Dev == snapSt.Dev && imgSt.Ino == snapSt.Ino {
			return false, -1, -1, false, false, fmt.Errorf("image path %q and --filestore-snapshot-dir %q must be disjoint directories (cannot be equal or nested)", imagePath, snapshotDir)
		}
		sameChild, err := sameDirEntryAtNoFollow(preImgFD, nestedFilestoreSubdirName, preSnapFD)
		if err == nil && sameChild {
			if extentSnapshot {
				return false, -1, -1, false, false, fmt.Errorf("image path %q and --filestore-snapshot-dir %q must be disjoint directories (cannot be equal or nested)", imagePath, snapshotDir)
			}
			return true, preImgFD, preSnapFD, false, false, nil
		}
		if err != nil && !errors.Is(err, unix.ENOENT) {
			return false, -1, -1, false, false, fmt.Errorf("verifying nested %q subdirectory in %q: %w", nestedFilestoreSubdirName, imagePath, err)
		}
		return false, preImgFD, preSnapFD, false, false, nil
	}
	nested, imgFD, snapFD, err := validateCheckpointDirLayout(imagePath, snapshotDir, extentSnapshot, requireNoFollow)
	if err != nil {
		return false, -1, -1, false, false, err
	}
	return nested, imgFD, snapFD, imgFD >= 0, snapFD >= 0, nil
}

// isCheckpointImageArtifactName reports whether name belongs to the runsc
// checkpoint/restore artifact namespace in imagePath. Pre-RPC stopping checks
// and ResumeCheckpointPublish reject undeclared entries in this namespace
// while leaving unrelated caller-owned metadata files (such as runtime
// descriptors or lease hard links) untouched.
func isCheckpointImageArtifactName(name string) bool {
	switch name {
	case checkpointfiles.StateFileName,
		checkpointfiles.PagesMetadataFileName,
		checkpointfiles.PagesFileName,
		checkpointfiles.FSCheckpointDir,
		checkpointfiles.FSCheckpointManifestFileName,
		checkpointfiles.FSCheckpointMultiTarFileName,
		checkpointGCSOptsFileName,
		checkpoint.ImageResumePublishReceiptName,
		checkpoint.SnapshotResumePublishReceiptName,
		"memory-delta.json",
		"capture.json",
		"capture.json.tmp",
		"multi-container.img",
		"filestores.json",
		"filestores.json.tmp",
		nestedFilestoreSubdirName:
		return true
	}
	if checkpoint.IsValidFilestoreArtifactName(name) {
		return true
	}
	if strings.HasSuffix(name, "_"+checkpointfiles.FSCheckpointManifestFileName) ||
		strings.HasSuffix(name, "_"+checkpointfiles.FSCheckpointMultiTarFileName) ||
		strings.HasSuffix(name, "_"+checkpointfiles.PagesMetadataFileName) ||
		strings.HasSuffix(name, "_"+checkpointfiles.PagesFileName) {
		return true
	}
	return false
}

// directSubdirHasFSCheckpointManifest checks whether a real direct child
// directory of imgDirFD contains an fscheckpoint.pb manifest (mirroring
// discoverFSCheckpointPrefixes's 1-level direct-subdirectory probe without
// following directory symlinks or recursing deeper). When entry is the
// verified nested "filestores" directory, it reuses snapDirFD. Encapsulating
// unix.Openat and defer unix.Close in this helper ensures each child directory
// FD is closed before the caller advances to the next directory entry.
func directSubdirHasFSCheckpointManifest(imgDirFD int, entry os.DirEntry, allowNestedFilestores bool, snapDirFD int) (bool, error) {
	name := entry.Name()
	if allowNestedFilestores && name == nestedFilestoreSubdirName && snapDirFD >= 0 {
		return existsAtNoFollow(snapDirFD, checkpointfiles.FSCheckpointManifestFileName)
	}
	if !entry.IsDir() {
		return false, nil
	}
	subFD, err := unix.Openat(imgDirFD, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENOTDIR) || errors.Is(err, unix.ELOOP) {
			return false, nil
		}
		return false, err
	}
	defer unix.Close(subFD)
	return existsAtNoFollow(subFD, checkpointfiles.FSCheckpointManifestFileName)
}

func checkStoppingImageDirClean(imgDirFD int, imagePath string, snapDirFD int, allowNestedFilestores, strictEmpty bool) error {
	dupFD, err := unix.Dup(imgDirFD)
	if err != nil {
		return fmt.Errorf("duplicating image directory FD for %q: %w", imagePath, err)
	}
	dirFile := os.NewFile(uintptr(dupFD), imagePath)
	entries, err := dirFile.ReadDir(-1)
	_ = dirFile.Close()
	if err != nil {
		return fmt.Errorf("reading image directory %q: %w", imagePath, err)
	}
	for _, entry := range entries {
		name := entry.Name()
		if strictEmpty {
			return fmt.Errorf("image directory %q must be empty for standalone extent publication (found %q): %w", imagePath, name, fs.ErrExist)
		}
		if isCheckpointImageArtifactName(name) {
			if allowNestedFilestores && name == nestedFilestoreSubdirName {
				same, err := sameDirEntryAtNoFollow(imgDirFD, name, snapDirFD)
				if err != nil {
					return fmt.Errorf("verifying nested %q directory in %q: %w", name, imagePath, err)
				}
				if same {
					hasFSManifest, err := directSubdirHasFSCheckpointManifest(imgDirFD, entry, allowNestedFilestores, snapDirFD)
					if err != nil {
						return fmt.Errorf("checking nested %q directory in %q for %s: %w", name, imagePath, checkpointfiles.FSCheckpointManifestFileName, err)
					}
					if hasFSManifest {
						return fmt.Errorf("image directory %q contains preexisting filesystem checkpoint manifest %q: %w", imagePath, filepath.Join(name, checkpointfiles.FSCheckpointManifestFileName), fs.ErrExist)
					}
					continue
				}
			}
			return fmt.Errorf("image directory %q contains preexisting checkpoint artifact %q: %w", imagePath, name, fs.ErrExist)
		}
		hasFSManifest, err := directSubdirHasFSCheckpointManifest(imgDirFD, entry, false, -1)
		if err != nil {
			return fmt.Errorf("checking subdirectory %q in %q for %s: %w", name, imagePath, checkpointfiles.FSCheckpointManifestFileName, err)
		}
		if hasFSManifest {
			return fmt.Errorf("image directory %q contains preexisting filesystem checkpoint manifest %q: %w", imagePath, filepath.Join(name, checkpointfiles.FSCheckpointManifestFileName), fs.ErrExist)
		}
	}
	return nil
}

func existsAtNoFollow(dirFD int, name string) (bool, error) {
	var st unix.Stat_t
	err := unix.Fstatat(dirFD, name, &st, unix.AT_SYMLINK_NOFOLLOW)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, unix.ENOENT) {
		return false, nil
	}
	return false, err
}

func openRegularAtNoFollow(dirFD int, name, displayPath string) (*os.File, os.FileInfo, error) {
	rawFD, err := unix.Openat(dirFD, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, &os.PathError{Op: "open", Path: displayPath, Err: err}
	}
	f := os.NewFile(uintptr(rawFD), displayPath)
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	if !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, nil, fmt.Errorf("%q is not a regular file", displayPath)
	}
	return f, fi, nil
}

// directoriesOverlap reports whether paths a and b refer to the same directory
// or one is nested inside the other (checked both lexically and after symlink
// resolution so a symlinked subdirectory like D/filestores -> /other is still
// caught as overlapping D).
func directoriesOverlap(a, b string) (bool, error) {
	resolve := func(p string) (string, string, os.FileInfo, error) {
		abs, err := filepath.Abs(p)
		if err != nil {
			return "", "", nil, err
		}
		abs = filepath.Clean(abs)
		fi, statErr := os.Stat(abs)
		if canon, err := filepath.EvalSymlinks(abs); err == nil {
			return abs, filepath.Clean(canon), fi, statErr
		}
		return abs, abs, fi, statErr
	}
	absA, ca, fia, errA := resolve(a)
	if errA != nil {
		return false, errA
	}
	absB, cb, fib, errB := resolve(b)
	if errB != nil {
		return false, errB
	}
	if fia != nil && fib != nil && os.SameFile(fia, fib) {
		return true, nil
	}
	isWithin := func(parent, child string) bool {
		rel, err := filepath.Rel(parent, child)
		if err != nil {
			return false
		}
		return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
	}
	return isWithin(absA, absB) || isWithin(absB, absA) || isWithin(ca, cb) || isWithin(cb, ca), nil
}

// jsonSchema enforces exact case-sensitive JSON key names, required key
// presence, nullability, and no duplicate keys at every nesting depth before
// Go's encoding/json decodes values (which otherwise matches struct tags
// case-insensitively).
type jsonSchema struct {
	required       []string
	allowed        map[string]*jsonSchema
	elemSchema     *jsonSchema
	mapValueScalar bool
	scalarOnly     bool
	allowNull      bool
}

var (
	jsonScalarNonNull = &jsonSchema{scalarOnly: true}
	jsonStringIntMap  = &jsonSchema{mapValueScalar: true}

	resumePublishReceiptSchema = &jsonSchema{
		required: []string{
			"version",
			"capture_id",
			"sandbox_id",
			"container_id",
			"container_created_at_unix_nano",
			"sandbox_start_time_unix_nano",
			"extent_mode",
			"image_files",
			"snapshot_files",
			"sidecar_bytes",
			"sidecar_sha256",
			"sidecar_dev",
			"sidecar_ino",
		},
		allowed: map[string]*jsonSchema{
			"version":                        jsonScalarNonNull,
			"capture_id":                     jsonScalarNonNull,
			"sandbox_id":                     jsonScalarNonNull,
			"container_id":                   jsonScalarNonNull,
			"container_created_at_unix_nano": jsonScalarNonNull,
			"sandbox_start_time_unix_nano":   jsonScalarNonNull,
			"extent_mode":                    jsonScalarNonNull,
			"extent_publisher":               jsonScalarNonNull,
			"snapshot_id":                    jsonScalarNonNull,
			"image_files":                    jsonStringIntMap,
			"snapshot_files":                 jsonStringIntMap,
			"sidecar_bytes":                  jsonScalarNonNull,
			"sidecar_sha256":                 jsonScalarNonNull,
			"sidecar_dev":                    jsonScalarNonNull,
			"sidecar_ino":                    jsonScalarNonNull,
		},
	}

	captureManifestSchema = &jsonSchema{
		required: []string{"snapshot_id", "images"},
		allowed: map[string]*jsonSchema{
			"snapshot_id": jsonScalarNonNull,
			"images":      jsonStringIntMap,
		},
	}

	filestoreExtentSchema = &jsonSchema{
		required: []string{"offset", "length"},
		allowed: map[string]*jsonSchema{
			"offset": jsonScalarNonNull,
			"length": jsonScalarNonNull,
			"zero":   jsonScalarNonNull,
		},
	}

	frozenLayerSchema = &jsonSchema{
		allowNull: true,
		required:  []string{"snapshot_id", "base_fingerprint", "base_size"},
		allowed: map[string]*jsonSchema{
			"snapshot_id":      jsonScalarNonNull,
			"base_inode":       jsonScalarNonNull,
			"base_fingerprint": jsonScalarNonNull,
			"base_size":        jsonScalarNonNull,
			"local_ranges":     {allowNull: true, elemSchema: filestoreExtentSchema},
		},
	}

	filestoreDeltaSchema = &jsonSchema{
		allowNull: true,
		allowed: map[string]*jsonSchema{
			"frozen":           frozenLayerSchema,
			"base_fingerprint": jsonScalarNonNull,
			"base_size":        jsonScalarNonNull,
			"base_read_bytes":  jsonScalarNonNull,
			"scanned_bytes":    jsonScalarNonNull,
			"extents":          {allowNull: true, elemSchema: filestoreExtentSchema},
		},
	}

	filestoreEntrySchema = &jsonSchema{
		required: []string{"file", "resource_container", "resource_path", "size_bytes"},
		allowed: map[string]*jsonSchema{
			"file":               jsonScalarNonNull,
			"resource_container": jsonScalarNonNull,
			"resource_path":      jsonScalarNonNull,
			"size_bytes":         jsonScalarNonNull,
			"chunk_count":        jsonScalarNonNull,
			"fingerprint":        jsonScalarNonNull,
			"delta":              filestoreDeltaSchema,
		},
	}

	filestoreSidecarSchema = &jsonSchema{
		required: []string{"filestores"},
		allowed: map[string]*jsonSchema{
			"filestores": {allowNull: true, elemSchema: filestoreEntrySchema},
		},
	}

	memoryDeltaRunSchema = &jsonSchema{
		required: []string{"out_logical_off", "parent_pages_off", "length"},
		allowed: map[string]*jsonSchema{
			"out_logical_off":  jsonScalarNonNull,
			"parent_pages_off": jsonScalarNonNull,
			"length":           jsonScalarNonNull,
		},
	}

	memoryDeltaSchema = &jsonSchema{
		required: []string{"generation", "main_logical_bytes"},
		allowed: map[string]*jsonSchema{
			"generation":         jsonScalarNonNull,
			"parent":             jsonScalarNonNull,
			"main_logical_bytes": jsonScalarNonNull,
			"inherited":          {allowNull: true, elemSchema: memoryDeltaRunSchema},
		},
	}
)

func validateJSONSchema(data []byte, schema *jsonSchema) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := validateJSONSchemaValue(dec, schema); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		if err == nil {
			return fmt.Errorf("unexpected trailing JSON data")
		}
		return err
	}
	return nil
}

func validateJSONSchemaValue(dec *json.Decoder, schema *jsonSchema) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if tok == nil {
		if schema != nil && schema.allowNull {
			return nil
		}
		return fmt.Errorf("unexpected JSON null")
	}
	if schema == nil || schema.scalarOnly {
		if _, isDelim := tok.(json.Delim); isDelim {
			return fmt.Errorf("expected JSON scalar value, got %v", tok)
		}
		return nil
	}
	if schema.mapValueScalar {
		if tok != json.Delim('{') {
			return fmt.Errorf("expected JSON object, got %v", tok)
		}
		seen := make(map[string]struct{})
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return err
			}
			key, ok := keyTok.(string)
			if !ok {
				return fmt.Errorf("expected string JSON object key")
			}
			if _, dup := seen[key]; dup {
				return fmt.Errorf("duplicate JSON key %q", key)
			}
			seen[key] = struct{}{}
			if err := validateJSONSchemaValue(dec, jsonScalarNonNull); err != nil {
				return fmt.Errorf("field %q: %w", key, err)
			}
		}
		end, err := dec.Token()
		if err != nil {
			return err
		}
		if end != json.Delim('}') {
			return fmt.Errorf("expected closing '}'")
		}
		return nil
	}
	if schema.elemSchema != nil {
		if tok != json.Delim('[') {
			return fmt.Errorf("expected JSON array, got %v", tok)
		}
		for dec.More() {
			if err := validateJSONSchemaValue(dec, schema.elemSchema); err != nil {
				return err
			}
		}
		end, err := dec.Token()
		if err != nil {
			return err
		}
		if end != json.Delim(']') {
			return fmt.Errorf("expected closing ']'")
		}
		return nil
	}
	if tok != json.Delim('{') {
		return fmt.Errorf("expected JSON object, got %v", tok)
	}
	seen := make(map[string]struct{}, len(schema.allowed))
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return err
		}
		key, ok := keyTok.(string)
		if !ok {
			return fmt.Errorf("expected string JSON object key")
		}
		if _, dup := seen[key]; dup {
			return fmt.Errorf("duplicate JSON key %q", key)
		}
		seen[key] = struct{}{}
		childSchema, allowed := schema.allowed[key]
		if !allowed {
			return fmt.Errorf("unknown or improperly cased JSON key %q", key)
		}
		if err := validateJSONSchemaValue(dec, childSchema); err != nil {
			return fmt.Errorf("field %q: %w", key, err)
		}
	}
	end, err := dec.Token()
	if err != nil {
		return err
	}
	if end != json.Delim('}') {
		return fmt.Errorf("expected closing '}'")
	}
	for _, req := range schema.required {
		if _, ok := seen[req]; !ok {
			return fmt.Errorf("missing required JSON key %q", req)
		}
	}
	return nil
}

func decodeStrictJSONWithSchema(data []byte, schema *jsonSchema, dst any) error {
	if err := validateJSONSchema(data, schema); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return fmt.Errorf("unexpected trailing JSON data")
	}
	return nil
}

func isLowerHexSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func readOptionalCompletionReceiptAt(dirFD int, displayPath, name string) ([]byte, *checkpoint.ResumePublishReceipt, fileIdentityRef, error) {
	f, fi, err := openRegularAtNoFollow(dirFD, name, displayPath)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil, fileIdentityRef{}, nil
		}
		return nil, nil, fileIdentityRef{}, err
	}
	defer f.Close()
	dev, ino, err := fileIdentity(f)
	if err != nil {
		return nil, nil, fileIdentityRef{}, fmt.Errorf("stating completion receipt %q: %w", displayPath, err)
	}
	if fi.Size() == 0 {
		return nil, nil, fileIdentityRef{}, fmt.Errorf("completion receipt %q is empty", displayPath)
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return nil, nil, fileIdentityRef{}, fmt.Errorf("reading completion receipt %q: %w", displayPath, err)
	}
	var hdr struct {
		Version int `json:"version"`
	}
	if json.Unmarshal(data, &hdr) == nil && hdr.Version == 1 {
		return nil, nil, fileIdentityRef{}, fmt.Errorf("completion receipt %q uses legacy version 1, which is no longer supported (requires version %d with sidecar_sha256, sidecar_dev, and sidecar_ino)", displayPath, checkpoint.ResumePublishReceiptVersion)
	}
	var r checkpoint.ResumePublishReceipt
	if err := decodeStrictJSONWithSchema(data, resumePublishReceiptSchema, &r); err != nil {
		return nil, nil, fileIdentityRef{}, fmt.Errorf("parsing completion receipt %q: %w", displayPath, err)
	}
	return data, &r, fileIdentityRef{dev: dev, ino: ino, ok: true}, nil
}

func validateCompletionReceipt(r *checkpoint.ResumePublishReceipt, opts CheckpointOpts) error {
	if r.Version != checkpoint.ResumePublishReceiptVersion {
		return fmt.Errorf("unsupported completion receipt version %d (want %d)", r.Version, checkpoint.ResumePublishReceiptVersion)
	}
	if r.CaptureID == "" || r.SandboxID == "" || r.ContainerID == "" {
		return fmt.Errorf("completion receipt missing required capture/sandbox/container identity")
	}
	if opts.ExpectedSandboxID != "" && r.SandboxID != opts.ExpectedSandboxID {
		return fmt.Errorf("completion receipt sandbox %q does not match container sandbox %q", r.SandboxID, opts.ExpectedSandboxID)
	}
	if opts.ExpectedContainerID != "" && r.ContainerID != opts.ExpectedContainerID {
		return fmt.Errorf("completion receipt container %q does not match container %q", r.ContainerID, opts.ExpectedContainerID)
	}
	if !opts.ExpectedContainerCreatedAt.IsZero() && r.ContainerCreatedAtUnixNano != opts.ExpectedContainerCreatedAt.UnixNano() {
		return fmt.Errorf("completion receipt container creation timestamp (%d) does not match container %q (%d)", r.ContainerCreatedAtUnixNano, opts.ExpectedContainerID, opts.ExpectedContainerCreatedAt.UnixNano())
	}
	if !opts.ExpectedSandboxStartTime.IsZero() && r.SandboxStartTimeUnixNano != opts.ExpectedSandboxStartTime.UnixNano() {
		return fmt.Errorf("completion receipt sandbox start timestamp (%d) does not match sandbox %q (%d)", r.SandboxStartTimeUnixNano, opts.ExpectedSandboxID, opts.ExpectedSandboxStartTime.UnixNano())
	}
	if r.ExtentMode != opts.ExtentSnapshot {
		if r.ExtentMode {
			return fmt.Errorf("capture %q is an extent snapshot; pass --filestore-extent-snapshot to bind capture.json before publishing", r.CaptureID)
		}
		return fmt.Errorf("capture %q is not an extent snapshot; omit --filestore-extent-snapshot", r.CaptureID)
	}
	if r.ExtentMode && r.SnapshotID == "" {
		return fmt.Errorf("extent completion receipt %q is missing snapshot_id", r.CaptureID)
	}
	if !r.ExtentMode && r.SnapshotID != "" {
		return fmt.Errorf("non-extent completion receipt %q must not specify snapshot_id", r.CaptureID)
	}
	switch r.ExtentPublisher {
	case "", "external", "standalone":
	default:
		return fmt.Errorf("completion receipt %q has invalid extent_publisher %q", r.CaptureID, r.ExtentPublisher)
	}
	if !r.ExtentMode && r.ExtentPublisher != "" {
		return fmt.Errorf("non-extent completion receipt %q must not specify extent_publisher", r.CaptureID)
	}
	if r.SidecarBytes <= 0 {
		return fmt.Errorf("completion receipt %q has invalid sidecar_bytes %d", r.CaptureID, r.SidecarBytes)
	}
	if !isLowerHexSHA256(r.SidecarSHA256) {
		return fmt.Errorf("completion receipt %q has invalid sidecar_sha256 %q", r.CaptureID, r.SidecarSHA256)
	}
	if r.SidecarIno == 0 {
		return fmt.Errorf("completion receipt %q has invalid sidecar_ino %d", r.CaptureID, r.SidecarIno)
	}
	stateSize, hasState := r.ImageFiles[checkpointfiles.StateFileName]
	if !hasState || stateSize <= 0 {
		return fmt.Errorf("completion receipt %q has invalid %s size", r.CaptureID, checkpointfiles.StateFileName)
	}
	metaSize, hasMeta := r.ImageFiles[checkpointfiles.PagesMetadataFileName]
	pagesSize, hasPages := r.ImageFiles[checkpointfiles.PagesFileName]
	deltaSize, hasDelta := r.ImageFiles["memory-delta.json"]
	wantCount := 1
	if hasMeta || hasPages {
		if !hasMeta || !hasPages || metaSize <= 0 || pagesSize < 0 {
			return fmt.Errorf("completion receipt %q has invalid split pages set", r.CaptureID)
		}
		wantCount += 2
	}
	if hasDelta {
		if !hasMeta || !hasPages || deltaSize <= 0 {
			return fmt.Errorf("completion receipt %q has invalid memory-delta.json entry", r.CaptureID)
		}
		if r.ExtentPublisher == "standalone" {
			return fmt.Errorf("standalone extent completion receipt %q must not include memory-delta.json", r.CaptureID)
		}
		wantCount++
	}
	if len(r.ImageFiles) != wantCount {
		return fmt.Errorf("completion receipt %q contains unexpected image files", r.CaptureID)
	}
	return nil
}

// cleanupCompletionReceipts removes stopping-capture completion receipts after
// filestores.json is durable. It unlinks the snapshot receipt first and stops
// immediately on any non-ENOENT error so the image receipt stays intact inside
// imagePath for idempotent --resume-publish retries.
func cleanupCompletionReceipts(snapDirFD int, snapshotDir string, snapID fileIdentityRef, imgDirFD int, imagePath string, imgID fileIdentityRef) error {
	if snapID.ok {
		snapPath := filepath.Join(snapshotDir, checkpoint.SnapshotResumePublishReceiptName)
		if err := unlinkReceiptAtFn(snapDirFD, checkpoint.SnapshotResumePublishReceiptName, snapPath, snapID.dev, snapID.ino); err != nil {
			return err
		}
	}
	if imgID.ok {
		imgPath := filepath.Join(imagePath, checkpoint.ImageResumePublishReceiptName)
		if err := unlinkReceiptAtFn(imgDirFD, checkpoint.ImageResumePublishReceiptName, imgPath, imgID.dev, imgID.ino); err != nil {
			return err
		}
	}
	return nil
}

func removeStaleRegularAtNoFollow(dirFD int, name, displayPath string) error {
	var st unix.Stat_t
	if err := unix.Fstatat(dirFD, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return &os.PathError{Op: "lstat", Path: displayPath, Err: err}
	}
	if (st.Mode & unix.S_IFMT) != unix.S_IFREG {
		return fmt.Errorf("%q is not a regular file", displayPath)
	}
	return unlinkIfSameIdentityAt(dirFD, name, displayPath, st.Dev, st.Ino)
}

func validateExistingCaptureManifestAt(snapDirFD int, capturePath, wantSnapshotID string, wantDigests map[string]string) error {
	f, fi, err := openRegularAtNoFollow(snapDirFD, "capture.json", capturePath)
	if err != nil {
		return fmt.Errorf("validating existing extent capture manifest %q: %w", capturePath, err)
	}
	defer f.Close()
	if fi.Size() == 0 {
		return fmt.Errorf("existing extent capture manifest %q is empty", capturePath)
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return fmt.Errorf("reading existing extent capture manifest %q: %w", capturePath, err)
	}
	var got struct {
		SnapshotID string            `json:"snapshot_id"`
		Images     map[string]string `json:"images"`
	}
	if err := decodeStrictJSONWithSchema(data, captureManifestSchema, &got); err != nil {
		return fmt.Errorf("parsing existing extent capture manifest %q: %w", capturePath, err)
	}
	if got.SnapshotID != wantSnapshotID {
		return fmt.Errorf("existing extent capture manifest %q snapshot_id %q does not match %q: %w", capturePath, got.SnapshotID, wantSnapshotID, fs.ErrExist)
	}
	if len(got.Images) != len(wantDigests) {
		return fmt.Errorf("existing extent capture manifest %q image set differs from capture: %w", capturePath, fs.ErrExist)
	}
	for k, v := range wantDigests {
		if got.Images[k] != v {
			return fmt.Errorf("existing extent capture manifest %q digest for %q does not match capture: %w", capturePath, k, fs.ErrExist)
		}
	}
	return nil
}

func checkNoUnexpectedFilestoreArtifacts(snapDirFD int, snapshotDir string, declared map[string]int64) error {
	dupFD, err := unix.Dup(snapDirFD)
	if err != nil {
		return fmt.Errorf("duplicating snapshot directory FD for %q: %w", snapshotDir, err)
	}
	dirFile := os.NewFile(uintptr(dupFD), snapshotDir)
	entries, err := dirFile.ReadDir(-1)
	_ = dirFile.Close()
	if err != nil {
		return fmt.Errorf("reading snapshot directory %q: %w", snapshotDir, err)
	}
	for _, entry := range entries {
		name := entry.Name()
		if checkpoint.IsValidFilestoreArtifactName(name) {
			if _, ok := declared[name]; !ok {
				return fmt.Errorf("snapshot directory %q contains unexpected filestore artifact %q not listed in sidecar/receipt", snapshotDir, name)
			}
		}
	}
	return nil
}

func validateFilestoreExtents(extents []checkpoint.FilestoreExtent, sizeBytes uint64) error {
	var prevEnd uint64
	for _, r := range extents {
		if r.Offset < 0 || r.Length <= 0 {
			return fmt.Errorf("invalid filestore extent [%d, +%d)", r.Offset, r.Length)
		}
		off := uint64(r.Offset)
		length := uint64(r.Length)
		if off < prevEnd || off > sizeBytes || length > sizeBytes-off {
			return fmt.Errorf("out-of-bounds or overlapping filestore extent [%d, +%d) for size %d", r.Offset, r.Length, sizeBytes)
		}
		prevEnd = off + length
	}
	return nil
}

func validateFilestoreSidecarFromFile(snapDirFD int, snapshotDir string, tmpFile *os.File, tmpPath string, extentSnapshot bool, receipt *checkpoint.ResumePublishReceipt) (*checkpoint.FilestoreSidecar, error) {
	if _, err := tmpFile.Seek(0, io.SeekStart); err != nil {
		return nil, fmt.Errorf("seeking filestore sidecar temp file %q: %w", tmpPath, err)
	}
	data, err := io.ReadAll(tmpFile)
	if err != nil {
		return nil, fmt.Errorf("reading filestore sidecar temp file %q: %w", tmpPath, err)
	}
	if len(data) == 0 {
		return nil, fmt.Errorf("filestore sidecar temp file %q is empty", tmpPath)
	}
	sidecarSum := sha256.Sum256(data)
	if got := hex.EncodeToString(sidecarSum[:]); got != receipt.SidecarSHA256 {
		return nil, fmt.Errorf("filestore sidecar %q sha256 %s does not match completion receipt %s", tmpPath, got, receipt.SidecarSHA256)
	}

	var sc checkpoint.FilestoreSidecar
	if err := decodeStrictJSONWithSchema(data, filestoreSidecarSchema, &sc); err != nil {
		return nil, fmt.Errorf("decoding filestore sidecar temp file %q: %w", tmpPath, err)
	}

	if len(sc.Filestores) != len(receipt.SnapshotFiles) {
		return nil, fmt.Errorf("filestore sidecar %q has %d entries, completion receipt expects %d", tmpPath, len(sc.Filestores), len(receipt.SnapshotFiles))
	}
	if err := checkNoUnexpectedFilestoreArtifacts(snapDirFD, snapshotDir, receipt.SnapshotFiles); err != nil {
		return nil, err
	}

	seenFiles := make(map[string]struct{}, len(sc.Filestores))
	seenResources := make(map[checkpoint.ResourceID]struct{}, len(sc.Filestores))
	hasFrozenExtent := false
	for i := range sc.Filestores {
		e := &sc.Filestores[i]
		if !checkpoint.IsValidFilestoreArtifactName(e.File) {
			return nil, fmt.Errorf("invalid filestore artifact name %q in %q", e.File, tmpPath)
		}
		if _, dup := seenFiles[e.File]; dup {
			return nil, fmt.Errorf("duplicate filestore artifact %q in %q", e.File, tmpPath)
		}
		seenFiles[e.File] = struct{}{}
		rid := checkpoint.ResourceID{ContainerName: e.ResourceContainer, Path: e.ResourcePath}
		if _, dup := seenResources[rid]; dup {
			return nil, fmt.Errorf("duplicate filestore resource %+v in %q", rid, tmpPath)
		}
		seenResources[rid] = struct{}{}

		wantReceiptSize, ok := receipt.SnapshotFiles[e.File]
		if !ok {
			return nil, fmt.Errorf("filestore artifact %q in %q is not listed in completion receipt", e.File, tmpPath)
		}
		artPath := filepath.Join(snapshotDir, e.File)
		artFile, afi, err := openRegularAtNoFollow(snapDirFD, e.File, artPath)
		if err != nil {
			return nil, fmt.Errorf("invalid filestore artifact %q referenced by %q: %w", artPath, tmpPath, err)
		}
		if afi.Size() != wantReceiptSize {
			_ = artFile.Close()
			return nil, fmt.Errorf("filestore artifact %q size %d does not match completion receipt %d", artPath, afi.Size(), wantReceiptSize)
		}
		if uint64(afi.Size()) != e.SizeBytes {
			_ = artFile.Close()
			return nil, fmt.Errorf("filestore artifact %q size %d does not match sidecar %d", artPath, afi.Size(), e.SizeBytes)
		}
		switch {
		case e.Delta == nil:
			if e.Fingerprint != "" {
				fp, fpErr := checkpoint.FingerprintFile(artFile)
				_ = artFile.Close()
				if fpErr != nil {
					return nil, fmt.Errorf("fingerprinting filestore artifact %q: %w", artPath, fpErr)
				}
				if fp != e.Fingerprint {
					return nil, fmt.Errorf("filestore artifact %q fingerprint %.16s does not match sidecar %.16s", artPath, fp, e.Fingerprint)
				}
			} else {
				_ = artFile.Close()
			}
		case e.Delta.Frozen != nil:
			_ = artFile.Close()
			hasFrozenExtent = true
			if e.File != "filestore-0" {
				return nil, fmt.Errorf("frozen extent entry %q in %q must use filestore-0", e.File, tmpPath)
			}
			if e.Delta.Frozen.SnapshotID == "" {
				return nil, fmt.Errorf("frozen extent entry %q in %q is missing snapshot_id", e.File, tmpPath)
			}
			if e.Delta.Frozen.BaseSize < 0 || e.Delta.Frozen.BaseFingerprint == "" {
				return nil, fmt.Errorf("frozen extent entry %q in %q is missing valid base identity", e.File, tmpPath)
			}
			if len(e.Delta.Extents) != 0 || e.Delta.BaseFingerprint != "" || e.Delta.BaseSize != 0 {
				return nil, fmt.Errorf("frozen extent entry %q in %q mixes legacy delta fields", e.File, tmpPath)
			}
			if err := validateFilestoreExtents(e.Delta.Frozen.LocalRanges, e.SizeBytes); err != nil {
				return nil, fmt.Errorf("frozen extent entry %q in %q: %w", e.File, tmpPath, err)
			}
		default:
			// Legacy classified delta: require non-empty baseline identity and valid extents.
			_ = artFile.Close()
			if e.Delta.BaseSize < 0 || e.Delta.BaseFingerprint == "" {
				return nil, fmt.Errorf("legacy delta entry %q in %q is missing valid base identity", e.File, tmpPath)
			}
			if err := validateFilestoreExtents(e.Delta.Extents, e.SizeBytes); err != nil {
				return nil, fmt.Errorf("legacy delta entry %q in %q: %w", e.File, tmpPath, err)
			}
		}
	}

	if extentSnapshot {
		if len(sc.Filestores) != 1 || sc.Filestores[0].ResourcePath != "/" {
			return nil, fmt.Errorf("extent snapshot resume-publish requires exactly one root filestore entry in %q", tmpPath)
		}
		if sc.Filestores[0].Delta == nil || sc.Filestores[0].Delta.Frozen == nil || sc.Filestores[0].Delta.Frozen.SnapshotID == "" {
			return nil, fmt.Errorf("filestore sidecar %q does not contain a frozen extent snapshot_id", tmpPath)
		}
		if sc.Filestores[0].Delta.Frozen.SnapshotID != receipt.SnapshotID {
			return nil, fmt.Errorf("filestore sidecar snapshot_id %q does not match completion receipt %q", sc.Filestores[0].Delta.Frozen.SnapshotID, receipt.SnapshotID)
		}
	} else if hasFrozenExtent {
		return nil, fmt.Errorf("filestore sidecar %q describes an extent snapshot; pass --filestore-extent-snapshot to bind capture.json before publishing", tmpPath)
	}
	return &sc, nil
}

func openAndValidateCheckpointImageFiles(imgDirFD int, imagePath string, snapDirFD int, allowNestedFilestores, strictImageDir bool, receipt *checkpoint.ResumePublishReceipt) (map[string]*os.File, func(), error) {
	dupFD, err := unix.Dup(imgDirFD)
	if err != nil {
		return nil, nil, fmt.Errorf("duplicating image directory FD for %q: %w", imagePath, err)
	}
	dirFile := os.NewFile(uintptr(dupFD), imagePath)
	entries, err := dirFile.ReadDir(-1)
	_ = dirFile.Close()
	if err != nil {
		return nil, nil, fmt.Errorf("reading image directory %q: %w", imagePath, err)
	}
	sawReceipt := false
	sawNestedFilestores := false
	seenImageFiles := 0
	for _, entry := range entries {
		name := entry.Name()
		if name == checkpoint.ImageResumePublishReceiptName {
			sawReceipt = true
			continue
		}
		if !strictImageDir && allowNestedFilestores && name == nestedFilestoreSubdirName {
			same, err := sameDirEntryAtNoFollow(imgDirFD, name, snapDirFD)
			if err != nil {
				return nil, nil, fmt.Errorf("verifying nested %q directory in %q: %w", name, imagePath, err)
			}
			if !same {
				return nil, nil, fmt.Errorf("unexpected %q entry in image directory %q does not match filestore snapshot directory", name, imagePath)
			}
			hasFSManifest, err := directSubdirHasFSCheckpointManifest(imgDirFD, entry, allowNestedFilestores, snapDirFD)
			if err != nil {
				return nil, nil, fmt.Errorf("checking nested %q directory in %q for %s: %w", name, imagePath, checkpointfiles.FSCheckpointManifestFileName, err)
			}
			if hasFSManifest {
				return nil, nil, fmt.Errorf("unexpected filesystem checkpoint manifest %q in image directory %q", filepath.Join(name, checkpointfiles.FSCheckpointManifestFileName), imagePath)
			}
			sawNestedFilestores = true
			continue
		}
		if _, ok := receipt.ImageFiles[name]; ok {
			seenImageFiles++
			continue
		}
		if strictImageDir {
			return nil, nil, fmt.Errorf("unexpected extra entry %q in image directory %q for standalone extent publication", name, imagePath)
		}
		if isCheckpointImageArtifactName(name) {
			return nil, nil, fmt.Errorf("unexpected checkpoint artifact %q in image directory %q", name, imagePath)
		}
		hasFSManifest, err := directSubdirHasFSCheckpointManifest(imgDirFD, entry, false, -1)
		if err != nil {
			return nil, nil, fmt.Errorf("checking subdirectory %q in %q for %s: %w", name, imagePath, checkpointfiles.FSCheckpointManifestFileName, err)
		}
		if hasFSManifest {
			return nil, nil, fmt.Errorf("unexpected filesystem checkpoint manifest %q in image directory %q", filepath.Join(name, checkpointfiles.FSCheckpointManifestFileName), imagePath)
		}
	}
	if !sawReceipt {
		return nil, nil, fmt.Errorf("image completion receipt %q missing from %q", checkpoint.ImageResumePublishReceiptName, imagePath)
	}
	if allowNestedFilestores && !sawNestedFilestores {
		return nil, nil, fmt.Errorf("expected nested %q directory missing from image directory %q", nestedFilestoreSubdirName, imagePath)
	}
	if seenImageFiles != len(receipt.ImageFiles) {
		return nil, nil, fmt.Errorf("image directory %q contains %d of %d receipt-declared checkpoint image files", imagePath, seenImageFiles, len(receipt.ImageFiles))
	}

	pinned := make(map[string]*os.File, len(receipt.ImageFiles))
	closeAll := func() {
		for _, f := range pinned {
			_ = f.Close()
		}
	}
	for name, wantSize := range receipt.ImageFiles {
		fullPath := filepath.Join(imagePath, name)
		f, fi, err := openRegularAtNoFollow(imgDirFD, name, fullPath)
		if err != nil {
			closeAll()
			return nil, nil, fmt.Errorf("opening checkpoint image artifact %q: %w", fullPath, err)
		}
		pinned[name] = f
		if fi.Size() != wantSize {
			closeAll()
			return nil, nil, fmt.Errorf("checkpoint image artifact %q size %d does not match completion receipt %d", fullPath, fi.Size(), wantSize)
		}
	}
	if deltaFile, ok := pinned["memory-delta.json"]; ok {
		pagesSize, hasPages := receipt.ImageFiles[checkpointfiles.PagesFileName]
		if !hasPages {
			closeAll()
			return nil, nil, fmt.Errorf("memory-delta.json in %q requires split pages files", imagePath)
		}
		if err := validateMemoryDeltaFromFile(deltaFile, filepath.Join(imagePath, "memory-delta.json"), pagesSize); err != nil {
			closeAll()
			return nil, nil, err
		}
	}
	return pinned, closeAll, nil
}

func validateMemoryDeltaFromFile(f *os.File, deltaPath string, pagesSize int64) error {
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return fmt.Errorf("seeking memory delta file %q: %w", deltaPath, err)
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return fmt.Errorf("reading memory delta file %q: %w", deltaPath, err)
	}
	if len(data) == 0 {
		return fmt.Errorf("memory delta file %q is empty", deltaPath)
	}
	type deltaRun struct {
		OutLogicalOff  *int64 `json:"out_logical_off"`
		ParentPagesOff *int64 `json:"parent_pages_off"`
		Length         *int64 `json:"length"`
	}
	var delta struct {
		Generation   string     `json:"generation"`
		Parent       string     `json:"parent,omitempty"`
		LogicalBytes *int64     `json:"main_logical_bytes"`
		Inherited    []deltaRun `json:"inherited,omitempty"`
	}
	if err := decodeStrictJSONWithSchema(data, memoryDeltaSchema, &delta); err != nil {
		return fmt.Errorf("parsing memory delta file %q: %w", deltaPath, err)
	}
	if delta.Generation == "" {
		return fmt.Errorf("memory delta file %q is missing generation", deltaPath)
	}
	if delta.Parent != "" && delta.Parent == delta.Generation {
		return fmt.Errorf("memory delta file %q parent matches generation %q", deltaPath, delta.Generation)
	}
	if delta.LogicalBytes == nil {
		return fmt.Errorf("memory delta file %q is missing main_logical_bytes", deltaPath)
	}
	mainBytes := *delta.LogicalBytes
	if mainBytes < 0 || mainBytes%checkpointPageSize != 0 {
		return fmt.Errorf("memory delta file %q has invalid main_logical_bytes %d", deltaPath, mainBytes)
	}
	if pagesSize < 0 || pagesSize%checkpointPageSize != 0 {
		return fmt.Errorf("pages.img size %d is not page-aligned for tracked memory delta %q", pagesSize, deltaPath)
	}
	var captured, logical int64
	for _, r := range delta.Inherited {
		if delta.Parent == "" {
			return fmt.Errorf("memory delta file %q has inherited runs without a parent generation", deltaPath)
		}
		if r.OutLogicalOff == nil || r.ParentPagesOff == nil || r.Length == nil {
			return fmt.Errorf("memory delta file %q has incomplete inherited range", deltaPath)
		}
		out, old, length := *r.OutLogicalOff, *r.ParentPagesOff, *r.Length
		if out < logical || old < 0 || length <= 0 ||
			out%checkpointPageSize != 0 || old%checkpointPageSize != 0 || length%checkpointPageSize != 0 ||
			out > mainBytes || length > mainBytes-out {
			return fmt.Errorf("memory delta file %q has invalid inherited range (out=%d old=%d len=%d main=%d)", deltaPath, out, old, length, mainBytes)
		}
		gap := out - logical
		captured += gap
		logical = out + length
	}
	if pagesSize < captured || (pagesSize-captured) < (mainBytes-logical) {
		return fmt.Errorf("truncated tracked memory capture for %q: pages.img has %d bytes, need at least %d", deltaPath, pagesSize, captured+(mainBytes-logical))
	}
	return nil
}

func hashPinnedCheckpointImages(pinned map[string]*os.File, wantSizes map[string]int64) (map[string]string, error) {
	digests := make(map[string]string, len(pinned))
	for name, f := range pinned {
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return nil, err
		}
		hash := sha256.New()
		n, err := io.Copy(hash, f)
		if err != nil {
			return nil, err
		}
		if want, ok := wantSizes[name]; ok && n != want {
			return nil, fmt.Errorf("image artifact %q hashed %d bytes, completion receipt expects %d", name, n, want)
		}
		digests[name] = fmt.Sprintf("%x", hash.Sum(nil))
	}
	return digests, nil
}

// rpcNotSentError indicates the control connection failed before any RPC
// request was sent to Sentry.
type rpcNotSentError struct {
	err error
}

func (e rpcNotSentError) Error() string { return e.err.Error() }
func (e rpcNotSentError) Unwrap() error { return e.err }

func (s *Sandbox) verifyPeerCredentials(conn *urpc.Client) error {
	expectedPID := s.Pid.Load()
	if expectedPID <= 0 || conn == nil || conn.Socket == nil {
		return nil
	}
	ucred, err := unix.GetsockoptUcred(conn.Socket.FD(), unix.SOL_SOCKET, unix.SO_PEERCRED)
	if err != nil {
		return fmt.Errorf("verifying control socket peer credentials for sandbox %q (expected PID %d): %w", s.ID, expectedPID, err)
	}
	if int(ucred.Pid) != expectedPID {
		return fmt.Errorf("control socket peer PID %d does not match sandbox %q expected PID %d", ucred.Pid, s.ID, expectedPID)
	}
	return nil
}

func (s *Sandbox) callWithSendStatus(method string, arg, result any) error {
	conn, err := sandboxConnectFn(s)
	if err != nil {
		return rpcNotSentError{err: err}
	}
	defer conn.Close()
	if err := s.verifyPeerCredentials(conn); err != nil {
		return rpcNotSentError{err: err}
	}
	err = conn.Call(method, arg, result)
	if err != nil {
		var notSent urpc.NotSentError
		if errors.Is(err, urpc.ErrTooManyFiles) || errors.As(err, &notSent) {
			return rpcNotSentError{err: err}
		}
	}
	return err
}

// Test hooks for injecting host-side publication and RPC failures around manifest publish.
var (
	sandboxConnectFn             = func(s *Sandbox) (*urpc.Client, error) { return s.sandboxConnect() }
	syncFilestoreSidecar         = func(f *os.File) error { return f.Sync() }
	writeExtentImageManifestAtFn = writeExtentImageManifestAt
	renameat2AtNoReplace         = func(dirFD int, oldName, newName string) error {
		return unix.Renameat2(dirFD, oldName, dirFD, newName, unix.RENAME_NOREPLACE)
	}
	linkatAtFn = func(dirFD int, oldName, newName string) error {
		return unix.Linkat(dirFD, oldName, dirFD, newName, 0)
	}
	unlinkatAtFn = func(dirFD int, name string) error {
		return unix.Unlinkat(dirFD, name, 0)
	}
	publishFileAtFn   = publishFileAtNoReplace
	syncDirFDFn       = syncDirFD
	unlinkReceiptAtFn = unlinkIfSameIdentityAt
	checkpointCallFn  = func(s *Sandbox, method string, arg, result any) error {
		return s.callWithSendStatus(method, arg, result)
	}
)

// publishFileAtNoReplace atomically exposes oldName at newName within dirFD
// without replacing an existing newName. It returns published=true as soon as
// newName has become externally visible (including when the hard-link fallback
// succeeds but unlinking oldName subsequently fails).
func publishFileAtNoReplace(dirFD int, oldName, newName, oldDisplay, newDisplay string) (bool, error) {
	err := renameat2AtNoReplace(dirFD, oldName, newName)
	if err == nil {
		return true, nil
	}
	if !errors.Is(err, unix.ENOSYS) && !errors.Is(err, unix.EINVAL) && !errors.Is(err, unix.EOPNOTSUPP) {
		return false, &os.LinkError{Op: "rename", Old: oldDisplay, New: newDisplay, Err: err}
	}
	if linkErr := linkatAtFn(dirFD, oldName, newName); linkErr != nil {
		return false, &os.LinkError{Op: "link", Old: oldDisplay, New: newDisplay, Err: linkErr}
	}
	if rmErr := unlinkatAtFn(dirFD, oldName); rmErr != nil && !errors.Is(rmErr, unix.ENOENT) && !errors.Is(rmErr, fs.ErrNotExist) {
		return true, fmt.Errorf("published %q via hard link, but failed to remove temp %q: %w", newDisplay, oldDisplay, rmErr)
	}
	return true, nil
}

func syncDirFD(dirFD int, displayDir string) error {
	if err := unix.Fsync(dirFD); err != nil {
		return fmt.Errorf("failed to fsync directory %q: %w", displayDir, err)
	}
	return nil
}

// validateExtentPublisher distinguishes the standalone flat-image tool from
// external consumers (including sandboxd) that compose tracked generations.
func (s *Sandbox) validateExtentPublisher(opts CheckpointOpts) error {
	switch opts.ExtentPublisher {
	case "", "external":
	case "standalone":
		if !opts.ExtentSnapshot || !s.FlatFilestoreOrigin {
			return fmt.Errorf("standalone extent publication requires --filestore-extent-snapshot and a lazy flat filestore origin")
		}
		if opts.MemoryGeneration != "" || opts.MemoryParent != "" {
			return fmt.Errorf("standalone extent publication requires a complete process image without memory tracking metadata")
		}
	default:
		return fmt.Errorf("unknown filestore extent publisher %q", opts.ExtentPublisher)
	}
	if opts.ExtentSnapshot && (opts.FilestoreSnapshotDir == "" || !opts.SkipFilestorePages || len(opts.FilestoreSnapshotFiles) != 1 || len(opts.FilestoreSnapshotTargets) != 1 || opts.FilestoreSnapshotTargets[0].Path != "/" || len(opts.SplitFSCheckpointPaths) != 0) {
		return fmt.Errorf("extent publication requires one root filestore snapshot and a local process image")
	}
	return nil
}

// writeExtentImageManifestAt hashes the captured process image files via
// imgDirFD and atomically publishes capture.json in snapDirFD via
// capture.json.tmp + Sync + Close + publishFileAtFn.
func writeExtentImageManifestAt(snapDirFD, imgDirFD int, snapshotDir, imageDir, id string, externalPages, tracked bool) (bool, fileIdentityRef, error) {
	names := []string{checkpointfiles.StateFileName}
	if externalPages {
		names = append(names, checkpointfiles.PagesMetadataFileName, checkpointfiles.PagesFileName)
	}
	if tracked {
		names = append(names, "memory-delta.json")
	}
	digests := make(map[string]string, len(names))
	for _, name := range names {
		f, _, err := openRegularAtNoFollow(imgDirFD, name, filepath.Join(imageDir, name))
		if err != nil {
			return false, fileIdentityRef{}, err
		}
		hash := sha256.New()
		_, err = io.Copy(hash, f)
		_ = f.Close()
		if err != nil {
			return false, fileIdentityRef{}, err
		}
		digests[name] = fmt.Sprintf("%x", hash.Sum(nil))
	}
	return writeExtentImageManifestFromDigestsAt(snapDirFD, snapshotDir, id, digests)
}

func writeExtentImageManifestFromDigestsAt(snapDirFD int, snapshotDir, id string, digests map[string]string) (published bool, captureID fileIdentityRef, retErr error) {
	tmpPath := filepath.Join(snapshotDir, "capture.json.tmp")
	capturePath := filepath.Join(snapshotDir, "capture.json")
	marker, tmpID, err := createCheckpointFileAt(snapDirFD, "capture.json.tmp", tmpPath, unix.O_WRONLY, 0600)
	if err != nil {
		return false, fileIdentityRef{}, err
	}
	removeTmp := cleanup.Make(func() {
		if rmErr := unlinkIfSameIdentityAt(snapDirFD, "capture.json.tmp", tmpPath, tmpID.dev, tmpID.ino); rmErr != nil {
			retErr = errors.Join(retErr, rmErr)
		}
	})
	defer removeTmp.Clean()
	closeMarker := cleanup.Make(func() { retErr = errors.Join(retErr, marker.Close()) })
	defer closeMarker.Clean()
	if err := json.NewEncoder(marker).Encode(struct {
		SnapshotID string            `json:"snapshot_id"`
		Images     map[string]string `json:"images"`
	}{id, digests}); err != nil {
		return false, fileIdentityRef{}, err
	}
	if err := marker.Sync(); err != nil {
		return false, fileIdentityRef{}, err
	}
	closeMarker.Release()
	if err := marker.Close(); err != nil {
		return false, fileIdentityRef{}, err
	}
	published, pubErr := publishFileAtFn(snapDirFD, "capture.json.tmp", "capture.json", tmpPath, capturePath)
	if !published {
		return false, fileIdentityRef{}, pubErr
	}
	removeTmp.Release()
	return true, tmpID, pubErr
}

type trackedUncommittedFile struct {
	inSubdir   bool
	name       string
	displayRel string
	dev        uint64
	ino        uint64
}

type localUncommittedArtifacts struct {
	dirFD              int
	ownsDirFD          bool
	displayDir         string
	files              []trackedUncommittedFile
	splitSubdirFD      int
	splitSubdirName    string
	createdSplitSubdir bool
	splitSubdirDev     uint64
	splitSubdirIno     uint64
}

func (u *localUncommittedArtifacts) create(name string, flags int, mode uint32, inSubdir bool) (*os.File, error) {
	dirFD, rel := u.dirFD, name
	if inSubdir {
		dirFD, rel = u.splitSubdirFD, filepath.Join(u.splitSubdirName, name)
	}
	f, id, err := createCheckpointFileAt(dirFD, name, filepath.Join(u.displayDir, rel), flags, mode)
	if err != nil {
		return nil, err
	}
	u.files = append(u.files, trackedUncommittedFile{
		inSubdir: inSubdir, name: name, displayRel: rel, dev: id.dev, ino: id.ino,
	})
	return f, nil
}

func (u *localUncommittedArtifacts) release() {
	if u == nil {
		return
	}
	u.files = nil
	u.splitSubdirName = ""
	u.createdSplitSubdir = false
	u.splitSubdirDev = 0
	u.splitSubdirIno = 0
}

func (u *localUncommittedArtifacts) close() {
	if u == nil {
		return
	}
	if u.splitSubdirFD >= 0 {
		_ = unix.Close(u.splitSubdirFD)
		u.splitSubdirFD = -1
	}
	if u.ownsDirFD && u.dirFD >= 0 {
		_ = unix.Close(u.dirFD)
	}
	u.dirFD = -1
	u.ownsDirFD = false
}

func (u *localUncommittedArtifacts) cleanup() error {
	if u == nil || u.dirFD < 0 {
		return nil
	}
	var retErr error
	// Remove in reverse order so checkpoint.img is removed last.
	for i := len(u.files) - 1; i >= 0; i-- {
		f := u.files[i]
		parentFD := u.dirFD
		if f.inSubdir {
			parentFD = u.splitSubdirFD
		}
		displayPath := filepath.Join(u.displayDir, f.displayRel)
		if parentFD < 0 {
			retErr = errors.Join(retErr, fmt.Errorf("refusing to remove %q without pinned directory FD", displayPath))
			continue
		}
		if err := unlinkIfSameIdentityAt(parentFD, f.name, displayPath, f.dev, f.ino); err != nil {
			retErr = errors.Join(retErr, err)
		}
	}
	if u.createdSplitSubdir && u.splitSubdirName != "" {
		subDisplay := filepath.Join(u.displayDir, u.splitSubdirName)
		var st unix.Stat_t
		if err := unix.Fstatat(u.dirFD, u.splitSubdirName, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			if !errors.Is(err, unix.ENOENT) {
				retErr = errors.Join(retErr, &os.PathError{Op: "lstat", Path: subDisplay, Err: err})
			}
		} else if (st.Mode&unix.S_IFMT) != unix.S_IFDIR || st.Dev != u.splitSubdirDev || st.Ino != u.splitSubdirIno {
			retErr = errors.Join(retErr, fmt.Errorf("refusing to remove %q: directory identity changed", subDisplay))
		} else if err := unix.Unlinkat(u.dirFD, u.splitSubdirName, unix.AT_REMOVEDIR); err != nil && !errors.Is(err, unix.ENOENT) {
			retErr = errors.Join(retErr, &os.PathError{Op: "remove", Path: subDisplay, Err: err})
		}
	}
	u.release()
	return retErr
}

func (s *Sandbox) setCheckpointOptsFiles(conf *config.Config, imagePath string, pinnedImgDirFD int, opts CheckpointOpts, bundles []fscheckpoint.Bundle, opt *control.SaveOpts) (*localUncommittedArtifacts, error) {
	if pinnedImgDirFD >= 0 {
		if exists, err := existsAtNoFollow(pinnedImgDirFD, checkpointGCSOptsFileName); err != nil {
			return nil, fmt.Errorf("checking %q: %w", checkpointGCSOptsFileName, err)
		} else if !exists {
			return setCheckpointOptsFilesForLocalCheckpoint(conf, imagePath, pinnedImgDirFD, opts, bundles, opt)
		}
	}
	clientSockFile, err := s.maybeStartCheckpointGoferAndGetSocket(conf, s.CgroupJSON.Cgroup, imagePath, "-allow-checkpoint-writes")
	if err != nil {
		return nil, err
	}
	if clientSockFile == nil {
		return setCheckpointOptsFilesForLocalCheckpoint(conf, imagePath, pinnedImgDirFD, opts, bundles, opt)
	}
	log.Infof("Saving to GCS via checkpoint gofer")
	opt.FilePayload.Files = append(opt.FilePayload.Files, clientSockFile)
	opt.UseCheckpointGofer = true
	opt.HavePagesFile = opts.Compression == statefile.CompressionLevelNone
	return nil, nil
}

// CheckLocalCapture checks the reserved marker before the container prepares
// snapshot files or creates a nested filestores directory.
func CheckLocalCapture(imagePath string, paths []string) error {
	bundles, err := fscheckpoint.ParseBundles(paths)
	if err != nil {
		return err
	}
	return checkLocalCaptureAt(unix.AT_FDCWD, filepath.Join(imagePath, "memory-delta.json"), bundles)
}

// A bare filename prefix gains an underscore. A directory prefix would
// occupy the marker itself and make the resulting image unrestorable.
func checkLocalCaptureAt(dirFD int, marker string, bundles []fscheckpoint.Bundle) error {
	for _, b := range bundles {
		if b.Prefix == "memory-delta.json/" {
			return fmt.Errorf("split filesystem checkpoint prefix %q conflicts with reserved memory-delta.json", b.Prefix)
		}
	}
	fd, err := unix.Openat(dirFD, marker, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err == nil {
		_ = unix.Close(fd)
		err = fs.ErrExist
	}
	return &os.PathError{Op: "check reserved marker", Path: marker, Err: err}
}

func setCheckpointOptsFilesForLocalCheckpoint(conf *config.Config, imagePath string, pinnedImgDirFD int, opts CheckpointOpts, bundles []fscheckpoint.Bundle, opt *control.SaveOpts) (_ *localUncommittedArtifacts, retErr error) {
	dirFD := pinnedImgDirFD
	ownsDirFD := false
	if dirFD < 0 {
		cleanImgPath, err := ValidateConsistentDirPath(imagePath)
		if err != nil {
			return nil, fmt.Errorf("checking checkpoint image directory %q: %w", imagePath, err)
		}
		imagePath = cleanImgPath
		dirFD, err = unix.Open(imagePath, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if err != nil {
			return nil, fmt.Errorf("opening checkpoint image directory %q: %w", imagePath, err)
		}
		ownsDirFD = true
	}
	artifacts := &localUncommittedArtifacts{
		dirFD:         dirFD,
		ownsDirFD:     ownsDirFD,
		displayDir:    imagePath,
		splitSubdirFD: -1,
	}
	closeOnErr := cleanup.Make(func() {
		for _, f := range opt.FilePayload.Files {
			retErr = errors.Join(retErr, f.Close())
		}
		opt.FilePayload.Files = nil
		retErr = errors.Join(retErr, artifacts.cleanup())
		artifacts.close()
	})
	defer closeOnErr.Clean()

	files, err := createSaveFilesAt(artifacts, opts.Direct, opts.Compression, bundles)
	if err != nil {
		return nil, err
	}
	opt.FilePayload.Files = files
	opt.HavePagesFile = len(files) > 1

	if len(bundles) > 0 {
		fsFiles, err := openFSCheckpointLocalFilesAt(artifacts, bundles[0].Prefix, os.O_CREATE|os.O_EXCL|os.O_RDWR, opts.Direct)
		if err != nil {
			return nil, fmt.Errorf("creating fs checkpoint files: %w", err)
		}
		opt.FilePayload.Files = append(opt.FilePayload.Files, fsFiles...)
	}

	closeOnErr.Release()
	return artifacts, nil
}

// createSaveFiles creates the files used by checkpoint to save the state. They are returned in
// the following order: sentry state, page metadata, page file. This is the same order expected by
// RPCs and argument passing to the sandbox.
func createSaveFiles(path string, direct bool, compression statefile.CompressionLevel) ([]*os.File, error) {
	cleanPath, err := ValidateConsistentDirPath(path)
	if err != nil {
		return nil, fmt.Errorf("checking checkpoint image directory %q: %w", path, err)
	}
	dirFD, err := unix.Open(cleanPath, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("opening checkpoint image directory %q: %w", cleanPath, err)
	}
	artifacts := &localUncommittedArtifacts{
		dirFD:         dirFD,
		ownsDirFD:     true,
		displayDir:    cleanPath,
		splitSubdirFD: -1,
	}
	defer artifacts.close()
	files, err := createSaveFilesAt(artifacts, direct, compression, nil)
	if err != nil {
		return nil, errors.Join(err, artifacts.cleanup())
	}
	artifacts.release()
	return files, nil
}

func createSaveFilesAt(artifacts *localUncommittedArtifacts, direct bool, compression statefile.CompressionLevel, bundles []fscheckpoint.Bundle) (_ []*os.File, retErr error) {
	if err := checkLocalCaptureAt(artifacts.dirFD, "memory-delta.json", bundles); err != nil {
		return nil, err
	}
	var files []*os.File
	clean := cleanup.Make(func() {
		for _, f := range files {
			retErr = errors.Join(retErr, f.Close())
		}
	})
	defer clean.Clean()

	openAt := func(name string, flags int) (*os.File, error) {
		return artifacts.create(name, flags, 0644, false)
	}

	f, err := openAt(checkpointfiles.StateFileName, os.O_CREATE|os.O_EXCL|os.O_RDWR)
	if err != nil {
		return nil, fmt.Errorf("creating checkpoint state file %q: %w", filepath.Join(artifacts.displayDir, checkpointfiles.StateFileName), err)
	}
	files = append(files, f)

	if compression == statefile.CompressionLevelNone {
		f, err = openAt(checkpointfiles.PagesMetadataFileName, os.O_CREATE|os.O_EXCL|os.O_RDWR)
		if err != nil {
			return nil, fmt.Errorf("creating checkpoint pages metadata file %q: %w", filepath.Join(artifacts.displayDir, checkpointfiles.PagesMetadataFileName), err)
		}
		files = append(files, f)

		pagesWriteFlags := os.O_CREATE | os.O_EXCL | os.O_RDWR
		if direct {
			pagesWriteFlags |= syscall.O_DIRECT
		}
		f, err = openAt(checkpointfiles.PagesFileName, pagesWriteFlags)
		if err != nil {
			return nil, fmt.Errorf("creating checkpoint pages file %q: %w", filepath.Join(artifacts.displayDir, checkpointfiles.PagesFileName), err)
		}
		files = append(files, f)
	}

	clean.Release()
	return files, nil
}

// HasFSCheckpointManifest returns true if dir contains any filesystem
// checkpoint manifest (fscheckpoint.pb, <prefix>_fscheckpoint.pb, or
// <prefix>/fscheckpoint.pb).
func HasFSCheckpointManifest(dir string) bool {
	prefixes, err := discoverFSCheckpointPrefixes(dir)
	return err == nil && len(prefixes) > 0
}

func discoverFSCheckpointPrefixes(dir string) ([]string, error) {
	if dir == "" {
		return nil, nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var prefixes []string
	suffix := "_" + checkpointfiles.FSCheckpointManifestFileName
	for _, e := range entries {
		if e.IsDir() {
			subManifest := filepath.Join(dir, e.Name(), checkpointfiles.FSCheckpointManifestFileName)
			if _, err := os.Stat(subManifest); err == nil {
				prefixes = append(prefixes, e.Name()+"/")
			}
			continue
		}
		if e.Name() == checkpointfiles.FSCheckpointManifestFileName {
			prefixes = append(prefixes, "")
		} else if pfx, ok := strings.CutSuffix(e.Name(), suffix); ok && pfx != "" {
			prefixes = append(prefixes, pfx)
		}
	}
	return prefixes, nil
}

func hasGCSOpts(imagePath string) bool {
	_, err := os.Stat(filepath.Join(imagePath, checkpointGCSOptsFileName))
	return err == nil
}

// isGCSRestorePath checks whether p refers to a GCS checkpoint directory
// directly (isPrefixed=false) or to a <gcsdir>/<prefix> bundle path inside a
// GCS checkpoint directory (isPrefixed=true).
func isGCSRestorePath(p string) (isGCS bool, isPrefixed bool) {
	fi, err := os.Stat(p)
	if err == nil && fi.IsDir() {
		return hasGCSOpts(p), false
	}
	if errors.Is(err, fs.ErrNotExist) {
		return hasGCSOpts(filepath.Dir(strings.TrimSuffix(p, "/"))), true
	}
	return false, false
}

func (s *Sandbox) openFSRestoreFiles(conf *config.Config, imagePath string, direct bool, cmd *exec.Cmd) ([]*os.File, error) {
	if isGCS, isPrefixed := isGCSRestorePath(imagePath); isGCS && isPrefixed {
		return nil, fmt.Errorf("prefixed filesystem checkpoint restore (%q) is not supported with GCS checkpoint gofer", imagePath)
	}
	clientSockFile, err := s.maybeStartCheckpointGoferAndGetSocket(conf, s.CgroupJSON.Cgroup, imagePath, "-allow-fscheckpoint-reads")
	if err != nil {
		return nil, err
	}
	if clientSockFile == nil {
		return openFSRestoreFilesForLocalCheckpoint(imagePath, direct)
	}
	cmd.Args = append(cmd.Args, "-fs-restore-checkpoint-gofer")
	log.Infof("Restoring filesystem checkpoint from GCS via checkpoint gofer")
	return []*os.File{clientSockFile}, nil
}

func openFSRestoreFilesForLocalCheckpoint(imagePath string, direct bool) ([]*os.File, error) {
	fi, err := os.Stat(imagePath)
	if err == nil {
		if !fi.IsDir() {
			return nil, fmt.Errorf("fs restore image path %q is a file, expected a directory or <dir>/<prefix>", imagePath)
		}
		prefixes, err := discoverFSCheckpointPrefixes(imagePath)
		if err != nil {
			return nil, fmt.Errorf("reading fs restore directory %q: %w", imagePath, err)
		}
		if len(prefixes) > 1 {
			return nil, fmt.Errorf("multiple filesystem checkpoint bundles found in %q", imagePath)
		}
		var prefix string
		if len(prefixes) == 1 {
			prefix = prefixes[0]
		}
		return openFSCheckpointLocalFiles(imagePath, prefix, os.O_RDONLY, direct)
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("stat fs restore image path %q: %w", imagePath, err)
	}
	if strings.HasSuffix(imagePath, "/") {
		return nil, fmt.Errorf("fs restore image directory %q does not exist: %w", imagePath, err)
	}
	return openFSCheckpointLocalFiles(filepath.Dir(imagePath), filepath.Base(imagePath), os.O_RDONLY, direct)
}

// FSSaveOpts holds options to FSSave.
type FSSaveOpts struct {
	// If Direct is true, open checkpoint files with O_DIRECT where possible.
	Direct bool

	// If ExitAfterSaving is true, all sandboxed processes immediately exit
	// with status 0 after filesystem checkpoint saving, whether or not saving
	// is successful. This is equivalent to !CheckpointOpts.Resume, and is
	// provided for parity with that feature.
	ExitAfterSaving bool

	// Paths is the list of [<prefix>=][<container>:]<path> specifications to
	// save. Both prefixed (e.g., "rootfs=/") and unprefixed (e.g., "/",
	// "all-tmpfs", "c1:/data") formats are supported.
	Paths []string
}

// FSSave sends the filesystem checkpointing call to the sandbox.
func (s *Sandbox) FSSave(conf *config.Config, cid string, imagePath string, opts FSSaveOpts) error {
	log.Debugf("Checkpoint filesystem for sandbox %q, imagePath %q, opts %+v", s.ID, imagePath, opts)

	bundles, err := fscheckpoint.ParseBundles(opts.Paths)
	if err != nil {
		return fmt.Errorf("parsing filesystem checkpoint paths: %w", err)
	}
	if len(bundles) == 0 {
		bundles = []fscheckpoint.Bundle{{}}
	}

	args := boot.FSSaveArgs{
		ExitAfterSaving: opts.ExitAfterSaving,
		Paths:           bundles,
	}
	defer args.FilePayload.Close()
	if err := s.setFSSaveArgs(conf, imagePath, opts.Direct, bundles[0].Prefix, &args); err != nil {
		return err
	}

	if err := s.call(boot.ContMgrFSSave, &args, nil); err != nil {
		if args.UseCheckpointGofer {
			if target := getGCSURIFromImagePath(imagePath); target != "" {
				return fmt.Errorf("checkpointing filesystem for container %q to %s: %w", cid, target, err)
			}
		}
		return fmt.Errorf("checkpointing filesystem for container %q: %w", cid, err)
	}
	return nil
}

func (s *Sandbox) setFSSaveArgs(conf *config.Config, imagePath string, direct bool, prefix string, args *boot.FSSaveArgs) error {
	// TODO(b/541219576): Support prefixed filesystem checkpoint with GCS/gofer.
	if prefix != "" && hasGCSOpts(imagePath) {
		return fmt.Errorf("prefixed filesystem checkpoint is not supported with GCS/gofer")
	}
	clientSockFile, err := s.maybeStartCheckpointGoferAndGetSocket(conf, s.CgroupJSON.Cgroup, imagePath, "-allow-fscheckpoint-writes")
	if err != nil {
		return err
	}
	if clientSockFile == nil {
		return setFSSaveArgsForLocalCheckpointFiles(conf, imagePath, direct, prefix, args)
	}
	log.Infof("Saving filesystem checkpoint to GCS via checkpoint gofer")
	args.FilePayload.Files = append(args.FilePayload.Files, clientSockFile)
	args.UseCheckpointGofer = true
	return nil
}

func setFSSaveArgsForLocalCheckpointFiles(conf *config.Config, imagePath string, direct bool, prefix string, args *boot.FSSaveArgs) error {
	files, err := openFSCheckpointLocalFiles(imagePath, prefix, os.O_CREATE|os.O_EXCL|os.O_RDWR, direct)
	if err != nil {
		return err
	}
	args.FilePayload.Files = files
	return nil
}

func openFSCheckpointLocalFiles(imagePath, prefix string, openFlags int, direct bool) ([]*os.File, error) {
	if openFlags&os.O_CREATE != 0 {
		cleanPath, err := ValidateConsistentDirPath(imagePath)
		if err != nil {
			return nil, fmt.Errorf("checking fs checkpoint image directory %q: %w", imagePath, err)
		}
		imagePath = cleanPath
	}
	dirFD, err := unix.Open(imagePath, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("opening fs checkpoint image directory %q: %w", imagePath, err)
	}
	artifacts := &localUncommittedArtifacts{
		dirFD:         dirFD,
		ownsDirFD:     true,
		displayDir:    imagePath,
		splitSubdirFD: -1,
	}
	defer artifacts.close()
	if openFlags&os.O_CREATE != 0 {
		if err := checkLocalCaptureAt(dirFD, "memory-delta.json", []fscheckpoint.Bundle{{Prefix: prefix}}); err != nil {
			return nil, err
		}
	}
	files, err := openFSCheckpointLocalFilesAt(artifacts, prefix, openFlags, direct)
	if err != nil {
		if openFlags&os.O_CREATE != 0 {
			err = errors.Join(err, artifacts.cleanup())
		}
		return nil, err
	}
	artifacts.release()
	return files, nil
}

func openFSCheckpointLocalFilesAt(artifacts *localUncommittedArtifacts, prefix string, openFlags int, direct bool) (_ []*os.File, retErr error) {
	var files [4]*os.File
	creating := openFlags&os.O_CREATE != 0
	closeCleanup := cleanup.Make(func() {
		for _, f := range files {
			if f != nil {
				retErr = errors.Join(retErr, f.Close())
			}
		}
	})
	defer closeCleanup.Clean()

	maybeODirect := 0
	if direct {
		maybeODirect = unix.O_DIRECT
	}

	parentFD := artifacts.dirFD
	inSubdir := false
	nameFor := func(base string) (string, string) {
		rel := checkpointfiles.PrefixFileName(prefix, base)
		if inSubdir {
			return base, rel
		}
		return rel, rel
	}
	if strings.HasSuffix(prefix, "/") {
		subDirName := strings.TrimSuffix(prefix, "/")
		subDisplay := filepath.Join(artifacts.displayDir, subDirName)
		if creating {
			mkErr := unix.Mkdirat(artifacts.dirFD, subDirName, 0755)
			if mkErr != nil && !errors.Is(mkErr, unix.EEXIST) {
				return nil, fmt.Errorf("creating fs checkpoint directory %q: %w", subDisplay, mkErr)
			}
			subFD, err := unix.Openat(artifacts.dirFD, subDirName, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
			if err != nil {
				return nil, fmt.Errorf("opening fs checkpoint directory %q: %w", subDisplay, err)
			}
			artifacts.splitSubdirFD = subFD
			artifacts.splitSubdirName = subDirName
			if mkErr == nil {
				var st unix.Stat_t
				statErr := unix.Fstat(subFD, &st)
				if statErr != nil {
					if retryErr := unix.Fstat(subFD, &st); retryErr != nil {
						return nil, fmt.Errorf("leaving directory %q in place: unable to verify ownership: %w", subDisplay, errors.Join(statErr, retryErr))
					}
				}
				artifacts.createdSplitSubdir = true
				artifacts.splitSubdirDev = st.Dev
				artifacts.splitSubdirIno = st.Ino
				if statErr != nil {
					return nil, fmt.Errorf("stating fs checkpoint directory %q: %w", subDisplay, statErr)
				}
			}
			parentFD = subFD
			inSubdir = true
		} else {
			subFD, err := unix.Openat(artifacts.dirFD, subDirName, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
			if err != nil {
				return nil, fmt.Errorf("opening fs checkpoint directory %q: %w", subDisplay, err)
			}
			artifacts.splitSubdirFD = subFD
			parentFD = subFD
			inSubdir = true
		}
	}

	openAt := func(base string, extraFlags int, label string) (*os.File, error) {
		openName, rel := nameFor(base)
		displayPath := filepath.Join(artifacts.displayDir, rel)
		flags := openFlags | extraFlags | unix.O_CLOEXEC
		if creating {
			return artifacts.create(openName, flags, 0644, inSubdir)
		}
		fd, err := unix.Openat(parentFD, openName, flags, 0644)
		if err != nil {
			return nil, fmt.Errorf("opening %s %q: %w", label, displayPath, &os.PathError{Op: "open", Path: displayPath, Err: err})
		}
		return os.NewFile(uintptr(fd), displayPath), nil
	}

	var err error
	if files[0], err = openAt(checkpointfiles.FSCheckpointManifestFileName, 0, "manifest file"); err != nil {
		return nil, err
	}
	if files[1], err = openAt(checkpointfiles.FSCheckpointMultiTarFileName, 0, "multi-tar file"); err != nil {
		return nil, err
	}
	if files[2], err = openAt(checkpointfiles.PagesMetadataFileName, 0, "pages metadata file"); err != nil {
		return nil, err
	}
	if files[3], err = openAt(checkpointfiles.PagesFileName, maybeODirect, "pages file"); err != nil {
		return nil, err
	}

	closeCleanup.Release()
	return files[:], nil
}

// getGCSURIFromImagePath returns the GCS URI (e.g. "gs://bucket" or "gs://bucket/prefix")
// specified in gcs_opts.json under imagePath, or empty string if not applicable.
func getGCSURIFromImagePath(imagePath string) string {
	gcsOptsPath := path.Join(imagePath, checkpointGCSOptsFileName)
	data, err := os.ReadFile(gcsOptsPath)
	if err != nil {
		return ""
	}
	var opts struct {
		Bucket       string `json:"bucket"`
		ObjectPrefix string `json:"object_prefix"`
	}
	if err := json.Unmarshal(data, &opts); err != nil || opts.Bucket == "" {
		return ""
	}
	if opts.ObjectPrefix != "" {
		return fmt.Sprintf("gs://%s/%s", opts.Bucket, strings.TrimPrefix(opts.ObjectPrefix, "/"))
	}
	return fmt.Sprintf("gs://%s", opts.Bucket)
}

// maybeStartCheckpointGoferAndGetSocket checks if use of a checkpoint gofer is
// specified by configuration files in imagePath. If so, it starts the
// checkpoint gofer and returns an os.File representing a socket connected to
// it. Otherwise, it returns nil.
func (s *Sandbox) maybeStartCheckpointGoferAndGetSocket(conf *config.Config, cg cgroup.Cgroup, imagePath string, extraFlags ...string) (*os.File, error) {
	gcsOptsPath := path.Join(imagePath, checkpointGCSOptsFileName)
	gcsOptsFile, err := os.Open(gcsOptsPath)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			log.Warningf("Failed to open %q: %v", gcsOptsPath, err)
		}
		return nil, nil
	}
	defer gcsOptsFile.Close()
	// Pass /dev/null as the checkpoint gofer's standard streams to avoid
	// polluting this process' logs. The checkpoint gofer accepts flags like
	// -debug-log, which are plumbed through to it by passing conf.ToFlags()
	// below.
	devNullFile, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		return nil, fmt.Errorf("failed to open %s: %w", os.DevNull, err)
	}
	defer devNullFile.Close()
	socketFDs, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("failed to create checkpoint gofer socketpair: %w", err)
	}
	defer unix.Close(socketFDs[1])
	clientSockFile := os.NewFile(uintptr(socketFDs[0]), "checkpointgofer-socket")
	err = cgroup.RunInCgroup(cg, func(cloneIntoCgroupFD *os.File) error {
		argv := append([]string{"runsc-checkpointgofer"}, conf.ToFlags()...)
		extraFiles := []uintptr{devNullFile.Fd(), devNullFile.Fd(), devNullFile.Fd(), uintptr(socketFDs[1]), gcsOptsFile.Fd()}

		// Add log file FDs.
		if conf.LogFilename != "" {
			f, err := log.OpenFile(conf.LogFilename, os.O_WRONLY|os.O_CREATE|os.O_APPEND, &log.DefaultFileOpts{})
			if err != nil {
				return fmt.Errorf("opening log file: %w", err)
			}
			defer f.Close()
			extraFiles = append(extraFiles, f.Fd())
			argv = append(argv, fmt.Sprintf("--log-fd=%d", len(extraFiles)-1))
		}
		lfOpts := &specutils.LogFileOpts{
			SandboxID: s.ID,
			CID:       s.ID,
			Command:   "checkpointgofer",
			Timestamp: s.StartTime,
		}
		if conf.DebugLog != "" && specutils.IsDebugCommand(conf, "checkpointgofer") {
			f, err := specutils.OpenDebugLogFile(conf.DebugLog, lfOpts)
			if err != nil {
				return fmt.Errorf("opening debug log file: %w", err)
			}
			defer f.Close()
			extraFiles = append(extraFiles, f.Fd())
			argv = append(argv, fmt.Sprintf("--debug-log-fd=%d", len(extraFiles)-1))
		}

		argv = append(argv, "checkpointgofer", "-sock-fd=3", "-gcs-opts-fd=4")
		argv = append(argv, extraFlags...)
		// Don't forward GOMAXPROCS defaults that apply to this process (in
		// particular, containerd-shim-runsc-v1 passes GOMAXPROCS=2 in
		// v1.service.newCommand()).
		env := slices.DeleteFunc(os.Environ(), func(env string) bool { return strings.HasPrefix(env, "GOMAXPROCS=") })
		sysProcAttr := &unix.SysProcAttr{
			// Detach from this session, otherwise the subprocess will get
			// SIGHUP and SIGCONT when re-parented.
			Setsid: true,
		}
		if cloneIntoCgroupFD != nil {
			sysProcAttr.UseCgroupFD = true
			sysProcAttr.CgroupFD = int(cloneIntoCgroupFD.Fd())
		}
		_, err := gvisorbinaries.CheckpointGofer.ForkExec(gvisorbinaries.Options{
			Argv:        argv,
			Envv:        env,
			Files:       extraFiles,
			SysProcAttr: sysProcAttr,
		})
		return err
	})
	if err != nil {
		clientSockFile.Close()
		return nil, fmt.Errorf("failed to start checkpoint gofer: %w", err)
	}
	return clientSockFile, nil
}

func (s *Sandbox) maybeConfigureSandboxProcessForWorkloadTriggerSave(conf *config.Config, args *Args, cmd *exec.Cmd, donations *donation.Agency) error {
	path, err := boot.GetAnnotationCheckpointPath(conf, args.Spec)
	if err != nil {
		return err
	}
	if len(path) == 0 {
		// Annotation is empty or non-existent, nothing else to do.
		return nil
	}

	comp, err := boot.GetAnnotationCheckpointCompression(args.Spec)
	if err != nil {
		return err
	}
	direct := boot.GetAnnotationCheckpointDirect(args.Spec)

	clientSockFile, err := s.maybeStartCheckpointGoferAndGetSocket(conf, s.CgroupJSON.Cgroup, path, "-allow-checkpoint-writes")
	if err != nil {
		return err
	}
	if clientSockFile != nil {
		donations.DonateAndClose("save-fds", clientSockFile)
		cmd.Args = append(cmd.Args, "-save-checkpoint-gofer")
		log.Infof("Enabling workload-trigger saving to GCS via checkpoint gofer")
	} else {
		files, err := createSaveFiles(path, direct, comp)
		if err != nil {
			return fmt.Errorf("failed to create auto save files: %w", err)
		}
		donations.DonateAndClose("save-fds", files...)
	}

	return nil
}

func (s *Sandbox) maybeConfigureSandboxProcessForWorkloadTriggerFSSave(conf *config.Config, args *Args, cmd *exec.Cmd, donations *donation.Agency) error {
	path := boot.GetAnnotationFSCheckpointPath(args.Spec)
	if len(path) == 0 {
		return nil
	}
	bundles, err := fscheckpoint.ParseBundles(boot.GetAnnotationFSCheckpointPaths(args.Spec))
	if err != nil {
		return fmt.Errorf("parsing dev.gvisor.internal.fscheckpoint.paths annotation: %w", err)
	}
	if len(bundles) == 0 {
		bundles = []fscheckpoint.Bundle{{}}
	}
	// TODO(b/541219576): Support prefixed filesystem checkpoint with GCS/gofer.
	if bundles[0].Prefix != "" && hasGCSOpts(path) {
		return fmt.Errorf("prefixed filesystem checkpoint is not supported with GCS/gofer")
	}

	clientSockFile, err := s.maybeStartCheckpointGoferAndGetSocket(conf, s.CgroupJSON.Cgroup, path, "-allow-fscheckpoint-writes")
	if err != nil {
		return err
	}
	if clientSockFile != nil {
		donations.DonateAndClose("fs-save-fds", clientSockFile)
		cmd.Args = append(cmd.Args, "-fs-save-checkpoint-gofer")
		log.Infof("Enabling workload-trigger filesystem checkpoint saving to GCS via checkpoint gofer")
	} else {
		files, err := openFSCheckpointLocalFiles(path, bundles[0].Prefix, os.O_CREATE|os.O_EXCL|os.O_RDWR, boot.GetAnnotationFSCheckpointDirect(args.Spec))
		if err != nil {
			return fmt.Errorf("failed to create auto fs save files: %w", err)
		}
		donations.DonateAndClose("fs-save-fds", files...)
	}

	return nil
}

// Pause sends the pause call for a container in the sandbox.
func (s *Sandbox) Pause(cid string) error {
	log.Debugf("Pause sandbox %q", s.ID)
	if err := s.call(boot.ContMgrPause, nil, nil); err != nil {
		return fmt.Errorf("pausing container %q: %w", cid, err)
	}
	return nil
}

// Resume sends the resume call for a container in the sandbox.
func (s *Sandbox) Resume(cid string) error {
	log.Debugf("Resume sandbox %q", s.ID)
	if err := s.call(boot.ContMgrResume, nil, nil); err != nil {
		return fmt.Errorf("resuming container %q: %w", cid, err)
	}
	return nil
}

// Usage sends the collect call for a container in the sandbox.
func (s *Sandbox) Usage(Full bool) (control.MemoryUsage, error) {
	log.Debugf("Usage sandbox %q", s.ID)
	opts := control.MemoryUsageOpts{Full: Full}
	var m control.MemoryUsage
	if err := s.call(boot.UsageCollect, &opts, &m); err != nil {
		return control.MemoryUsage{}, fmt.Errorf("collecting usage: %w", err)
	}
	return m, nil
}

// UsageFD sends the usagefd call for a container in the sandbox.
func (s *Sandbox) UsageFD() (*control.MemoryUsageRecord, error) {
	log.Debugf("Usage sandbox %q", s.ID)
	opts := control.MemoryUsageFileOpts{Version: 1}
	var m control.MemoryUsageFile
	if err := s.call(boot.UsageUsageFD, &opts, &m); err != nil {
		return nil, fmt.Errorf("collecting usage FD: %w", err)
	}

	if len(m.FilePayload.Files) != 2 {
		return nil, fmt.Errorf("wants exactly two fds")
	}
	return control.NewMemoryUsageRecord(*m.FilePayload.Files[0], *m.FilePayload.Files[1])
}

// GetRegisteredMetrics returns metric registration data from the sandbox.
// This data is meant to be used as a way to sanity-check any exported metrics data during the
// lifetime of the sandbox in order to avoid a compromised sandbox from being able to produce
// bogus metrics.
// This returns an error if the sandbox has not requested instrumentation during creation time.
func (s *Sandbox) GetRegisteredMetrics() (*metricpb.MetricRegistration, error) {
	if s.RegisteredMetrics == nil {
		return nil, errors.New("sandbox did not request instrumentation when it was created")
	}
	return s.RegisteredMetrics, nil
}

// TimeSaved returns the cached CPU and wall time saved by restoration.
//
// +checklocksexclude:s.savingsMu
func (s *Sandbox) TimeSaved() (cpu, wall time.Duration) {
	s.savingsMu.Lock()
	defer s.savingsMu.Unlock()
	return s.CPUTimeSaved, s.WallTimeSaved
}

// ExportMetrics returns a snapshot of metric values from the sandbox in Prometheus format.
//
// +checklocksexclude:s.savingsMu
func (s *Sandbox) ExportMetrics(opts control.MetricsExportOpts) (*prometheus.Snapshot, error) {
	log.Debugf("Metrics export sandbox %q", s.ID)

	// Update time saved metrics before exporting, if not exported already for
	// restored sandboxes.
	if s.Restored {
		cpu, wall := s.TimeSaved()
		if cpu == 0 && wall == 0 {
			var savings boot.Savings
			if err := s.call(boot.ContMgrGetSavings, nil, &savings); err != nil {
				log.Warningf("Failed to get time saved metrics")
			} else {
				// Do not hold savingsMu across the RPC: another export may
				// time out and still need to read the cached pair. Publish
				// only if a concurrent export has not already populated it.
				s.savingsMu.Lock()
				if s.CPUTimeSaved == 0 && s.WallTimeSaved == 0 {
					s.CPUTimeSaved = savings.CPUTimeSaved
					s.WallTimeSaved = savings.WallTimeSaved
				}
				s.savingsMu.Unlock()
			}
		}
	}

	var data control.MetricsExportData
	if err := s.call(boot.MetricsExport, &opts, &data); err != nil {
		return nil, err
	}
	// Since we do not trust the output of the sandbox as-is, double-check that the options were
	// respected.
	if err := opts.Verify(&data); err != nil {
		return nil, err
	}
	return data.Snapshot, nil
}

// IsRunning returns true if the sandbox process is running (and not a zombie).
func (s *Sandbox) IsRunning() (bool, error) {
	return specutils.IsProcessRunning(s.Pid.Load(), s.PidIdentity)
}

// Stacks collects and returns all stacks for the sandbox.
func (s *Sandbox) Stacks() (string, error) {
	log.Debugf("Stacks sandbox %q", s.ID)
	var stacks string
	if err := s.call(boot.DebugStacks, nil, &stacks); err != nil {
		return "", fmt.Errorf("getting sandbox %q stacks: %w", s.ID, err)
	}
	return stacks, nil
}

// HeapProfile writes a heap profile to the given file.
func (s *Sandbox) HeapProfile(f *os.File, delay time.Duration) error {
	if delay > 0 {
		log.Infof("Delaying heap profile collection for %v", delay)
	}
	log.Debugf("Heap profile %q", s.ID)
	opts := control.HeapProfileOpts{
		FilePayload: urpc.FilePayload{Files: []*os.File{f}},
		Delay:       delay,
	}
	return s.call(boot.ProfileHeap, &opts, nil)
}

// GoroutineProfile writes a goroutine stack dump to the given file.
func (s *Sandbox) GoroutineProfile(f *os.File) error {
	log.Debugf("Goroutine profile %q", s.ID)
	opts := control.GoroutineProfileOpts{
		FilePayload: urpc.FilePayload{Files: []*os.File{f}},
	}
	return s.call(boot.ProfileGoroutine, &opts, nil)
}

// CPUProfile collects a CPU profile.
func (s *Sandbox) CPUProfile(f *os.File, duration time.Duration) error {
	log.Debugf("CPU profile %q", s.ID)
	opts := control.CPUProfileOpts{
		FilePayload: urpc.FilePayload{Files: []*os.File{f}},
		Duration:    duration,
	}
	return s.call(boot.ProfileCPU, &opts, nil)
}

// BlockProfile writes a block profile to the given file.
func (s *Sandbox) BlockProfile(f *os.File, duration time.Duration) error {
	log.Debugf("Block profile %q", s.ID)
	opts := control.BlockProfileOpts{
		FilePayload: urpc.FilePayload{Files: []*os.File{f}},
		Duration:    duration,
	}
	return s.call(boot.ProfileBlock, &opts, nil)
}

// MutexProfile writes a mutex profile to the given file.
func (s *Sandbox) MutexProfile(f *os.File, duration time.Duration) error {
	log.Debugf("Mutex profile %q", s.ID)
	opts := control.MutexProfileOpts{
		FilePayload: urpc.FilePayload{Files: []*os.File{f}},
		Duration:    duration,
	}
	return s.call(boot.ProfileMutex, &opts, nil)
}

// Trace collects an execution trace.
func (s *Sandbox) Trace(f *os.File, duration time.Duration) error {
	log.Debugf("Trace %q", s.ID)
	opts := control.TraceProfileOpts{
		FilePayload: urpc.FilePayload{Files: []*os.File{f}},
		Duration:    duration,
	}
	return s.call(boot.ProfileTrace, &opts, nil)
}

// ChangeLogging changes logging options.
func (s *Sandbox) ChangeLogging(args control.LoggingArgs) error {
	log.Debugf("Change logging start %q", s.ID)
	if err := s.call(boot.LoggingChange, &args, nil); err != nil {
		return fmt.Errorf("changing sandbox %q logging: %w", s.ID, err)
	}
	return nil
}

// DestroyContainer destroys the given container. If it is the root container,
// then the entire sandbox is destroyed.
func (s *Sandbox) DestroyContainer(cid string) error {
	if err := s.destroyContainer(cid); err != nil {
		// If the sandbox isn't running, the container has already been destroyed,
		// ignore the error in this case.
		running, runErr := s.IsRunning()
		if runErr != nil {
			return fmt.Errorf("checking if sandbox is running after destroy error (%v): %w", err, runErr)
		}
		if running {
			return err
		}
	}
	return nil
}

func (s *Sandbox) destroyContainer(cid string) error {
	if s.IsRootContainer(cid) {
		log.Debugf("Destroying root container by destroying sandbox, cid: %s", cid)
		return s.destroy()
	}

	log.Debugf("Destroying container, cid: %s, sandbox: %s", cid, s.ID)
	if err := s.call(boot.ContMgrDestroySubcontainer, &cid, nil); err != nil {
		return fmt.Errorf("destroying container %q: %w", cid, err)
	}
	return nil
}

// waitForStopped waits for the sandbox to actually stop.
// This should only be called when the sandbox is known to be shutting down.
func (s *Sandbox) waitForStopped() error {
	const waitTimeout = 2 * time.Minute
	if s.child {
		s.statusMu.Lock()
		defer s.statusMu.Unlock()
		pid := s.Pid.Load()
		if pid == 0 {
			return nil
		}
		// The sandbox process is a child of the current process,
		// so we can wait on it to terminate and collect its zombie.
		if _, err := unix.Wait4(int(pid), &s.status, 0, nil); err != nil {
			return fmt.Errorf("error waiting the sandbox process: %v", err)
		}
		s.Pid.Store(0)
		return nil
	}
	pid := s.Pid.Load()
	if pid == 0 {
		return nil
	}
	return specutils.WaitForNonChildExit(pid, s.PidIdentity, waitTimeout)
}

// configureStdios change stdios ownership to give access to the sandbox
// process. This may be skipped depending on the configuration.
func (s *Sandbox) configureStdios(conf *config.Config, stdios []*os.File) error {
	if conf.Rootless || conf.TestOnlyAllowRunAsCurrentUserWithoutChroot {
		// Cannot change ownership without CAP_CHOWN.
		return nil
	}

	if s.UID < 0 || s.GID < 0 {
		panic(fmt.Sprintf("sandbox UID/GID is not set: %d/%d", s.UID, s.GID))
	}
	for _, file := range stdios {
		log.Debugf("Changing %q ownership to %d/%d", file.Name(), s.UID, s.GID)
		if err := file.Chown(s.UID, s.GID); err != nil {
			if errors.Is(err, unix.EINVAL) || errors.Is(err, unix.EPERM) || errors.Is(err, unix.EROFS) {
				log.Warningf("can't change an owner of %s: %s", file.Name(), err)
				continue
			}
			return err
		}
	}
	return nil
}

// deviceFileForPlatform opens the device file for the given platform. If the
// platform does not need a device file, then nil is returned.
// devicePath may be empty to use a sane platform-specific default.
func deviceFileForPlatform(name, devicePath string) (*fd.FD, error) {
	p, err := platform.Lookup(name)
	if err != nil {
		return nil, err
	}

	f, err := p.OpenDevice(devicePath)
	if err != nil {
		return nil, fmt.Errorf("opening device file for platform %q: %w", name, err)
	}
	return f, nil
}

// getNvproxyDriverVersion returns the NVIDIA driver ABI version to use by
// nvproxy, or "latest", which the sentry resolves to the newest supported ABI.
func getNvproxyDriverVersion(conf *config.Config) (string, error) {
	switch conf.NVProxyDriverVersion {
	case "":
		return nvconf.HostDriverVersion()
	case "latest":
		return conf.NVProxyDriverVersion, nil
	default:
		version, err := nvconf.DriverVersionFrom(conf.NVProxyDriverVersion)
		return version.String(), err
	}
}

// checkBinaryPermissions verifies that the required binary bits are set on
// the runsc executable.
func checkBinaryPermissions(conf *config.Config) error {
	// All platforms need the other exe bit
	neededBits := os.FileMode(0001)
	if conf.Platform == "ptrace" {
		// Ptrace needs the other read bit
		neededBits |= os.FileMode(0004)
	}

	exePath, err := os.Executable()
	if err != nil {
		return fmt.Errorf("getting exe path: %v", err)
	}

	// Check the permissions of the runsc binary and print an error if it
	// doesn't match expectations.
	info, err := os.Stat(exePath)
	if err != nil {
		return fmt.Errorf("stat file: %v", err)
	}

	if info.Mode().Perm()&neededBits != neededBits {
		return fmt.Errorf("%s", specutils.FaqErrorMsg("runsc-perms", fmt.Sprintf("%s does not have the correct permissions", exePath)))
	}
	return nil
}

// CgroupsReadControlFile reads a single cgroupfs control file in the sandbox.
func (s *Sandbox) CgroupsReadControlFile(file control.CgroupControlFile) (string, error) {
	log.Debugf("CgroupsReadControlFiles sandbox %q", s.ID)
	args := control.CgroupsReadArgs{
		Args: []control.CgroupsReadArg{
			{
				File: file,
			},
		},
	}
	var out control.CgroupsResults
	if err := s.call(boot.CgroupsReadControlFiles, &args, &out); err != nil {
		return "", err
	}
	if len(out.Results) != 1 {
		return "", fmt.Errorf("expected 1 result, got %d, raw: %+v", len(out.Results), out)
	}
	return out.Results[0].Unpack()
}

// CgroupsWriteControlFile writes a single cgroupfs control file in the sandbox.
func (s *Sandbox) CgroupsWriteControlFile(file control.CgroupControlFile, value string) error {
	log.Debugf("CgroupsReadControlFiles sandbox %q", s.ID)
	args := control.CgroupsWriteArgs{
		Args: []control.CgroupsWriteArg{
			{
				File:  file,
				Value: value,
			},
		},
	}
	var out control.CgroupsResults
	if err := s.call(boot.CgroupsWriteControlFiles, &args, &out); err != nil {
		return err
	}
	if len(out.Results) != 1 {
		return fmt.Errorf("expected 1 result, got %d, raw: %+v", len(out.Results), out)
	}
	return out.Results[0].AsError()
}

// fixPidns looks at the PID namespace path. If that path corresponds to the
// sandbox process PID namespace, then change the spec so that the container
// joins the sandbox root namespace.
func (s *Sandbox) fixPidns(spec *specs.Spec) {
	pidns, ok := specutils.GetNS(specs.PIDNamespace, spec)
	if !ok {
		// pidns was not set, nothing to fix.
		return
	}
	if pidns.Path != fmt.Sprintf("/proc/%d/ns/pid", s.Pid.Load()) {
		// Fix only if the PID namespace corresponds to the sandbox's.
		return
	}

	for i := range spec.Linux.Namespaces {
		if spec.Linux.Namespaces[i].Type == specs.PIDNamespace {
			// Removing the namespace makes the container join the sandbox root
			// namespace.
			log.Infof("Fixing PID namespace in spec from %q to make the container join the sandbox root namespace", pidns.Path)
			spec.Linux.Namespaces = append(spec.Linux.Namespaces[:i], spec.Linux.Namespaces[i+1:]...)
			return
		}
	}
	panic("unreachable")
}

// ConfigureCmdForRootless configures cmd to donate a socket FD that can be
// used to synchronize userns configuration.
func ConfigureCmdForRootless(cmd *exec.Cmd, donations *donation.Agency) (*os.File, error) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fds[1]), "userns sync other FD")
	donations.DonateAndClose("sync-userns-fd", f)
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &unix.SysProcAttr{}
	}
	cmd.SysProcAttr.AmbientCaps = []uintptr{
		// Same as `cap` in cmd/gofer.go.
		unix.CAP_CHOWN,
		unix.CAP_DAC_OVERRIDE,
		unix.CAP_DAC_READ_SEARCH,
		unix.CAP_FOWNER,
		unix.CAP_FSETID,
		unix.CAP_SYS_CHROOT,
		// Needed for setuid(2)/setgid(2).
		unix.CAP_SETUID,
		unix.CAP_SETGID,
		// Needed for chroot.
		unix.CAP_SYS_ADMIN,
		// Needed to be able to clear bounding set (PR_CAPBSET_DROP).
		unix.CAP_SETPCAP,
	}
	return os.NewFile(uintptr(fds[0]), "userns sync FD"), nil
}

// CanUseUnprivilegedMapping checks if the requested user namespace mappings
// can be applied manually without requiring setuid privileges (like newuidmap).
//
// The Linux kernel strictly requires that an unprivileged process writing to
// /proc/[pid]/uid_map or gid_map must map exactly one contiguous ID, and the
// mapped host ID must exactly match the process's effective UID/GID.
func CanUseUnprivilegedMapping(spec *specs.Spec) bool {
	if spec.Linux == nil {
		return true
	}
	if len(spec.Linux.UIDMappings) > 0 {
		if len(spec.Linux.UIDMappings) != 1 ||
			spec.Linux.UIDMappings[0].Size != 1 ||
			int(spec.Linux.UIDMappings[0].HostID) != unix.Geteuid() {
			return false
		}
	}
	if len(spec.Linux.GIDMappings) > 0 {
		if len(spec.Linux.GIDMappings) != 1 ||
			spec.Linux.GIDMappings[0].Size != 1 ||
			int(spec.Linux.GIDMappings[0].HostID) != unix.Getegid() {
			return false
		}
	}
	return true
}

// SetUserMappings uses newuidmap/newgidmap programs to set up user ID mappings
// for process pid.
func SetUserMappings(spec *specs.Spec, pid int) error {
	log.Debugf("Setting user mappings")
	if len(spec.Linux.UIDMappings) > 0 {
		args := []string{strconv.Itoa(pid)}
		for _, idMap := range spec.Linux.UIDMappings {
			log.Infof("Mapping host uid %d to container uid %d (size=%d)",
				idMap.HostID, idMap.ContainerID, idMap.Size)
			args = append(args,
				strconv.Itoa(int(idMap.ContainerID)),
				strconv.Itoa(int(idMap.HostID)),
				strconv.Itoa(int(idMap.Size)),
			)
		}

		out, err := exec.Command("newuidmap", args...).CombinedOutput()
		log.Debugf("newuidmap: %#v\n%s", args, out)
		if err != nil {
			return fmt.Errorf("newuidmap failed: %w", err)
		}
	}

	if len(spec.Linux.GIDMappings) > 0 {
		args := []string{strconv.Itoa(pid)}
		for _, idMap := range spec.Linux.GIDMappings {
			log.Infof("Mapping host uid %d to container uid %d (size=%d)",
				idMap.HostID, idMap.ContainerID, idMap.Size)
			args = append(args,
				strconv.Itoa(int(idMap.ContainerID)),
				strconv.Itoa(int(idMap.HostID)),
				strconv.Itoa(int(idMap.Size)),
			)
		}
		out, err := exec.Command("newgidmap", args...).CombinedOutput()
		log.Debugf("newgidmap: %#v\n%s", args, out)
		if err != nil {
			return fmt.Errorf("newgidmap failed: %w", err)
		}
	}
	return nil
}

// Mount mounts a filesystem in a container.
func (s *Sandbox) Mount(cid, fstype, src, dest string) error {
	var files []*os.File
	switch fstype {
	case erofs.Name:
		if imageFile, err := os.Open(src); err != nil {
			return fmt.Errorf("opening %s: %v", src, err)
		} else {
			files = append(files, imageFile)
		}

	default:
		return fmt.Errorf("unsupported filesystem type: %v", fstype)
	}

	args := boot.MountArgs{
		ContainerID: cid,
		Source:      src,
		Destination: dest,
		FsType:      fstype,
		FilePayload: urpc.FilePayload{Files: files},
	}
	return s.call(boot.ContMgrMount, &args, nil)
}

// ContainerRuntimeState returns the runtime state of a container.
func (s *Sandbox) ContainerRuntimeState(cid string) (boot.ContainerRuntimeState, error) {
	log.Debugf("ContainerRuntimeState, sandbox: %q, cid: %q", s.ID, cid)
	var state boot.ContainerRuntimeState
	if err := s.call(boot.ContMgrContainerRuntimeState, &cid, &state); err != nil {
		return boot.RuntimeStateInvalid, fmt.Errorf("getting container state (CID: %q): %w", cid, err)
	}
	log.Debugf("ContainerRuntimeState, sandbox: %q, cid: %q, state: %v", s.ID, cid, state)
	return state, nil
}

// TarRootfsUpperLayer serializes the rootfs upper layer of a given
// container to a tar file. When the rootfs is not an overlayfs, it
// returns an error. It writes the tar file to outFD.
func (s *Sandbox) TarRootfsUpperLayer(containerID string, outFD *os.File) error {
	log.Debugf("TarRootfsUpperLayer, sandbox: %q, container: %q", s.ID, containerID)
	opts := control.TarRootfsUpperLayerOpts{
		ContainerID: containerID,
		FilePayload: urpc.FilePayload{Files: []*os.File{outFD}},
	}
	if err := s.call(boot.FsTarRootfsUpperLayer, &opts, nil); err != nil {
		return fmt.Errorf("serializing rootfs upper layer to tar: %w", err)
	}
	return nil
}

// ReadFile reads a file of the sandbox from the given container (or root container if containerID is empty) up to the specified size from the specified offset.
func (s *Sandbox) ReadFile(containerID, path string, offset, size int64, outFD *os.File) error {
	log.Debugf("ReadFile, sandbox: %q, container: %q, path: %q, offset: %d, size: %d", s.ID, containerID, path, offset, size)
	opts := control.ReadOpts{
		ContainerID: containerID,
		Path:        path,
		Offset:      offset,
		Size:        size,
		FilePayload: urpc.FilePayload{Files: []*os.File{outFD}},
	}
	if err := s.call(boot.FsRead, &opts, nil); err != nil {
		return fmt.Errorf("reading file %q: %w", path, err)
	}
	return nil
}

func setCloExeOnAllFDs() error {
	f, err := os.Open("/proc/self/fd")
	if err != nil {
		return fmt.Errorf("failed to open /proc/self/fd: %w", err)

	}
	defer f.Close()
	for {
		dents, err := f.Readdirnames(256)
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("failed to read /proc/self/fd: %w", err)
		}
		for _, dent := range dents {
			fd, err := strconv.Atoi(dent)
			if err != nil {
				return fmt.Errorf("failed to convert /proc/self/fd entry %q to int: %w", dent, err)
			}
			if fd == int(f.Fd()) {
				continue
			}
			flags, _, errno := unix.RawSyscall(unix.SYS_FCNTL, uintptr(fd), unix.F_GETFD, 0)
			if errno != 0 {
				if errno == unix.EBADF {
					// Raced with the FD being closed.
					continue
				}
				return fmt.Errorf("error getting descriptor flags: %w", errno)
			}
			if flags&unix.FD_CLOEXEC != 0 {
				continue
			}
			flags |= unix.FD_CLOEXEC
			if _, _, errno := unix.RawSyscall(unix.SYS_FCNTL, uintptr(fd), unix.F_SETFD, flags); errno != 0 {
				if errno == unix.EBADF {
					// Raced with the FD being closed.
					continue
				}
				return fmt.Errorf("error setting CLOEXEC: %w", errno)
			}
		}
	}
	return nil
}

var setCloseExecOnce sync.Once

// SetCloExeOnAllFDs sets CLOEXEC on all FDs in /proc/self/fd. This avoids
// leaking inherited FDs from the parent (caller) to subprocesses created.
func SetCloExeOnAllFDs() (retErr error) {
	// Sufficient to do this only once per runsc invocation. Avoid double work.
	setCloseExecOnce.Do(func() { retErr = setCloExeOnAllFDs() })
	return
}

// GetNetworkConfig returns the network links and routes config applied during
// root container creation.
func (s *Sandbox) GetNetworkConfig() (*boot.CreateLinksAndRoutesArgs, error) {
	log.Debugf("GetNetworkConfig, sandbox: %q", s.ID)
	var networkArgs boot.CreateLinksAndRoutesArgs
	if err := s.call(boot.ContMgrGetNetworkConfig, nil, &networkArgs); err != nil {
		return nil, fmt.Errorf("error getting network config (CID: %q): %w", s.ID, err)
	}
	return &networkArgs, nil
}
