# Systrap incremental checkpoint acceptance

Build a local release with its matching helpers, then run the test as root in a private mount and PID namespace. It requires a C compiler with static libc and pthread support.

```sh
bazel build //:release
sudo timeout -k 10s 180s unshare --mount --pid --fork --mount-proc \
    python3 -B tools/incremental-memory-test/test.py bazel-bin/release/runsc
```

The test runs once with ordinary paging and once with immutable parent sharing. Each run saves G0, starts a fresh sandbox with a separate runtime root from a complete G0 `pages.img`, captures G1 through G3 while the guest continues running, then restores the published G3 in another sandbox. Before G0 it exhausts the private capture filesystem during a stopping checkpoint, then repeats the save on the same running guest. At G2 it forces a write failure on a small tmpfs, checks that the failed attempt removed every file it created, unmounts immediately, and retries in the same directory against G1. The test also checks that a conflicting destination is preserved. The parent and child processes check every byte of their private mappings, including pages written through guest stores and pipe reads.

## Incremental checkpoints

Select `incremental` when creating a Systrap sandbox. The runtime chooses its own baseline and writes a full first image. This mode controls dirty tracking. The experimental `auto` spelling and the separate `--memory-dirty-tracking`, `--memory-parent` and `--memory-generation` flags are unsupported. Drain pending captures with the original binary pair before switching formats. The default policy is still `full`. These examples assume a matching runtime bundle, compatible OCI bundles, a private writable directory per instance and an immutable lower filesystem. Use absolute paths.

```sh
runsc --platform=systrap --checkpoint-mode=incremental --filestore-parent-mountns=true \
    --overlay2=root:dir=/local/a,size=128M run --bundle=/bundle --detach A
runsc checkpoint --leave-running --image-path=/images/G0 A
runsc checkpoint --leave-running --image-path=/images/G1 A
runsc --platform=systrap --filestore-parent-mountns=true --overlay2=root:dir=/local/b,size=128M \
    restore --bundle=/bundle --background --detach --image-path=/images/G1 B
runsc checkpoint --leave-running --image-path=/images/G2 B
```

Restore detects the image format before creating a new sandbox. For a previously created instance, supply `--checkpoint-mode=incremental` to `create`. The mode enables write protection and defaults to demand paging. For trusted immutable data, `--restore-parent-pages=immutable` enables read-only mappings with copy on write during background restore. Use `wait --restore` separately if forced prefetch is desired.

Each output has a complete `runsc/` directory with a manifest, state, split page metadata, flat pages and a `filestores` array describing all disk-backed private mounts. A single directory rename publishes the image after file and directory sync. Treat published files as immutable and use a fresh destination for every capture. The caller owns the output path exclusively for the operation. The top-level `runsc/` directory is reserved for incremental images. Keep flat checkpoints, including their `checkpoint.img`, in separate destinations. A mixed layout is rejected before restore. A compressed full save also rejects stale `pages_meta.img` or `pages.img` before stopping the sandbox. An image has no parent path or reference to another image. Deleting another generation is safe. After a successful restore, deleting the source directory is safe under the retention contract below. This format is experimental and requires matching binaries. Version 2 supports memory-only images or an anonymous disk-backed root
and up to 16 additional private filestores, with uncompressed state and no
separate filesystem checkpoints. Version 1 incremental images and pending
captures must be drained with their original runtime pair.

For an independent writable data mount use a bind mount with the
`dev.gvisor.spec.mount.<name>.` annotations `type=tmpfs`, `share=container`,
`filestore=anonymous` and `source` set to its empty host directory. Supply
a fresh local `--overlay2=root:dir=...` for each instance. A resource is
identified by its container name and canonical mount destination. The root
is `filestore-0`. Additional files follow in destination order. Each entry
records its own fingerprint, data ranges, and logical `written` and
`inherited` byte counts. Holes are excluded from these counters.
`stats.root_written` and `stats.root_inherited` aggregate all filestores.
Every file is frozen in the same pause as RAM. Restore binds all immutable
readers to their resources before initializing the private writable copies.
A mount mismatch or failed verification prevents publication or restore.

The Sentry retains open references to the immutable restore origin and committed tracking head. Dirty tracking advances only after publication. Write protection also records writes between capture and commit. A failed online publication retains the old generation. An incremental stopping checkpoint prepares its inputs in a private recovery directory. A confirmed capture write error, including local ENOSPC, resumes the source. Fix the error and retry on that instance. Once capture succeeds, the source stops and publication can be retried from the retained files. Retry a failed publication with the same checkpoint command and instance, using an empty destination if the original storage is full. Keep the runtime state and private workspace until recovery completes. If the RPC outcome is unknown and the sidecar or receipts are incomplete, retain the workspace for inspection. Never discard a pending stopping capture by deleting the runtime state.

### Storage contract

The storage provider must expose stable regular files, positioned I/O, directory rename and synchronization. While the sandbox is quiescent, runsc first tries `FICLONE` to freeze a private writable layer into a new file. If cloning is unsupported, it copies sparse data ranges. Range copies during capture and publication use `copy_file_range` with a buffered fallback. A full save after lazy restore still materializes the complete view.

Lazy reads stay on the immutable restore origin. When publishing a new root, runsc copies inherited data from the latest complete root where both generations inherit the same bytes. The origin supplies ranges beyond the previous file size, ranges previously owned by that generation's private layer, and gaps on a retry without the previous ownership map. A locally owned hole always reads as zero. The provider's descriptor contract is unchanged.

The default assumes open files survive unlink, including unlink from another storage client. Where that guarantee is unavailable, pass `--checkpoint-pin-dir=/shared/private` at launch and at restore. Use a private writable directory outside all public images and preferably on the same mount. The runtime retains private names for the origin and current head and removes them on deletion. A failed link due to unsupported links or device boundaries can require a private full copy. For a truly read-only restore mount, use the retention provider below. Do not place pin directories on that mount. Removing the private directory, replacing a mount, modifying a published inode or deleting a snapshot during restore violates this contract. A hard crash can leave temporary directories or private names requiring cleanup.

### Temporary page storage

An incremental sandbox can stage captured pages in a separate local
directory. Set `--checkpoint-page-dir=/local/scratch` when creating the
sandbox. Later checkpoint commands use the saved setting. Omit it to keep
the normal capture location.

Use a private, absolute path on a filesystem that supports `O_TMPFILE`.
Keep it mounted for the lifetime of the sandbox. Only online saves with
an existing baseline and buffered I/O use this anonymous file. The first
full capture, stopping saves, retry material and the writable filesystem
keep their usual locations. Publication still syncs the complete image.

For a bounded tmpfs, budget for the combined captured bytes of overlapping
saves, including those still assembling their images, and reserve memory
for the running sandboxes. A heavily dirtied guest can approach a full
capture. A missing directory or insufficient space can fail the save.
The runtime does not retry an exhausted tmpfs on a different filesystem.

### Standalone verification

Run on a disposable Linux test host with a static BusyBox and static C toolchain. `--work` and `--other` name existing directories. They may be on different mounts. The test checks the memory and writable layer after deleting the source, creating private branches, checkpointing before touching all pages, stopping and restoring again. Pass `--data-mount` to check a separate private file-backed tmpfs, first changing the root, then the data mount, then both. Pass `--full` with a small disposable filesystem for publication failure and retry coverage. Pass `--fanout=32` for a separate comparison of fresh and one-shot pre-created sandboxes, including a first command and an explicit prefetch measurement.

```sh
sudo timeout -k 10s 180s unshare --mount --pid --fork --mount-proc \
    python3 -B tools/incremental-memory-test/automatic.py /path/to/runsc \
    --work /local/test --other /shared/test --parent-pages=immutable
```

## Capture, publication and recovery

The same checkpoint command handles the first and subsequent saves.
Caller-managed generations, explicit parents, packed-image publication and
the Python composers have been retired. The experimental capture format
requires its original runtime pair. Drain those instances and finish pending
saves before changing binaries. Ordinary full checkpoints stay the default.

| Responsibility | Owner | Invariant |
| --- | --- | --- |
| Tracking | Sentry MemoryFile and MM | Protect dirty tracking before resuming tasks. Writes during publication belong to the next interval. |
| Capture | `checkpoint_capture.go` | Validate layout before pausing. Freeze local file ownership and RAM. The capture is private. |
| Origin and head | `boot/checkpoint_head.go` | Keep the original lazy reader even after a new head commits. Promote descriptors and the dirty epoch under one save lock. |
| Assembly | `compose.go`, `frozen_extents.go` | Use the validated logical offsets. Only proven identical physical extents skip comparison. Treat owned holes as zeroes. Never move a stopped capture's replay inputs. |
| Publication | `automatic.go` | Sync all members, manifest and staging directory. Rename the whole directory and sync the parent before committing the head. |
| Stop and retry | `automatic_stop.go`, `checkpoint_recovery.go` | Retain inputs before stopping. Replay without another save. Validate paired receipts or the existing completed image before cleanup. |

An online error before durable publication leaves the previous head valid.
An ambiguous commit reply can require the provider to retain both candidates.
Only the Sentry selects the next head. A stopping capture has no Sentry
after exit. Without a provider, runsc first tries to hard-link the open
parent pages and original filestores into the private recovery directory.
Replay checks the retained device, inode and size. When an input is already
unlinked, crosses mounts or does not support links, runsc copies the
required bytes locally **before** stopping. With a retention
provider it persists source identities and reopens validated descriptors
on retry. This distinction affects stopping latency and cold reads.

An online save consumes the private filestore manifest directly. Each
sandbox has its own online scratch directory. If the CLI exits abruptly,
the next save or root sandbox deletion reclaims that directory under the
existing state lock. Never sweep a shared scratch root by age or name.
Only the complete image needs durable publication. A stopping save persists
the inputs and arms an intent immediately before issuing the save RPC.
A retry can discard an interrupted preparation with no intent and only
empty capture files. Once armed, an interrupted request may already have
stopped the sandbox. The retry validates the paired completion receipts
and captured files, or verifies an already published image, before removing
the workspace. A retry after rename checks the manifest and member sizes at the publication path even when the provider supplies an open verification directory. If the CLI dies between arming the intent and dispatch,
missing receipts leave the outcome uncertain. Preserve the workspace for
inspection. Retrying never sends a second save in this state.

For a fragmented writable layer, runsc walks both frozen extent maps in
batches. Unavailable or uncertain mappings fall back to byte comparison.
After resume, a range copy can span small local changes between inherited
regions from the same source. The writer overlays every such change before
verification and never bridges a hole. If range copying is unavailable,
buffered reads fetch only the required ranges. The manifest counts
`root_inherited` as final logical bytes and `range_copied` as actual bytes
copied, including any that local writes subsequently replace.

The separate `checkpoint --resume-publish` command applies only to full
checkpoints with explicitly managed mounts. It rejects incremental captures
before publishing the sidecar or removing either receipt. Retry an incremental
checkpoint with the original command and the final image path.

A full snapshot of a lazy root includes the inherited data. It reads the
immutable baseline for inherited ranges and the local file for private
ranges, preserving private holes as zeroes. The regression in
[`test_shared_mmap.sh`](../filestore-poc/test_shared_mmap.sh) restores
the new full snapshot after removing its source and checks the contents
of shared mappings and the neighbours of a punched hole.

## Demand reads

* Demand loading uses the global `--restore-page-prefetch=none` with `restore --background`. The default `all`, a synchronous restore, and an explicit `wait --restore` each load all remaining pages. `--restore-map-unit=0` selects one page for demand loading on Systrap and 32 MiB for prefetch. An explicit unit is a power of two from 4096 through 1073741824 bytes. Local page reads use `--restore-io-parallelism` (default 12, range 1–128) and `--restore-io-read-size` (default 4194304, 4096-byte multiples up to 67108864). Zero selects the corresponding default.
* An external root filestore can use `restore --filestore-baseline-file=PATH` for a complete immutable file. Supply a fresh local writable root filestore with `--overlay2=root:dir=PATH,size=128M` and omit `--filestore-adopt-dir`. For create-time lazy adoption use both `--filestore-adopt-dir=DIR` and `--filestore-lazy-restore=lazy` with Systrap. For writable shared mappings see [the filestore tests](../filestore-poc/README.md).

## Read-only parent pages for Systrap fan-out

The global option `--restore-parent-pages=immutable` is an explicit contract
with the snapshot publisher. The default is `off`. Use it only with trusted,
published, complete flat images whose contents and sizes will remain immutable
until **all** restored sandboxes exit. Keep the underlying storage available.
Use read-only volumes or equivalent publisher controls. Opening a file
read-only prevents writes through that descriptor but cannot stop other host
writers. In-place mutation can change live memory and truncation can cause
SIGBUS. Restrict sharing to an appropriate trust domain given page-cache timing
side channels.

```sh
runsc --platform=systrap --checkpoint-mode=incremental \
    --restore-parent-pages=immutable --restore-page-prefetch=none \
    --restore-map-unit=65536 restore --background --detach \
    --bundle="$bundle" --image-path=/images/G2 "$dst"
```

Only tracked background demand restores with a generation and a flat
`pages.img` use this path. Shared guest mappings, existing
aliases and potentially pinned address spaces retain normal loading. Identical
file contents on different inodes do not share page-cache pages.

Systrap maps eligible private PMAs read-only directly from still-unloaded
extents. Guest stores, Sentry writes and pins break COW under the memory
manager lock and revoke stale mappings before writable access. Ownership
changes cover 64 KiB windows on single-page writes. Dirty tracking grants
write access at fault granularity. Internal reads and full-load barriers can
still materialize ranges in the private MemoryFile. The parent alias flag is
transient. A subsequent tracked checkpoint uses the normal logical offsets and
dirty epoch, including inherited pages that have only been read. Publish the
result as usual. A later restore can independently choose either policy.

### Optional retained copy sources

A trusted storage manager may retain immutable generations outside the public namespace. In this mode it must protect the lazy origin for the lifetime of the sandbox and the current head and all uncertain writes until superseded or deleted. Do not enable private checkpoint pins at the same time. Restore still receives ordinary read descriptors. The manager can offer alternate read-only copy descriptors on the destination mount at checkpoint time. The caller supplies no parent path.

Do not combine `--copy-sources` with `--checkpoint-pin-dir`. Pass `--copy-sources='{"Version":1,"Candidates":[]}'` for a first save. Each subsequent candidate has `Role` (`pages.img` or `filestore-N`), `Generation`, `Digest` (lowercase SHA-256 of the complete manifest), `Reader` and `Copier` (each an object with integer Dev, Ino and Size), and `DirFD` (an inherited, readable directory descriptor for the complete immutable runsc image on the publication mount). The provider attests the correspondence of the two views. The publisher opens the fixed member name read-only relative to that descriptor and checks the manifest against the Sentry, each descriptor against its own identity and both sizes against each other. This does not authenticate untrusted providers or make mutable files safe.

Offer the current RAM head and every original lazy filestore, when present. After an ambiguous online commit, more than one candidate RAM generation may be offered. Only the live Sentry selects the baseline. Supplied bindings are strict. Missing or stale required aliases fail before capture. Range copies use the destination-side alias. Buffered reads of inherited RAM use the head's read descriptor, including after a short copy. Stopping recovery stores the selected identities locally. Supply fresh descriptors for the same immutable files on retry, keeping both mounts stable. A caller without a retention manager omits the option and retains the ordinary single-view recovery behavior.

An optional integer `VerifyDirFD` in the version 1 object supplies the provider's verification view of this invocation's output directory. Keep that directory empty and exclusively owned. The two views must expose the same namespace with coherent visibility after sync. Before publishing, runsc syncs each composed filestore, opens the generated temporary directory and the corresponding `filestore-N` through that view without following symlinks, then checks the logical size and the original fingerprint. A failed lookup or a different fingerprint aborts publication. This permits verification on a client that never rewrites data on read. Omitting the descriptor verifies on the output file itself.

An optional `PageView` in the same object supplies ordinary reads of the selected RAM head when it was opened on the publication mount or the original read descriptor is unavailable during a stopping retry. Pass `DirFD` for that generation's immutable read directory and `File` with the read view's Dev, Ino and Size for `pages.img`. The directory must be on the same device as `VerifyDirFD`. The publisher validates the selected manifest digest, file identity and length before capture. Reopen the same generation on retry. The live sandbox retains its original descriptors, and the local receipt contains no transient descriptor numbers. Providers must upgrade runsc before sending this field because older parsers reject unknown fields.

Use a single known head with `PageView`. If several candidates are offered and the view does not match the selected one, binding fails. Clients with separate caches may need to fetch blocks recently written through the other mount. Check cold reads and storage-side maintenance before enabling this option.
