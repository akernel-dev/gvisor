# Systrap incremental checkpoint acceptance

Build a local release with its matching helpers, then run the test as root in a private mount and PID namespace. It requires a C compiler with static libc and pthread support.

```sh
bazel build //:release
sudo timeout -k 10s 180s unshare --mount --pid --fork --mount-proc \
    python3 -B tools/incremental-memory-test/test.py bazel-bin/release/runsc
```

The test runs once with ordinary paging and once with immutable parent sharing. Each run saves G0, starts a fresh sandbox with a separate runtime root from a complete G0 `pages.img`, captures G1 through G3 while the guest continues running, then restores the published G3 in another sandbox. At G2 it forces a write failure on a small tmpfs, checks that the failed attempt removed every file it created, unmounts immediately, and retries in the same directory against G1. A pre-existing sidecar is also checked for preservation. The parent and child processes check every byte of their private mappings, including pages written through guest stores and pipe reads.

## Automatic checkpoints

Select automatic tracking when creating a Systrap sandbox. The default policy is still `full`. These examples assume a matching runtime bundle, compatible OCI bundles, a private writable directory per instance and an immutable lower filesystem. Use absolute paths.

```sh
runsc --platform=systrap --checkpoint-mode=auto --filestore-parent-mountns=true \
    --overlay2=root:dir=/local/a,size=128M run --bundle=/bundle --detach A
runsc checkpoint --leave-running --image-path=/images/G0 A
runsc checkpoint --leave-running --image-path=/images/G1 A
runsc --platform=systrap --filestore-parent-mountns=true --overlay2=root:dir=/local/b,size=128M \
    restore --bundle=/bundle --background --detach --image-path=/images/G1 B
runsc checkpoint --leave-running --image-path=/images/G2 B
```

Restore detects the image format before creating a new sandbox. For a previously created instance, supply `--checkpoint-mode=auto` to `create`. The mode enables write protection and defaults to demand paging. For trusted immutable data, `--restore-parent-pages=immutable` enables read-only mappings with copy on write during background restore. Use `wait --restore` separately if forced prefetch is desired.

Each output has a complete `runsc/` directory with a manifest, state, split page metadata, flat pages and optionally a root filestore. A single directory rename publishes the image after file and directory sync. Treat published files as immutable and use a fresh destination for every capture. The caller owns the output path exclusively for the operation. An image has no parent path or reference to another image. Deleting another generation is safe. After a successful restore, deleting the source directory is safe under the retention contract below. This format is experimental and requires matching binaries. The overlay contract currently supports a single root filestore or memory-only save, with uncompressed state and no separate filesystem checkpoints.

The Sentry retains open references to the immutable restore origin and committed tracking head. Dirty tracking advances only after publication. Write protection also records writes between capture and commit. A failed online publication retains the old generation. A stopping checkpoint saves the required inputs to a private recovery directory before stopping. Retry a failed publication with the same checkpoint command and instance, using an empty destination if the original storage is full. Keep the runtime state and private workspace until recovery completes. An incomplete capture without a complete sidecar or usable receipts may require intervention. Never discard a pending stopping capture by deleting the runtime state.

### Storage contract

The storage provider must expose stable regular files, positioned I/O, directory rename and synchronization. No filesystem type is selected by runsc. The private capture uses a frozen clone or a copy while the sandbox is quiescent. Composition tries range clones, `copy_file_range` and buffered copying. Logical sparse data ranges in the manifest avoid reading whole sparse origins on providers that report all ranges as data. Only the frozen upper can supply a locally owned page, including a zeroed or punched-out page.

The default assumes open files survive unlink, including unlink from another storage client. Where that guarantee is unavailable, pass `--checkpoint-pin-dir=/shared/private` at launch and at restore. Use a private writable directory outside all public images and preferably on the same mount. The runtime retains private names for the origin and current head and removes them on deletion. A failed link due to unsupported links or device boundaries can require a private full copy. Removing the private directory, replacing a mount, modifying a published inode or deleting a snapshot during restore violates this contract. A hard crash can leave temporary directories or private names requiring cleanup.

### Standalone verification

Run on a disposable Linux test host with a static BusyBox and static C toolchain. `--work` and `--other` name existing directories. They may be on different mounts. The test checks the memory and writable layer after deleting the source, creating private branches, checkpointing before touching all pages, stopping and restoring again. Pass `--full` with a small disposable filesystem for publication failure and retry coverage. Pass `--fanout=32` for a separate comparison of fresh and one-shot pre-created sandboxes, including a first command and an explicit prefetch measurement.

```sh
sudo timeout -k 10s 180s unshare --mount --pid --fork --mount-proc \
    python3 -B tools/incremental-memory-test/automatic.py /path/to/runsc \
    --work /local/test --other /shared/test --parent-pages=immutable
```

## Calling runsc from a publisher

Pass `--platform=systrap --memory-dirty-tracking=write-protect` before the subcommand on creation, restore and tracked checkpoint invocations. The default tracking mode is `off`. Device DMA through NVProxy, TPUProxy or RDMAProxy is incompatible with software dirty tracking.

```sh
runsc --platform=systrap --memory-dirty-tracking=write-protect checkpoint \
    --compression=none --leave-running --memory-generation=G0 --image-path="$capture0" "$src"

# The publisher produces the immutable split G0 image and stages it on the destination.
runsc --platform=systrap --memory-dirty-tracking=write-protect --restore-page-prefetch=none restore \
    --background --detach --bundle="$bundle" --memory-generation=G0 --image-path="$published0" "$dst"

runsc --platform=systrap --memory-dirty-tracking=write-protect checkpoint \
    --compression=none --leave-running --memory-generation=G1 --memory-parent=G0 \
    --image-path="$capture1" "$dst"
```

* Give each successful checkpoint a unique `--memory-generation`. Use its immediate predecessor as `--memory-parent`. A missing or mismatched parent produces a full capture with no parent in the manifest. Repeat with G2/G1 and G3/G2.
* Each capture has a `memory-delta.json` manifest. Its inherited runs use byte offsets into the **logical** parent pages stream. Fill the gaps from the packed local `pages.img` in order and retain the trailing bytes, including private memory files. Publish `checkpoint.img` and `pages_meta.img` with the complete logical `pages.img` in a separate directory. The capture directory is rejected by restore.
* `checkpoint --skip-cold-pages` defaults to true for tracked captures. False drains pending pages before capture. Clean parent pages remain eligible for inheritance in both modes.
* `restore --memory-generation` binds the published split memory image to the ID used by future checkpoints.
* Demand loading uses the global `--restore-page-prefetch=none` with `restore --background`. The default `all`, a synchronous restore, and an explicit `wait --restore` each load all remaining pages. `--restore-map-unit=0` selects one page for demand loading on Systrap and 32 MiB for prefetch. An explicit unit is a power of two from 4096 through 1073741824 bytes. Local page reads use `--restore-io-parallelism` (default 12, range 1–128) and `--restore-io-read-size` (default 4194304, 4096-byte multiples up to 67108864). Zero selects the corresponding default.
* An external root filestore can use `restore --filestore-baseline-file=PATH` for a complete immutable file. Supply a fresh local writable root filestore with `--overlay2=root:dir=PATH,size=128M` and omit `--filestore-adopt-dir`. For create-time lazy adoption use both `--filestore-adopt-dir=DIR` and `--filestore-lazy-restore=lazy` with Systrap. For XFS checkpoint and publication see [the filestore tests](../filestore-poc/README.md).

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
runsc --platform=systrap --memory-dirty-tracking=write-protect \
    --restore-parent-pages=immutable --restore-page-prefetch=none \
    --restore-map-unit=65536 restore --background --detach \
    --bundle="$bundle" --memory-generation=G2 --image-path="$published2" "$dst"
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

A trusted storage manager may retain immutable generations outside the public namespace. In this mode it must protect the lazy origin for the lifetime of the sandbox and the current head and all uncertain writes until superseded or deleted. Do not enable private checkpoint pins at the same time. Restore still receives ordinary read descriptors. The manager can offer alternate read-only copy descriptors on the destination mount at checkpoint time. No parent argument is accepted or required.

Pass `--copy-sources='{"Version":1,"Candidates":[]}'` for a first save. Each subsequent candidate has `Role` (pages.img or filestore-0), `Generation`, `Digest` (lowercase SHA-256 of the complete manifest), `Reader` and `Copier` (each an object with integer Dev, Ino and Size), and `DirFD` (an inherited, readable directory descriptor for the complete immutable runsc image on the publication mount). The provider attests the correspondence of the two views. The publisher opens the fixed member name read-only relative to that descriptor and checks the manifest against the Sentry, each descriptor against its own identity and both sizes against each other. This does not authenticate untrusted providers or make mutable files safe.

Offer the current RAM head and the original lazy root, when present. After an ambiguous online commit, more than one candidate RAM generation may be offered. Only the live Sentry selects the baseline. Supplied bindings are strict. Missing or stale required aliases fail before capture. Only publication copies use the new files. Clone, range-copy and buffered fallbacks remain available. Stopping recovery stores the selected identities locally. Supply fresh descriptors for the same immutable files on retry, keeping both mounts stable. A caller without a retention manager omits the option and retains the ordinary single-view recovery behavior.

An optional integer `VerifyDirFD` in the version 1 object supplies the provider's verification view of this invocation's output directory. Keep that directory empty and exclusively owned. The two views must expose the same namespace with coherent visibility after sync. Before publishing, runsc syncs the composed root, opens the generated temporary directory and filestore-0 through that view without following symlinks, then checks the logical size and the original fingerprint. A failed lookup or a different fingerprint aborts publication. This permits verification on a client that never rewrites data on read. Omitting the descriptor verifies on the output file itself.
