# Systrap incremental checkpoint acceptance

Build a local release with its matching helpers, then run the test as root in a private mount and PID namespace. It requires a C compiler with static libc and pthread support.

```sh
bazel build //:release
sudo timeout -k 10s 180s unshare --mount --pid --fork --mount-proc \
    python3 -B tools/incremental-memory-test/test.py bazel-bin/release/runsc
```

The test saves G0, starts a fresh sandbox with a separate runtime root from a published G0 page index, captures G1 through G3 while the guest continues running, then restores the published G3 in another sandbox. At G2 it forces a write failure on a small tmpfs, checks that the failed attempt removed every file it created, unmounts immediately, and retries in the same directory against G1. A pre-existing sidecar is also checked for preservation. The parent and child processes check every byte of their private mappings, including pages written through guest stores and pipe reads.

## Calling runsc from a publisher

Pass `--platform=systrap --memory-dirty-tracking=write-protect` before the subcommand on creation, restore and tracked checkpoint invocations. The default tracking mode is `off`. Device DMA through NVProxy, TPUProxy or RDMAProxy is incompatible with software dirty tracking.

```sh
runsc --platform=systrap --memory-dirty-tracking=write-protect checkpoint \
    --compression=none --leave-running --memory-generation=G0 --image-path="$capture0" "$src"

# The publisher produces the immutable split G0 image and stages it on the destination.
runsc --platform=systrap --memory-dirty-tracking=write-protect --restore-page-prefetch=none restore \
    --background --detach --bundle="$bundle" --memory-generation=G0 --image-path="$published0" \
    --pages-index="$published0/index" --pages-pack="$published0/pack" "$dst"

runsc --platform=systrap --memory-dirty-tracking=write-protect checkpoint \
    --compression=none --leave-running --memory-generation=G1 --memory-parent=G0 \
    --image-path="$capture1" "$dst"
```

* Give each successful checkpoint a unique `--memory-generation`. Use its immediate predecessor as `--memory-parent`. A missing or mismatched parent produces a full capture with no parent in the manifest. Repeat with G2/G1 and G3/G2.
* Each capture has a `memory-delta.json` manifest. Its inherited runs use byte offsets into the **logical** parent pages stream. Fill the gaps from the packed local `pages.img` in order and retain the trailing bytes, including private memory files. Publish `checkpoint.img` and `pages_meta.img` with either the complete logical `pages.img` or its equivalent immutable index and packs in a separate directory. The capture directory is rejected by restore.
* `checkpoint --skip-cold-pages` defaults to true for tracked captures. False drains pending pages before capture. Clean parent pages remain eligible for inheritance in both modes.
* `restore --memory-generation` binds the published split memory image to the ID used by future checkpoints. Use `--pages-index=PATH` with a repeated `--pages-pack=PATH` per pack in index order. Omit both for a complete logical `pages.img`. Index and generation inputs use local staged files. An indexed image still needs `pages_meta.img`.
* Demand loading uses the global `--restore-page-prefetch=none` with `restore --background`. The default `all`, a synchronous restore, and an explicit `wait --restore` each load all remaining pages. `--restore-map-unit=0` selects one page for demand loading on Systrap and 32 MiB for prefetch. An explicit unit is a power of two from 4096 through 1073741824 bytes. Local page reads use `--restore-io-parallelism` (default 12, range 1–128) and `--restore-io-read-size` (default 4194304, 4096-byte multiples up to 67108864). Zero selects the corresponding default.
* An external root filestore can use `restore --filestore-baseline-file=PATH` for a complete immutable file, or `--filestore-index=PATH` with repeated `--filestore-pack=PATH` in index order. These modes need a fresh local writable root filestore, e.g. global `--overlay2=root:dir=PATH,size=128M`. They are mutually exclusive with create-time `--filestore-adopt-dir`. For create-time lazy adoption use both `--filestore-adopt-dir=DIR` and `--filestore-lazy-restore=lazy` with Systrap. For XFS checkpoint and publication see [the filestore tests](../filestore-poc/README.md).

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
`pages.img` use this path. Indexed packs, shared guest mappings, existing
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
