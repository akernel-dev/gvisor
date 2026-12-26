# Native layered filestore PoC

Use a state checkpoint saved with `--skip-filestore-pages` and its complete
filestore directory on a read-only JuiceFS client. Run the Systrap sandbox
with `--filestore-lazy-restore`, `--filestore-adopt-dir=BASE_DIR`, and a root
`--overlay2=root:dir=LOCAL_XFS`. Keep the base generation available for the
lifetime of the sandbox.

For tmpfs regular files the Sentry translates inherited ranges to the read-only
baseline FD. A shared writable VMA starts with a read-only translation for an
inherited page. On the first store the Sentry revokes old aliases in all
mapping spaces, copies the page to the sparse local file, then retries the
fault. A full aligned page supplied by pwrite can be installed locally
without fetching its previous contents. Partial overwrites preserve the rest
of the page. Private mappings retain guest private CoW semantics. Long-term
shared pins can materialize pages early so that their backing stays stable.
The base mapping reserves virtual address space for the logical file size.
The host accounts resident pages in the page cache as they are accessed.

To reproduce the alias check, build the guest probe with
`cc -O2 -static workload.c -o workload` and include it in the guest image.
Run `/workload seed` before saving G0. On B run `/workload aliases`.
The parent faults two inherited pages through an O_RDONLY, MAP_SHARED mapping.
A child changes one byte by a shared store and replaces the other page with
pwrite. After waitpid the parent checks every byte through the original
mapping. After saving G1 and restoring C, run `/workload aliases-verify`.
The probe exits nonzero on any mismatch.

The [automatic checkpoint tests](../incremental-memory-test/README.md)
exercise publication and repeated saves. The host composes complete images
inside runsc. This directory only tests the lower-level mapping contract.
