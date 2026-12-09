#!/usr/bin/env python3
# Copyright 2026 The gVisor Authors.
# SPDX-License-Identifier: Apache-2.0
"""Run as root in a private mount namespace, passing the candidate runsc path."""

import json
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from cas_fixture import write_index


def publish(capture, parent, generation):
    side = json.loads((capture / "memory-delta.json").read_text())
    assert side["generation"] == f"G{generation}"
    assert side.get("parent") == (f"G{generation - 1}" if generation else None)
    packed = (capture / "pages.img").read_bytes()
    logical = bytearray()
    cursor = 0
    runs = side.get("inherited", [])
    if generation:
        inherited = sum(run["length"] for run in runs)
        # Huge-page COW can recopy a full 2 MiB extent on a single write.
        assert inherited >= 8 * 1024**2, (generation, inherited, len(packed), side["main_logical_bytes"])
    for run in runs:
        n = run["out_logical_off"] - len(logical)
        off, length = run["parent_pages_off"], run["length"]
        assert 0 <= n <= len(packed) - cursor and off + length <= len(parent)
        logical.extend(packed[cursor : cursor + n])
        cursor += n
        logical.extend(parent[off : off + length])
    logical.extend(packed[cursor:])
    assert len(logical) >= side["main_logical_bytes"]
    directory = capture.with_name("published-" + capture.name)
    directory.mkdir()
    for name in ("checkpoint.img", "pages_meta.img"):
        shutil.copyfile(capture / name, directory / name)
    if generation:
        (directory / "pages.img").write_bytes(logical)
    else:
        # Encode G0 as a published one-pack CAS image for restore on node B.
        write_index(capture / "pages.img", directory)
    print(f"G{generation}: {len(packed)} packed bytes, {len(logical)} logical bytes", flush=True)
    return directory, logical


def run_test(tmp, runsc):
    fs, control = tmp / "rootfs", tmp / "control"
    (fs / "control").mkdir(parents=True)
    control.mkdir()
    subprocess.run(["cc", "-static", "-pthread", "-O2", Path(__file__).with_name("workload.c"),
                    "-o", fs / "workload"], check=True)
    spec = {
        "ociVersion": "1.0.2",
        "root": {"path": "rootfs", "readonly": True},
        "process": {"terminal": False, "user": {"uid": 0, "gid": 0},
                    "args": ["/workload"], "cwd": "/"},
        "mounts": [{"destination": "/control", "source": str(control),
                    "type": "bind", "options": ["bind", "rw"]}],
        "linux": {"namespaces": [{"type": n} for n in ("pid", "mount", "ipc", "uts", "network")]},
    }
    (tmp / "config.json").write_text(json.dumps(spec))
    runtime = tmp / "runtime-source"
    base = ["--platform=systrap", "--network=none",
            "--ignore-cgroups", "--gofer-network-namespace=new", "--host-settings=ignore", "--file-access-mounts=shared",
            "--memory-dirty-tracking=write-protect", "--restore-page-prefetch=none"]

    def call(*args, check=True):
        return subprocess.run([str(runsc), f"--root={runtime}", *base, *args], cwd=tmp, check=check, timeout=60)

    def wait(g, role):
        deadline = time.monotonic() + 20
        while not (control / f"ready-{g}-{role}").exists():
            if time.monotonic() > deadline:
                raise TimeoutError(f"guest failed verification at step {g}, role {role}")
            time.sleep(0.05)

    parent = b""
    cid = "source"
    try:
        call("run", "--detach", cid)
        for g in range(4):
            if g:
                (control / f"step-{g}").touch()
            wait(g, 0)
            if g:
                wait(g, 1)
            capture = tmp / f"G{g}"
            args = ["checkpoint", "--compression=none", "--leave-running", f"--memory-generation=G{g}"]
            if g:
                args.append(f"--memory-parent=G{g - 1}")
            if g == 2:
                # Force a checkpoint write error after the RPC owns its files.
                capture.mkdir()
                sidecar = capture / "memory-delta.json"
                sidecar.write_bytes(b"existing")
                assert call(*args, f"--image-path={capture}", cid, check=False).returncode
                assert list(capture.iterdir()) == [sidecar] and sidecar.read_bytes() == b"existing"
                sidecar.unlink()
                subprocess.run(["mount", "-t", "tmpfs", "-o", "size=8k", "tmpfs", capture], check=True)
                try:
                    assert call(*args, f"--image-path={capture}", cid, check=False).returncode
                    assert not list(capture.iterdir()), list(capture.iterdir())
                finally:
                    subprocess.run(["umount", capture], check=True)
            call(*args, f"--image-path={capture}", cid)
            image, parent = publish(capture, parent, g)
            if g in (0, 3):
                call("delete", "--force", cid)
                cid = f"restored-{g}"
                runtime = tmp / f"runtime-{cid}"
                packs = [f"--pages-index={image}/index", f"--pages-pack={image}/pack"] if not g else []
                call("restore", "--detach", "--background", f"--memory-generation=G{g}",
                     f"--image-path={image}", *packs, cid)
        (control / "step-4").touch()
        wait(4, 0)
        wait(4, 1)
    finally:
        call("delete", "--force", cid, check=False)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="runsc-inc-") as temp:
        run_test(Path(temp), Path(sys.argv[1]).resolve())
