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


def run_test(tmp, runsc, policy):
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
            "--restore-page-prefetch=none",
            f"--restore-parent-pages={policy}"]

    def call(*args, check=True, stderr=None):
        return subprocess.run([str(runsc), f"--root={runtime}", *base, *args],
                              cwd=tmp, check=check, timeout=60, stderr=stderr)

    def wait(g, role):
        deadline = time.monotonic() + 20
        while not (control / f"ready-{g}-{role}").exists():
            if time.monotonic() > deadline:
                raise TimeoutError(f"guest failed verification at step {g}, role {role}")
            time.sleep(0.05)

    generations = set()
    cid = "source"
    try:
        call("--checkpoint-mode=incremental", "run", "--detach", cid)
        for g in range(4):
            if g:
                (control / f"step-{g}").touch()
            wait(g, 0)
            if g:
                wait(g, 1)
            capture = tmp / f"G{g}"
            args = ["checkpoint", "--compression=none", "--leave-running"]
            if g == 0:
                # Fail inside the Sentry, before a stopping capture is complete.
                # Retry on the same live process and verify its memory below.
                failed = call("checkpoint", f"--image-path={capture}", cid,
                              check=False, stderr=subprocess.PIPE)
                assert failed.returncode and b"no space left on device" in failed.stderr, failed.stderr
                assert not list(capture.iterdir()) and not list(runtime.glob(".runsc-stop-*"))
                subprocess.run(["mount", "-o", "remount,size=96M", runtime], check=True)
                print("Retrying after private capture ENOSPC", flush=True)
            if g == 2:
                # Preserve a reserved name, then force ENOSPC during publication.
                capture.mkdir()
                sidecar = capture / "runsc"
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
            image = capture / "runsc"
            info = json.loads((image / "manifest.json").read_bytes())
            generation = info["generation"]
            assert generation and generation not in generations
            generations.add(generation)
            assert not (image / "memory-delta.json").exists()
            stats = info["stats"]
            assert stats["ram_inherited"] + stats["ram_captured"] == (image / "pages.img").stat().st_size
            if g:
                # Huge-page COW can recopy 2 MiB on a single write.
                assert stats["ram_inherited"] >= 8 * 1024**2, stats
                shutil.rmtree(tmp / f"G{g - 1}")
            else:
                assert stats["ram_inherited"] == 0
            print(f"G{g}: {stats}", flush=True)
            if g in (0, 3):
                call("delete", "--force", cid)
                cid = f"restored-{g}"
                runtime = tmp / f"runtime-{cid}"
                call("restore", "--detach", "--background", f"--image-path={capture}", cid)
        (control / "step-4").touch()
        wait(4, 0)
        wait(4, 1)
    finally:
        call("delete", "--force", cid, check=False)


if __name__ == "__main__":
    for policy in ("off", "immutable"):
        print(f"parent pages: {policy}", flush=True)
        with tempfile.TemporaryDirectory(prefix="runsc-inc-") as temp:
            private = Path(temp) / "runtime-source"
            private.mkdir()
            subprocess.run(["mount", "-t", "tmpfs", "-o", "size=128k", "tmpfs", private], check=True)
            try:
                run_test(Path(temp), Path(sys.argv[1]).resolve(), policy)
            finally:
                subprocess.run(["umount", "-R", private], check=True)
