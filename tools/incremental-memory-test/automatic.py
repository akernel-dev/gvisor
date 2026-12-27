#!/usr/bin/env python3
# Copyright 2026 The gVisor Authors.
# SPDX-License-Identifier: Apache-2.0
"""Standalone CLI acceptance. Run in a disposable mount and PID namespace."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
import threading

HERE = Path(__file__).resolve().parent


def run(args, tmp, other):
    fs, control = tmp / "rootfs", tmp / "control"
    (fs / "control").mkdir(parents=True)
    control.mkdir()
    shutil.copyfile(shutil.which("busybox"), fs / "busybox")
    (fs / "busybox").chmod(0o755)
    subprocess.run(["cc", "-static", "-pthread", "-O2", HERE / "workload.c",
                    "-o", fs / "workload"], check=True)
    spec = {
        "ociVersion": "1.0.2",
        "root": {"path": "rootfs", "readonly": args.memory_only},
        "process": {"terminal": False, "user": {"uid": 0, "gid": 0},
                    "args": ["/workload"], "cwd": "/"},
        "mounts": [{"destination": "/control", "source": str(control),
                    "type": "bind", "options": ["bind", "rw"]}],
        "linux": {"namespaces": [{"type": n} for n in ("pid", "mount", "ipc", "uts", "network")]},
    }
    if args.data_mount:
        (fs / "data").mkdir()
        source = tmp / "mount"
        source.mkdir()
        spec["mounts"].append({"destination": "/data", "source": str(source),
                               "type": "bind", "options": ["rbind", "rw"]})
        attrs = {"source": str(source), "type": "tmpfs", "share": "container",
                 "filestore": "anonymous", "options": "rw,size=134217728"}
        spec["annotations"] = {f"dev.gvisor.spec.mount.data.{k}": v
                               for k, v in attrs.items()}
    (tmp / "config.json").write_text(json.dumps(spec))
    base = [str(args.runsc), "--platform=systrap", "--network=none",
            "--ignore-cgroups", "--gofer-network-namespace=new", "--host-settings=ignore",
            "--file-access-mounts=shared", "--filestore-parent-mountns=true",
            f"--restore-parent-pages={args.parent_pages}"]
    active = set()

    def call(cid, *cmd, check=True):
        live = tmp / f"live-{cid}"
        live.mkdir(exist_ok=True)
        flags = [*base, f"--root={tmp}/runtime-{cid}"]
        if cmd[0] in ("run", "create"):
            flags.append("--checkpoint-mode=incremental")
        if args.pins:
            flags.append(f"--checkpoint-pin-dir={args.pins}")
        if not args.memory_only:
            flags.append(f"--overlay2=root:dir={live},size=128M")
        return subprocess.run([*flags, *cmd], check=check, cwd=tmp,
                              stdin=subprocess.DEVNULL)

    def delete(cid):
        call(cid, "delete", "--force", cid)
        active.remove(cid)

    def execute(cid, cmd):
        call(cid, "exec", cid, "/busybox", "sh", "-ec", cmd)

    def wait(g):
        for role in range(2 if g else 1):
            deadline = time.monotonic() + 15
            while not (control / f"ready-{g}-{role}").exists():
                if time.monotonic() > deadline:
                    raise RuntimeError(f"guest memory mismatch at {g}/{role}")
                time.sleep(0.02)

    def snapshot(cid, dest, stop=False, first=False):
        flags = [] if stop else ["--leave-running"]
        call(cid, "checkpoint", *flags, f"--image-path={dest}", cid)
        info = json.loads((dest / "runsc/manifest.json").read_text())
        stats = info["stats"]
        print(f"{dest.name}: {stats}", flush=True)
        assert not (dest / "runsc/memory-delta.json").exists()
        assert stats["ram_captured"] + stats["ram_inherited"] == info["pages_bytes"]
        if not first:
            assert stats["ram_inherited"] >= 8 * 1024**2
        assert info["version"] == 2
        paths = [] if args.memory_only else ["/"]
        if args.data_mount:
            paths.append("/data")
        stores = info["filestores"]
        assert [s["resource_path"] for s in stores] == paths
        for i, store in enumerate(stores):
            assert store["file"] == f"filestore-{i}" and "delta" not in store
            assert (dest / "runsc" / store["file"]).stat().st_size == store["size_bytes"]
        if args.data_mount:
            print(f"{dest.name}: {[(s['resource_path'], s['written'], s['inherited']) for s in stores]}",
                  flush=True)
            if not first:
                assert all(s["inherited"] > 0 for s in stores)
            if dest.name in ("G0", "G1", "G3"):
                assert stores[0]["written"] > 0
            if dest.name in ("G0", "G2", "G3"):
                assert stores[1]["written"] > 0
        return stats

    def restore(cid, src, value, precreate=False, data_value="alpha"):
        active.add(cid)
        if precreate:
            call(cid, "create", cid)
        t0 = time.monotonic_ns()
        call(cid, "restore", "--detach", "--background", f"--image-path={src}", cid)
        t1 = time.monotonic_ns()
        execute(cid, "test -x /workload" if args.memory_only else
                f'test "$(/busybox cat /marker)" = {value}')
        t2 = time.monotonic_ns()
        if args.data_mount:
            execute(cid, f'test "$(/busybox cat /data/marker)" = {data_value}')
        if args.fanout:
            return {"id": cid, "restore_ms": (t1-t0)/1e6, "first_exec_ms": (t2-t0)/1e6}
        print(f"{cid}: restore_ms={(t1-t0)/1e6:.2f} first_exec_ms={(t2-t0)/1e6:.2f}", flush=True)

    def fanout(src):
        # Keep creation and forced prefetch outside the restore-to-exec clock.
        count = args.fanout
        ids = [f"probe{i:04}" for i in range(count)]

        def wave(fn):
            barrier = threading.Barrier(count)
            def task(cid):
                barrier.wait(60)
                start = time.monotonic_ns()
                values = fn(cid)
                return {"id": cid, "ms": (time.monotonic_ns() - start) / 1e6,
                        **(values if isinstance(values, dict) else {})}
            with ThreadPoolExecutor(count) as pool:
                return list(pool.map(task, ids))

        for prepared in (False, True, True, False):
            active.update(ids)
            launch = wave(lambda cid: call(cid, "create", cid)) if prepared else []
            times = wave(lambda cid: restore(cid, src, "alpha"))
            prefetch = wave(lambda cid: call(cid, "wait", "--restore", cid))
            wave(delete)
            print(json.dumps({"prepared": prepared, "count": count,
                              "create": launch, "times": times, "wait": prefetch}), flush=True)

    try:
        active.add("A")
        call("A", "run", "--detach", "A")
        wait(0)
        if not args.memory_only:
            execute("A", "echo alpha >/marker")
        if args.data_mount:
            execute("A", "/busybox cp /busybox /immutable && "
                    "/busybox cp /busybox /data/immutable && echo alpha >/data/marker")
        g0 = tmp / "G0"
        snapshot("A", g0, first=True)
        if args.fanout:
            delete("A")
            fanout(g0)
            return
        (control / "step-1").touch()
        wait(1)
        if not args.memory_only:
            execute("A", "echo beta >/marker")
        g1 = other / "G1"
        if args.full:
            failed = call("A", "checkpoint", "--leave-running",
                          f"--image-path={args.full}/online", "A", check=False)
            assert failed.returncode and not (args.full / "online/runsc").exists()
        snapshot("A", g1)
        # A failed duplicate must leave the committed image untouched.
        assert call("A", "checkpoint", "--leave-running", f"--image-path={g1}",
                    "A", check=False).returncode
        delete("A")
        shutil.rmtree(g0)
        restore("B", g1, "beta")
        restore("C", g1, "beta", precreate=True)
        shutil.rmtree(g1)
        g1.mkdir()
        (g1 / "pages.img").write_bytes(b"unrelated")
        if args.data_mount:
            # G1 changed only the root, G2 changes only the data mount.
            execute("C", "echo fork >/marker && echo fork >/data/marker")
            execute("B", 'test "$(/busybox cat /marker)" = beta && '
                    'test "$(/busybox cat /data/marker)" = alpha && echo gamma >/data/marker')
            execute("C", 'test "$(/busybox cat /data/marker)" = fork')
        elif not args.memory_only:
            execute("B", "echo gamma >/marker")
            execute("C", 'test "$(/busybox cat /marker)" = beta')
        delete("C")
        g2 = tmp / "G2"
        # Checkpoint before the guest verifies (and touches) all inherited pages.
        snapshot("B", g2)
        if args.data_mount:
            restore("E", g2, "beta", data_value="gamma")
            execute("E", "/busybox cmp /busybox /data/immutable && /busybox cmp /busybox /immutable")
            delete("E")
        shutil.rmtree(g2)
        (control / "step-2").touch()
        wait(2)
        if not args.memory_only:
            execute("B", "echo delta >/marker")
        if args.data_mount:
            execute("B", "echo delta >/data/marker")
        g3 = other / "G3"
        if args.full:
            failed = call("B", "checkpoint", f"--image-path={args.full}/stop", "B", check=False)
            assert failed.returncode and not (args.full / "stop/runsc").exists()
        snapshot("B", g3, stop=True)
        delete("B")
        restore("D", g3, "delta", data_value="delta")
        shutil.rmtree(g3)
        if args.data_mount:
            execute("D", "/busybox cmp /busybox /data/immutable && /busybox cmp /busybox /immutable")
        for step in (3, 4):
            (control / f"step-{step}").touch()
            wait(step)
        print("PASS automatic RAM and filestore checkpoint", flush=True)
    finally:
        for cid in list(active):
            call(cid, "delete", "--force", cid, check=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("runsc", type=Path)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--other", type=Path, required=True)
    parser.add_argument("--fanout", type=int, default=0,
                        help="compare cold launches with one-shot pre-created sandboxes")
    parser.add_argument("--full", type=Path, help="tiny disposable filesystem for ENOSPC")
    parser.add_argument("--pins", type=Path, help="optional private directory")
    layout = parser.add_mutually_exclusive_group()
    layout.add_argument("--memory-only", action="store_true")
    layout.add_argument("--data-mount", action="store_true",
                        help="also checkpoint a private disk-backed tmpfs at /data")
    parser.add_argument("--parent-pages", choices=["off", "immutable"], default="off")
    options = parser.parse_args()
    options.runsc = options.runsc.resolve()
    with tempfile.TemporaryDirectory(dir=options.work.resolve()) as w, tempfile.TemporaryDirectory(dir=options.other.resolve()) as o:
        run(options, Path(w), Path(o))
