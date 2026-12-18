# Copyright 2026 The gVisor Authors.
# SPDX-License-Identifier: Apache-2.0
"""Encode a local test image as a v1 index with one raw pack."""

import struct
import sys
from pathlib import Path


def write_index(source, directory):
    header = struct.Struct("<8sIIQ8x")
    entry = struct.Struct("<HHIQQ")
    size = source.stat().st_size
    assert size % 4096 == 0
    zero = bytes(4096)
    count = 0
    with source.open("rb") as data, (directory / "index").open("wb") as index, (directory / "pack").open("wb") as pack:
        index.write(header.pack(b"AKPGIDX1", 1, 4096, size // 4096))
        pack.write(header.pack(b"AKPACK01", 1, 4096, 0))
        while page := data.read(4096):
            if page == zero:
                index.write(entry.pack(0xffff, 1, 0, 0, 0))
            else:
                index.write(entry.pack(0, 0, 4096, pack.tell(), 0))
                pack.write(page)
                count += 1
        pack.seek(0)
        pack.write(header.pack(b"AKPACK01", 1, 4096, count))


if __name__ == "__main__":
    write_index(Path(sys.argv[1]), Path(sys.argv[2]))
