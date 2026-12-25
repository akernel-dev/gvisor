#!/bin/bash

# Copyright 2026 The gVisor Authors.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# Requires root, a static busybox, jq, and mkfs.erofs. Run directly with
# "sudo bash tools/runsc-erofs-restore-test.sh /path/to/release/runsc".
set -euo pipefail

runsc=$(realpath "${1:?expected a runsc executable}")
work=$(mktemp -d)
cid="erofs-${work##*.}"
runtime() {
  "$runsc" --root="$work/state" --platform=systrap --network=none \
    --ignore-cgroups --host-settings=ignore --restore-spec-validation=enforce "$@"
}
cleanup() {
  runtime delete --force "$cid" >/dev/null 2>&1 || true
  # runsc may pin a shared network namespace below its private state root.
  if mountpoint -q "$work/state/null-netns"; then
    umount "$work/state/null-netns"
  fi
  rm -rf "$work"
}
trap cleanup EXIT
cd "$work"
mkdir -p rootfs/{data,tmp,dev,proc,sys} files checkpoint
cp "$(command -v busybox)" rootfs/busybox

write_spec() {
  jq -n --arg source "$1" --arg type "$2" --argjson options "$3" '{
    ociVersion: "1.0.2", root: {path: "rootfs", readonly: true},
    process: {args: ["/busybox", "sleep", "600"], cwd: "/", user: {uid: 0, gid: 0}},
    mounts: [
      {destination: "/tmp", type: "tmpfs", source: "tmpfs"},
      {destination: "/data", type: $type, source: $source, options: $options}
    ],
    linux: {namespaces: ["pid","mount","ipc","uts","network"] | map({type: .})}
  }' > config.json
}

echo old > files/version
mkfs.erofs --quiet -U 00000000-0000-4000-8000-000000000001 old.img files
write_spec "$work/old.img" erofs '["ro"]'
runtime run --bundle="$work" --detach "$cid"
runtime exec "$cid" /busybox sh -c '/busybox cat /data/version > /tmp/saved'
runtime checkpoint --image-path="$work/checkpoint" "$cid"
runtime delete --force "$cid"

# Remove the checkpoint-time source so reopening the old pathname cannot pass.
cp old.img relocated.img
rm old.img
restore() {
  runtime restore --bundle="$work" --image-path="$work/checkpoint" --detach "$cid"
}
write_spec "$work/relocated.img" erofs '["ro"]'
restore
runtime exec "$cid" /busybox sh -c \
  'test "$(/busybox cat /tmp/saved)" = old && test "$(/busybox cat /data/version)" = old'
runtime delete --force "$cid"
echo "PASS: restored checkpoint state and EROFS data from a relocated image"

expect_rejection() {
  local description=$1 diagnostic=$2
  if restore > restore.log 2>&1; then
    echo "Unexpected restore success: $description" >&2
    exit 1
  fi
  if ! grep -Fq "$diagnostic" restore.log; then
    cat restore.log >&2
    echo "Missing restore diagnostic: $diagnostic" >&2
    exit 1
  fi
  echo "PASS: rejected $description ($diagnostic)"
}

# A distinct UUID guarantees a different superblock, independently of clock
# resolution. Restore compares superblocks, so this case tests that boundary.
echo new > files/version
mkfs.erofs --quiet -U 00000000-0000-4000-8000-000000000002 new.img files
write_spec "$work/new.img" erofs '["ro"]'
expect_rejection "different EROFS superblock" "superblock mismatch detected on restore"

write_spec "$work/relocated.img" tmpfs '["ro"]'
expect_rejection "changed mount type" '"Mounts" does not match'

write_spec "$work/relocated.img" erofs '["ro","noexec"]'
expect_rejection "changed mount options" '"Mounts" does not match'
