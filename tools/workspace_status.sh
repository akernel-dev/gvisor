#!/bin/bash

# Copyright 2018 The gVisor Authors.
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

set -euo pipefail

# The STABLE_ prefix will trigger a re-link if it changes.
release_tag="${RELEASE_TAG:-}"
release_tag="${release_tag#"${release_tag%%[![:space:]]*}"}"
release_tag="${release_tag%"${release_tag##*[![:space:]]}"}"
if [[ -n "${release_tag}" ]]; then
  if [[ "${release_tag}" =~ [[:space:][:cntrl:]] ]]; then
    echo "invalid RELEASE_TAG: must not contain whitespace or control characters" >&2
    exit 1
  fi
  printf 'STABLE_VERSION %s\n' "${release_tag}"
  exit 0
fi

echo STABLE_VERSION "$(git describe --always --tags --exclude 'release-*-staging' --abbrev=12 --dirty 2>/dev/null || echo 0.0.0)"
