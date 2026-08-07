#!/usr/bin/env bash
# Copyright (c) 2026 Ho Kim (ho.kim@ulagbulag.io). All rights reserved.
# Use of this source code is governed by a GPL-3-style license that can be
# found in the LICENSE file.

set -e -o pipefail

SCRIPT_DIR="$(realpath "$(dirname "${BASH_SOURCE[0]}")")"
TOOL="$("${SCRIPT_DIR}/bootstrap.sh")"

if [ "$#" -eq 0 ]; then
    echo 'Error: PolyASM runner requires a bytecode artifact' >&2
    exit 64
fi

ARTIFACT="$1"
shift
exec "${TOOL}" run "${ARTIFACT}" "$@"
