#!/usr/bin/env bash
# Copyright (c) 2025 Ho Kim (ho.kim@ulagbulag.io). All rights reserved.
# Use of this source code is governed by a GPL-3-style license that can be
# found in the LICENSE file.

# Prohibit errors
set -e -o pipefail

# Setup
"$(dirname "$0")/setup.sh" "$@"

# Build the program with `bench`, the profile of every benchmark binary: it
# inherits `release` and sets opt-level = 3, lto = "fat", debug = true and
# strip = false, so the binary that produces a number carries the symbols a
# profiler attributes that number to. The build names the executable it
# writes on its JSON message stream.
program="$(cargo build --package 'wasm-direct-device-bench' --profile bench \
    --message-format=json-render-diagnostics |
    jq -r 'select(.executable != null) | .executable')"

# Execute a program
CMD_PREFIX='numactl -N 1 taskset -c 47 sudo -E'
${CMD_PREFIX} "${program}" "$@"

# Cleanup: resetting and removing the device unbinds its driver
"$(dirname "$0")/cleanup.sh" "$@"
