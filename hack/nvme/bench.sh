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
# profiler attributes that number to. Cargo writes `--profile bench`
# artifacts into the `release` directory.
cargo build --package 'wasm-direct-device-test' --profile bench

# Execute a program
target_dir="$(cargo metadata --format-version 1 --no-deps |
    python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')"
CMD_PREFIX='numactl -N 1 taskset -c 47 sudo -E'
${CMD_PREFIX} "${target_dir}/release/wasm-direct-device-test" "$@"

# Cleanup: resetting and removing the device unbinds its driver
"$(dirname "$0")/cleanup.sh" "$@"
