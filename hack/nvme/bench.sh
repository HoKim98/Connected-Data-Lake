#!/usr/bin/env bash
# Copyright (c) 2025 Ho Kim (ho.kim@ulagbulag.io). All rights reserved.
# Use of this source code is governed by a GPL-3-style license that can be
# found in the LICENSE file.

# Prehibit errors
set -e -o pipefail

# Setup
"$(dirname "$0")/setup.sh" ${@:1}

# Build a program
cargo build --package 'wasm-direct-device-test' --profile production

# Execute a program
CMD_PREFIX='numactl -N 1 taskset -c 47 sudo -E'
${CMD_PREFIX} ./target/production/wasm-direct-device-test ${@:1}

# Unbind the driver
echo "(null)" | sudo tee "${device}/driver_override" >/dev/null
echo "${addr}" | sudo tee "${driver}/unbind" >/dev/null
until [ ! -L "${device}/driver" ]; do sleep 0.01; done

# Cleanup
"$(dirname "$0")/cleanup.sh" ${@:1}
