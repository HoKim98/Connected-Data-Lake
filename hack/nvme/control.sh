#!/usr/bin/env bash
# Copyright (c) 2026 Ho Kim (ho.kim@ulagbulag.io). All rights reserved.
# Use of this source code is governed by a GPL-3-style license that can be
# found in the LICENSE file.

# Prohibit errors
set -e -o pipefail

# Applies hardware actions in order through the `polylogy/control` work, the
# sole hardware writer of the node (contrib/polylogy-control). Each argument
# is one action object of its `act` table, such as
# `{"op":"modprobe","module":"nvmet","params":[]}`. The answer, with the
# readings around each action, goes to the standard error, and the run stops
# at the first failing action.
#
# `WASM_DIRECT` names the runtime binary and `POLYLOGY_CONTROL` the work
# module (the `works` cdylib of polylogy-control).
if [ "$#" -eq 0 ]; then
    echo "Usage: $0 <action>..." >&2
    exit 1
fi

actions="$(
    IFS=','
    echo "[$*]"
)"
printf '{"op":"act","actions":%s}\n' "${actions}" |
    sudo "${WASM_DIRECT:-wasm-direct}" run --namespace polylogy --name control \
        "${POLYLOGY_CONTROL:-polylogy_control.poly}" |
    tee /dev/stderr |
    jq --exit-status '.ok | all(has("error") | not)' >/dev/null
