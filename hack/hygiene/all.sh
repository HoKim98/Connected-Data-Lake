#!/usr/bin/env bash
# Copyright (c) 2026 Ho Kim (ho.kim@ulagbulag.io). All rights reserved.
# Use of this source code is governed by a GPL-3-style license that can be
# found in the LICENSE file.

# Prehibit errors
set -u -o pipefail

# Runs every judge in this directory once, in one call.
#
# The three answer three different questions and not one of them answers
# another's. `check.sh` counts what the source says, `features.sh` asks
# whether each feature configuration compiles at all, and `lints.sh` asks each
# of those same configurations about a cast. Called apart, one of them is the
# one a rotation forgets, and a rotation that forgets one reports a table it
# did not earn.
#
# Every judge runs even after an earlier one has failed, because a judge that
# never ran is not a judge that passed. The exit is how many of them failed,
# so a zero is every judge answering and nothing else.

JUDGES=(
    'check'
    'examples'
    'features'
    'lints'
)

test "$#" -gt 0 || {
    printf 'Usage: %s <crate>...\n' "$0" >&2
    printf '\n' >&2
    printf 'Runs each of' >&2
    printf ' `%s.sh`' "${JUDGES[@]}" >&2
    printf ' once and prints every exit.\n' >&2
    printf '\n' >&2
    printf 'Every argument names a crate directory holding a `src`, which is\n' >&2
    printf 'what `check.sh` reads. The other judges name their own package,\n' >&2
    printf 'so they take no argument and are given none.\n' >&2
    printf '\n' >&2
    printf 'Examples:\n' >&2
    printf '  %s crates/wasm-direct-core crates/wasm-direct-http\n' "$0" >&2
    exit 2
}

here="$(dirname "$0")"
export TMPDIR="${TMPDIR:-/mnt/build/tmp}"

failing=0
for judge in "${JUDGES[@]}"; do
    printf '\n== %s.sh ==\n' "${judge}"
    case "${judge}" in
    check) timeout 3000 "${here}/${judge}.sh" "$@" ;;
    examples) python3 "${here}/examples.py" ;;
    *) timeout 72000 "${here}/${judge}.sh" ;;
    esac
    code="$?"
    printf '%s=%d\n' "$(printf '%s' "${judge}" | tr 'a-z' 'A-Z')" "${code}"
    test "${code}" -eq 0 || failing=$((failing + 1))
done

printf '\nJUDGES_FAILING=%d of %d\n' "${failing}" "${#JUDGES[@]}"
exit "${failing}"
