#!/usr/bin/env bash
# Copyright (c) 2026 Ho Kim (ho.kim@ulagbulag.io). All rights reserved.
# Use of this source code is governed by a GPL-3-style license that can be
# found in the LICENSE file.

# Prohibit errors
set -u -o pipefail

# Runs every pass in this directory once and prints each exit code.
#
# `check.sh` counts what the source says, `examples.py` reads the example
# layout, and `lints.sh` runs clippy over every feature configuration of
# `wasm-direct-core`. Every pass runs after a failing one as well, and the exit
# code counts the failing passes.

PASSES=(
    'check'
    'examples'
    'lints'
)

[ "$#" -gt 0 ] || {
    printf 'Usage: %s <crate>...\n' "$0" >&2
    printf '\n' >&2
    printf 'Runs each of' >&2
    printf ' `%s`' "${PASSES[@]}" >&2
    printf ' once and prints every exit code.\n' >&2
    printf '\n' >&2
    printf 'Every argument names a crate directory holding a `src`, which\n' >&2
    printf '`check.sh` reads. The other passes name their own scope and take\n' >&2
    printf 'zero arguments.\n' >&2
    printf '\n' >&2
    printf 'Examples:\n' >&2
    printf '  %s crates/wasm-direct crates/cdl\n' "$0" >&2
    exit 2
}

here="$(dirname "$0")"
export TMPDIR="${TMPDIR:-/tmp}"

failing=0
for pass in "${PASSES[@]}"; do
    printf '\n== %s ==\n' "${pass}"
    case "${pass}" in
    check) timeout 3000 "${here}/check.sh" "$@" ;;
    examples) python3 "${here}/examples.py" ;;
    lints) timeout 72000 "${here}/lints.sh" ;;
    esac
    code="$?"
    printf '%s=%d\n' "$(printf '%s' "${pass}" | tr 'a-z' 'A-Z')" "${code}"
    [ "${code}" -eq 0 ] || failing=$((failing + 1))
done

printf '\nPASSES_FAILING=%d of %d\n' "${failing}" "${#PASSES[@]}"
exit "${failing}"
