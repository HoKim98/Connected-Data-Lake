#!/usr/bin/env bash
# Copyright (c) 2026 Ho Kim (ho.kim@ulagbulag.io). All rights reserved.
# Use of this source code is governed by a GPL-3-style license that can be
# found in the LICENSE file.

# Prehibit errors
set -e -o pipefail
# Verbose
set -u

test "$#" -gt 0 || {
    printf 'Usage: %s <crate>...\n' "$0" >&2
    printf '\n' >&2
    printf 'Counts line comments, panicking index expressions and panics.\n' >&2
    printf 'Every argument names a crate directory holding a `src`. A name\n' >&2
    printf 'with no `src` is said on stderr and makes the exit `1`, because\n' >&2
    printf 'a row that never appeared is not a row that answered.\n' >&2
    printf '\n' >&2
    printf 'A fixture whose six numbers are known by construction is counted\n' >&2
    printf 'first, so a rule that stops holding is named before any crate is\n' >&2
    printf 'read rather than moving a crate number without saying why.\n' >&2
    printf '\n' >&2
    printf 'A line comment is reported unless it is a doc comment, a\n' >&2
    printf '`// SAFETY:` note, a line continuing one, or a URL.\n' >&2
    printf 'An index is reported as `idx[var]` when its subscript is an\n' >&2
    printf 'expression, which no type bounds, and as `idx[lit]` when it is a\n' >&2
    printf 'literal, which a fixed-size array bounds and a slice does not.\n' >&2
    printf 'A panic is reported as `panic[end]` when it ends the run on a\n' >&2
    printf 'value the type still admits, and as `panic[claim]` when it\n' >&2
    printf 'states a fact the code holds. An `expect` that a `?`\n' >&2
    printf 'follows is the crate naming its own fallible method, not one\n' >&2
    printf 'that ends, because `Option::expect` never gives a `Result`.\n' >&2
    printf '\n' >&2
    printf 'Examples:\n' >&2
    printf '  %s contrib/polytime-machine-host\n' "$0" >&2
    printf '  %s contrib/polytime-* crates/*\n' "$0" >&2
    exit 2
}

timeout 300 python3 "$(dirname "$0")/count.py" --self-test

exec timeout 300 python3 "$(dirname "$0")/count.py" "$@"
