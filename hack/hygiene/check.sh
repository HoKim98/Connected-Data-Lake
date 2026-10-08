#!/usr/bin/env bash
# Copyright (c) 2026 Ho Kim (ho.kim@ulagbulag.io). All rights reserved.
# Use of this source code is governed by a GPL-3-style license that can be
# found in the LICENSE file.

# Prohibit errors
set -e -o pipefail
# Verbose
set -u

[ "$#" -gt 0 ] || {
    printf 'Usage: %s <crate>...\n' "$0" >&2
    printf '\n' >&2
    printf 'Counts line comments, panicking index expressions and panics.\n' >&2
    printf 'Every argument names a crate directory holding a `src`; a name\n' >&2
    printf 'without one prints on stderr and sets the exit code to `1`.\n' >&2
    printf '\n' >&2
    printf 'A line comment counts unless it is a doc comment, a `// SAFETY:`\n' >&2
    printf 'note, a line continuing one, or a URL. An index counts as\n' >&2
    printf '`idx[var]` when its subscript is an expression, as `idx[range]`\n' >&2
    printf 'when it is a literal range, and as `idx[lit]` when it is a\n' >&2
    printf 'literal. A panic counts as `panic[end]` when it ends the run on a\n' >&2
    printf 'value the type admits, and as `panic[claim]` when it states a fact\n' >&2
    printf 'the code holds.\n' >&2
    printf '\n' >&2
    printf 'Examples:\n' >&2
    printf '  %s contrib/polytime-machine-host\n' "$0" >&2
    printf '  %s contrib/polytime-* crates/*\n' "$0" >&2
    exit 2
}

exec timeout 300 python3 "$(dirname "$0")/count.py" "$@"
