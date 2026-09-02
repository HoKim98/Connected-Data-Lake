#!/usr/bin/env bash
# Copyright (c) 2026 Ho Kim (ho.kim@ulagbulag.io). All rights reserved.
# Use of this source code is governed by a GPL-3-style license that can be
# found in the LICENSE file.

# Prehibit errors
set -e -o pipefail
# Verbose
set -u

test "$#" -gt 0 || {
    printf 'Usage: %s <file|directory>...\n' "$0" >&2
    printf '\n' >&2
    printf 'Checks Korean and English prose for positive declarative form.\n' >&2
    printf 'Every argument names a file or a directory, and shell globs expand.\n' >&2
    printf '\n' >&2
    printf 'Examples:\n' >&2
    printf '  %s DESIGN.md\n' "$0" >&2
    printf '  %s contrib crates\n' "$0" >&2
    printf '  %s contrib/polytime-*/src\n' "$0" >&2
    exit 2
}

EX="--exclude-dir=target --exclude-dir=legacy --exclude-dir=.git --exclude-dir=3rd --exclude-dir=vendor --exclude-dir=node_modules --exclude-dir=build"

printf 'targets\t%s\n\n' "$*"

printf '=== korean: negative endings ===\n'
timeout 120 grep -rnIE '(않는다|않습니다|않음|없다|못한다|아니다)[.*)"]*$' $EX "$@" || true
printf 'korean_negative\t%s\n\n' "$(timeout 120 grep -rnIE '(않는다|않습니다|않음|없다|못한다|아니다)[.*)"]*$' $EX "$@" | wc -l)"

printf '=== korean: contrast framing ===\n'
timeout 120 grep -rnIE '아니라|아니고|이 아닌|가 아닌|아닌가' $EX "$@" || true
printf 'korean_contrast\t%s\n\n' "$(timeout 120 grep -rnIE '아니라|아니고|이 아닌|가 아닌|아닌가' $EX "$@" | wc -l)"

printf '=== korean: hedging ===\n'
timeout 120 grep -rnIE '수도 있다|것 같다|듯하다|아마도|일 수 있다' $EX "$@" || true
printf 'korean_hedging\t%s\n\n' "$(timeout 120 grep -rnIE '수도 있다|것 같다|듯하다|아마도|일 수 있다' $EX "$@" | wc -l)"

printf '=== korean: demonstratives ===\n'
timeout 120 grep -rnIE '그것|이것|저것|그 주석|이 부분' $EX "$@" || true
printf 'korean_demonstrative\t%s\n\n' "$(timeout 120 grep -rnIE '그것|이것|저것|그 주석|이 부분' $EX "$@" | wc -l)"

printf '=== english: contrast framing ===\n'
timeout 120 grep -rnIE 'rather than a|instead of a|not [a-z]+ but ' $EX "$@" || true
printf 'english_contrast\t%s\n\n' "$(timeout 120 grep -rnIE 'rather than a|instead of a|not [a-z]+ but ' $EX "$@" | wc -l)"

printf '=== english: hedging ===\n'
timeout 120 grep -rnIE '\b(probably|maybe|perhaps|might be|may be|should be fine|for now|somewhat)\b' $EX "$@" || true
printf 'english_hedging\t%s\n\n' "$(timeout 120 grep -rnIE '\b(probably|maybe|perhaps|might be|may be|should be fine|for now|somewhat)\b' $EX "$@" | wc -l)"

printf '=== english: diary voice ===\n'
timeout 120 grep -rnIE '\b(used to|previously|we found|I found|turns out|note that)\b' $EX "$@" || true
printf 'english_diary\t%s\n\n' "$(timeout 120 grep -rnIE '\b(used to|previously|we found|I found|turns out|note that)\b' $EX "$@" | wc -l)"

printf '=== punctuation ===\n'
timeout 120 grep -rnIE ' -- |—' $EX "$@" || true
printf 'punctuation\t%s\n' "$(timeout 120 grep -rnIE ' -- |—' $EX "$@" | wc -l)"
