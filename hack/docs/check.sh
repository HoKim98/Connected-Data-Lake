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

# The locale every check runs under.
#
# A bracket range over Hangul answers "Invalid collation character" under a
# UTF-8 collation, and the `|| true` beside each check swallows that failure
# while `wc -l` counts zero, so a broken pattern reads as a clean file. Byte
# ordering makes the ranges mean what they are written to mean.
LC_ALL=C
export LC_ALL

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

printf '=== korean: diary voice ===\n'
timeout 120 grep -rnIE '(적었다|적어 두었다|찾았다|드러났다|밝혀졌다|알려졌다|바 있다|적이 있|던 적|해 왔|있어 왔|이번 변경|이번 판정|앞 장이|앞서 (적|본|말|판정|보고)|내가 (셌|세었|찾|보|적|고쳤)|그 사이|한때)' $EX "$@" || true
printf 'korean_diary\t%s\n\n' "$(timeout 120 grep -rnIE '(적었다|적어 두었다|찾았다|드러났다|밝혀졌다|알려졌다|바 있다|적이 있|던 적|해 왔|있어 왔|이번 변경|이번 판정|앞 장이|앞서 (적|본|말|판정|보고)|내가 (셌|세었|찾|보|적|고쳤)|그 사이|한때)' $EX "$@" | wc -l)"

printf '=== korean: past tense ===\n'
timeout 120 grep -rnIE '(았|었|였|했)(다|다\.|고|으며|지만|는데|던)|[가-힣]던 ' $EX "$@" || true
printf 'korean_tense\t%s\n\n' "$(timeout 120 grep -rnIE '(았|었|였|했)(다|다\.|고|으며|지만|는데|던)|[가-힣]던 ' $EX "$@" | wc -l)"

printf '=== english: past tense ===\n'
timeout 120 grep -rnIE '\b(was|were|had been|has been|have been|used to be|became|existed|turned out|at one point|in practice|historically|has ever|have ever)\b' $EX "$@" || true
printf 'english_tense\t%s\n\n' "$(timeout 120 grep -rnIE '\b(was|were|had been|has been|have been|used to be|became|existed|turned out|at one point|in practice|historically|has ever|have ever)\b' $EX "$@" | wc -l)"

printf '=== korean: temporal reference ===\n'
timeout 120 grep -rnIE '(지금보다|지금은|지금 상태|오늘|앞으로|이제|여전히|아직|더 이상|종전|기존의|앞선|이번에|한동안|당분간)' $EX "$@" || true
printf 'korean_temporal\t%s\n\n' "$(timeout 120 grep -rnIE '(지금보다|지금은|지금 상태|오늘|앞으로|이제|여전히|아직|더 이상|종전|기존의|앞선|이번에|한동안|당분간)' $EX "$@" | wc -l)"

printf '=== english: temporal reference ===\n'
timeout 120 grep -rnIE "\\b(today|for now|right now|currently|at present|no longer|still does|already|so far|going forward|from now on|the old |the former )\\b" $EX "$@" || true
printf 'english_temporal\t%s\n\n' "$(timeout 120 grep -rnIE "\\b(today|for now|right now|currently|at present|no longer|still does|already|so far|going forward|from now on|the old |the former )\\b" $EX "$@" | wc -l)"

printf '=== provenance: findings and counts as narrative ===\n'
timeout 120 grep -rnIE '(자리가 (있었|서 있었)|하고 있었다|되고 있었다|있던 것|그런 날이|본보기다|증거다|확인했다|세었다|정확하다)' $EX "$@" || true
printf 'provenance\t%s\n\n' "$(timeout 120 grep -rnIE '(자리가 (있었|서 있었)|하고 있었다|되고 있었다|있던 것|그런 날이|본보기다|증거다|확인했다|세었다|정확하다)' $EX "$@" | wc -l)"

printf '=== forbidden words ===\n'
timeout 120 grep -rnIE '(회차|지시|하명|구간|질문창|다음|남은|이어서|그다음|이번 턴|한 턴|매 턴|턴마다|턴을|턴에|라운드|이번 몫|한 바퀴)' $EX "$@" || true
printf 'forbidden\t%s\n\n' "$(timeout 120 grep -rnIE '(회차|지시|하명|구간|질문창|다음|남은|이어서|그다음|이번 턴|한 턴|매 턴|턴마다|턴을|턴에|라운드|이번 몫|한 바퀴)' $EX "$@" | wc -l)"

printf '=== self reference and appraisal ===\n'
timeout 120 grep -rnIE '(내가 |우리(가|는|의) |이 문서(는|가|에)|앞서 |값지다|훌륭|중요한 것은|주목할|명심|잊지 마)' $EX "$@" || true
printf 'self_reference\t%s\n\n' "$(timeout 120 grep -rnIE '(내가 |우리(가|는|의) |이 문서(는|가|에)|앞서 |값지다|훌륭|중요한 것은|주목할|명심|잊지 마)' $EX "$@" | wc -l)"

printf '=== english: self reference and appraisal ===\n'
timeout 120 grep -rnIE "\\b(I |we |our |this document|as (mentioned|noted|we saw|above)|importantly|it is worth|worth noting|keep in mind|remember that|obviously|clearly|simply put)\\b|[^0-9.] us \\b" $EX "$@" || true
printf 'english_self_reference\t%s\n\n' "$(timeout 120 grep -rnIE "\\b(I |we |our |this document|as (mentioned|noted|we saw|above)|importantly|it is worth|worth noting|keep in mind|remember that|obviously|clearly|simply put)\\b|[^0-9.] us \\b" $EX "$@" | wc -l)"

printf '=== english: sequencing and leftovers ===\n'
timeout 120 grep -rnIE "\\b(next up|the next step|what(.s| is) next|remaining work|left to do|for now|later on|tbd)\\b" $EX "$@" || true
printf 'english_sequencing\t%s\n\n' "$(timeout 120 grep -rnIE "\\b(next up|the next step|what(.s| is) next|remaining work|left to do|for now|later on|tbd)\\b" $EX "$@" | wc -l)"

printf '=== punctuation ===\n'
timeout 120 grep -rnIE ' -- |—' $EX "$@" | grep -vE '(numactl|xargs|env) --' || true
printf 'punctuation\t%s\n' "$(timeout 120 grep -rnIE ' -- |—' $EX "$@" | grep -vcE '(numactl|xargs|env) --')"
