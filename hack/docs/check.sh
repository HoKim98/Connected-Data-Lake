#!/usr/bin/env bash
# Copyright (c) 2026 Ho Kim (ho.kim@ulagbulag.io). All rights reserved.
# Use of this source code is governed by a GPL-3-style license that can be
# found in the LICENSE file.

# Prohibit errors
set -e -o pipefail
# Verbose
set -u

[ "$#" -gt 0 ] || {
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

# Byte ordering keeps every Hangul bracket range valid; a UTF-8 collation stops
# such a range with "Invalid collation character".
LC_ALL=C
export LC_ALL

EX=(
    --exclude-dir=.git
    --exclude-dir=3rd
    --exclude-dir=build
    --exclude-dir=legacy
    --exclude-dir=node_modules
    --exclude-dir=target
    --exclude-dir=vendor
)

# Prints every line matching a pattern under a title, then its count.
#
# The optional fourth argument drops the matching lines that also match it.
section() {
    local name="$1" title="$2" pattern="$3" exclude="${4:-}"
    local found count=0

    printf '=== %s ===\n' "${title}"
    found="$(timeout 120 grep -rnIE "${pattern}" "${EX[@]}" "${TARGETS[@]}" || true)"
    if [ -n "${exclude}" ]; then
        found="$(printf '%s\n' "${found}" | grep -vE "${exclude}" || true)"
    fi
    if [ -n "${found}" ]; then
        printf '%s\n' "${found}"
        count="$(printf '%s\n' "${found}" | wc -l)"
    fi
    printf '%s\t%s\n\n' "${name}" "${count}"
}

TARGETS=("$@")
printf 'targets\t%s\n\n' "$*"

section 'korean_negative' 'korean: negative endings' \
    '(않는다|않습니다|않음|없다|못한다|아니다)[.*)"]*$'
section 'korean_contrast' 'korean: contrast framing' \
    '아니라|아니고|이 아닌|가 아닌|아닌가'
section 'korean_hedging' 'korean: hedging' \
    '수도 있다|것 같다|듯하다|아마도|일 수 있다'
section 'korean_demonstrative' 'korean: demonstratives' \
    '그것|이것|저것|그 주석|이 부분'
section 'english_contrast' 'english: contrast framing' \
    'rather than a|instead of a|not [a-z]+ but '
section 'english_hedging' 'english: hedging' \
    '\b(probably|maybe|perhaps|might be|may be|should be fine|for now|somewhat)\b'
section 'english_diary' 'english: diary voice' \
    '\b(used to|previously|we found|I found|turns out|note that)\b'
section 'korean_diary' 'korean: diary voice' \
    '(적었다|적어 두었다|찾았다|드러났다|밝혀졌다|알려졌다|바 있다|적이 있|던 적|해 왔|있어 왔|이번 변경|이번 판정|앞 장이|앞서 (적|본|말|판정|보고)|내가 (셌|세었|찾|보|적|고쳤)|그 사이|한때)'
section 'korean_tense' 'korean: past tense' \
    '(았|었|였|했)(다|다\.|고|으며|지만|는데|던)|[가-힣]던 '
section 'english_tense' 'english: past tense' \
    '\b(was|were|had been|has been|have been|used to be|became|existed|turned out|at one point|in practice|historically|has ever|have ever)\b'
section 'korean_temporal' 'korean: temporal reference' \
    '(지금보다|지금은|지금 상태|오늘|앞으로|이제|여전히|아직|더 이상|종전|기존의|앞선|이번에|한동안|당분간)'
section 'english_temporal' 'english: temporal reference' \
    '\b(today|for now|right now|currently|at present|no longer|still does|already|so far|going forward|from now on|the old |the former )\b'
section 'provenance' 'provenance: findings and counts as narrative' \
    '(자리가 (있었|서 있었)|하고 있었다|되고 있었다|있던 것|그런 날이|본보기다|증거다|확인했다|세었다|정확하다)'
section 'forbidden' 'forbidden words' \
    '(회차|지시|하명|구간|질문창|다음|남은|이어서|그다음|이번 턴|한 턴|매 턴|턴마다|턴을|턴에|라운드|이번 몫|한 바퀴)'
section 'self_reference' 'self reference and appraisal' \
    '(내가 |우리(가|는|의) |이 문서(는|가|에)|앞서 |값지다|훌륭|중요한 것은|주목할|명심|잊지 마)'
section 'english_self_reference' 'english: self reference and appraisal' \
    '\b(I |we |our |this document|as (mentioned|noted|we saw|above)|importantly|it is worth|worth noting|keep in mind|remember that|obviously|clearly|simply put)\b|[^0-9.] us \b'
section 'english_sequencing' 'english: sequencing and leftovers' \
    '\b(next up|the next step|what(.s| is) next|remaining work|left to do|for now|later on|tbd)\b'
section 'punctuation' 'punctuation' \
    ' -- |—' \
    '(numactl|xargs|env) --'
