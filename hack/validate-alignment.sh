#!/usr/bin/env bash
# Copyright (c) 2026 Ho Kim (ho.kim@ulagbulag.io). All rights reserved.
# Use of this source code is governed by a GPL-3-style license that can be
# found in the LICENSE file.

# Prohibit errors
set -o nounset -o pipefail

# Reports every ordering and column-alignment violation in the repository,
# and every practice its rules forbid.
#
# Usage: hack/<this script> [path...]
#
# Each argument names a file or a directory; the default is the whole
# repository. Each report line reads `<path>:<line>: <kind>: <message>`, with
# line 0 for a finding over a whole file or directory, the report count goes
# to stderr, and the exit status is 1 on any report and 0 on zero reports.
#
# The ordering rules codify the orderings of the core crate (its manifest and
# its sources), and a rule stands over any line of that crate that departs
# from it:
#
# - TOML: keys sorted within each block of consecutive key lines (a blank line
#   or a comment line starts a new block). `[package]` holds `name` alone in
#   its first block, a blank line, then the other keys sorted. `[features]`
#   leads with `default` and then `full`, the block of `default` lists the
#   platform tiers `alloc`, `std`, `standalone` in tier order before its other
#   features, and an aggregate `<prefix>-full` directly follows `<prefix>` and
#   leads its `<prefix>-*` family. The targets `[lib]`, `[[bin]]`,
#   `[[bench]]` and `[[example]]` lead with `name`. Section headings
#   (the first comment line of a group, such as `# Compatibility / Wasmer`)
#   sort case-insensitively within a table, and a group that opens with a key
#   line starts a new run of them. String arrays sorted, commented-out entries
#   counted at their place, a blank line starting a new group and entries with
#   trailing comments sorted apart from plain entries; arrays whose order
#   carries meaning (commands, arguments, authors) keep theirs. Inline-table
#   keys follow the core order `package`, `path`, `git`, `branch`, `tag`,
#   `rev`, `version`, `registry`, `workspace`, `default-features`, `optional`,
#   `features`, `level`, `priority`, `check-cfg`, other keys sorted after
#   them. Cargo manifest tables follow the core manifest order (package,
#   lints, lib, bin, features, build-dependencies, dependencies, target
#   dependencies, dev-dependencies, bench, example) with the workspace tables,
#   profiles and patches placed around it and every other table after them,
#   sorted by name; other TOML files sort their tables by name. Trailing
#   comments of a block share one column, one space after its widest line.
# - Sorting of TOML, pattern files and `.gitmodules` compares bytes, with `/`
#   and `?` (path and feature separators) first.
# - `.gitmodules`: sections sorted by name, keys sorted within a section.
# - `.gitignore` and the other pattern files: lines sorted within each block,
#   a `!pattern` line directly after the pattern it re-includes, and section
#   headings sorted the way TOML sorts them.
# - Rust: `rustfmt --check` with the repository `.rustfmt.toml` file by file,
#   plus the orderings rustfmt leaves to the author: derive lists in the core
#   order (`Copy`, `Clone`, `Debug`, `Default`, `PartialEq`, `Eq`,
#   `PartialOrd`, `Ord`, `H[a]sh`, then serde `Serialize`, `Deserialize`, then
#   the zerocopy family `KnownLayout`, `Immutable`, `FromZeros`,
#   `TryFromBytes`, `FromBytes`, `IntoBytes`, `Unaligned`, then every other
#   derive macro in the author's order, and `TryDefault` last; each name read
#   at its last path segment; `derive_const` lists alike), pipes of a table
#   in consecutive comment lines (`//`, `///`, `//!`) at one display column
#   per column, consecutive `#![feature(..)]` names sorted,
#   consecutive `mod` items sorted inside brace macros, consecutive `use`
#   items sorted inside brace macros other than `cfg_select!` (rustfmt orders
#   those), and each module of a `consts.rs` listing use items, then
#   constants, then nested modules sorted by name. Rust names compare in the
#   Rust style version order (`_` first, digits by value).
# - Markdown: table pipes at one display column per column (wide CJK
#   characters count two), `-` for unordered lists, `N.` for ordered lists
#   numbered in sequence or all alike, one space after a marker, and nested
#   items at the parent's content column.
#
# The practice rules codify AGENTS.md, the repository hooks and the user's
# standing orders, each kind named beside its rule:
#
# - Workspace manifests: a workspace member writes every dependency as
#   `{ workspace = true }`, with `features`, `optional` and
#   `default-features` beside it, and the `[workspace.dependencies]` of its
#   workspace root defines it; the root exclude list and `3rd/` stay outside
#   (`member-dependency`). Member manifests leave `homepage` to the root
#   `[workspace.package]` (`member-homepage`), and every in-tree crate of a
#   `[workspace.dependencies]` table has a member that depends on it
#   (`unused-crate`). `crates/wasm-direct-core` alone depends on `tracing`
#   (`tracing-dependency`). Manifest paths stay clear of `3rd/contrib`, which
#   stays empty (`third-contrib`), and `polytime-llvm-aot`,
#   `polytime-pe-emulate` and `poolmap` stay removed from the tree and every
#   manifest (`removed-crate`). Each `examples/**/guest` depends on
#   `wasm-direct-core` as a plain dependency, and an optional
#   `wasm-direct-core` lives in `contrib/polyasm` and `crates/wasm-direct-*`
#   alone (`guest-core`). `examples/<kind>/guest` is
#   `wasm-direct-example-<kind>-guest` and `examples/<kind>/runner` is
#   `wasm-direct-example-<kind>`, `<kind>` joining the path below `examples/`
#   with `-`, dots included (`example-name`).
# - Targets: bin targets (`[[bin]]`, `src/bin/`) live in `examples/*/runner`
#   and `examples/*/*/runner` alone, eBPF programs under `ebpf/` aside
#   (`bin-target`), and a runner depends on
#   `clap` and parses its command line through a `#[derive(Parser)]` struct
#   in `src/main.rs` (`runner-clap`).
# - Submodules and version control: every `3rd/` entry is a `.gitmodules`
#   submodule at an existing path, and a fork reads
#   `git@github.com:ulagbulag/polyasm-<name>.git` on branch `feat/polyasm`
#   (`submodule`). `Cargo.ci.toml` serves each `3rd/` package of the root
#   `[patch.crates-io]` from `https://github.com/ulagbulag/polyasm-<name>` on
#   `feat/polyasm` (`ci-source`). Version control runs in the `3rd/`
#   repositories alone: shell scripts, the Justfile, Python and Rust sources
#   call zero version control commands (`git-call`), and the repository's
#   `.git` holds zero `*.lock` files (`git-lock`).
# - Rust practices: `#[path]` lives in `contrib/polyasm` alone (`path-attr`).
#   The runner's top-level clap struct reads the environment and the command
#   line through `env =` on its derive fields (`env-read`): `std::env` reads
#   (`var`, `var_os`, `vars`, `vars_os`, `args`, `args_os`, `set_var`,
#   `remove_var`, `temp_dir`, `home_dir`, imported names alike),
#   `/proc/self/environ`, `/proc/self/cmdline` and `/proc/cmdline` literals,
#   `*from_env` and `*from_environment` readers and clap parses of a fixed
#   argument array report everywhere, and a clap builder `.env(name)` or a
#   clap parse reports outside `examples/**/runner`; build scripts read
#   cargo's environment. Tracing reaches code through
#   `::wasm_direct_core::tracing` outside wasm-direct-core (`tracing-path` for
#   `use tracing`, `extern crate tracing`, `::tracing::` and a bare
#   `tracing::` path, which names the facade once a use item or a
#   `mod tracing` binds that name; `unsaid` for a crate's own `unsaid` or
#   `quiet` helper). Output goes through the same facade (`print` for
#   `print!`, `println!`, `eprint!`, `eprintln!`, `dbg!` and `stdout()` or
#   `stderr()` handles); build scripts, tracing subscriber and layer impls,
#   and the print, panic and error modules of wasm-direct-core write
#   directly. A named `const` lives in `consts.rs` (`const-place`);
#   associated consts, `const _`, const generics, const fn and macro
#   templates stay in place. `cfg_select!` chooses between configurations
#   (`cfg-macro` for `cfg!`). Exposure goes through `#[export]` or
#   `#[offload]` (`exposure`); `no_mangle` and `export_name` attributes stay
#   in examples/furiosa-npu-driver-rngd, wasm-direct-core, wasm-direct-http,
#   wasm-direct-fio, wasm-direct-bindgen, wasm-direct-http-bindgen and the
#   UEFI `efi_main` entry. `sandbox_export_fn.rs` emits one body for every
#   target (`export-cfg` for a target cfg).
# - Harness (AGENTS.md): harness code stays out of the repository
#   (`harness`): a crate's `t[e]sts/` and `benches/` directories,
#   `[[t[e]st]]` and `[[bench]]` targets, `#[t[e]st]` attributes, `t[e]st`
#   cfg predicates, `mod t[e]sts`, `t[o]do!` and `T[O]DO` comments in Rust;
#   experiments live in `benchmarks/<kind>-<datetime>`.
# - Banned words (AGENTS.md): paths stay clear of the word list
#   (`banned-name`: `t[e]st`, `f[i]xture`, `v[a]lidat*`, `v[e]rif*`,
#   `p[r]oof`, `e[v]idence`, `c[o]ntract` and the rest), with algorithm names
#   such as `s[h]a256`, the S3 operation names under `models/s3` and
#   `services/s3`, and this script aside. Data reaches a Rust crate at
#   run time, and `include_s[t]r!` and `include_b[y]tes!` stay out of the
#   code (`include-macro`). Markdown spells each of `include_s[t]r`,
#   `include_b[y]tes`, `h[a]sh`, `v[a]lidate`, `v[e]rify`, `p[r]oof`,
#   `e[v]idence`, `f[i]xture`, `t[e]st`, `v[e]rsioning`, `h[i]story`,
#   `l[i]neage`, `t[o]do`, `r[e]produce`, `c[o]ntract` and their Korean
#   names zero times as a word, code included (`md-word`); s[h]a d[i]gests of
#   external data and the `r[e]produce.py` scripts under `benchmarks/` keep
#   their names.
# - Wording (AGENTS.md): Markdown prose and Rust doc comments (`///`, `//!`)
#   state what holds in direct positive sentences. `md-wording` and
#   `doc-wording` report the negative forms (`않`, `아니`, `아닌`, `없다`,
#   `못하`, `수 없`, `not`, `never`, `cannot`, `n't`) and the hedged and
#   detached forms (`수 있`, `해당하`, `라고 말하`, `것 같`, `듯하`, `can`,
#   `could`, `may`, `might`, `probably`, `perhaps`, `somewhat`); code spans,
#   link targets, URLs and fenced examples stay outside the prose.
# - Time (AGENTS.md): Markdown documents hold present-tense knowledge.
#   `md-time` reports dates and date stamps on every line (`YYYY-MM-DD`,
#   `-YYYYMMDD/`, `YYYY년`), relative time words (`now`, `currently`,
#   `previously`, `no longer`, `지금`, `이제`, `현재 트리`, `이전에`), diary
#   narration (`was`, `were`, `had been`, `I traced`, `the fifth VM`,
#   `round 2`, Hangul tense on a syllable closing on ㅆ other than `있`,
#   `라운드`, `회차`) and change sections (`Changelog`, `Release notes`,
#   `변경 이[력]`).
# - Arrogant wording: every text file spells the r[e]fus family zero times
#   (`arrogant-word`); the errno names `ECONNR[E]FUSED`,
#   `ConnectionR[e]fused`, `ConnectionR[e]fusedError` and
#   "Connection r[e]fused" keep their spelling.
#
# Scope: repository-owned files. The scan skips `3rd/`, `benchmarks/`,
# `.claude/`, `data/`, `build/`, every `target/`, `node_modules/`, `.git/`,
# `__pycache__/`, `.venv/` and `vendor*/` directory, and generated sources.
# The `arrogant-word` scan reads `benchmarks/`, `.claude/`, `data/` and
# generated sources as well. The workspace manifest, target, submodule and
# version control kinds, `banned-name` and the `harness` directories and
# targets read the whole tree of this scope, the `3rd/` entries,
# `.gitmodules` and the repository `.git` outside `.git/modules`, and report
# the lines under the scanned paths. The Markdown kinds leave the user's
# instruction files at the root (`AGENTS.md`, `CLAUDE.md`, `PROMPT.md`,
# `_PROMPT.md`, `_USER_FEEDBACK.md`) in the user's own words.

export LC_ALL='C.UTF-8'

root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
program="$(basename -- "${BASH_SOURCE[0]}" .sh)"

###########################################################
#   Display Width                                         #
###########################################################

# Code point ranges a terminal renders two columns wide, and the zero-width
# marks it renders in place.
wide_ranges=(
    1100-115F 231A-231B 2329-232A 23E9-23EC 23F0 23F3 25FD-25FE 2614-2615
    2648-2653 267F 2693 26A1 26AA-26AB 26BD-26BE 26C4-26C5 26CE 26D4 26EA
    26F2-26F3 26F5 26FA 26FD 2705 270A-270B 2728 274C 274E 2753-2755 2757
    2795-2797 27B0 27BF 2B1B-2B1C 2B50 2B55 2E80-303E 3041-33FF 3400-4DBF
    4E00-9FFF A000-A4CF A960-A97F AC00-D7A3 F900-FAFF FE10-FE19 FE30-FE6F
    FF00-FF60 FFE0-FFE6 1F004 1F0CF 1F18E 1F191-1F19A 1F200-1F251 1F300-1F64F
    1F680-1F6FF 1F900-1F9FF 1FA70-1FAFF 20000-3FFFD
)
zero_ranges=(0300-036F 200B-200F FE00-FE0F)

char_class() {
    local range first last class=''
    for range in "$@"; do
        first="${range%-*}"
        last="${range#*-}"
        if [ "${#first}" -gt 4 ]; then
            class+="$(printf "\\U${first}")"
        else
            class+="$(printf "\\u${first}")"
        fi
        if [ "$first" != "$last" ]; then
            if [ "${#last}" -gt 4 ]; then
                class+="-$(printf "\\U${last}")"
            else
                class+="-$(printf "\\u${last}")"
            fi
        fi
    done
    printf '[%s]' "$class"
}

wide="$(char_class "${wide_ranges[@]}")"
zero="$(char_class "${zero_ranges[@]}")"

###########################################################
#   Shared AWK Functions                                  #
###########################################################

read -r -d '' awk_common <<'AWK'
# A file another process removes mid-scan leaves the scan.
BEGINFILE {
    if (ERRNO != "") {
        nextfile
    }
}

# Repository-relative path of the current file.
function relpath(name) {
    if (index(name, root "/") == 1) {
        return substr(name, length(root) + 2)
    }
    return name
}

function report(line, kind, message) {
    printf "%s:%d: %s: %s\n", rel, line, kind, message
}

# Byte order with the path and feature separators first.
function tkey(text) {
    gsub(/[?\/]/, "\001", text)
    return text
}

# A section heading: the first line of a comment block that opens a group,
# a short title ending in a word, such as `# Compatibility / Wasmer`.
function heading_text(text) {
    sub(/^[ \t]*#+[ \t]*/, "", text)
    sub(/[ \t]+$/, "", text)
    if (text == "" || length(text) > 48 || text ~ /[.,;:!?]$/ || text ~ /[=`"]/ || text ~ /^[A-Z]+:/) {
        return ""
    }
    return text
}

# Section headings of one run sort case-insensitively, and a group that opens
# with a key line starts a new run.
function heading_order(kind,    text, sort_key) {
    if (head_pending) {
        text = heading_text(head_text)
        if (text != "") {
            sort_key = tkey(tolower(text))
            if (head_prev != "" && sort_key < head_prev) {
                report(head_line, kind, sprintf("section \"%s\" belongs before section \"%s\"", text, head_prev_text))
            }
            head_prev = sort_key
            head_prev_text = text
        }
    } else if (head_gap) {
        head_prev = ""
    }
    head_pending = 0
    head_gap = 0
}

# Tracks the comment line or blank line before a group.
function heading_line(comment, text, line) {
    if (!comment) {
        head_gap = 1
        head_pending = 0
    } else if (head_gap) {
        head_text = text
        head_line = line
        head_pending = 1
        head_gap = 0
    }
}

function heading_reset() {
    head_gap = 1
    head_pending = 0
    head_prev = ""
}

function dwidth(text,    copy, extra, none) {
    copy = text
    extra = gsub(wide, "", copy)
    copy = text
    none = gsub(zero, "", copy)
    return length(text) + extra - none
}

# Rust style version order: `_` first, digit runs by value.
function vcmp(a, b,    ca, cb, da, db, na, nb) {
    while (a != "" && b != "") {
        da = match(a, /^[0-9]+/)
        if (!da) {
            match(a, /^[^0-9]+/)
        }
        ca = substr(a, 1, RLENGTH)
        a = substr(a, RLENGTH + 1)
        db = match(b, /^[0-9]+/)
        if (!db) {
            match(b, /^[^0-9]+/)
        }
        cb = substr(b, 1, RLENGTH)
        b = substr(b, RLENGTH + 1)
        if (da && db) {
            na = ca + 0
            nb = cb + 0
            if (na != nb) {
                return na < nb ? -1 : 1
            }
            continue
        }
        gsub(/_/, "\001", ca)
        gsub(/_/, "\001", cb)
        if (ca != cb) {
            return ca < cb ? -1 : 1
        }
    }
    if (a == b) {
        return 0
    }
    return a == "" ? -1 : 1
}

# Wording forms of AGENTS.md, one pattern per form. English forms read a
# lowercased text.
BEGIN {
    # Hangul syllables closing on ㅆ carry the past and future marks (`했`,
    # `됐`, `왔`, `졌`, `겠`); `있` keeps the present tense.
    for (syllable = 44032 + 20; syllable <= 55203; syllable += 28) {
        if (syllable != 51080) {
            wording_past = wording_past sprintf("%c", syllable)
        }
    }
    form_negative = "않|아니[다라고며면]|아닌|아닙|(^|[^잘])못( |하|한|할|했|함)|없(다|습니다|음)|(^|[ \t])수 ?없" \
        "|(^|[^[:alnum:]_])(cannot|can not|never|not|[a-z]+n['’]t)([^[:alnum:]_]|$)"
    form_hedged = "(^|[ \t])수도? ?있|해당(하|한|합|해|할|함)|라고 (말하|말한|말합|한다|합니다|할 수)|것 같|듯하|아마" \
        "|(^|[^[:alnum:]_])(can|could|may|might|probably|maybe|perhaps|possibly|likely|unlikely|seems?|seemingly|somewhat|should be fine)([^[:alnum:]_'’]|$)"
    form_date = "(^|[^0-9])(19|20)[0-9][0-9]-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])|(19|20)[0-9][0-9]년|[0-9]+월 [0-9]+일" \
        "|(Jan(uary)?|Feb(ruary)?|Mar(ch)?|Apr(il)?|May|June?|July?|Aug(ust)?|Sep(t|tember)?|Oct(ober)?|Nov(ember)?|Dec(ember)?)\\.? ([0-9]+(st|nd|rd|th)?,? )?(19|20)[0-9][0-9]" \
        "|(^|[^[:alnum:]_])(in|since|until|during|early|late|mid) 20[2-3][0-9]([^0-9]|$)"
    form_stamp = "(^|[^[:alnum:]])20[0-9][0-9](0[1-9]|1[0-2])(0[1-9]|[12][0-9]|3[01])(T[0-9]+)?([^0-9]|$)"
    form_time = "(^|[^[:alnum:]_])(today|tonight|yesterday|tomorrow|recently|currently|nowadays|lately|formerly|previously|now|no longer|any ?more" \
        "|at present|at the moment|right now|for now|later on|going forward|from now on|these days|at the time|at one point|still does" \
        "|next up|what['’]?s next|left to do|tbd)([^[:alnum:]_]|$)" \
        "|오늘|어제|내일|최근|현재(는|로는|까지|에는|로서는|시점)|현재 (트리|구현|코드|버전|저장소)|이전에|이번에|이번 (변경|판정|턴|몫|작업|세션|수정|측정|실행)" \
        "|지난(번|주|달|해)|지난 (주|달|해|번|회차|라운드|실행|측정|작업|세션)|당시|방금|전에는|이후에는|지금|이제|여전히|앞으로|종전|한동안|당분간|더 이상|한때|요즘|올해|작년" \
        "|예정|하명|질문창"
    form_diary = "(^|[^[:alnum:]_])(was|were|had been|has been|have been|had [a-z]+ed|became|existed|has ever|have ever|turned out|turns out|used to|note that" \
        "|(i|we) [a-z]+ed|(i|we) (ran|saw|found|made|wrote|took|got|did|had|built|kept|sent|put|set|tried)|(this|last|next|previous) round|round [0-9]+" \
        "|(first|second|third|fourth|fifth|sixth|seventh|eighth|ninth|tenth)[ -](run|attempt|try|round|vm))([^[:alnum:]_]|$)" \
        "|[" wording_past "](다([^가-힣 ]|$)|다 [^가-힣]|던|고|으며|지만|는데|습니다|음)|[가-힣]던 |바 있|적이 있|던 적|해 왔|있어 왔|앞서 (적|본|말|판정|보고)|내가 " \
        "|라운드|회차|(^|[^가-힣])턴(마다|을|에|이)?([^가-힣]|$)|이번 몫|한 바퀴"
    form_section = "^#+[ \t].*(change ?log|release notes|what['’]?s new|h[i]stor|변경 ?(이[력]|내역|사항|기록)|이[력]|연혁|일지)"
    form_macro = "include_(s[t]r|b[y]tes)"
    form_word = "(^|[^a-z])(t[e]st(s|ed|ing|er|ers)?|v[a]lidat(e|es|ed|ing|ion|ions|or|ors)|v[e]rif(y|ies|ied|ying|ication|ications|ier|iers|iable)" \
        "|p[r]oofs?|e[v]idences?|f[i]xtures?|v[e]rsioning|h[i]stor(y|ies|ic|ical|ically)|l[i]neages?|t[o]dos?" \
        "|r[e]produc(e|es|ed|ing|tion|tions|ible|ibly|ibility)|c[o]ntracts?|h[a]sh(es|ed|ing|er|ers)?)([^a-z]|$)" \
        "|검[증]|테[스]트|시[험]|증[명]|증[거]|재[현]|이[력]|해[시]|계[약]|계[보]|픽[스]처|할 [일]"
}

# Prose of a Markdown or doc comment line: code spans, link targets and URLs
# leave the text, and an unclosed code span runs to the end of the line.
function prose(text) {
    gsub(/``[^`]*``|`[^`]*`/, " ", text)
    sub(/`.*/, " ", text)
    gsub(/\]\([^)]*\)/, "]", text)
    gsub(/<?https?:\/\/[^ \t<>)]*>?/, " ", text)
    return text
}

# The next match of wording form `form` in `text`, with RSTART and RLENGTH
# set the way match() sets them; `~` runs the fast matcher first.
function form_match(text, form) {
    if (form == "negative") return text ~ form_negative && match(text, form_negative)
    if (form == "hedged") return text ~ form_hedged && match(text, form_hedged)
    if (form == "date") return text ~ form_date && match(text, form_date)
    if (form == "stamp") return text ~ form_stamp && match(text, form_stamp)
    if (form == "time") return text ~ form_time && match(text, form_time)
    if (form == "diary") return text ~ form_diary && match(text, form_diary)
    if (form == "section") return text ~ form_section && match(text, form_section)
    if (form == "macro") return text ~ form_macro && match(text, form_macro)
    if (form == "word") return text ~ form_word && match(text, form_word)
    return 0
}

# Reports each match of wording form `form` in `text` as
# `<label> "<match>"; <rule>`, the boundary characters around the form
# trimmed.
function scan(text, line, kind, form, label, rule,    found) {
    while (form_match(text, form)) {
        found = substr(text, RSTART, RLENGTH)
        text = substr(text, RSTART + RLENGTH)
        gsub(/^[^[:alnum:]가-힣]+|[^[:alnum:]가-힣]+$/, "", found)
        if (found ~ /^[A-Za-z0-9]/) {
            sub(/[^A-Za-z0-9]+$/, "", found)
        } else if (found ~ /[가-힣]$/) {
            sub(/^[^가-힣]+/, "", found)
        }
        report(line, kind, sprintf("%s \"%s\"; %s", label, found, rule))
    }
}

# AGENTS.md wording: zero negative, defensive and detached forms.
function wording(text, line, kind) {
    text = tolower(prose(text))
    scan(text, line, kind, "negative", "negative form", "the sentence states what holds")
    scan(text, line, kind, "hedged", "hedged form", "the sentence states the fact directly")
}
AWK

###########################################################
#   TOML                                                  #
###########################################################

read -r -d '' awk_toml <<'AWK'
function file_start() {
    rel = relpath(FILENAME)
    base = rel
    sub(/.*\//, "", base)
    cargo = (base == "Cargo.toml" || base ~ /^Cargo\..*\.toml$/)
    sp = 0
    mode = "key"
    keytext = ""
    table = ""
    table_array = 0
    nh = 0
    block_reset()
    heading_reset()
    multi = ""
    align_flush()
}

# Display name of table header `k`, with the `name` of an array table.
function header_name(k) {
    if (harray[k]) {
        return "[[" hname[k] "]]" (hkey[k] != "" ? " " hkey[k] : "")
    }
    return "[" hname[k] "]"
}

function file_end(    k, rank, sort_key, prev_rank, prev_key, prev) {
    align_flush()
    prev_rank = -1
    for (k = 1; k <= nh; k++) {
        rank = table_rank(hname[k], harray[k])
        if (rank < 0) {
            continue
        }
        sort_key = harray[k] ? tkey(hkey[k]) : tkey(hname[k])
        if (prev_rank >= 0 && (rank < prev_rank || (rank == prev_rank && sort_key < prev_key))) {
            report(hline[k], "toml-table", sprintf("%s belongs before %s", header_name(k), header_name(prev)))
        }
        prev_rank = rank
        prev_key = sort_key
        prev = k
    }
}

# Cargo manifest table order around the core manifest order; other TOML
# files sort their tables by name.
function table_rank(name, array) {
    if (!cargo) {
        return array ? -1 : 0
    }
    if (array) {
        if (name == "bin") return 41
        if (name == "bench") return 80
        if (name == "example") return 81
        return 99
    }
    if (name == "package" || name ~ /^package\./) return 10
    if (name == "badges") return 11
    if (name == "workspace") return 20
    if (name == "workspace.package") return 21
    if (name ~ /^workspace\.lints(\.|$)/) return 22
    if (name ~ /^workspace\.dependencies(\.|$)/) return 23
    if (name ~ /^workspace\./) return 24
    if (name ~ /^lints(\.|$)/) return 30
    if (name == "lib") return 40
    if (name == "features") return 50
    if (name ~ /^build-dependencies(\.|$)/) return 60
    if (name ~ /^dependencies(\.|$)/) return 61
    if (name ~ /^target\..*\.(build-dependencies|dependencies)(\.|$)/) return 62
    if (name ~ /^dev-dependencies(\.|$)/) return 70
    if (name ~ /^target\..*\.dev-dependencies(\.|$)/) return 71
    if (name ~ /^profile(\.|$)/) return 90
    if (name ~ /^patch(\.|$)/) return 95
    if (name == "replace") return 96
    return 99
}

function block_reset() {
    block_key = ""
    block_rank = -1
    block_sort = ""
    block_default = 0
}

# `[features]` order of the core manifest: `default`, then the aggregate
# `full`; the block of `default` lists the platform tiers `alloc`, `std` and
# `standalone` in tier order before its other features.
function feature_rank(name) {
    if (name == "default") return 0
    if (name == "full") return 1
    if (block_default) {
        if (name == "alloc") return 2
        if (name == "std") return 3
        if (name == "standalone") return 4
    }
    return 5
}

function key_rank(name) {
    if (table == "features") {
        return feature_rank(name)
    }
    if (table == "package" || table == "lib" || (table_array && table ~ /^(bin|bench|example)$/)) {
        return name == "name" ? 0 : 1
    }
    return 1
}

function key_sort(name) {
    if (table == "features" && name ~ /.-full$/) {
        name = substr(name, 1, length(name) - 5) "\001"
    }
    return tkey(name)
}

function unquote(text) {
    gsub(/["']/, "", text)
    gsub(/[ \t]/, "", text)
    return text
}

function on_key(text, line,    name, rank, sort_key) {
    name = unquote(text)
    if (table == "features" && name == "default") {
        block_default = 1
    }
    rank = key_rank(name)
    sort_key = key_sort(name)
    heading_order("toml-heading")
    if (block_rank >= 0 && (rank < block_rank || (rank == block_rank && sort_key < block_sort))) {
        report(line, "toml-key", sprintf("\"%s\" belongs before \"%s\"", name, block_key))
    } else if (table == "package" && block_key == "name") {
        report(line, "toml-key", sprintf("a blank line separates \"name\" from \"%s\"", name))
    }
    block_key = name
    block_rank = rank
    block_sort = sort_key
    top_key = name
    if (table_array && name == "name") {
        name_pending = 1
    }
}

# Inline-table key order of the core manifest.
function inline_rank(name) {
    if (name == "package") return 1
    if (name == "path") return 2
    if (name == "git") return 3
    if (name == "branch") return 4
    if (name == "tag") return 5
    if (name == "rev") return 6
    if (name == "version") return 7
    if (name == "registry") return 8
    if (name == "workspace") return 9
    if (name == "default-features") return 10
    if (name == "optional") return 11
    if (name == "features") return 12
    if (name == "level") return 13
    if (name == "priority") return 14
    if (name == "check-cfg") return 15
    return 99
}

# Arrays whose element order carries meaning.
function ordered_array(name) {
    if (table == "alias") return 1
    return name ~ /^(args|authors|cmd|command|entrypoint|link-args|pre-build|run|runner|script|scripts|steps)$/
}

function push(type, name) {
    sp++
    stype[sp] = type
    skey[sp] = name
    sn[sp] = 0
    sstr[sp] = 1
    sgroup[sp] = 0
    tmode[sp] = "key"
    tkeytext[sp] = ""
}

function pending_key() {
    if (sp == 0) {
        return top_key
    }
    if (stype[sp] == "t") {
        return tpending[sp]
    }
    return skey[sp]
}

function add_element(value, string, line, note) {
    sn[sp]++
    sval[sp, sn[sp]] = value
    sline[sp, sn[sp]] = line
    sgrp[sp, sn[sp]] = sgroup[sp]
    snote[sp, sn[sp]] = note
    if (!string) {
        sstr[sp] = 0
    }
}

function pop(    k, rank, prev_rank, name, prev_name) {
    if (stype[sp] == "a") {
        if (sstr[sp] && sn[sp] > 1 && !ordered_array(skey[sp])) {
            for (k = 2; k <= sn[sp]; k++) {
                if (sgrp[sp, k] == sgrp[sp, k - 1] && snote[sp, k] == snote[sp, k - 1] && tkey(sval[sp, k]) < tkey(sval[sp, k - 1])) {
                    report(sline[sp, k], "toml-array", sprintf("\"%s\" belongs before \"%s\" in %s", sval[sp, k], sval[sp, k - 1], skey[sp]))
                }
            }
        }
    } else {
        for (k = 2; k <= sn[sp]; k++) {
            name = sval[sp, k]
            prev_name = sval[sp, k - 1]
            rank = inline_rank(name)
            prev_rank = inline_rank(prev_name)
            if (rank < prev_rank || (rank == prev_rank && rank == 99 && tkey(name) < tkey(prev_name))) {
                report(sline[sp, k], "toml-inline", sprintf("\"%s\" belongs before \"%s\"", name, prev_name))
            }
        }
    }
    sp--
    value_done(0)
}

function value_done(scalar) {
    if (sp == 0) {
        mode = "key"
    } else if (stype[sp] == "t") {
        tmode[sp] = "key"
    } else if (!scalar) {
        sstr[sp] = 0
    }
}

function value_token(k, line) {
    if (T[k] == "[") {
        push("a", pending_key())
        return
    }
    if (T[k] == "{") {
        push("t", pending_key())
        return
    }
    if (sp == 0 && name_pending) {
        hkey[nh] = V[k]
    }
    name_pending = 0
    if (sp > 0 && stype[sp] == "a") {
        add_element(V[k], T[k] == "s", line, line_note)
        return
    }
    value_done(1)
}

function tokenize(s,    i, j, n, c, d, q, buf) {
    NT = 0
    CPOS = 0
    CTEXT = ""
    CEND = 0
    INSIDE = 0
    n = length(s)
    i = 1
    if (multi != "") {
        j = index(s, multi)
        if (j == 0) {
            INSIDE = 1
            return
        }
        i = j + 3
        CEND = i - 1
        multi = ""
    }
    while (i <= n) {
        c = substr(s, i, 1)
        if (c == " " || c == "\t") {
            i++
            continue
        }
        if (c == "#") {
            CPOS = i
            CTEXT = substr(s, i + 1)
            break
        }
        if (c == "\"" || c == "'") {
            q = c c c
            if (substr(s, i, 3) == q) {
                j = index(substr(s, i + 3), q)
                NT++
                T[NT] = "s"
                V[NT] = ""
                if (j == 0) {
                    multi = q
                    CEND = n
                    break
                }
                i += j + 5
                CEND = i - 1
                continue
            }
            j = i + 1
            buf = ""
            while (j <= n) {
                d = substr(s, j, 1)
                if (c == "\"" && d == "\\") {
                    buf = buf substr(s, j, 2)
                    j += 2
                    continue
                }
                if (d == c) {
                    break
                }
                buf = buf d
                j++
            }
            NT++
            T[NT] = "s"
            V[NT] = buf
            i = j + 1
            CEND = j
            continue
        }
        if (index("[]{},=", c)) {
            NT++
            T[NT] = c
            V[NT] = c
            CEND = i
            i++
            continue
        }
        j = i
        while (j <= n && index(" \t[]{},=#\"'", substr(s, j, 1)) == 0) {
            j++
        }
        NT++
        T[NT] = "b"
        V[NT] = substr(s, i, j - i)
        CEND = j - 1
        i = j
    }
}

function parse_line(line,    k, t) {
    for (k = 1; k <= NT; k++) {
        t = T[k]
        if (sp == 0) {
            if (mode == "key") {
                if (t == "b" || t == "s") {
                    if (keytext == "") {
                        keyline = line
                    }
                    keytext = keytext V[k]
                } else if (t == "=") {
                    on_key(keytext, keyline)
                    keytext = ""
                    mode = "value"
                }
                continue
            }
            value_token(k, line)
            continue
        }
        if (stype[sp] == "t") {
            if (tmode[sp] == "key") {
                if (t == "b" || t == "s") {
                    tkeytext[sp] = tkeytext[sp] V[k]
                } else if (t == "=") {
                    tpending[sp] = unquote(tkeytext[sp])
                    tkeytext[sp] = ""
                    sn[sp]++
                    sval[sp, sn[sp]] = tpending[sp]
                    sline[sp, sn[sp]] = line
                    tmode[sp] = "value"
                } else if (t == "}") {
                    pop()
                }
                continue
            }
            if (t == "}") {
                pop()
                continue
            }
            if (t != ",") {
                value_token(k, line)
            }
            continue
        }
        if (t == "]") {
            pop()
        } else if (t != ",") {
            value_token(k, line)
        }
    }
}

# Trailing comments of one block share the column one space after its widest
# line.
function align_add(line, width, column) {
    an++
    aline[an] = line
    awidth[an] = width
    acol[an] = column
}

function align_flush(    k, widest, target) {
    widest = 0
    target = 0
    for (k = 1; k <= an; k++) {
        if (awidth[k] > widest) {
            widest = awidth[k]
        }
        if (acol[k]) {
            target = 1
        }
    }
    if (target) {
        target = widest + 2
        for (k = 1; k <= an; k++) {
            if (acol[k] && acol[k] != target) {
                report(aline[k], "toml-comment", sprintf("trailing comment at column %d, block column %d", acol[k], target))
            }
        }
    }
    an = 0
    adepth = -1
}

FNR == 1 {
    if (NR > 1) {
        file_end()
    }
    file_start()
}

{
    line = $0
    depth = sp
    tokenize(line)
    if (INSIDE) {
        align_flush()
        next
    }
    width = CEND ? dwidth(substr(line, 1, CEND)) : 0
    column = CPOS ? dwidth(substr(line, 1, CPOS - 1)) + 1 : 0

    # Blank and comment-only lines.
    if (NT == 0) {
        align_flush()
        if (sp > 0 && stype[sp] == "a") {
            if (CPOS && CTEXT ~ /^[ \t]*("[^"]*"|'[^']*')[ \t]*,?[ \t]*$/) {
                match(CTEXT, /("[^"]*"|'[^']*')/)
                add_element(substr(CTEXT, RSTART + 1, RLENGTH - 2), 1, FNR, 0)
            } else if (!CPOS) {
                sgroup[sp]++
            }
        } else if (sp == 0) {
            block_reset()
            heading_line(CPOS, "#" CTEXT, FNR)
        }
        next
    }

    # Table headers.
    if (sp == 0 && mode == "key" && T[1] == "[") {
        align_flush()
        align_add(FNR, width, column)
        align_flush()
        header = substr(line, 1, CEND)
        sub(/^[ \t]+/, "", header)
        table_array = (substr(header, 1, 2) == "[[")
        gsub(/^\[+[ \t]*|[ \t]*\]+$/, "", header)
        table = header
        nh++
        hname[nh] = header
        harray[nh] = table_array
        hline[nh] = FNR
        hkey[nh] = ""
        name_pending = 0
        block_reset()
        heading_reset()
        next
    }

    # Column alignment blocks: one depth, closing lines on their own.
    if (T[1] == "]" || T[1] == "}") {
        align_flush()
        align_add(FNR, width, column)
        align_flush()
    } else {
        if (depth != adepth) {
            align_flush()
        }
        adepth = depth
        align_add(FNR, width, column)
    }
    line_note = (CPOS > 0)
    parse_line(FNR)
}

END {
    if (NR > 0) {
        file_end()
    }
}
AWK

###########################################################
#   Git Modules                                           #
###########################################################

read -r -d '' awk_gitmodules <<'AWK'
FNR == 1 {
    rel = relpath(FILENAME)
    section = ""
    key = ""
}

/^[ \t]*\[/ {
    name = $0
    sub(/^[ \t]*\[[^"]*"/, "", name)
    sub(/".*$/, "", name)
    if (section != "" && tkey(name) < tkey(section)) {
        report(FNR, "gitmodules", sprintf("submodule \"%s\" belongs before \"%s\"", name, section))
    }
    section = name
    key = ""
    next
}

/^[ \t]*[A-Za-z]+[ \t]*=/ {
    name = $0
    sub(/^[ \t]*/, "", name)
    sub(/[ \t]*=.*$/, "", name)
    if (key != "" && name < key) {
        report(FNR, "gitmodules", sprintf("key \"%s\" belongs before \"%s\"", name, key))
    }
    key = name
}
AWK

###########################################################
#   Pattern Files                                         #
###########################################################

read -r -d '' awk_patterns <<'AWK'
FNR == 1 {
    rel = relpath(FILENAME)
    prev = ""
    parent = ""
    negated = ""
    heading_reset()
}

/^[ \t]*(#|$)/ {
    prev = ""
    parent = ""
    negated = ""
    heading_line($0 ~ /^[ \t]*#/, $0, FNR)
    next
}

{
    heading_order("pattern-heading")
}

/^!/ {
    pattern = substr($0, 2)
    base = parent
    if (match(base, /[*?[]/)) {
        base = substr(base, 1, RSTART - 1)
    }
    if (parent == "" || index(pattern, base) != 1) {
        report(FNR, "pattern-negation", sprintf("\"%s\" sits directly after the pattern it re-includes", $0))
    } else if (negated != "" && tkey(pattern) < tkey(negated)) {
        report(FNR, "pattern-order", sprintf("\"%s\" belongs before \"!%s\"", $0, negated))
    }
    negated = pattern
    next
}

{
    if (prev != "" && tkey($0) < tkey(prev)) {
        report(FNR, "pattern-order", sprintf("\"%s\" belongs before \"%s\"", $0, prev))
    }
    prev = $0
    parent = $0
    negated = ""
}
AWK

###########################################################
#   Rust                                                  #
###########################################################

read -r -d '' awk_rust <<'AWK'
FNR == 1 {
    rel = relpath(FILENAME)
    base = rel
    sub(/.*\//, "", base)
    consts = (base == "consts.rs")
    comment = 0
    quoted = 0
    raw = -1
    depth = 0
    macros = 0
    attr = ""
    attr_line = 0
    feature_prev = ""
    run_reset()
    scopes = 0
    scope_depth[0] = 0
    scope_cat[0] = 0
    scope_mod[0] = ""
    use_text = ""

    # Homes of the practices, and their state.
    core = (rel ~ /^crates\/wasm-direct-core\//)
    script = (base == "build.rs")
    runner = (rel ~ /^examples\/(.+\/)?runner\//)
    path_home = (rel ~ /^contrib\/polyasm\//)
    print_home = (rel ~ /^crates\/wasm-direct-core\/src\/(print\.rs|error\.rs|panic\/)/)
    exposure_home = (rel ~ /^(examples\/furiosa-npu-driver-rngd|crates\/wasm-direct-(core|http|fio|bindgen|http-bindgen))\//)
    export_macro = (rel == "crates/wasm-direct-bindgen/src/sandbox_export_fn.rs")
    alias = 0
    use_tree = ""
    blocks = 0
    block_kind[0] = "o"
    sinks = 0
    header = "o"
    dfence = 0
}

# Source text with comments removed and literal contents emptied.
function code(s,    i, j, n, c, r) {
    if (!comment && !quoted && index(s, "\"") == 0 && index(s, "'") == 0 && index(s, "/*") == 0) {
        i = index(s, "//")
        return i ? substr(s, 1, i - 1) : s
    }
    r = ""
    n = length(s)
    i = 1
    while (i <= n) {
        if (comment) {
            j = index(substr(s, i), "*/")
            if (j == 0) {
                return r
            }
            comment = 0
            i += j + 1
            continue
        }
        if (quoted) {
            closer = "\""
            for (j = 0; j < raw; j++) {
                closer = closer "#"
            }
            while (i <= n) {
                c = substr(s, i, 1)
                if (raw < 0 && c == "\\") {
                    i += 2
                    continue
                }
                if (substr(s, i, length(closer)) == closer) {
                    break
                }
                i++
            }
            if (i > n) {
                return r
            }
            quoted = 0
            i += length(closer)
            raw = -1
            r = r "\""
            continue
        }
        c = substr(s, i, 1)
        if (c == "/" && substr(s, i + 1, 1) == "/") {
            break
        }
        if (c == "/" && substr(s, i + 1, 1) == "*") {
            comment = 1
            i += 2
            continue
        }
        if (c == "\"") {
            quoted = 1
            raw = -1
            r = r "\""
            i++
            continue
        }
        if ((c == "r" || c == "b") && match(substr(s, i), /^b?r#*"/) && (i == 1 || substr(s, i - 1, 1) !~ /[A-Za-z0-9_]/)) {
            quoted = 1
            raw = RLENGTH - (substr(s, i, 1) == "b" ? 3 : 2)
            r = r "\""
            i += RLENGTH
            continue
        }
        if (c == "'") {
            if (substr(s, i + 1, 1) == "\\") {
                j = index(substr(s, i + 2), "'")
                if (j) {
                    r = r "' '"
                    i += j + 2
                    continue
                }
            } else if (substr(s, i + 2, 1) == "'") {
                r = r "' '"
                i += 3
                continue
            }
        }
        r = r c
        i++
    }
    return r
}

function last_segment(path) {
    sub(/.*::/, "", path)
    return path
}

# Derive rank of the core order; the other derive macros share one rank and
# keep the author's order.
function derive_rank(name) {
    name = last_segment(name)
    if (name == "Copy") return 1
    if (name == "Clone") return 2
    if (name == "Debug") return 3
    if (name == "Default") return 4
    if (name == "PartialEq") return 5
    if (name == "Eq") return 6
    if (name == "PartialOrd") return 7
    if (name == "Ord") return 8
    if (name ~ /^H[a]sh$/) return 9
    if (name == "Serialize") return 10
    if (name == "Deserialize") return 11
    if (name == "KnownLayout") return 20
    if (name == "Immutable") return 21
    if (name == "FromZeros") return 22
    if (name == "TryFromBytes") return 23
    if (name == "FromBytes") return 24
    if (name == "IntoBytes") return 25
    if (name == "Unaligned") return 26
    if (name == "TryDefault") return 99
    return 50
}

function derive_cmp(a, b,    ra, rb) {
    ra = derive_rank(a)
    rb = derive_rank(b)
    return ra == rb ? 0 : (ra < rb ? -1 : 1)
}

# `derive(..)` and `derive_const(..)` lists alike.
function check_derives(text, line,    rest, level, i, c, body, n, parts, k, prev, cur) {
    while (match(text, /(^|[^A-Za-z0-9_])derive(_const)?\(/)) {
        rest = substr(text, RSTART + RLENGTH)
        level = 1
        body = ""
        for (i = 1; i <= length(rest); i++) {
            c = substr(rest, i, 1)
            if (c == "(") {
                level++
            } else if (c == ")") {
                level--
                if (level == 0) {
                    break
                }
            }
            body = body c
        }
        text = substr(rest, i + 1)
        n = split(body, parts, ",")
        prev = ""
        for (k = 1; k <= n; k++) {
            cur = parts[k]
            gsub(/[ \t]/, "", cur)
            if (cur == "" || cur ~ /\$/) {
                continue
            }
            if (prev != "" && derive_cmp(cur, prev) < 0) {
                report(line, "derive", sprintf("%s belongs before %s", cur, prev))
            }
            prev = cur
        }
    }
}

function check_features(text, line,    body, n, parts, k, cur) {
    body = text
    sub(/^#!\[feature\(/, "", body)
    sub(/\)\]$/, "", body)
    n = split(body, parts, ",")
    for (k = 1; k <= n; k++) {
        cur = parts[k]
        gsub(/[ \t]/, "", cur)
        if (cur == "") {
            continue
        }
        if (feature_prev != "" && vcmp(cur, feature_prev) < 0) {
            report(line, "feature", sprintf("%s belongs before %s", cur, feature_prev))
        }
        feature_prev = cur
    }
}

function run_reset() {
    mod_prev = ""
    use_prev = ""
}

# Splits a use path at `::` outside braces.
function use_split(path, segs,    n, i, c, level, cur) {
    n = 0
    level = 0
    cur = ""
    for (i = 1; i <= length(path); i++) {
        c = substr(path, i, 1)
        if (c == "{") level++
        if (c == "}") level--
        if (level == 0 && substr(path, i, 2) == "::") {
            segs[++n] = cur
            cur = ""
            i++
            continue
        }
        cur = cur c
    }
    segs[++n] = cur
    return n
}

function root_rank(seg) {
    if (seg == "self") return 0
    if (seg == "super") return 1
    if (seg == "crate") return 2
    if (seg == "") return 3
    return 4
}

function seg_rank(seg) {
    if (seg == "*") return 2
    if (substr(seg, 1, 1) == "{") return 3
    return 1
}

function use_cmp(a, b,    sa, sb, na, nb, k, ra, rb, c) {
    na = use_split(a, sa)
    nb = use_split(b, sb)
    ra = root_rank(sa[1])
    rb = root_rank(sb[1])
    if (ra != rb) {
        return ra < rb ? -1 : 1
    }
    for (k = 1; k <= na && k <= nb; k++) {
        ra = seg_rank(sa[k])
        rb = seg_rank(sb[k])
        if (ra != rb) {
            return ra < rb ? -1 : 1
        }
        c = vcmp(sa[k], sb[k])
        if (c) {
            return c
        }
    }
    return na == nb ? 0 : (na < nb ? -1 : 1)
}

function use_item(text, line,    path, list, n, items, k, prev, cur) {
    path = text
    sub(/^(pub(\([^)]*\))?[ \t]+)?use[ \t]+/, "", path)
    sub(/;.*$/, "", path)
    gsub(/[ \t]/, "", path)
    if (use_prev != "" && use_cmp(path, use_prev) < 0) {
        report(line, "use-order", sprintf("use %s belongs before use %s", path, use_prev))
    }
    use_prev = path
    mod_prev = ""
    if (match(path, /\{[^{}]*\}$/)) {
        list = substr(path, RSTART + 1, RLENGTH - 2)
        n = split(list, items, ",")
        prev = ""
        for (k = 1; k <= n; k++) {
            cur = items[k]
            if (cur == "") {
                continue
            }
            if (prev != "" && (cur == "self" || (prev != "self" && use_cmp(cur, prev) < 0))) {
                report(line, "use-order", sprintf("%s belongs before %s", cur, prev))
            }
            prev = cur
        }
    }
}

function consts_item(text, line, opens,    cat, name, kind) {
    cat = 0
    if (text ~ /^(pub(\([^)]*\))?[ \t]+)?use[ \t]/) {
        cat = 1
        kind = "use item"
    } else if (text ~ /^(pub(\([^)]*\))?[ \t]+)?(const|static)[ \t]/ && text !~ /^(pub(\([^)]*\))?[ \t]+)?const[ \t]+(unsafe[ \t]+)?fn[ \t]/) {
        cat = 2
        kind = "constant"
    } else if (match(text, /^(pub(\([^)]*\))?[ \t]+)?mod[ \t]+[A-Za-z_][A-Za-z0-9_]*/)) {
        cat = 3
        kind = "module"
        name = substr(text, RSTART, RLENGTH)
        sub(/.*mod[ \t]+/, "", name)
    }
    if (!cat) {
        return
    }
    if (cat < scope_cat[scopes]) {
        report(line, "consts-order", sprintf("%s after a %s; a constant module lists use items, then constants, then nested modules", kind, scope_kind[scopes]))
    } else {
        scope_cat[scopes] = cat
        scope_kind[scopes] = kind
    }
    if (cat == 3) {
        if (scope_mod[scopes] != "" && vcmp(name, scope_mod[scopes]) < 0) {
            report(line, "consts-order", sprintf("module %s belongs before module %s", name, scope_mod[scopes]))
        }
        scope_mod[scopes] = name
        if (opens) {
            scopes++
            scope_depth[scopes] = depth + 1
            scope_cat[scopes] = 0
            scope_kind[scopes] = ""
            scope_mod[scopes] = ""
        }
    }
}

{
    clean = code($0)
    text = clean
    sub(/^[ \t]+/, "", text)
    sub(/[ \t]+$/, "", text)
    copy = clean
    opens = gsub(/\{/, "", copy)
    copy = clean
    closes = gsub(/\}/, "", copy)
    inside = (macros > 0)
    inside_use = inside && !macro_select[macros]

    # Attributes, collected across lines until their brackets close.
    if (attr != "" || text ~ /^#!?\[/) {
        if (attr == "") {
            attr_line = FNR
        }
        attr = attr " " text
        copy = attr
        balance = gsub(/\[/, "", copy)
        copy = attr
        balance -= gsub(/\]/, "", copy)
        if (balance <= 0) {
            sub(/^ /, "", attr)
            check_derives(attr, attr_line)
            if (attr ~ /^#!\[feature\([^()]*\)\]$/) {
                check_features(attr, attr_line)
            } else {
                feature_prev = ""
            }
            attr = ""
        }
    } else if (use_text != "") {
        use_text = use_text " " text
        if (index(text, ";")) {
            if (inside_use) {
                use_item(use_text, use_line)
            }
            use_text = ""
        }
    } else {
        feature_prev = ""
        if (inside) {
            if (match(text, /^(pub(\([^)]*\))?[ \t]+)?mod[ \t]+[A-Za-z_][A-Za-z0-9_]*[ \t]*;/)) {
                name = substr(text, RSTART, RLENGTH)
                sub(/.*mod[ \t]+/, "", name)
                sub(/[ \t]*;$/, "", name)
                if (mod_prev != "" && vcmp(name, mod_prev) < 0) {
                    report(FNR, "mod-order", sprintf("mod %s belongs before mod %s", name, mod_prev))
                }
                mod_prev = name
                use_prev = ""
            } else if (text ~ /^(pub(\([^)]*\))?[ \t]+)?use[ \t]/) {
                use_line = FNR
                if (index(text, ";")) {
                    if (inside_use) {
                        use_item(text, FNR)
                    }
                } else {
                    use_text = text
                }
            } else {
                run_reset()
            }
        }
    }

    if (consts && depth == scope_depth[scopes] && text != "" && text !~ /^#/) {
        consts_item(text, FNR, opens > closes)
    }

    # Brace macros such as `cfg_if! {` hold items rustfmt leaves alone, and
    # rustfmt orders the use items of `cfg_select! {`.
    if (text ~ /[A-Za-z0-9_]![ \t]*\{$/) {
        macros++
        macro_depth[macros] = depth
        macro_select[macros] = (text ~ /(^|[^A-Za-z0-9_])cfg_select![ \t]*\{$/)
        run_reset()
    }
    depth += opens - closes
    while (macros > 0 && depth <= macro_depth[macros]) {
        macros--
        run_reset()
    }
    while (scopes > 0 && depth < scope_depth[scopes]) {
        scopes--
    }
}

# The practices of the Rust sources beside their orderings. Their rule reads
# `clean` and `text`, the line the ordering rule leaves with comments removed
# and literal contents emptied, so it follows that rule.

# A use statement whose root is the `tracing` crate, and the local name
# `tracing` a use statement binds to the facade or to a module of its own.
function tracing_use(tree, line,    path) {
    path = tree
    sub(/^(pub(\([^)]*\))?[ \t]+)?use[ \t]+/, "", path)
    gsub(/[ \t]/, "", path)
    if (path ~ /^(::)?tracing(::|;|as)/) {
        report(line, "tracing-path", "tracing reaches code through ::wasm_direct_core::tracing")
    } else if (path ~ /(::|[{,])tracing([;,}]|as|::\{([^}]*,)?self[,}])/) {
        alias = 1
    }
}

# Block kinds: `i` marks an impl or trait body, `s` the impl of a tracing
# subscriber or layer, `o` every other brace. Bracket groups such as `[T; N]`
# leave the scan first.
function item_blocks(s,    c, stripped) {
    if (index(s, "[")) {
        do {
            stripped = gsub(/\[[^][]*\]/, "", s)
        } while (stripped)
    }
    while (match(s, /[{};]/)) {
        c = substr(s, RSTART, 1)
        s = substr(s, RSTART + 1)
        if (c == "{") {
            blocks++
            block_kind[blocks] = header
            sinks += (header == "s")
            header = "o"
        } else if (c == "}") {
            if (blocks > 0) {
                sinks -= (block_kind[blocks] == "s")
                blocks--
            }
        } else {
            header = "o"
        }
    }
}

# The argument list of the call that opens at `start`, empty when it closes
# on a later line.
function call_args(s, start,    i, c, level) {
    level = 0
    for (i = start; i <= length(s); i++) {
        c = substr(s, i, 1)
        if (c == "(") {
            level++
        } else if (c == ")") {
            level--
            if (level == 0) {
                return substr(s, start + 1, i - start - 1)
            }
        }
    }
    return ""
}

# A clap builder `.env(name)` takes one argument; `Command::env` takes two.
function clap_env(s,    rest, args, copy) {
    rest = s
    while (match(rest, /\.env[ \t]*\(/)) {
        args = call_args(rest, RSTART + RLENGTH - 1)
        rest = substr(rest, RSTART + RLENGTH)
        if (args == "") {
            continue
        }
        copy = args
        gsub(/\([^()]*\)/, "", copy)
        if (index(copy, ",") == 0) {
            return 1
        }
    }
    return 0
}

# Whether column `at` of the line lies inside a string literal of the code.
function in_literal(s, at,    before) {
    if (!at || index(clean, "\"") == 0) {
        return 0
    }
    before = substr(s, 1, at - 1)
    return gsub(/"/, "", before) % 2 == 1
}

{
    item = text
    if (substr(item, 1, 1) == "#") {
        sub(/^(#!?\[[^]]*\][ \t]*)+/, "", item)
    }

    # `#[path]` lives in contrib/polyasm alone.
    if (!path_home && index(text, "path") && (text ~ /^#!?\[[ \t]*path[ \t]*=/ || text ~ /^#!?\[[ \t]*cfg_attr[ \t]*\(.*[(,][ \t]*path[ \t]*=/)) {
        report(FNR, "path-attr", "code of one crate reaches another as a { workspace = true } dependency; #[path] lives in contrib/polyasm alone")
    }

    # The runner's clap struct reads the environment and the command line.
    if (!script) {
        if (index(clean, "env::") && (clean ~ /(^|[^A-Za-z0-9_])env::(var|var_os|vars|vars_os|args|args_os|set_var|remove_var|temp_dir|home_dir)([^A-Za-z0-9_]|$)/ || clean ~ /(^|[^A-Za-z0-9_])env::\{([^}]*[{, \t])?(var|var_os|vars|vars_os|args|args_os|set_var|remove_var|temp_dir|home_dir)[ \t]*[,}]/)) {
            report(FNR, "env-read", "the runner's clap struct reads the environment and the command line; the value reaches here as a parameter")
        }
        if (index($0, "/proc/") && in_literal($0, match($0, /\/proc\/(self\/environ|self\/cmdline|cmdline)/))) {
            report(FNR, "env-read", "the runner's clap struct reads the environment and the command line; the value reaches here as a parameter")
        }
        if (!runner && index(clean, ".env") && clap_env(clean)) {
            report(FNR, "env-read", "the runner's clap struct reads a variable through the env attribute of its field")
        }
        if (clean ~ /from_|parse|get_matches/ && (clean ~ /(^|[^A-Za-z0-9_])([A-Za-z0-9_]*_)?from_(default_)?env(ironment)?[ \t]*\(/ || clean ~ /(parse|get_matches)_from[ \t]*\([ \t]*\[/ || (!runner && (clean ~ /[A-Za-z0-9_>]::(try_)?parse(_from[ \t]*\(|[ \t]*\([ \t]*\))/ || clean ~ /\.(try_)?get_matches(_from|_mut)?[ \t]*\(/)))) {
            report(FNR, "env-read", "the runner's clap struct holds every setting; a library takes it as a parameter")
        }
    }

    # Tracing reaches code through ::wasm_direct_core::tracing.
    if (!core) {
        if (use_tree == "" && index(item, "use") && item ~ /^(pub(\([^)]*\))?[ \t]+)?use[ \t]/) {
            use_tree = item
            tree_line = FNR
        } else if (use_tree != "") {
            use_tree = use_tree " " text
        }
        if (use_tree != "") {
            if (index(text, ";")) {
                tracing_use(use_tree, tree_line)
                use_tree = ""
            }
        } else if (index(clean, "tracing")) {
            if (item ~ /^(pub(\([^)]*\))?[ \t]+)?mod[ \t]+tracing([ \t;{]|$)/) {
                alias = 1
            } else if (item ~ /^extern[ \t]+crate[ \t]+tracing([ \t;]|$)/ || clean ~ /(^|[^A-Za-z0-9_:])::tracing::/ || (!alias && clean ~ /(^|[^A-Za-z0-9_:$])tracing::/)) {
                report(FNR, "tracing-path", "tracing reaches code through ::wasm_direct_core::tracing")
            }
        }
        if (clean ~ /unsaid|quiet/ && (item ~ /^(pub(\([^)]*\))?[ \t]+)?((macro_rules![ \t]*|macro[ \t]+|mod[ \t]+)(unsaid|quiet)|fn[ \t]+unsaid)[A-Za-z0-9_]*/ || clean ~ /(^|[^A-Za-z0-9_])(crate|self|super)::unsaid/ || clean ~ /(^|[^A-Za-z0-9_:])unsaid[A-Za-z0-9_]*!/)) {
            report(FNR, "unsaid", "wasm-direct-core's tracing facade holds the one helper for tracing-only values")
        }
    }

    # Output goes through tracing; build scripts speak to cargo on stdout,
    # and a tracing subscriber writes the events it receives.
    if (!script && !print_home && !sinks && clean ~ /print|dbg|stdout|stderr/ && (clean ~ /(^|[^A-Za-z0-9_])(print|println|eprint|eprintln|dbg)![ \t]*[(\[{]/ || clean ~ /(^|[^A-Za-z0-9_.])(stdout|stderr)[ \t]*\([ \t]*\)/)) {
        report(FNR, "print", "output goes through ::wasm_direct_core::tracing")
    }

    # Every named const lives in consts.rs; associated consts, `const _`,
    # const generics and const fn stay where they are.
    if (index(item, "const") && !consts && match(item, /^(pub(\([^)]*\))?[ \t]+)?const[ \t]+[A-Za-z_][A-Za-z0-9_]*[ \t]*:/) && item !~ /^(pub(\([^)]*\))?[ \t]+)?const[ \t]+_[ \t]*:/ && item !~ /[,>][ \t]*$/ && item !~ /:.*[$#]/ && block_kind[blocks] == "o") {
        name = item
        sub(/^(pub(\([^)]*\))?[ \t]+)?const[ \t]+/, "", name)
        sub(/[ \t]*:.*/, "", name)
        report(FNR, "const-place", sprintf("const %s lives in the crate's consts.rs", name))
    }
    if (item ~ /impl|trait/) {
        if (item ~ /^(pub(\([^)]*\))?[ \t]+)?((unsafe|default|const)[ \t]+)*impl([ \t<]|$).*(Subscriber|Layer(<.*>)?)[ \t]+for[ \t]/) {
            header = "s"
        } else if (item ~ /^(pub(\([^)]*\))?[ \t]+)?((unsafe|default|const|auto)[ \t]+)*(impl|trait)([ \t<]|$)/) {
            header = "i"
        }
    }
    if (clean ~ /[{};]/) {
        item_blocks(clean)
    }

    # cfg_select! over cfg!.
    if (index(clean, "cfg!") && clean ~ /(^|[^A-Za-z0-9_])cfg![ \t]*\(/) {
        report(FNR, "cfg-macro", "cfg_select! chooses between configurations")
    }

    # AGENTS.md bans the file-embedding macros.
    if (index(clean, "include_") && match(clean, /(^|[^A-Za-z0-9_])include_(s[t]r|b[y]tes)![ \t]*[(\[{]/)) {
        name = substr(clean, RSTART, RLENGTH)
        sub(/^[^A-Za-z0-9_]/, "", name)
        sub(/![ \t]*.$/, "", name)
        report(FNR, "include-macro", sprintf("data reaches the crate at run time; AGENTS.md bans %s!", name))
    }

    # AGENTS.md bans harness code and open-work markers in code and comments.
    if (clean ~ /t[e]st|t[o]do/ && (text ~ /^#!?\[[ \t]*([A-Za-z_][A-Za-z0-9_]*::)*t[e]st[ \t]*(\]|\()/ || (text ~ /^#!?\[[ \t]*cfg(_attr)?[ \t]*\(/ && text ~ /[(, \t]t[e]st[ \t]*[),]/) || clean ~ /(^|[^A-Za-z0-9_])cfg![ \t]*\([^)]*(^|[(, \t])t[e]st[ \t]*[),]/ || item ~ /^(pub(\([^)]*\))?[ \t]+)?mod[ \t]+t[e]sts?([ \t;{]|$)/ || clean ~ /(^|[^A-Za-z0-9_])t[o]do![ \t]*[(\[{]/)) {
        report(FNR, "harness", "the tree holds production code alone (AGENTS.md)")
    }
    if ($0 ~ /[Tt][Oo][Dd][Oo]/ && $0 ~ /(^|[^A-Za-z0-9_])[Tt][Oo][Dd][Oo]([^A-Za-z0-9_]|$)/ && clean !~ /(^|[^A-Za-z0-9_])[Tt][Oo][Dd][Oo]([^A-Za-z0-9_]|$)/) {
        report(FNR, "harness", "comments state present knowledge (AGENTS.md)")
    }

    # Exposure goes through #[export] or #[offload].
    if (!exposure_home && substr(text, 1, 1) == "#" && text ~ /^#!?\[/ && text ~ /[[(, \t](no_mangle|export_name)([^A-Za-z0-9_]|$)/ && $0 !~ /export_name[ \t]*=[ \t]*"efi_main"/) {
        report(FNR, "exposure", "exposure goes through #[export] or #[offload]")
    }

    # One #[export] expansion serves every target.
    if (export_macro && (clean ~ /(^|[^A-Za-z0-9_])target_(arch|os|family|env|abi|vendor|endian|pointer_width|has_atomic)([^A-Za-z0-9_]|$)/ || clean ~ /cfg(_attr)?[ \t]*\(([^)]*[(, \t])?(unix|windows)[ \t]*[),]/)) {
        report(FNR, "export-cfg", "the #[export] expansion carries one body for every target")
    }
}

# Doc comment wording: `///` and `//!` lines outside their fenced examples.
/^[ \t]*\/\/[\/!]/ {
    dtext = $0
    sub(/^[ \t]*\/\/[\/!][ \t]?/, "", dtext)
    if (dtext ~ /^[ \t]*(```|~~~)/) {
        dfence = !dfence
    } else if (!dfence) {
        wording(dtext, FNR, "doc-wording")
    }
}

!/^[ \t]*\/\/[\/!]/ {
    dfence = 0
}
AWK

###########################################################
#   Markdown                                              #
###########################################################

read -r -d '' awk_markdown <<'AWK'
FNR == 1 {
    rel = relpath(FILENAME)
    fence = ""
    table = 0
    levels = 0

    # The user's instruction files at the root carry the user's own words.
    user = (rel ~ /^(AGENTS|CLAUDE|PROMPT|_PROMPT|_USER_FEEDBACK)\.md$/)
}

# AGENTS.md banned words as words, code included. S[h]a d[i]gests of external
# data stay as the rule allows, and the `r[e]produce.py` scripts of
# `benchmarks/` keep their name.
function md_words(text, line,    lower) {
    gsub(/benchmarks\/[^ \t`)]*\/r[e]produce\.py/, " ", text)
    scan(tolower(text), line, "md-word", "macro", "banned word", "AGENTS.md bans it at the source")
    lower = tolower(gensub(/([a-z])([A-Z])/, "\\1 \\2", "g", text))
    gsub(/_/, " ", lower)
    scan(lower, line, "md-word", "word", "banned word", "AGENTS.md bans it at the source")
}

# Relative time words, diary narration and change sections in prose; the
# idioms `as it was`, `round trip` and `round robin` stay.
function md_time(text, line) {
    text = tolower(text)
    gsub(/as (it|they) (was|were)|round[ -](trip|robin)/, " ", text)
    scan(text, line, "md-time", "time", "time word", "documents hold present-tense knowledge")
    scan(text, line, "md-time", "diary", "diary form", "documents state what holds in the present tense")
    scan(text, line, "md-time", "section", "change section", "documents hold present-tense knowledge")
}

function table_row(line,    n, i, c, column, ascii) {
    n = 0
    column = 0
    ascii = (line ~ /^[\t -~]*$/)
    for (i = 1; i <= length(line); i++) {
        c = substr(line, i, 1)
        if (c == "\\") {
            column += ascii ? 2 : dwidth(substr(line, i, 2))
            i++
            continue
        }
        column += ascii ? 1 : dwidth(c)
        if (c == "|") {
            pipes[++n] = column
        }
    }
    if (!table) {
        table = FNR
        ref_n = n
        for (i = 1; i <= n; i++) {
            ref[i] = pipes[i]
        }
        return
    }
    if (n != ref_n) {
        report(FNR, "md-table", sprintf("row holds %d pipes, header row %d holds %d", n, table, ref_n))
        return
    }
    for (i = 1; i <= n; i++) {
        if (pipes[i] != ref[i]) {
            report(FNR, "md-table", sprintf("pipe %d at display column %d, header row at %d", i, pipes[i], ref[i]))
            return
        }
    }
}

function list_item(indent, marker, gap,    ordered, content, k, found, number, parent) {
    ordered = (marker ~ /^[0-9]/)
    if (!ordered && marker != "-") {
        report(FNR, "md-list", sprintf("marker \"%s\"; unordered lists use \"-\"", marker))
    }
    if (ordered && marker ~ /\)$/) {
        report(FNR, "md-list", sprintf("marker \"%s\"; ordered lists use \"N.\"", marker))
    }
    if (gap != 1) {
        report(FNR, "md-list", sprintf("%d spaces after the marker; one space follows a marker", gap))
    }
    content = indent + length(marker) + 1
    number = ordered ? substr(marker, 1, length(marker) - 1) + 0 : 0
    found = 0
    for (k = levels; k >= 1; k--) {
        if (lindent[k] == indent) {
            found = 1
            break
        }
        if (lcontent[k] == indent) {
            found = 2
            break
        }
        if (lindent[k] < indent) {
            break
        }
    }
    if (indent == 0) {
        found = (levels >= 1 && lindent[1] == 0) ? 1 : 3
        k = found == 1 ? 1 : 0
    }
    if (found == 1 && lordered[k] == ordered) {
        levels = k
        if (ordered) {
            if (lstyle[k] == "") {
                lstyle[k] = (number == lnumber[k]) ? "alike" : (number == lnumber[k] + 1 ? "sequence" : "")
                if (lstyle[k] == "") {
                    report(FNR, "md-list", sprintf("item %d after item %d; ordered items run in sequence or all alike", number, lnumber[k]))
                    lstyle[k] = "sequence"
                }
            } else if ((lstyle[k] == "alike" && number != lnumber[k]) || (lstyle[k] == "sequence" && number != lnumber[k] + 1)) {
                report(FNR, "md-list", sprintf("item %d after item %d; this list runs %s", number, lnumber[k], lstyle[k] == "alike" ? "all alike" : "in sequence"))
            }
            lnumber[k] = number
        }
        return
    }
    if (found == 0) {
        parent = levels >= 1 ? lcontent[levels] : 0
        for (k = levels; k >= 1; k--) {
            if (lindent[k] < indent) {
                parent = lcontent[k]
                break
            }
        }
        report(FNR, "md-list", sprintf("item indented %d columns; a nested item starts at its parent's content column %d", indent, parent))
        k = levels
    } else if (found == 1) {
        k = k - 1
    } else if (found == 3) {
        k = 0
    }
    levels = k + 1
    lindent[levels] = indent
    lcontent[levels] = content
    lordered[levels] = ordered
    lnumber[levels] = number
    lstyle[levels] = ""
}

{
    line = $0

    # Dates and banned words count on every line, fenced code included; the
    # other wording forms read the prose.
    if (!user) {
        scan(line, FNR, "md-time", "date", "date", "documents hold present-tense knowledge")
        scan(line, FNR, "md-time", "stamp", "timestamp", "documents name a run by its kind, `<kind>-*`")
        md_words(line, FNR)
    }
    if (fence != "") {
        if (match(line, /^[ \t]*(```+|~~~+)[ \t]*$/) && index(line, fence)) {
            fence = ""
        }
        next
    }
    if (match(line, /^[ \t]*(```+|~~~+)/)) {
        fence = substr(line, RSTART, RLENGTH)
        sub(/^[ \t]+/, "", fence)
        table = 0
        next
    }
    if (!user) {
        wording(line, FNR, "md-wording")
        md_time(prose(line), FNR)
    }
    if (line ~ /^[ \t]*\|/) {
        table_row(line)
    } else {
        table = 0
    }
    if (line ~ /^ *([-*_] *)([-*_] *)([-*_] *)+$/) {
        levels = 0
        next
    }
    if (match(line, /^ *([-*+]|[0-9]+[.)]) +/)) {
        prefix = substr(line, 1, RLENGTH)
        match(prefix, /^ */)
        indent = RLENGTH
        marker = substr(prefix, indent + 1)
        sub(/ +$/, "", marker)
        gap = length(prefix) - indent - length(marker)
        list_item(indent, marker, gap)
        next
    }
    if (line ~ /^[ \t]*$/) {
        next
    }
    if (line !~ /^[ \t]/) {
        levels = 0
    }
}
AWK

###########################################################
#   Arrogant Wording                                      #
###########################################################

read -r -d '' awk_arrogant <<'AWK'
# The r[e]fus family in every repository text file, read byte-wise under the
# C locale. External names keep their spelling: the errno `ECONNR[E]FUSED`,
# Rust's `ConnectionR[e]fused`, Python's `ConnectionR[e]fusedError` and the
# errno text "Connection r[e]fused".
FNR == 1 {
    rel = relpath(FILENAME)
}

# Each distinct word of a line reports once.
/[Rr][Ee][Ff][Uu][Ss]/ {
    n = patsplit($0, words, /[[:alnum:]_]*[Rr][Ee][Ff][Uu][Ss][[:alnum:]_]*/, gaps)
    delete seen
    for (k = 1; k <= n; k++) {
        word = tolower(words[k])
        if (word ~ /^(econnr[e]fused|connectionr[e]fused(error)?)$/) {
            continue
        }
        if (word ~ /^r[e]fused$/ && tolower(substr(gaps[k - 1], length(gaps[k - 1]) - 10)) == "connection ") {
            continue
        }
        if (!seen[words[k]]++) {
            report(FNR, "arrogant-word", sprintf("\"%s\"; a positive verb names what happens (\"X goes through Y\", \"Y takes X\")", words[k]))
        }
    }
}
AWK

###########################################################
#   Repository Layout                                     #
###########################################################

# Cargo manifests: workspace membership, dependency sources, package names,
# targets and the `[patch.crates-io]` sources of `Cargo.ci.toml`.
read -r -d '' awk_layout_manifest <<'AWK'
# Code of a physical line up to its comment (`CODE`), and the same text
# with every string character but the quotes turned into `x` (`BLANK`), so
# brackets, dots and `=` inside strings leave the structure alone.
function toml_code(text,    i, n, c, q, code, blank) {
    code = ""
    blank = ""
    q = ""
    n = length(text)
    for (i = 1; i <= n; i++) {
        c = substr(text, i, 1)
        if (q != "") {
            code = code c
            if (q == "\"" && c == "\\" && i < n) {
                code = code substr(text, i + 1, 1)
                blank = blank "xx"
                i++
            } else if (c == q) {
                q = ""
                blank = blank c
            } else {
                blank = blank "x"
            }
            continue
        }
        if (c == "#") {
            break
        }
        if (c == "\"" || c == "'") {
            q = c
        }
        code = code c
        blank = blank c
    }
    CODE = code
    BLANK = blank
}

function trim(text) {
    gsub(/^[ \t]+|[ \t]+$/, "", text)
    return text
}

function unquote(text) {
    gsub(/["' \t]/, "", text)
    return text
}

# Content of the first string of a value.
function unstring(text) {
    if (match(text, /"[^"]*"|'[^']*'/)) {
        return substr(text, RSTART + 1, RLENGTH - 2)
    }
    return ""
}

function dirname(path) {
    if (path !~ /\//) {
        return ""
    }
    sub(/\/[^\/]*$/, "", path)
    return path
}

function manifest_of(path) {
    return path == "" ? "Cargo.toml" : path "/Cargo.toml"
}

function depth_of(blank,    copy, open) {
    copy = blank
    open = gsub(/[[{]/, "", copy)
    copy = blank
    return open - gsub(/[]}]/, "", copy)
}

# Splits the top-level keys of an inline table into `ITEM_KEY[1..]`,
# `ITEM_VALUE[1..]` and `ITEM_BLANK[1..]`, and returns their count.
function inline_items(code, blank,    start, stop, k, n, c, depth, piece, pblank, eq) {
    start = index(blank, "{")
    stop = length(blank)
    while (stop > start && substr(blank, stop, 1) != "}") {
        stop--
    }
    n = 0
    depth = 0
    piece = ""
    pblank = ""
    for (k = start + 1; k <= stop; k++) {
        c = substr(blank, k, 1)
        if (k == stop || (c == "," && depth == 0)) {
            eq = index(pblank, "=")
            if (eq) {
                n++
                ITEM_KEY[n] = unquote(substr(piece, 1, eq - 1))
                ITEM_VALUE[n] = trim(substr(piece, eq + 1))
                ITEM_BLANK[n] = trim(substr(pblank, eq + 1))
            }
            piece = ""
            pblank = ""
            continue
        }
        if (c == "[" || c == "{") {
            depth++
        } else if (c == "]" || c == "}") {
            depth--
        }
        piece = piece substr(code, k, 1)
        pblank = pblank c
    }
    return n
}

# One dependency of one table of the current manifest.
function dep(name, line,    id, k) {
    id = rel SUBSEP dep_table SUBSEP name
    if (id in dep_id) {
        return dep_id[id]
    }
    k = ++dn
    dep_id[id] = k
    dfile[k] = rel
    dname[k] = name
    dline[k] = line
    dplain[k] = dep_plain
    dkeys[k] = ""
    return k
}

function dep_key(k, key, value, vblank) {
    dkeys[k] = dkeys[k] " " key
    if (key == "workspace" && vblank == "true") {
        dws[k] = 1
    } else if (key == "optional" && vblank == "true") {
        dopt[k] = 1
    } else if (key == "package") {
        dpkg[k] = unstring(value)
    }
}

function table_open(blank, code, line,    name, raw, array) {
    array = (blank ~ /^[ \t]*\[\[/)
    name = blank
    gsub(/^[ \t]*\[+[ \t]*|[ \t]*\]+[ \t]*$/, "", name)
    raw = code
    gsub(/^[ \t]*\[+[ \t]*|[ \t]*\]+[ \t]*$/, "", raw)
    table = name
    entry = 0
    dep_table = ""
    if (name == "workspace" || name ~ /^workspace\./) {
        isws[dir] = 1
    }
    if (name == "package") {
        haspkg[rel] = 1
    }
    if (array && name ~ /^(bin|t[e]st|bench)$/) {
        tn++
        tfile[tn] = rel
        tkind[tn] = name
        tline[tn] = line
    }
    if (!array && name ~ /^(target\.[^.]+\.)?(dev-|build-)?dependencies$/) {
        dep_table = name
        dep_plain = (name !~ /(dev|build)-dependencies$/)
    } else if (!array && name ~ /^(target\.[^.]+\.)?(dev-|build-)?dependencies\.[^.]+$/) {
        # `[dependencies.<name>]`: the keys below describe one dependency.
        dep_table = name
        sub(/\.[^.]+$/, "", dep_table)
        dep_plain = (dep_table !~ /(dev|build)-dependencies$/)
        sub(/.*\./, "", raw)
        entry = dep(unquote(raw), line)
    }
}

function statement(code, blank, line,    eq, key, value, vblank, name, rest, k, n, j, path) {
    if (blank ~ /^[ \t]*\[/) {
        table_open(blank, code, line)
        return
    }
    eq = index(blank, "=")
    if (!eq) {
        return
    }
    key = unquote(substr(code, 1, eq - 1))
    value = trim(substr(code, eq + 1))
    vblank = trim(substr(blank, eq + 1))
    if (entry) {
        dep_key(entry, key, value, vblank)
        return
    }
    if (dep_table != "") {
        name = key
        rest = ""
        if (index(key, ".")) {
            name = substr(key, 1, index(key, ".") - 1)
            rest = substr(key, index(key, ".") + 1)
        }
        k = dep(name, line)
        if (rest != "") {
            dep_key(k, rest, value, vblank)
        } else if (vblank ~ /^\{/) {
            n = inline_items(value, vblank)
            for (j = 1; j <= n; j++) {
                dep_key(k, ITEM_KEY[j], ITEM_VALUE[j], ITEM_BLANK[j])
            }
        } else {
            dep_key(k, "version", value, vblank)
        }
        return
    }
    if (table == "package") {
        if (key == "name") {
            pkgname[rel] = unstring(value)
            pkgline[rel] = line
        } else if (key == "homepage") {
            homeline[rel] = line
        }
        return
    }
    if (table == "workspace" && key == "exclude") {
        while (match(value, /"[^"]*"/)) {
            excl[dir, ++excl_n[dir]] = substr(value, RSTART + 1, RLENGTH - 2)
            value = substr(value, RSTART + RLENGTH)
        }
        return
    }
    if (table != "workspace.dependencies" && table != "patch.crates-io") {
        return
    }
    name = key
    sub(/\..*/, "", name)
    path = ""
    n = vblank ~ /^\{/ ? inline_items(value, vblank) : 0
    for (j = 1; j <= n; j++) {
        if (ITEM_KEY[j] == "path") {
            path = unstring(ITEM_VALUE[j])
        } else if (table == "workspace.dependencies" && ITEM_KEY[j] == "package") {
            wspkg[dir, name] = unstring(ITEM_VALUE[j])
        } else if (table == "patch.crates-io" && ITEM_KEY[j] == "git") {
            purl[rel, name] = unstring(ITEM_VALUE[j])
        } else if (table == "patch.crates-io" && ITEM_KEY[j] == "branch") {
            pbranch[rel, name] = unstring(ITEM_VALUE[j])
        }
    }
    if (table == "workspace.dependencies") {
        wsdef[dir, name] = line
        wn++
        wroot[wn] = dir
        wfile[wn] = rel
        wname[wn] = name
        wline[wn] = line
        wpath[wn] = path
    } else {
        pn[rel]++
        pname[rel, pn[rel]] = name
        pline[rel, name] = line
        ppath[rel, name] = path
    }
}

# Directories the repository root's exclude list keeps outside.
function outside(path,    k) {
    for (k = 1; k <= excl_n[""]; k++) {
        if (path == excl["", k] || index(path, excl["", k] "/") == 1) {
            return 1
        }
    }
    return 0
}

# The workspace root of a package directory, or `-` outside every workspace.
function ws_root(path,    at, below, k, excluded) {
    if (outside(path)) {
        return "-"
    }
    at = path
    while (1) {
        if (at in isws) {
            below = at == "" ? path : substr(path, length(at) + 2)
            excluded = 0
            for (k = 1; at != path && k <= excl_n[at]; k++) {
                if (below == excl[at, k] || index(below, excl[at, k] "/") == 1) {
                    excluded = 1
                }
            }
            if (!excluded) {
                return at
            }
        }
        if (at == "") {
            return "-"
        }
        at = dirname(at)
    }
}

# Cargo.ci.toml serves every 3rd/ package of the root [patch.crates-io] from
# its ulagbulag fork.
function ci_sources(ci,    k, name, repo, rrepo, line, url, fork) {
    for (k = 1; k <= pn["Cargo.toml"]; k++) {
        name = pname["Cargo.toml", k]
        repo = ppath["Cargo.toml", name]
        if (repo !~ /^(\.\/)?3rd\/[^\/]+/) {
            continue
        }
        sub(/^(\.\/)?3rd\//, "", repo)
        sub(/\/.*/, "", repo)
        rrepo[name] = repo
        if (!((ci, name) in pline)) {
            rel = "Cargo.toml"
            report(pline[rel, name], "ci-source", sprintf("Cargo.ci.toml serves \"%s\" from https://github.com/ulagbulag/polyasm-%s on branch feat/polyasm", name, repo))
        }
    }
    rel = ci
    for (k = 1; k <= pn[ci]; k++) {
        name = pname[ci, k]
        line = pline[ci, name]
        if ((ci, name) in purl) {
            url = purl[ci, name]
            fork = url
            sub(/^https:\/\/github\.com\/ulagbulag\/polyasm-/, "", fork)
            if (fork == url || fork ~ /\// || pbranch[ci, name] != "feat/polyasm") {
                report(line, "ci-source", sprintf("\"%s\" comes from \"https://github.com/ulagbulag/polyasm-<name>\" on branch \"feat/polyasm\"", name))
            } else if (!(name in rrepo)) {
                report(line, "ci-source", sprintf("the root [patch.crates-io] serves \"%s\" from its 3rd/%s submodule", name, fork))
            } else if (rrepo[name] != fork) {
                report(line, "ci-source", sprintf("\"%s\" comes from https://github.com/ulagbulag/polyasm-%s, the fork of its 3rd/%s submodule", name, rrepo[name], rrepo[name]))
            }
        } else if (ppath[ci, name] != ppath["Cargo.toml", name]) {
            report(line, "ci-source", sprintf("\"%s\" reads the source of the root [patch.crates-io]", name))
        }
    }
}

FNR == 1 {
    rel = relpath(FILENAME)
    dir = dirname(rel)
    files[++fn] = rel
    table = ""
    entry = 0
    dep_table = ""
    stmt = ""
    sblank = ""
    sdepth = 0
}

{
    toml_code($0)

    # Paths and names on every manifest line, comments aside.
    if (CODE ~ /3rd\/contrib([\/"']|$)/) {
        report(FNR, "third-contrib", "manifest paths stay clear of 3rd/contrib; every 3rd/ entry is a submodule of .gitmodules")
    }
    if (match(CODE, /(^|[^A-Za-z0-9_-])(polytime-llvm-aot|polytime-pe-emulate|poolmap)([^A-Za-z0-9_-]|$)/)) {
        removed = substr(CODE, RSTART, RLENGTH)
        gsub(/[^A-Za-z0-9-]/, "", removed)
        report(FNR, "removed-crate", sprintf("\"%s\" stays removed from every manifest", removed))
    }

    # Statements join their lines until their brackets close.
    if (stmt == "") {
        if (BLANK ~ /^[ \t]*$/) {
            next
        }
        sline = FNR
    }
    stmt = stmt " " CODE
    sblank = sblank " " BLANK
    sdepth += depth_of(BLANK)
    if (sdepth <= 0) {
        statement(stmt, sblank, sline)
        stmt = ""
        sblank = ""
        sdepth = 0
    }
}

END {
    runner = "^examples/[^/]+(/[^/]+)?/runner$"
    guest = "^examples/.+/guest$"

    for (k = 1; k <= fn; k++) {
        if (files[k] ~ /(^|\/)Cargo\.toml$/) {
            mroot[files[k]] = ws_root(dirname(files[k]))
        }
    }

    # Dependencies of every package.
    for (k = 1; k <= dn; k++) {
        rel = dfile[k]
        r = mroot[rel]
        name = dname[k]
        crate = name
        if (dpkg[k] != "") {
            crate = dpkg[k]
        } else if (dws[k] && (r, name) in wspkg) {
            crate = wspkg[r, name]
        }
        if (haspkg[rel] && r != "-") {
            used[r, name] = 1
            if (!dws[k]) {
                report(dline[k], "member-dependency", sprintf("\"%s\" reads { workspace = true }, with its source in the root [workspace.dependencies]", name))
            } else {
                split(dkeys[k], keys, " ")
                for (j in keys) {
                    if (keys[j] !~ /^(workspace|features|optional|default-features)$/) {
                        report(dline[k], "member-dependency", sprintf("\"%s\" holds features, optional and default-features beside workspace = true; %s lives in the root [workspace.dependencies]", name, keys[j]))
                    }
                }
                if (!((r, name) in wsdef)) {
                    report(dline[k], "member-dependency", sprintf("the [workspace.dependencies] of %s defines \"%s\"", manifest_of(r), name))
                }
            }
        }
        if (crate == "tracing" && rel != "crates/wasm-direct-core/Cargo.toml") {
            report(dline[k], "tracing-dependency", "crates/wasm-direct-core alone depends on tracing; this crate reaches it through the wasm-direct-core/tracing feature")
        }
        if (crate == "wasm-direct-core") {
            if (dopt[k] && rel !~ /^(contrib\/polyasm|crates\/wasm-direct-[^\/]+)\/Cargo\.toml$/) {
                report(dline[k], "guest-core", "wasm-direct-core is a plain dependency here; optional lives in contrib/polyasm and crates/wasm-direct-* alone")
            }
            if (dplain[k] && !dopt[k]) {
                core[rel] = 1
            }
        }
        if (crate == "clap" && dplain[k]) {
            clap[rel] = 1
        }
    }

    # Package keys, names and the guest and runner shapes.
    for (k = 1; k <= fn; k++) {
        rel = files[k]
        if (!haspkg[rel]) {
            continue
        }
        path = dirname(rel)
        line = (rel in pkgline) ? pkgline[rel] : 1
        if (mroot[rel] != "-" && rel in homeline) {
            report(homeline[rel], "member-homepage", "a member manifest leaves homepage to the root [workspace.package]")
        }
        if (path ~ guest && !core[rel]) {
            report(line, "guest-core", "a guest depends on wasm-direct-core as a plain [dependencies] entry")
        }
        if (path ~ runner && !clap[rel]) {
            report(line, "runner-clap", "a runner depends on clap and parses its command line through a #[derive(Parser)] struct")
        }
        if (path ~ "^examples/.+/(guest|runner)$" && rel in pkgname) {
            kind = path
            sub(/^examples\//, "", kind)
            sub(/\/(guest|runner)$/, "", kind)
            gsub(/[\/.]/, "-", kind)
            expected = "wasm-direct-example-" kind (path ~ /guest$/ ? "-guest" : "")
            if (pkgname[rel] != expected) {
                report(line, "example-name", sprintf("the package name reads \"%s\"", expected))
            }
        }
    }

    # Bin and harness targets.
    for (k = 1; k <= tn; k++) {
        rel = tfile[k]
        if (tkind[k] == "bin") {
            if (dirname(rel) !~ runner && rel !~ /^ebpf\//) {
                report(tline[k], "bin-target", "bin targets live in examples/*/runner and examples/*/*/runner alone")
            }
        } else {
            report(tline[k], "harness", sprintf("[[%s]] targets stay out of the repository; experiments live in benchmarks/<kind>-<datetime>", tkind[k]))
        }
    }

    # In-tree crates of a [workspace.dependencies] table serve a member.
    for (k = 1; k <= wn; k++) {
        if (wpath[k] == "" || wpath[k] ~ /^(\.\.\/|(\.\/)?3rd\/)/ || outside(wroot[k])) {
            continue
        }
        if (!((wroot[k], wname[k]) in used)) {
            rel = wfile[k]
            report(wline[k], "unused-crate", sprintf("a member of this workspace depends on \"%s\"", wname[k]))
        }
    }

    if (("Cargo.ci.toml" in pn) && ("Cargo.toml" in pn)) {
        ci_sources("Cargo.ci.toml")
    }
}
AWK

# The tree below the repository root as `<type> <path>` records: crate
# harness directories, bin directories, removed crates and the AGENTS.md word
# list in path names.
read -r -d '' awk_layout_tree <<'AWK'
function dirname(path) {
    if (path !~ /\//) {
        return ""
    }
    sub(/\/[^\/]*$/, "", path)
    return path
}

# A path inside a directory that carries a report of its own.
function covered(path,    k) {
    for (k = 1; k <= cn; k++) {
        if (index(path, cover[k] "/") == 1) {
            return 1
        }
    }
    return 0
}

function cover_dir(k) {
    if (etype[k] == "d") {
        cover[++cn] = epath[k]
    }
}

# The first word of the AGENTS.md list a name carries; algorithm names such
# as `s[h]a256` and `s[h]a1sum` serve external data, the case AGENTS.md
# admits.
function listed(name,    words, word) {
    name = tolower(name)
    gsub(/s[h]a[0-9]+(sum)?/, " ", name)
    words = "t[e]st(s|ing)?|f[i]xtures?|v[a]lidat(e|es|ed|ing|ion|ions|or|ors)|v[e]rif(y|ies|ied|ier|iers|ication|ications)|p[r]oofs?|e[v]idences?|t[o]dos?|r[e]produc(e|es|ed|er|ers|ing|ible|tion|tions)|c[o]ntracts?|l[i]neages?|h[i]stor(y|ies)|v[e]rsioning|d[i]gests?|h[a]sh(es|ing)?|s[h]a|i[n]clude_str|i[n]clude_bytes"
    if (match(name, "(^|[^a-z])(" words ")([^a-z]|$)")) {
        word = substr(name, RSTART, RLENGTH)
        gsub(/^[^a-z]+|[^a-z]+$/, "", word)
        return word
    }
    return ""
}

BEGIN {
    RS = "\0"
}

{
    n++
    etype[n] = substr($0, 1, 1)
    epath[n] = substr($0, 3)
    if (etype[n] == "f" && epath[n] ~ /(^|\/)Cargo\.toml$/) {
        crate = epath[n]
        sub(/\/?Cargo\.toml$/, "", crate)
        pkg[crate] = 1
    }
}

END {
    runner = "^examples/[^/]+(/[^/]+)?/runner$"
    for (k = 1; k <= n; k++) {
        rel = epath[k]
        if (covered(rel)) {
            continue
        }
        base = rel
        sub(/.*\//, "", base)
        up = dirname(rel)
        if (base ~ /^(polytime-llvm-aot|polytime-pe-emulate|poolmap)$/) {
            report(0, "removed-crate", sprintf("\"%s\" stays removed from the tree", base))
            cover_dir(k)
            continue
        }
        if (etype[k] == "d" && base ~ /^(t[e]sts|benches)$/ && up in pkg) {
            report(0, "harness", sprintf("a crate holds its product code alone; %s/ stays out and experiments live in benchmarks/<kind>-<datetime>", base))
            cover_dir(k)
            continue
        }
        if (etype[k] == "d" && base == "bin" && up ~ /(^|\/)src$/ && dirname(up) in pkg && dirname(up) !~ runner && rel !~ /^ebpf\//) {
            report(0, "bin-target", "bin targets live in examples/*/runner and examples/*/*/runner alone")
            cover_dir(k)
            continue
        }
        if (rel ~ /^hack\/v[a]lidate-alignment\.sh$/ || rel ~ /^(models|services)\/s3\//) {
            continue
        }
        word = listed(base)
        if (word != "") {
            report(0, "banned-name", sprintf("names stay clear of the AGENTS.md word list (\"%s\")", word))
            cover_dir(k)
        }
    }
}
AWK

# `.gitmodules` against the entries of `3rd/` (`entries`, one per line).
read -r -d '' awk_layout_submodules <<'AWK'
function value(text) {
    sub(/^[^=]*=[ \t]*/, "", text)
    sub(/[ \t]+$/, "", text)
    return text
}

# Every submodule is a 3rd/ repository, and a fork of ulagbulag tracks
# `feat/polyasm` at `git@github.com:ulagbulag/polyasm-<name>.git`.
function finish(    name, fork) {
    if (section_line == 0) {
        return
    }
    if (path == "") {
        report(section_line, "submodule", "a submodule names its 3rd/<name> path")
    } else {
        registered[path] = 1
        if (path !~ /^3rd\/[^\/]+$/) {
            report(path_line, "submodule", "every submodule lives at 3rd/<name>")
        } else if (!(path in present)) {
            report(path_line, "submodule", sprintf("%s names an existing 3rd/ repository", path))
        }
    }
    name = path
    sub(/^3rd\//, "", name)
    fork = "git@github.com:ulagbulag/polyasm-" name ".git"
    if (url ~ /ulagbulag/) {
        if (url != fork) {
            report(url_line, "submodule", sprintf("the fork url reads %s", fork))
        }
        if (branch != "feat/polyasm") {
            report(branch_line ? branch_line : section_line, "submodule", "the ulagbulag fork tracks branch = feat/polyasm")
        }
    } else if (branch == "feat/polyasm") {
        report(branch_line, "submodule", sprintf("branch feat/polyasm lives on the fork %s", fork))
    }
}

BEGIN {
    count = split(entries, list, "\n")
    for (k = 1; k <= count; k++) {
        if (list[k] != "") {
            present[list[k]] = 1
        }
    }
}

FNR == 1 {
    rel = relpath(FILENAME)
}

/^[ \t]*\[/ {
    finish()
    section_line = FNR
    path = ""
    url = ""
    branch = ""
    path_line = url_line = branch_line = 0
    next
}

/^[ \t]*path[ \t]*=/ {
    path = value($0)
    path_line = FNR
}

/^[ \t]*url[ \t]*=/ {
    url = value($0)
    url_line = FNR
}

/^[ \t]*branch[ \t]*=/ {
    branch = value($0)
    branch_line = FNR
}

END {
    finish()
    for (entry in present) {
        if (!(entry in registered)) {
            rel = entry
            report(0, "submodule", "every 3rd/ entry is a submodule registered in .gitmodules")
        }
    }
}
AWK

# A runner's `src/main.rs`, read whole.
read -r -d '' awk_layout_runner <<'AWK'
BEGIN {
    RS = "^$"
}

{
    rel = relpath(FILENAME)
    if ($0 !~ /#\[derive\([^)]*Parser/) {
        report(1, "runner-clap", "the runner parses its command line through a #[derive(Parser)] struct in src/main.rs")
    }
}
AWK

# Version control runs in the `3rd/` repositories alone: shell scripts, the
# Justfile, Python and Rust sources call zero version control commands.
read -r -d '' awk_layout_vcs <<'AWK'
FNR == 1 {
    rel = relpath(FILENAME)
    lang = rel ~ /\.rs$/ ? "rust" : rel ~ /\.py$/ ? "python" : "shell"
}

# A command word at a command position.
lang == "shell" {
    text = $0
    if (text ~ /^[ \t]*#/) {
        next
    }
    sub(/[ \t]+#[^"'`]*$/, "", text)
    if (text ~ /(^|[;&|(`{])[ \t]*[@-]?[ \t]*((sudo|exec|env|command|nohup|time|then|do|else|if|elif|while|until|!|xargs)[ \t]+(-[^ \t]+[ \t]+)*)*(\/usr\/bin\/)?g[i]t([ \t]|$)/) {
        report(FNR, "git-call", "version control runs in the 3rd/ repositories alone; this command line calls it")
    }
    next
}

# The program name as a string of its own, or a shell command string.
lang == "python" && $0 !~ /^[ \t]*#/ && ($0 ~ /["']g[i]t["']/ || $0 ~ /(system|popen|run|call|check_call|check_output|Popen|getoutput|getstatusoutput)\([^)]*["']g[i]t[ \t]/) {
    report(FNR, "git-call", "version control runs in the 3rd/ repositories alone; this source calls it")
}

lang == "rust" && $0 !~ /^[ \t]*\/\// && $0 ~ /"g[i]t"/ {
    report(FNR, "git-call", "version control runs in the 3rd/ repositories alone; this source calls it")
}
AWK

# Keeps the report lines under the scanned paths.
layout_scope() {
    local path
    local -a prefixes=()
    if [ "$#" -eq 0 ]; then
        cat
        return
    fi
    for path in "$@"; do
        path="$(realpath -- "$path")"
        if [ "$path" = "$root" ]; then
            cat
            return
        fi
        prefixes+=("${path#"${root}/"}")
    done
    awk -v list="$(printf '%s\n' "${prefixes[@]}")" '
        BEGIN {
            count = split(list, prefix, "\n")
        }
        {
            for (k = 1; k <= count; k++) {
                if (prefix[k] != "" && (index($0, prefix[k] ":") == 1 || index($0, prefix[k] "/") == 1)) {
                    print
                    next
                }
            }
        }
    '
}

# Reports the layout of the whole repository, kept to the scanned paths.
layout_reports() {
    local entry rel type entries=''
    local -a records=() manifests=() mains=() sources=()
    while IFS= read -r -d '' entry; do
        records+=("$entry")
        type="${entry%% *}"
        rel="${entry#* }"
        [ "$type" = f ] || continue
        # Runners sit one or two levels below `examples/`.
        case "/${rel}" in
        */Cargo.toml) manifests+=("${root}/${rel}") ;;
        /examples/*/*/*/runner/*) ;;
        /examples/*/runner/src/main.rs) mains+=("${root}/${rel}") ;;
        esac
        case "/${rel}" in
        *.sh | *.bash | *.zsh | *.py | *.rs | */Justfile | */justfile | *.just) sources+=("${root}/${rel}") ;;
        esac
    done < <(
        find "$root" -mindepth 1 \
            \( -type d \( \
            -path "${root}/3rd" -o -path "${root}/benchmarks" \
            -o -path "${root}/.claude" -o -path "${root}/data" \
            -o -path "${root}/build" -o -name target -o -name node_modules \
            -o -name .git -o -name __pycache__ -o -name .venv \
            -o -name vendor -o -name 'vendor-*' \
            \) -prune \) -o -printf '%y %P\0'
    )
    if [ -f "${root}/Cargo.ci.toml" ]; then
        manifests+=("${root}/Cargo.ci.toml")
    fi

    {
        if [ "${#manifests[@]}" -gt 0 ]; then
            awk -v root="$root" "${awk_common}"$'\n'"${awk_layout_manifest}" "${manifests[@]}"
        fi
        printf '%s\0' "${records[@]}" |
            awk -v root="$root" "${awk_common}"$'\n'"${awk_layout_tree}"

        # A runner holds `src/main.rs`.
        for entry in "${manifests[@]}"; do
            rel="${entry#"${root}/"}"
            case "/${rel}" in
            /examples/*/*/*/runner/Cargo.toml) ;;
            /examples/*/runner/Cargo.toml)
                [ -f "${entry%/Cargo.toml}/src/main.rs" ] ||
                    printf '%s:1: runner-clap: a runner holds src/main.rs with a #[derive(Parser)] struct\n' "$rel"
                ;;
            esac
        done
        if [ "${#mains[@]}" -gt 0 ]; then
            awk -v root="$root" "${awk_common}"$'\n'"${awk_layout_runner}" "${mains[@]}"
        fi
        if [ "${#sources[@]}" -gt 0 ]; then
            awk -v root="$root" "${awk_common}"$'\n'"${awk_layout_vcs}" "${sources[@]}"
        fi

        # Every 3rd/ entry is a submodule; `3rd/.forks` holds fresh clones.
        if [ -e "${root}/3rd/contrib" ]; then
            printf '3rd/contrib:0: third-contrib: 3rd/contrib stays empty; every 3rd/ entry is a submodule of .gitmodules\n'
        fi
        for entry in "${root}"/3rd/* "${root}"/3rd/.[!.]*; do
            [ -e "$entry" ] || continue
            [ "${entry##*/}" != .forks ] || continue
            entries+="${entry#"${root}/"}"$'\n'
        done
        if [ -f "${root}/.gitmodules" ]; then
            awk -v root="$root" -v entries="$entries" \
                "${awk_common}"$'\n'"${awk_layout_submodules}" "${root}/.gitmodules"
        fi

        # The repository's version control stays unlocked; the 3rd/
        # repositories under `.git/modules` keep their own.
        if [ -d "${root}/.git" ]; then
            find "${root}/.git" -path "${root}/.git/modules" -prune -o \
                -type f -name '*.lock' \
                -printf '.git/%P:0: git-lock: the repository version control stays unlocked\n'
        fi
    } | layout_scope "$@"
}

###########################################################
#   File Collection                                       #
###########################################################

toml_files=()
gitmodules_files=()
pattern_files=()
rust_files=()
markdown_files=()
text_files=()

# Every file of the scan feeds the r[e]fus scan; the other kinds read the
# files outside `benchmarks/`, `.claude/` and `data/`.
classify() {
    local file="$1"
    local name="${file##*/}"
    local rel="${file#"${root}/"}"
    case "/${rel}" in
    /3rd/* | /build/* | */target/* | */node_modules/* | */.git/* | \
        */__pycache__/* | */.venv/* | */vendor/* | */vendor-*/*)
        return
        ;;
    esac
    text_files+=("$file")
    case "/${rel}" in
    /benchmarks/* | /.claude/* | /data/*) return ;;
    esac
    case "$name" in
    *.toml) toml_files+=("$file") ;;
    .gitmodules) gitmodules_files+=("$file") ;;
    .gitignore | .containerignore | .containerinclude | .dockerignore | \
        .gitattributes | .ignore | .npmignore | .prettierignore)
        pattern_files+=("$file")
        ;;
    *.rs) rust_files+=("$file") ;;
    *.md) markdown_files+=("$file") ;;
    esac
}

collect() {
    local path="$1" file
    if [ -f "$path" ]; then
        classify "$path"
        return
    fi
    while IFS= read -r -d '' file; do
        classify "$file"
    done < <(
        find "$path" \
            \( -type d \( \
            -path "${root}/3rd" -o -path "${root}/build" -o -name target \
            -o -name node_modules -o -name .git -o -name __pycache__ \
            -o -name .venv -o -name vendor -o -name 'vendor-*' \
            \) -prune \) -o -type f -print0
    )
}

###########################################################
#   Rustfmt                                               #
###########################################################

# The edition of the nearest manifest, read once per directory.
declare -A edition_cache=()

# Sets `edition` for a directory.
edition_of() {
    local dir="$1" seen
    local -a visited=()
    edition=''
    while :; do
        if [ -n "${edition_cache[$dir]+set}" ]; then
            edition="${edition_cache[$dir]}"
            break
        fi
        visited+=("$dir")
        if [ -f "${dir}/Cargo.toml" ]; then
            edition="$(sed -n -E 's/^[[:space:]]*edition[[:space:]]*=[[:space:]]*"([0-9]+)".*/\1/p' "${dir}/Cargo.toml" | head -n 1)"
            edition="${edition:-2024}"
            break
        fi
        if [ "$dir" = "$root" ] || [ -z "$dir" ]; then
            edition='2024'
            break
        fi
        dir="${dir%/*}"
    done
    for seen in "${visited[@]}"; do
        edition_cache[$seen]="$edition"
    done
}

# Batches run in parallel, largest files first, each into a file of its own,
# so their lines stay whole.
format_report() {
    local edition="$1" scratch
    shift
    scratch="$(mktemp -d)"
    printf '%s\0' "$@" |
        xargs -0 -r stat --printf '%s\t%n\0' 2>/dev/null |
        sort -z -r -n |
        cut -z -f 2- |
        xargs -0 -r -n 8 -P "$(nproc)" sh -c '
            out="$(mktemp -p "$1")"
            edition="$2"
            config="$3"
            shift 3
            rustfmt --edition "$edition" --unstable-features --skip-children \
                --config-path "$config" --check "$@" >"$out" 2>&1
        ' sh "$scratch" "$edition" "${root}/.rustfmt.toml"
    cat "$scratch"/* |
        sed -n -E \
            -e 's#^Diff in (.*):([0-9]+):$#\1:\2: rustfmt: rustfmt rewrites this hunk#p' \
            -e 's#^[[:space:]]*--> (.*):([0-9]+):[0-9]+$#\1:\2: rustfmt: rustfmt stops on a parse error here#p' |
        sed -e "s#^${root}/##"
    rm -rf -- "$scratch"
}

rustfmt_reports() {
    local file edition
    local -A groups=()
    local -a sources=()
    for file in "${rust_files[@]}"; do
        edition_of "${file%/*}"
        groups[$edition]+="${file}"$'\n'
    done
    for edition in "${!groups[@]}"; do
        mapfile -t sources < <(printf '%s' "${groups[$edition]}")
        format_report "$edition" "${sources[@]}"
    done
}

###########################################################
#   Main Function                                         #
###########################################################

main() {
    local path
    local -a paths=("$@")
    if [ "${#paths[@]}" -eq 0 ]; then
        paths=("$root")
    fi
    for path in "${paths[@]}"; do
        if [ ! -e "$path" ]; then
            printf '%s: %s names an absent path\n' "$program" "$path" >&2
            exit 2
        fi
        collect "$(realpath -- "$path")"
    done

    # Generated sources carry their generator's layout.
    if [ "${#rust_files[@]}" -gt 0 ]; then
        mapfile -t rust_files < <(
            printf '%s\0' "${rust_files[@]}" |
                xargs -0 -r grep -L -m 1 -E '@generated|automatically generated' -- 2>/dev/null
        )
    fi

    # Every stage runs in parallel into a file of its own.
    local reports scratch chunk k
    scratch="$(mktemp -d)"
    run_awk() {
        local out="$1" program="$2"
        shift 2
        if [ "$#" -gt 0 ]; then
            awk -v root="$root" -v wide="$wide" -v zero="$zero" \
                "${awk_common}"$'\n'"${program}" "$@" >"${scratch}/${out}"
        fi
    }
    run_awk toml "$awk_toml" "${toml_files[@]}" &
    run_awk gitmodules "$awk_gitmodules" "${gitmodules_files[@]}" &
    run_awk patterns "$awk_patterns" "${pattern_files[@]}" &
    run_awk markdown "$awk_markdown" "${markdown_files[@]}" &

    # The r[e]fus scan reads, byte-wise, the text files that spell the family.
    if [ "${#text_files[@]}" -gt 0 ]; then
        (
            mapfile -t text_files < <(
                printf '%s\0' "${text_files[@]}" |
                    LC_ALL=C xargs -0 -r grep -l -I -E '[Rr][Ee][Ff][Uu][Ss]' -- 2>/dev/null
            )
            LC_ALL=C run_awk arrogant "$awk_arrogant" "${text_files[@]}"
        ) &
    fi
    chunk=$(((${#rust_files[@]} + 7) / 8))
    for ((k = 0; k < ${#rust_files[@]}; k += chunk)); do
        run_awk "rust-${k}" "$awk_rust" "${rust_files[@]:k:chunk}" &
    done
    if [ "${#rust_files[@]}" -gt 0 ]; then
        rustfmt_reports >"${scratch}/rustfmt" &
    fi
    layout_reports "${paths[@]}" >"${scratch}/layout" &
    wait
    reports="$(cat "$scratch"/* 2>/dev/null | sort -t ':' -k1,1 -k2,2n -s | uniq)"
    rm -rf -- "$scratch"

    local count=0
    if [ -n "$reports" ]; then
        printf '%s\n' "$reports"
        count="$(printf '%s\n' "$reports" | wc -l)"
    fi
    if [ "$count" -eq 1 ]; then
        printf '%s: 1 report\n' "$program" >&2
    else
        printf '%s: %d reports\n' "$program" "$count" >&2
    fi
    [ "$count" -eq 0 ]
}

main "$@"
