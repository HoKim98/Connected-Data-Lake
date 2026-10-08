#!/usr/bin/env bash
# Copyright (c) 2026 Ho Kim (ho.kim@ulagbulag.io). All rights reserved.
# Use of this source code is governed by a GPL-3-style license that can be
# found in the LICENSE file.

# Reports every ordering and column-alignment violation in the repository.
#
# Usage: hack/validate-alignment.sh [path...]
#
# Each argument names a file or a directory; the default is the whole
# repository. Each report line reads `<path>:<line>: <kind>: <message>`, the
# report count goes to stderr, and the exit status is 1 on any report and 0 on
# zero reports.
#
# The rules codify the orderings of the core crate (its manifest and its
# sources), and a rule stands over any line of that crate that departs from it:
#
# - TOML: keys sorted within each block of consecutive key lines (a blank line
#   or a comment line starts a new block); `[package]` and the target tables
#   lead with `name`, `[features]` leads with `default` and then `full`, and an
#   aggregate `<prefix>-full` leads its `<prefix>-*` family. String arrays
#   sorted, commented-out entries counted at their place and a blank line
#   starting a new group; arrays whose order carries meaning (commands,
#   arguments, authors) keep theirs. Inline-table keys follow the core order
#   `package`, `path`, `git`, `branch`, `tag`, `rev`, `version`, `registry`,
#   `workspace`, `default-features`, `optional`, `features`, `level`,
#   `priority`, `check-cfg`, other keys sorted after them. Cargo manifest
#   tables follow the core manifest order (package, lints, lib, bin, features,
#   build-dependencies, dependencies, target dependencies, dev-dependencies,
#   bench, example) with the workspace tables, profiles and patches placed
#   around it and every other table after them, sorted by name; other
#   TOML files sort their tables by name. Trailing comments of a block share
#   one column, one space after its widest line.
# - Sorting of TOML, pattern files and `.gitmodules` compares bytes, with `/`
#   and `?` (path and feature separators) first.
# - `.gitmodules`: sections sorted by name, keys sorted within a section.
# - `.gitignore` and the other pattern files: lines sorted within each block,
#   and a `!pattern` line directly after the pattern it re-includes.
# - Rust: `rustfmt --check` with the repository `.rustfmt.toml` file by file,
#   plus the orderings rustfmt leaves to the author: derive lists sorted by
#   their last path segment, consecutive `#![feature(..)]` names sorted,
#   consecutive `mod` and `use` items sorted inside brace macros such as
#   `cfg_select!`, and each module of a `consts.rs` listing use items, then
#   constants, then nested modules sorted by name. Rust names compare in the
#   Rust style version order (`_` first, digits by value).
# - Markdown: table pipes at one display column per column (wide CJK
#   characters count two), `-` for unordered lists, `N.` for ordered lists
#   numbered in sequence or all alike, one space after a marker, and nested
#   items at the parent's content column.
#
# Scope: repository-owned files. The scan skips `3rd/`, `benchmarks/`,
# `.claude/`, `data/`, `build/`, every `target/`, `node_modules/`, `.git/`,
# `__pycache__/`, `.venv/` and `vendor*/` directory, and generated sources.

# Prohibit errors
set -o nounset -o pipefail

export LC_ALL='C.UTF-8'

root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"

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
    multi = ""
    align_flush()
}

function file_end(    k, rank, sort_key, prev_rank, prev_key, prev_name) {
    align_flush()
    prev_rank = -1
    for (k = 1; k <= nh; k++) {
        rank = table_rank(hname[k], harray[k])
        if (rank < 0) {
            continue
        }
        sort_key = harray[k] ? tkey(hkey[k]) : tkey(hname[k])
        if (prev_rank >= 0 && (rank < prev_rank || (rank == prev_rank && sort_key < prev_key))) {
            report(hline[k], "toml-table", sprintf("[%s%s] belongs before [%s]", harray[k] ? "[" : "", hname[k] (harray[k] ? "] " hkey[k] : ""), prev_name))
        }
        prev_rank = rank
        prev_key = sort_key
        prev_name = hname[k] (harray[k] ? "] " hkey[k] : "")
        if (harray[k]) {
            prev_name = "[" prev_name
        }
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
}

function key_rank(name) {
    if (table == "features") {
        if (name == "default") return 0
        if (name == "full") return 1
        return 2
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
    rank = key_rank(name)
    sort_key = key_sort(name)
    if (block_rank >= 0 && (rank < block_rank || (rank == block_rank && sort_key < block_sort))) {
        report(line, "toml-key", sprintf("\"%s\" belongs before \"%s\"", name, block_key))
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

function add_element(value, string, line) {
    sn[sp]++
    sval[sp, sn[sp]] = value
    sline[sp, sn[sp]] = line
    sgrp[sp, sn[sp]] = sgroup[sp]
    if (!string) {
        sstr[sp] = 0
    }
}

function pop(    k, rank, prev_rank, name, prev_name) {
    if (stype[sp] == "a") {
        if (sstr[sp] && sn[sp] > 1 && !ordered_array(skey[sp])) {
            for (k = 2; k <= sn[sp]; k++) {
                if (sgrp[sp, k] == sgrp[sp, k - 1] && tkey(sval[sp, k]) < tkey(sval[sp, k - 1])) {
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
        add_element(V[k], T[k] == "s", line)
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
                add_element(substr(CTEXT, RSTART + 1, RLENGTH - 2), 1, FNR)
            } else if (!CPOS) {
                sgroup[sp]++
            }
        } else if (sp == 0) {
            block_reset()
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
}

/^[ \t]*(#|$)/ {
    prev = ""
    parent = ""
    negated = ""
    next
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

function derive_cmp(a, b,    c) {
    c = vcmp(last_segment(a), last_segment(b))
    return c ? c : vcmp(a, b)
}

function check_derives(text, line,    p, rest, level, i, c, body, n, parts, k, prev, cur) {
    while ((p = index(text, "derive(")) > 0) {
        rest = substr(text, p + 7)
        if (p > 1 && substr(text, p - 1, 1) ~ /[A-Za-z0-9_]/) {
            text = rest
            continue
        }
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
            if (inside) {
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
                    use_item(text, FNR)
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

    # Brace macros such as `cfg_select! {` hold items rustfmt leaves alone.
    if (text ~ /[A-Za-z0-9_]![ \t]*\{$/) {
        macros++
        macro_depth[macros] = depth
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
#   File Collection                                       #
###########################################################

toml_files=()
gitmodules_files=()
pattern_files=()
rust_files=()
markdown_files=()

classify() {
    local file="$1"
    local name="${file##*/}"
    local rel="${file#"${root}/"}"
    case "/${rel}" in
    /3rd/* | /benchmarks/* | /.claude/* | /data/* | /build/* | \
        */target/* | */node_modules/* | */.git/* | */__pycache__/* | \
        */.venv/* | */vendor/* | */vendor-*/*)
        return
        ;;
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
            -path "${root}/3rd" -o -path "${root}/benchmarks" \
            -o -path "${root}/.claude" -o -path "${root}/data" \
            -o -path "${root}/build" -o -name target -o -name node_modules \
            -o -name .git -o -name __pycache__ -o -name .venv \
            -o -name vendor -o -name 'vendor-*' \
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
            printf 'validate-alignment: %s names an absent path\n' "$path" >&2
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
    chunk=$(((${#rust_files[@]} + 7) / 8))
    for ((k = 0; k < ${#rust_files[@]}; k += chunk)); do
        run_awk "rust-${k}" "$awk_rust" "${rust_files[@]:k:chunk}" &
    done
    if [ "${#rust_files[@]}" -gt 0 ]; then
        rustfmt_reports >"${scratch}/rustfmt" &
    fi
    wait
    reports="$(cat "$scratch"/* 2>/dev/null | sort -t ':' -k1,1 -k2,2n -s | uniq)"
    rm -rf -- "$scratch"

    local count=0
    if [ -n "$reports" ]; then
        printf '%s\n' "$reports"
        count="$(printf '%s\n' "$reports" | wc -l)"
    fi
    printf 'validate-alignment: %d reports\n' "$count" >&2
    [ "$count" -eq 0 ]
}

main "$@"
