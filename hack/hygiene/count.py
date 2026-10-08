"""Counts line comments, panicking index expressions and panic sites.

The counter walks the text: string and character literals and braced `const`
items go first, so every count covers the code a crate ships, and doc
comments and brackets that index nothing stay out of the columns.
"""
import glob
import os
import re
import sys

CLAIMS = re.compile(
    r'\b(unreachable|assert|assert_eq|assert_ne'
    r'|debug_assert|debug_assert_eq|debug_assert_ne)!'
)
COMMENT = re.compile(r'//')
ENDS = re.compile(r'\b(panic|todo|unimplemented)!')
ENDS_METHOD = re.compile(r'\.(unwrap|expect|unwrap_err|expect_err)\s*\(')
IDENT_END = re.compile(r'[A-Za-z0-9_\)\]\?]$')


def strip_literals(src):
    """Replaces string and char literal bodies, keeping length and newlines."""
    out = []
    i = 0
    n = len(src)
    while i < n:
        c = src[i]
        # raw string r"..." / r#"..."#
        if c == 'r' and i + 1 < n and src[i + 1] in '"#':
            j = i + 1
            hashes = 0
            while j < n and src[j] == '#':
                hashes += 1
                j += 1
            if j < n and src[j] == '"':
                term = '"' + '#' * hashes
                k = src.find(term, j + 1)
                k = n if k < 0 else k + len(term)
                out.append(
                    ''.join(ch if ch == '\n' else ' ' for ch in src[i:k])
                )
                i = k
                continue
        if c == '"':
            j = i + 1
            while j < n:
                if src[j] == '\\':
                    j += 2
                    continue
                if src[j] == '"':
                    j += 1
                    break
                j += 1
            out.append(''.join(ch if ch == '\n' else ' ' for ch in src[i:j]))
            i = j
            continue
        if c == "'":
            m = re.match(r"'(\\.|[^\\'])'", src[i:])
            if m:
                out.append(' ' * len(m.group(0)))
                i += len(m.group(0))
                continue
        # a line comment is kept verbatim so it can be counted
        if c == '/' and i + 1 < n and src[i + 1] == '/':
            j = src.find('\n', i)
            j = n if j < 0 else j
            out.append(src[i:j])
            i = j
            continue
        if c == '/' and i + 1 < n and src[i + 1] == '*':
            j = src.find('*/', i)
            j = n if j < 0 else j + 2
            out.append(''.join(ch if ch == '\n' else ' ' for ch in src[i:j]))
            i = j
            continue
        out.append(c)
        i += 1
    return ''.join(out)


def strip_const_items(text):
    """Drops every braced `const` item body, which the compiler evaluates.

    An out-of-bounds index in a constant fails the build with E0080, so the
    columns leave it out. A one-line `const` stays, item and initialiser
    together.
    """
    lines = text.split('\n')
    out = []
    i = 0
    while i < len(lines):
        if re.match(r'^\s*(pub(\([a-z]+\))? )?const [A-Z_0-9]+ *:', lines[i]):
            if '{' not in lines[i] and ';' in lines[i]:
                out.append(lines[i])
                i += 1
                continue
            depth = 0
            started = False
            while i < len(lines):
                depth += lines[i].count('{') - lines[i].count('}')
                started = started or '{' in lines[i]
                i += 1
                if started and depth <= 0:
                    break
            continue
        out.append(lines[i])
        i += 1
    return '\n'.join(out)


def count_comments(text):
    """Counts the line comments outside doc comments and `// SAFETY:` notes.

    A `// SAFETY:` note runs to as many lines as the argument needs, so a bare
    `//` line directly under one continues it and is part of the same note.
    """
    bad = []
    in_safety = False
    for no, line in enumerate(text.split('\n'), 1):
        bare = line.strip()
        is_comment = bare.startswith('//') and not bare.startswith(
            ('///', '//!')
        )
        if is_comment and bare.startswith('// SAFETY:'):
            in_safety = True
            continue
        if is_comment and in_safety:
            continue
        in_safety = False
        if bare.startswith(('///', '//!')):
            continue  # a doc comment, whose example may itself hold `//`
        first = COMMENT.search(line)
        if first is None:
            continue
        s = line[first.start():]
        if s.startswith('// SAFETY:'):
            continue
        if first.start() > 0 and line[first.start() - 1] == ':':
            continue  # a URL, whose `//` follows a scheme colon
        bad.append((no, line.strip()))
    return bad


def count_indexes(text):
    """Splits index expressions into literal, ranged and variable subscripts.

    An index bracket sits hard against what it indexes, while a slice type and
    a destructuring pattern carry a space before theirs, which separates
    `x[i]` from `&mut [u8]` and from `let [a, b] = ..`.
    """
    literal, ranged, variable = [], [], []
    for no, line in enumerate(text.split('\n'), 1):
        stripped = line.split('//')[0]
        for m in re.finditer(r'\[', stripped):
            before = stripped[:m.start()]
            if not before or not IDENT_END.search(before):
                continue  # an array literal, a slice type or a pattern
            depth, j = 1, m.end()
            while j < len(stripped) and depth:
                depth += (stripped[j] == '[') - (stripped[j] == ']')
                j += 1
            if depth:
                continue
            inner = stripped[m.end():j - 1].strip()
            if not inner:
                continue
            if re.fullmatch(r'\d+', inner):
                literal.append((no, inner))
            elif re.fullmatch(r'\d*\.\.=?\d*', inner):
                ranged.append((no, inner))
            else:
                variable.append((no, inner))
    return literal, ranged, variable


def count_panics(text):
    """Splits panicking sites into those that end a run and those that claim.

    A site that ends the run leaves on a value the type admits: `panic!`,
    `todo!`, `unimplemented!`, and the four `Option` and `Result` methods that
    unwrap. A site that claims states a fact the code holds: the `assert`
    family, its `debug_` forms, and `unreachable!`.

    An `expect` directly followed by `?` names a fallible method of the crate
    itself, since `Option::expect` returns the value, so the value flows on.
    """
    ends, claims = [], []
    for no, line in enumerate(text.split('\n'), 1):
        code = line.split('//')[0]
        for m in ENDS.finditer(code):
            ends.append((no, m.group(1) + '!'))
        for m in CLAIMS.finditer(code):
            claims.append((no, m.group(1) + '!'))
        for m in ENDS_METHOD.finditer(code):
            depth, j = 1, code.find('(', m.start()) + 1
            while j < len(code) and depth:
                depth += (code[j] == '(') - (code[j] == ')')
                j += 1
            if depth == 0 and code[j:j + 1] == '?':
                continue  # a fallible method of the crate itself
            ends.append((no, '.' + m.group(1) + '()'))
    return ends, claims


def scan(crate):
    files = glob.glob(os.path.join(crate, 'src', '**', '*.rs'), recursive=True)
    cm = lit = rng = var = end = claim = 0
    for f in files:
        with open(f, encoding='utf-8') as source:
            text = strip_const_items(strip_literals(source.read()))
        cm += len(count_comments(text))
        a, b, c = count_indexes(text)
        lit += len(a)
        rng += len(b)
        var += len(c)
        d, e = count_panics(text)
        end += len(d)
        claim += len(e)
    return cm, lit, rng, var, end, claim


if __name__ == '__main__':
    roots = sys.argv[1:]
    print(f"{'crate':<30}{'//comment':>10}{'idx[lit]':>10}"
          f"{'idx[range]':>12}{'idx[var]':>11}"
          f"{'panic[end]':>12}{'panic[claim]':>14}")
    # A name without `src` prints on stderr and sets the exit code.
    unread = []
    for c in roots:
        if not os.path.isdir(os.path.join(c, 'src')):
            unread.append(c)
            continue
        cm, lit, rng, var, end, claim = scan(c)
        print(f"{os.path.basename(c):<30}{cm:>10}{lit:>10}{rng:>12}{var:>11}"
              f"{end:>12}{claim:>14}")
    for c in unread:
        print(f'{c}: lacks `src`', file=sys.stderr)
    sys.exit(1 if unread else 0)
