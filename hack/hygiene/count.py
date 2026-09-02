"""Counts line comments and panicking index expressions in Rust sources.

Both numbers were previously estimated with a bare `grep`, which counted doc
comments as line comments and counted every bracket as an index. This walks
the text instead: string and character literals are removed first, then
`#[cfg(test)]` items, so what remains is the code a crate ships.
"""
import re, sys, os, glob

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
                out.append(''.join(ch if ch == '\n' else ' ' for ch in src[i:k]))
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
    """Drops every `const` item body, which the compiler proves for itself.

    A constant is evaluated at compile time, so an index of it that leaves the
    bounds fails the build with E0080 rather than reaching a run. A bound that
    the build already answers is not a trap, so it is not counted as one.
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

def strip_cfg_test(text):
    """Drops every `#[cfg(test)]` item, which keeps its assertions by rule."""
    lines = text.split('\n')
    out = []
    i = 0
    while i < len(lines):
        if re.match(r'^\s*#\[cfg\(test\)\]\s*$', lines[i]):
            i += 1
            while i < len(lines) and '{' not in lines[i]:
                i += 1
            depth = 0
            while i < len(lines):
                depth += lines[i].count('{') - lines[i].count('}')
                i += 1
                if depth <= 0:
                    break
            continue
        out.append(lines[i])
        i += 1
    return '\n'.join(out)

COMMENT = re.compile(r'//')
def count_comments(text):
    """Counts line comments that are neither doc comments nor `// SAFETY:`.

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

IDENT_END = re.compile(r'[A-Za-z0-9_\)\]\?]$')
def count_indexes(text):
    """Splits index expressions into those a type bounds and those it does not.

    An index binds tighter than anything around it, so its bracket sits hard
    against what it indexes. A slice type and a destructuring pattern both
    carry a space before theirs, which is what separates `x[i]` from
    `&mut [u8]` and from `let [a, b] = ..`.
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

def scan(crate):
    files = glob.glob(os.path.join(crate, 'src', '**', '*.rs'), recursive=True)
    cm = lit = rng = var = 0
    for f in files:
        text = strip_const_items(
            strip_cfg_test(strip_literals(open(f).read()))
        )
        cm += len(count_comments(text))
        a, b, c = count_indexes(text)
        lit += len(a)
        rng += len(b)
        var += len(c)
    return cm, lit, rng, var

if __name__ == '__main__':
    roots = sys.argv[1:]
    print(f"{'crate':<30}{'//comment':>10}{'idx[lit]':>10}"
          f"{'idx[range]':>12}{'idx[trap]':>11}")
    for c in roots:
        if not os.path.isdir(os.path.join(c, 'src')):
            continue
        cm, lit, rng, var = scan(c)
        print(f"{os.path.basename(c):<30}{cm:>10}{lit:>10}{rng:>12}{var:>11}")
