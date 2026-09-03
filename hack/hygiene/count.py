"""Counts line comments, panicking index expressions and panic sites.

A bare `grep` counts doc comments as line comments and counts every bracket
as an index. This walks the text instead: string and character literals go
first, then `#[cfg(test)]` items, so what remains is the code a crate ships.

The panic columns hold the rule itself. A hand count of `wasm-direct-core`
reaches 42 and also 57, and one of `wasm-direct-http` reaches 74, and the
stripping here returns none of the three under any of the thirty-two rules
this file admits. A count one rule reproduces is a measurement, so the rule
lives here and the number is what this file prints.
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
    """Drops every braced `const` item body, which the compiler proves itself.

    A constant is evaluated at compile time, so an index of it that leaves the
    bounds fails the build with E0080 rather than reaching a run. A bound that
    the build already answers is not a trap, so it is not counted as one.

    A `const` that fits on one line is kept rather than dropped, because the
    line carries the item and its initialiser together and dropping it would
    drop the whole line. An index inside such a line is therefore still
    counted, which the fixture pins so the asymmetry stays visible; no such
    line holds an index today.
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
    """Drops every test-only item, which keeps its assertions by rule.

    A test module takes gates other than the bare `test`. Several in
    `wasm-direct-core` carry `#[cfg(all(test, feature = ".."))]`, because the
    module builds when the feature it exercises is on, and reading the bare
    form alone counts their assertions as shipping panics. An `all(..)` naming
    `test` builds only inside a test, so it drops too, while `any(test, ..)`
    and `not(test)` build outside one and so stay.

    The gate has to stand alone on its line and the item it gates has to reach
    a brace, because the drop runs to the matching one. Every gate in the tree
    is followed by a `mod .. {` on the next line, so nothing runs away today.
    """
    lines = text.split('\n')
    out = []
    i = 0
    while i < len(lines):
        if re.match(r'^\s*#\[cfg\((test|all\(\s*test\s*,[^\n]*)\)\]\s*$',
                    lines[i]):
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

ENDS = re.compile(r'\b(panic|todo|unimplemented)!')
ENDS_METHOD = re.compile(r'\.(unwrap|expect|unwrap_err|expect_err)\s*\(')
CLAIMS = re.compile(
    r'\b(unreachable|assert|assert_eq|assert_ne'
    r'|debug_assert|debug_assert_eq|debug_assert_ne)!'
)
def count_panics(text):
    """Splits panicking sites into those that end a run and those that claim.

    A site that ends the run answers a value the type still admits by leaving:
    `panic!`, `todo!`, `unimplemented!`, and the four methods that take an
    `Option` or a `Result` and give back what is not there. A site that claims
    states a fact the code holds, and reaching it says the fact is false: the
    `assert` family, its `debug_` forms, and `unreachable!`. The two count
    apart because a rule that forbids one leaves the other free, and a single
    number says nothing about which kind it is made of.

    A crate names its own `expect` freely. `Option::expect` gives the value
    back, never a `Result`, so a `?` directly after the call proves the callee
    is the crate's own fallible method and the value flows on rather than the
    run ending. That is what separates `codec/xml.rs`'s `self.expect(b">")?`
    from `server.rs`'s `.expect("invalid base64 buffer")`.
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
                continue  # a fallible method the crate names itself
            ends.append((no, '.' + m.group(1) + '()'))
    return ends, claims

def scan(crate):
    files = glob.glob(os.path.join(crate, 'src', '**', '*.rs'), recursive=True)
    cm = lit = rng = var = end = claim = 0
    for f in files:
        text = strip_const_items(
            strip_cfg_test(strip_literals(open(f).read()))
        )
        cm += len(count_comments(text))
        a, b, c = count_indexes(text)
        lit += len(a)
        rng += len(b)
        var += len(c)
        d, e = count_panics(text)
        end += len(d)
        claim += len(e)
    return cm, lit, rng, var, end, claim

FIXTURE = (
    ('//comment', 3),
    ('idx[lit]', 2),
    ('idx[range]', 1),
    ('idx[trap]', 1),
    ('panic[end]', 9),
    ('panic[claim]', 9),
)

def self_test():
    """Counts the bundled fixture and answers whether every rule still holds.

    The fixture holds one instance of each construct the rules above separate,
    so its six numbers are known by construction rather than measured. A rule
    that stops holding moves exactly the column it governs, and the column
    that moved is what names the rule that fell. A judge with no judge of its
    own is what let a bare `#[cfg(test)]` read count a test module's
    assertions as shipping panics, so this runs before every count.
    """
    root = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'fixture')
    if not os.path.isdir(os.path.join(root, 'src')):
        print(f'self-test: no fixture under {root}', file=sys.stderr)
        return 1
    got = scan(root)
    fallen = [(name, want, is_) for (name, want), is_ in zip(FIXTURE, got)
              if want != is_]
    for name, want, is_ in fallen:
        print(f'self-test: {name} answered {is_}, fixture holds {want}',
              file=sys.stderr)
    if fallen:
        return 1
    print(f'self-test: ok, {len(FIXTURE)} columns hold', file=sys.stderr)
    return 0

if __name__ == '__main__':
    if sys.argv[1:2] == ['--self-test']:
        sys.exit(self_test())
    roots = sys.argv[1:]
    print(f"{'crate':<30}{'//comment':>10}{'idx[lit]':>10}"
          f"{'idx[range]':>12}{'idx[trap]':>11}"
          f"{'panic[end]':>12}{'panic[claim]':>14}")
    # A name with no `src` used to be skipped, so a mistyped crate printed an
    # empty table and exited zero, which reads exactly like a crate that holds
    # nothing to report. A row that never appeared is not a row that answered,
    # so the name is said and the exit carries it.
    unread = []
    for c in roots:
        if not os.path.isdir(os.path.join(c, 'src')):
            unread.append(c)
            continue
        cm, lit, rng, var, end, claim = scan(c)
        print(f"{os.path.basename(c):<30}{cm:>10}{lit:>10}{rng:>12}{var:>11}"
              f"{end:>12}{claim:>14}")
    for c in unread:
        print(f'no `src` under {c}, so it was counted by nothing',
              file=sys.stderr)
    sys.exit(1 if unread else 0)
