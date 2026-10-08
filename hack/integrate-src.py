#!/usr/bin/env python
"""Prints a crate root with every `mod name;` file inlined as a module block.

Usage: hack/integrate-src.py [crate root, `src/main.rs` by default]
"""

import os
import re
import sys

MOD = re.compile(
    r'^[ \t]*((?:pub(?:\([^)]*\))?\s+)?)mod\s+([a-zA-Z0-9_]+);', re.MULTILINE
)
ROOTS = ('lib.rs', 'main.rs', 'mod.rs')


def resolve_module_path(base_dir, mod_name):
    for path in (
        os.path.join(base_dir, f'{mod_name}.rs'),
        os.path.join(base_dir, mod_name, 'mod.rs'),
    ):
        if os.path.exists(path):
            return path
    return None


def indent_code(code, indent='    '):
    return '\n'.join(
        indent + line if line.strip() else line for line in code.splitlines()
    )


def inline(path):
    """Returns the source of `path` with each module file inlined in place."""
    with open(path, encoding='utf-8') as f:
        source = f.read()
    if os.path.basename(path) in ROOTS:
        base_dir = os.path.dirname(path)
    else:
        base_dir = os.path.splitext(path)[0]

    out = []
    last_index = 0
    for mod_match in MOD.finditer(source):
        vis, mod_name = mod_match.groups()
        sub_path = resolve_module_path(base_dir, mod_name)

        out.append(source[last_index:mod_match.start()])
        if sub_path:
            body = indent_code(inline(sub_path))
            out.append(f'/// {sub_path}\n{vis}mod {mod_name} {{\n{body}\n}}')
        else:
            print(
                f"Error: '{base_dir}' lacks a module file for '{mod_name}'.",
                file=sys.stderr,
            )
            out.append(mod_match.group(0))
        last_index = mod_match.end()
    out.append(source[last_index:])
    return ''.join(out)


if __name__ == '__main__':
    print(inline(sys.argv[1] if len(sys.argv) > 1 else 'src/main.rs'))
