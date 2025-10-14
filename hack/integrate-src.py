#!/usr/bin/env python

import os
import re
import sys


def extract_mod_statements(source_code):
    return list(re.finditer(r'^\s*mod\s+([a-zA-Z0-9_]+);', source_code, re.MULTILINE))


def resolve_module_path(base_dir, mod_name):
    candidates = [
        os.path.join(base_dir, f"{mod_name}.rs"),
        os.path.join(base_dir, mod_name, "mod.rs")
    ]
    for path in candidates:
        if os.path.exists(path):
            return path
    return None


def read_file(path):
    with open(path, 'r', encoding='utf-8') as f:
        return f.read()


def indent_code(code, indent="    "):
    return "\n".join(indent + line if line.strip() != "" else line for line in code.splitlines())


def inline_module_content(mod_path, base_dir, indent_level=0):
    source = read_file(mod_path)
    mod_dir = os.path.dirname(mod_path)

    mods = extract_mod_statements(source)
    new_source = ""
    last_index = 0
    indent_str = "    " * indent_level

    for mod_match in mods:
        mod_name = mod_match.group(1)
        sub_path = resolve_module_path(mod_dir, mod_name)

        new_source += source[last_index:mod_match.start()]
        if sub_path:
            sub_content = inline_module_content(
                sub_path, mod_dir, indent_level + 1)
            wrapped_submod = f"{indent_str}/// {sub_path}\n{indent_str}mod {mod_name} {{\n{sub_content}\n{indent_str}}}\n"
            new_source += wrapped_submod
        else:
            print(
                f"Error: module file for '{mod_name}' not found in '{mod_dir}'.", file=sys.stderr)
            new_source += source[mod_match.start():mod_match.end()]
        last_index = mod_match.end()

    new_source += source[last_index:]
    return indent_code(new_source, indent="    ")


def inline_modules_to_stdout(main_rs_path):
    base_dir = os.path.dirname(main_rs_path)
    source = read_file(main_rs_path)
    mods = extract_mod_statements(source)

    new_source = ""
    last_index = 0

    for mod_match in mods:
        mod_name = mod_match.group(1)
        mod_path = resolve_module_path(base_dir, mod_name)

        new_source += source[last_index:mod_match.start()]
        if mod_path:
            inlined = inline_module_content(mod_path, base_dir)
            doc_comment = f"/// {mod_path}\n"
            wrapped = f"{doc_comment}mod {mod_name} {{\n{inlined}\n}}\n"
            new_source += wrapped
        else:
            print(
                f"Error: module file for '{mod_name}' not found in '{base_dir}'.", file=sys.stderr)
            new_source += mod_match.group(0) + "\n"
        last_index = mod_match.end()

    new_source += source[last_index:]
    print(new_source)


# Example usage
main_rs = 'src/main.rs'
inline_modules_to_stdout(main_rs)
