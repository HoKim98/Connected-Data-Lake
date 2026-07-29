#!/usr/bin/env python3
"""Zero-discrepancy comparison of the Rust and Python r11 analyses.

Both inputs are parsed and re-serialized canonically (sorted keys, two-space
indent) and must match byte for byte; any difference is fatal and printed.
"""

import json
import sys


def canonical(path):
    with open(path) as handle:
        return json.dumps(json.load(handle), indent=2, sort_keys=True)


def main():
    if len(sys.argv) != 3:
        print("usage: compare_r11.py RUST_JSON PYTHON_JSON", file=sys.stderr)
        sys.exit(64)
    rust = canonical(sys.argv[1])
    python = canonical(sys.argv[2])
    if rust != python:
        rust_lines = rust.splitlines()
        python_lines = python.splitlines()
        for index, (a, b) in enumerate(zip(rust_lines, python_lines)):
            if a != b:
                print(f"discrepancy at line {index + 1}:", file=sys.stderr)
                print(f"  rust:   {a}", file=sys.stderr)
                print(f"  python: {b}", file=sys.stderr)
                sys.exit(1)
        print(
            f"discrepancy: lengths differ ({len(rust_lines)} vs "
            f"{len(python_lines)} lines)",
            file=sys.stderr,
        )
        sys.exit(1)
    print("r11_zero_discrepancy=true")


if __name__ == "__main__":
    main()
