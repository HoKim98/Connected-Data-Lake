#!/usr/bin/env python3
"""Parse every single-quoted Python heredoc in one shell program."""

from __future__ import annotations

import argparse
import ast
from pathlib import Path


MARKER = "<<'PY'"


def audit(path: Path, expected: int) -> None:
    lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
    starts = [index for index, line in enumerate(lines) if MARKER in line]
    if len(starts) != expected:
        raise SystemExit(
            f"{path}: expected {expected} Python heredocs, found {len(starts)}"
        )
    for start in starts:
        end = next(
            (
                index
                for index in range(start + 1, len(lines))
                if lines[index].strip() == "PY"
            ),
            None,
        )
        if end is None:
            raise SystemExit(f"{path}:{start + 1}: unclosed Python heredoc")
        ast.parse(
            "".join(lines[start + 1 : end]),
            filename=f"{path}:{start + 2}",
        )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--file", type=Path, required=True)
    parser.add_argument("--expected", type=int, required=True)
    args = parser.parse_args()
    if args.expected <= 0:
        raise SystemExit("the expected heredoc count must be positive")
    audit(args.file, args.expected)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
