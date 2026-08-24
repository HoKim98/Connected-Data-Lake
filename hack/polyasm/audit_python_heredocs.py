#!/usr/bin/env python3
"""Parse every single-quoted Python heredoc in one shell program."""

from __future__ import annotations

import argparse
import ast
import re
from pathlib import Path


MARKER = "<<'PY'"
HEREDOC = re.compile(r"<<-?[ \t]*[^ \t\r\n;&|()<>]+")
PYTHON_COMMAND = re.compile(r"(?:^|[|;&(])\s*python3(?:\s|$)")
PYTHON_STDIN = re.compile(r"(?:^|[|;&(])\s*python3\s+-\s")
PYTHON_TOKEN = re.compile(
    r"(?:^|[|;&(\s\"'])(?:[^ \t\r\n|;&()<>\"']*/)?"
    r"python(?:[0-9]+(?:\.[0-9]+)*)?(?=[\s\"']|$)"
)


def audit(path: Path, expected: int) -> None:
    lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
    starts = []
    end = -1
    for index, line in enumerate(lines):
        markers = list(HEREDOC.finditer(line))
        if not markers:
            continue
        if line.lstrip().startswith("#") and any(
            marker.group() == MARKER for marker in markers
        ):
            raise SystemExit(f"{path}:{index + 1}: commented Python heredoc")
        if index <= end:
            if any(marker.group() == MARKER for marker in markers):
                raise SystemExit(f"{path}:{index + 1}: nested Python heredoc marker")
            continue
        command_start = index
        while command_start > 0 and lines[command_start - 1].rstrip().endswith("\\"):
            command_start -= 1
        command = "".join(lines[command_start : index + 1])
        prefix = command.split(markers[0].group(), 1)[0]
        if PYTHON_COMMAND.search(prefix) is None:
            if PYTHON_TOKEN.search(prefix) is not None:
                raise SystemExit(f"{path}:{index + 1}: wrapped Python heredoc")
            if any(marker.group() == MARKER for marker in markers):
                raise SystemExit(f"{path}:{index + 1}: detached Python heredoc marker")
            continue
        if (
            len(markers) != 1
            or markers[0].group() != MARKER
            or PYTHON_STDIN.search(prefix) is None
        ):
            raise SystemExit(f"{path}:{index + 1}: noncanonical Python heredoc")
        starts.append(index)
        end = next(
            (
                candidate
                for candidate in range(index + 1, len(lines))
                if lines[candidate].strip() == "PY"
            ),
            -1,
        )
        if end < 0:
            raise SystemExit(f"{path}:{index + 1}: unclosed Python heredoc")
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
