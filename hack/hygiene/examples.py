#!/usr/bin/env python3
"""Reads the example layout and the browser-only JavaScript policy."""
from pathlib import Path
import os
import re
import sys
import tomllib

ROOT = Path(__file__).resolve().parents[2]
EXAMPLES = ROOT / "examples"
errors = []


def check_example(directory):
    sides = ("runner",) if directory.name in ("cxl-experiments", "connectable-connected-experiment") else ("guest", "runner")
    for side in sides:
        manifest = directory / side / "Cargo.toml"
        if not manifest.is_file():
            errors.append(f"{manifest.relative_to(ROOT)}: needs a {side} package")
        if not (directory / side / "src").is_dir():
            errors.append(f"{directory.relative_to(ROOT)}: needs {side}/src")
    for source in directory.glob("*.rs"):
        errors.append(f"{source.relative_to(ROOT)}: Rust belongs in guest/ or runner/")


GROUPS = ("ai-inference",)
for directory in sorted(EXAMPLES.iterdir()):
    if directory.is_dir() and directory.name in GROUPS:
        for member in sorted(directory.iterdir()):
            if member.is_dir():
                check_example(member)
    elif directory.is_dir() and directory.name not in ("web", "base"):
        check_example(directory)
    elif directory.suffix == ".rs":
        errors.append(f"{directory.relative_to(ROOT)}: Rust belongs in guest/ or runner/")
for directory in sorted((EXAMPLES / "web").iterdir()):
    if directory.name == "base":
        if not (directory / "Cargo.toml").is_file() or not (directory / "src/lib.rs").is_file():
            errors.append("examples/web/base: needs Cargo.toml and src/lib.rs")
    elif directory.is_dir():
        check_example(directory)

# Every named example has a runnable default and a documented command.
readme = (EXAMPLES / "README.md").read_text()
for manifest in sorted(EXAMPLES.glob("**/runner/Cargo.toml")):
    relative = manifest.parent.parent.relative_to(EXAMPLES)
    with manifest.open("rb") as source:
        metadata = tomllib.load(source)
    package = metadata["package"]
    binaries = metadata.get("bin", [])
    default = package.get("default-run", package["name"])
    automatic = package.get("autobins", True) and (manifest.parent / "src/main.rs").is_file()
    if not automatic and not any(binary["name"] == default for binary in binaries):
        errors.append(f"{manifest.relative_to(ROOT)}: needs a default executable")
    dependencies = metadata.get("dependencies", {})
    if "clap" not in dependencies and "wasm-direct-example-base" not in dependencies:
        errors.append(f"{manifest.relative_to(ROOT)}: runner reads its inputs through clap")
    name = relative.as_posix()
    command = "just example-web " + name[4:] if name.startswith("web/") else "just example " + name
    if f"`{command}`" not in readme:
        errors.append(f"{relative}: needs an examples/README.md command table entry")
    for source in manifest.parent.glob("**/*.rs"):
        if re.search(r"std::env|\benv::|\buse\s+std::\{[^;]*\benv\b", source.read_text()):
            errors.append(f"{source.relative_to(ROOT)}: reads environment and CLI inputs through clap")

# The walk skips symlinks and third-party sources.
for base, directories, files in os.walk(ROOT, followlinks=False):
    directories[:] = [d for d in directories if d not in (".git", "3rd", "target", "build")
                      and not (Path(base) / d).is_symlink()]
    for name in directories:
        if name in ("artifacts", "node_modules", "__pycache__", ".cache"):
            errors.append(f"{(Path(base) / name).relative_to(ROOT)}: generated output belongs outside the source tree")
    for name in files:
        path = Path(base) / name
        if path.is_symlink():
            continue
        relative = path.relative_to(ROOT)
        if relative.parts[0] == "examples" and (path.suffix in (".sh", ".bash", ".zsh", ".py", ".pl", ".rb", ".ps1") or name in ("Makefile", "Justfile")):
            errors.append(f"{relative}: automation belongs in the Rust runner")
        if relative.parts[0] == "examples" and path.suffix == ".sql" and path.parent.name != "sql":
            errors.append(f"{relative}: SQL belongs in the example sql/ directory")
        if path.suffix in (".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx"):
            if relative.parts[:2] != ("examples", "web") or any(p in ("guest", "runner") for p in relative.parts):
                errors.append(f"{relative}: JavaScript belongs in a web frontend")
            elif re.search(r"\bnode:|\brequire\s*\(|\bprocess\.|\bchild_process\b|\bfrom\s+['\"](?:fs|net|http|https|ws|playwright)['\"]", path.read_text()):
                errors.append(f"{relative}: JavaScript runs in the browser alone")
        if path.suffix in (".o", ".bc", ".so", ".a", ".wasm", ".poly", ".rlib", ".rmeta", ".pyc"):
            errors.append(f"{relative}: compiled artifacts belong outside the source tree")
        if name in ("package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml"):
            errors.append(f"{relative}: JavaScript package tooling belongs outside the tree")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)
print("PASS: guest/runner layout, web placement, browser-only JavaScript, clean source tree")
