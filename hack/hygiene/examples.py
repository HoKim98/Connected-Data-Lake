#!/usr/bin/env python3
"""Reads the example layout and the browser-only JavaScript policy."""
import os
import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
EXAMPLES = ROOT / "examples"
errors = []

# Directories holding one example per member directory.
GROUPS = ("ai-inference",)
# Generated output directory names.
OUTPUT_DIRS = ("artifacts", "node_modules", "__pycache__", ".cache")
# Directory names the walk skips.
SKIPPED_DIRS = (".git", "3rd", "target", "build")
# Automation file suffixes and names.
AUTOMATION_SUFFIXES = (".sh", ".bash", ".zsh", ".py", ".pl", ".rb", ".ps1")
AUTOMATION_NAMES = ("Makefile", "Justfile")
# Compiled artifact suffixes.
ARTIFACT_SUFFIXES = (
    ".o", ".bc", ".so", ".a", ".wasm", ".poly", ".rlib", ".rmeta", ".pyc",
)
# JavaScript source suffixes and package tooling file names.
JAVASCRIPT_SUFFIXES = (".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx")
JAVASCRIPT_TOOLING = (
    "package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml",
)
# A JavaScript source naming a host facility.
HOST_JAVASCRIPT = re.compile(
    r"\bnode:|\brequire\s*\(|\bprocess\.|\bchild_process\b"
    r"|\bfrom\s+['\"](?:fs|net|http|https|ws|playwright)['\"]"
)
# A Rust source reading the environment outside clap.
STD_ENV = re.compile(r"std::env|\benv::|\buse\s+std::\{[^;]*\benv\b")


def relative(path):
    return path.relative_to(ROOT)


def check_example(directory):
    """An example holds a guest package, a runner package, or both."""
    sides = [s for s in ("guest", "runner") if (directory / s).is_dir()]
    if not sides:
        errors.append(f"{relative(directory)}: needs a guest or a runner")
    for side in sides:
        manifest = directory / side / "Cargo.toml"
        if not manifest.is_file():
            errors.append(f"{relative(manifest)}: needs a {side} package")
        if not (directory / side / "src").is_dir():
            errors.append(f"{relative(directory)}: needs {side}/src")
    for source in directory.glob("*.rs"):
        errors.append(
            f"{relative(source)}: Rust belongs in guest/ or runner/"
        )


with (ROOT / "Cargo.toml").open("rb") as source:
    EXCLUDED = set(tomllib.load(source)["workspace"].get("exclude", []))


def check_python_example(directory):
    """A Python example holds its guest, guest/main.py, and the Python runner
    runs it."""
    if not (directory / "guest/main.py").is_file():
        errors.append(f"{relative(directory)}: needs guest/main.py")
    if relative(directory).as_posix() not in EXCLUDED:
        errors.append(
            f"{relative(directory)}: needs its entry in the workspace "
            "exclude list"
        )
    sources = sorted(directory.glob("**/Cargo.toml"))
    sources += sorted(directory.glob("**/*.rs"))
    for source in sources:
        errors.append(
            f"{relative(source)}: a Python example holds guest/main.py and "
            "zero crates"
        )


for directory in sorted(EXAMPLES.iterdir()):
    if directory.is_dir() and directory.name in GROUPS:
        for member in sorted(directory.iterdir()):
            if member.is_dir():
                check_example(member)
    elif directory.is_dir() and directory.name.startswith("python-"):
        check_python_example(directory)
    elif directory.is_dir() and directory.name not in ("web", "base"):
        check_example(directory)
    elif directory.suffix == ".rs":
        errors.append(
            f"{relative(directory)}: Rust belongs in guest/ or runner/"
        )
for directory in sorted((EXAMPLES / "web").iterdir()):
    if directory.name == "base":
        if (
            not (directory / "Cargo.toml").is_file()
            or not (directory / "src/lib.rs").is_file()
        ):
            errors.append("examples/web/base: needs Cargo.toml and src/lib.rs")
    elif directory.is_dir():
        check_example(directory)

# Every named example has a runnable default and a documented command.
readme = (EXAMPLES / "README.md").read_text()
for manifest in sorted(EXAMPLES.glob("**/runner/Cargo.toml")):
    example = manifest.parent.parent.relative_to(EXAMPLES)
    with manifest.open("rb") as source:
        metadata = tomllib.load(source)
    package = metadata["package"]
    binaries = metadata.get("bin", [])
    default = package.get("default-run", package["name"])
    automatic = (
        package.get("autobins", True)
        and (manifest.parent / "src/main.rs").is_file()
    )
    if not automatic and not any(b["name"] == default for b in binaries):
        errors.append(f"{relative(manifest)}: needs a default executable")
    dependencies = metadata.get("dependencies", {})
    if (
        "clap" not in dependencies
        and "wasm-direct-example-base" not in dependencies
    ):
        errors.append(
            f"{relative(manifest)}: runner reads its inputs through clap"
        )
    name = example.as_posix()
    if name.startswith("web/"):
        command = "just example-web " + name[4:]
    else:
        command = "just example " + name
    if f"`{command}`" not in readme:
        errors.append(
            f"{example}: needs an examples/README.md command table entry"
        )
    for source in manifest.parent.glob("**/*.rs"):
        if STD_ENV.search(source.read_text()):
            errors.append(
                f"{relative(source)}: reads environment and CLI inputs "
                "through clap"
            )

# Every Python example has its documented command.
for directory in sorted(EXAMPLES.glob("python-*")):
    command = re.compile(rf"`just example {re.escape(directory.name)}[ `]")
    if not command.search(readme):
        errors.append(
            f"{relative(directory)}: needs an examples/README.md command "
            "table entry"
        )

# The walk skips symlinks and third-party sources.
for base, directories, files in os.walk(ROOT, followlinks=False):
    directories[:] = [
        d for d in directories
        if d not in SKIPPED_DIRS and not (Path(base) / d).is_symlink()
    ]
    for name in directories:
        if name in OUTPUT_DIRS:
            errors.append(
                f"{relative(Path(base) / name)}: generated output belongs "
                "outside the source tree"
            )
    for name in files:
        path = Path(base) / name
        if path.is_symlink():
            continue
        rel = relative(path)
        in_examples = rel.parts[0] == "examples"
        python_guest = rel.match("examples/python-*/guest/*.py")
        automation = (
            path.suffix in AUTOMATION_SUFFIXES or name in AUTOMATION_NAMES
        )
        if in_examples and not python_guest and automation:
            errors.append(f"{rel}: automation belongs in the Rust runner")
        if in_examples and path.suffix == ".sql" and path.parent.name != "sql":
            errors.append(f"{rel}: SQL belongs in the example sql/ directory")
        if path.suffix in JAVASCRIPT_SUFFIXES:
            if rel.parts[:2] != ("examples", "web") or any(
                p in ("guest", "runner") for p in rel.parts
            ):
                errors.append(f"{rel}: JavaScript belongs in a web frontend")
            elif HOST_JAVASCRIPT.search(path.read_text()):
                errors.append(f"{rel}: JavaScript runs in the browser alone")
        if path.suffix in ARTIFACT_SUFFIXES:
            errors.append(
                f"{rel}: compiled artifacts belong outside the source tree"
            )
        if name in JAVASCRIPT_TOOLING:
            errors.append(
                f"{rel}: JavaScript package tooling belongs outside the tree"
            )

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)
print(
    "PASS: guest/runner layout, web placement, browser-only JavaScript, "
    "clean source tree"
)
