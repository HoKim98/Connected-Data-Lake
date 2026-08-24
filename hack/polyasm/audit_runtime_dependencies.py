#!/usr/bin/env python3
"""Audit a Cargo normal-dependency tree for external execution runtimes."""

from __future__ import annotations

import argparse
import re
import tomllib
from pathlib import Path


LINE = re.compile(
    r"^\s*([0-9]+)POLYASM_PACKAGE\s+([A-Za-z0-9_-]+)\s+"
    r"v([^\s]+)(.*)$"
)
SOURCE = re.compile(
    r"^(?: \(proc-macro\))?(?: \((/[^()\r\n]+)\))?$"
)
WASM_PREFIXES = (
    "iwasm",
    "wamr",
    "wasm3",
    "wasmedge",
    "wasmi",
    "wasmtime",
    "wasmer",
)
TIER_ONE_PREFIXES = (
    "aya",
    "bpftime",
    "ghdl",
    "iverilog",
    "libbpf",
    "rbpf",
    "redbpf",
    "solana-rbpf",
    "solana_rbpf",
    "ubpf",
    "verilator",
    "vvp",
    "yosys",
)
CRANELIFT = {
    "cranelift-bforest",
    "cranelift-bitset",
    "cranelift-codegen",
    "cranelift-entity",
}
POLYASM_LOCAL = {
    "polyasm-compiler",
    "polyasm-host",
    "polyasm-runtime",
}


def prefixed(name: str, prefixes: tuple[str, ...]) -> bool:
    return any(
        name == prefix or name.startswith(prefix + "-")
        for prefix in prefixes
    )


def inherited_workspace_version(
    label: str,
    number: int,
    package_directory: Path,
    package_manifest: dict[str, object],
    repository_root: Path,
) -> object:
    package = package_manifest.get("package", {})
    if not isinstance(package, dict):
        raise SystemExit(
            f"{label}: cargo tree source has no package table at line "
            f"{number}: {str(package_directory)!r}"
        )
    explicit = package.get("workspace")
    if explicit is not None:
        if not isinstance(explicit, str):
            raise SystemExit(
                f"{label}: cargo tree source has an invalid workspace "
                f"authority at line {number}: {explicit!r}"
            )
        candidate = package_directory / explicit / "Cargo.toml"
        candidates = (candidate,)
    else:
        directories = (package_directory, *package_directory.parents)
        candidates = tuple(directory / "Cargo.toml" for directory in directories)

    for candidate in candidates:
        try:
            resolved = candidate.resolve(strict=True)
        except OSError:
            if explicit is not None:
                break
            continue
        if candidate != resolved or candidate.is_symlink() or not candidate.is_file():
            if explicit is not None:
                break
            continue
        try:
            resolved.relative_to(repository_root)
        except ValueError:
            break
        workspace_manifest = tomllib.loads(
            resolved.read_text(encoding="utf-8")
        )
        workspace = workspace_manifest.get("workspace")
        if not isinstance(workspace, dict):
            if explicit is not None:
                break
            continue
        return workspace.get("package", {}).get("version")

    raise SystemExit(
        f"{label}: cargo tree source has no canonical workspace version "
        f"authority at line {number}: {str(package_directory)!r}"
    )


def validate_source(
    label: str,
    number: int,
    package: tuple[str, str],
    suffix: str,
    repository_root: Path,
) -> None:
    match = SOURCE.fullmatch(suffix)
    if match is None:
        raise SystemExit(
            f"{label}: malformed cargo tree source at line {number}: "
            f"{suffix!r}"
        )
    source = match.group(1)
    if source is None:
        return
    path = Path(source)
    try:
        resolved = path.resolve(strict=True)
    except OSError as error:
        raise SystemExit(
            f"{label}: cargo tree source does not resolve at line "
            f"{number}: {source!r}"
        ) from error
    if path != resolved or not resolved.is_dir():
        raise SystemExit(
            f"{label}: cargo tree source is not a canonical directory at "
            f"line {number}: {source!r}"
        )
    try:
        resolved.relative_to(repository_root)
    except ValueError as error:
        raise SystemExit(
            f"{label}: cargo tree source escapes the repository at line "
            f"{number}: {source!r}"
        ) from error
    manifest = resolved / "Cargo.toml"
    if manifest.is_symlink() or not manifest.is_file():
        raise SystemExit(
            f"{label}: cargo tree source lacks a regular manifest at line "
            f"{number}: {source!r}"
        )
    data = tomllib.loads(manifest.read_text(encoding="utf-8"))
    declared = data.get("package", {})
    name, version = package
    if declared.get("name") != name:
        raise SystemExit(
            f"{label}: cargo tree source name differs from its manifest at "
            f"line {number}: {package!r}"
        )
    declared_version = declared.get("version")
    if isinstance(declared_version, dict) and declared_version == {
        "workspace": True
    }:
        declared_version = inherited_workspace_version(
            label,
            number,
            resolved,
            data,
            repository_root,
        )
    if declared_version != version:
        raise SystemExit(
            f"{label}: cargo tree source version differs from its manifest "
            f"at line {number}: {package!r}"
        )


def validate_core_path(
    label: str,
    root_name: str,
    path: list[tuple[str, str]],
) -> None:
    name, version = path[-1]
    if (name, version) != ("wasmtime-internal-core", "45.0.2"):
        raise SystemExit(
            f"{label}: external Wasmtime utility is not the exact allowed "
            f"wasmtime-internal-core v45.0.2: {name} v{version}"
        )
    if path[0][0] != root_name:
        raise SystemExit(f"{label}: dependency tree has the wrong root")
    try:
        compiler = max(
            index
            for index, package in enumerate(path[:-1])
            if package[0] == "polyasm-compiler"
        )
    except ValueError as error:
        raise SystemExit(
            f"{label}: wasmtime-internal-core does not descend from "
            "polyasm-compiler"
        ) from error
    prefix = path[: compiler + 1]
    suffix = path[compiler + 1 : -1]
    local_path = POLYASM_LOCAL | {root_name}
    if any(package[0] not in local_path for package in prefix):
        raise SystemExit(
            f"{label}: wasmtime-internal-core escaped its exact "
            f"PolyASM-local reverse path: {path!r}"
        )
    if any(package[1] != "0.0.0" for package in prefix):
        raise SystemExit(
            f"{label}: a PolyASM-local core ancestor has an unexpected "
            f"version: {path!r}"
        )
    if not suffix or any(
        name not in CRANELIFT or version != "0.132.2"
        for name, version in suffix
    ):
        raise SystemExit(
            f"{label}: wasmtime-internal-core is not reached exclusively "
            f"through exact Cranelift utilities: {path!r}"
        )


def audit(
    label: str,
    mode: str,
    root_name: str,
    report: Path,
    repository_root: Path,
) -> None:
    if mode not in {"tier-one", "wasm", "wasmtime-comparison"}:
        raise SystemExit(f"{label}: unknown dependency-audit mode {mode!r}")
    stack: list[tuple[str, str]] = []
    depth_zero_records = 0
    records = 0
    wasmtime_runtime = False
    repository_root = repository_root.resolve(strict=True)
    for number, line in enumerate(
        report.read_text(encoding="utf-8").splitlines(), 1
    ):
        match = LINE.fullmatch(line)
        if match is None:
            raise SystemExit(
                f"{label}: malformed cargo tree line {number}: {line!r}"
            )
        depth = int(match.group(1))
        package = match.group(2), match.group(3)
        validate_source(
            label,
            number,
            package,
            match.group(4),
            repository_root,
        )
        if number == 1 and (depth != 0 or package != (root_name, "0.0.0")):
            raise SystemExit(
                f"{label}: dependency tree must begin with exact local root "
                f"{root_name!r} v0.0.0"
            )
        if depth == 0:
            depth_zero_records += 1
            if depth_zero_records != 1:
                raise SystemExit(
                    f"{label}: dependency tree contains more than one root"
                )
        if depth > len(stack):
            raise SystemExit(
                f"{label}: cargo tree depth jumped at line {number}"
            )
        del stack[depth:]
        stack.append(package)
        records += 1
        name, _ = package
        if name == "wasmtime-internal-core":
            if mode != "wasmtime-comparison":
                validate_core_path(label, root_name, stack)
            continue
        if mode == "wasmtime-comparison":
            wasmtime_runtime |= name == "wasmtime"
            forbidden = prefixed(
                name,
                tuple(
                    prefix
                    for prefix in WASM_PREFIXES
                    if prefix != "wasmtime"
                ),
            ) or name in ({"polyasm"} | POLYASM_LOCAL)
            forbidden |= (
                prefixed(name, TIER_ONE_PREFIXES)
            )
        else:
            forbidden = prefixed(name, WASM_PREFIXES)
        if mode == "tier-one":
            forbidden |= prefixed(name, TIER_ONE_PREFIXES)
        if forbidden:
            raise SystemExit(
                f"{label}: dependency closure contains external execution "
                f"package {name!r} on path {stack!r}"
            )
    if records == 0 or depth_zero_records != 1 or stack[0][0] != root_name:
        raise SystemExit(
            f"{label}: Cargo dependency tree is empty or has the wrong root"
        )
    if mode == "wasmtime-comparison" and not wasmtime_runtime:
        raise SystemExit(
            f"{label}: comparison closure lacks the Wasmtime runtime"
        )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--label", required=True)
    parser.add_argument(
        "--mode",
        choices=("tier-one", "wasm", "wasmtime-comparison"),
        required=True,
    )
    parser.add_argument("--root", required=True)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--repository-root", type=Path, required=True)
    args = parser.parse_args()
    audit(
        args.label,
        args.mode,
        args.root,
        args.report,
        args.repository_root,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
