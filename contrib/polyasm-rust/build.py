#!/usr/bin/env python3
"""Builds the compiler of 3rd/rust and this extension against its libraries.

`compiler` builds the stage 1 compiler from a view of the 3rd/rust source,
`extension` builds this crate against the libraries of that compiler, and
`all` runs both. Cargo runs this script as its compiler while it builds the
extension: the script hands every argument to the compiler, and for this crate
it adds the libraries of the compiler.
"""

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
RUST = ROOT / "3rd/rust"
HOST = "x86_64-unknown-linux-gnu"
BUILD = RUST / "build" / HOST


def run(args, *, cwd=ROOT, env=None):
    print(" ".join(map(str, args)), flush=True)
    subprocess.run(list(map(str, args)), cwd=cwd, env=env, check=True)


def source_view(source, destination):
    """Mirrors `source` in `destination`: manifests as copies, every other
    file as a link."""
    for directory, dirs, files in os.walk(source):
        top = Path(directory) == source
        dirs[:] = [name for name in dirs if name not in {".git", "__pycache__"} and not (top and name in {"build", "target"})]
        target = destination / Path(directory).relative_to(source)
        target.mkdir(parents=True, exist_ok=True)
        for name in files:
            src, dst = Path(directory) / name, target / name
            if name.endswith((".toml", ".lock")):
                shutil.copy2(src, dst)
            elif not dst.is_symlink():
                dst.symlink_to(src)


def compiler(options):
    source = options.output / "source"
    source_view(RUST, source)
    if not (source / "build").exists():
        (source / "build").symlink_to((RUST / "build").resolve(), target_is_directory=True)
    release = subprocess.check_output([options.compiler, "--version"], text=True).split()[1].split("-")[0]
    local = release == (RUST / "src/version").read_text().strip()
    run([sys.executable, source / "x.py", "build", "--src", source, "--stage", "1", "compiler/rustc", "library", "-j", options.jobs,
         "--set", "build.submodules=false", "--set", "rust.omit-git-hash=true", "--set", "build.description=extension-host",
         "--set", f"build.local-rebuild={str(local).lower()}", "--set", f"build.rustc={options.compiler}",
         "--set", f"build.cargo={options.cargo}", "--set", 'rust.codegen-backends=["llvm"]', "--set", "llvm.link-shared=true",
         "--set", f"target.{HOST}.llvm-config={BUILD / 'llvm/bin/llvm-config'}"],
        cwd=source, env=dict(os.environ, LD_LIBRARY_PATH=str(BUILD / "llvm/lib")))


def extension(options):
    libraries = options.output / "compiler-libraries"
    libraries.mkdir(parents=True, exist_ok=True)
    for link in libraries.iterdir():
        link.unlink()
    release = BUILD / "stage1-rustc" / HOST / "release/build"
    for file in release.rglob("lib*"):
        if file.suffix in {".rlib", ".rmeta", ".so"} and not (libraries / file.name).exists():
            (libraries / file.name).symlink_to(file.resolve())
    crates = {}
    for file in sorted(release.rglob("*.rmeta"), key=lambda path: path.stat().st_mtime):
        name = file.stem.removeprefix("lib").split("-")[0]
        if name.startswith("rustc_") and (file.with_suffix(".rlib").exists() or file.with_suffix(".so").exists()):
            crates[name] = str(libraries / file.name)
    (libraries / "crates.json").write_text(json.dumps(crates))
    config = options.output / "compiler.json"
    config.write_text(json.dumps({"compiler": str(options.compiler), "sysroot": str(BUILD / "stage0-sysroot"), "libraries": str(libraries)}))
    env = dict(os.environ, RUSTC=__file__, RUSTC_BOOTSTRAP="1", POLYASM_BUILD_OPTIONS=str(config), RUSTFLAGS="",
               CARGO_TARGET_DIR=str(options.output / "extension"))
    run([options.cargo, options.command, "-p", "polyasm-rust", "-j", options.jobs], env=env)


def compile_extension():
    """Runs the compiler for Cargo, with `cfg(bootstrap)` over the code the stage
    0 compiler leaves to the stage 1 compiler, and with the libraries of the
    compiler beside this crate."""
    options = json.loads(Path(os.environ["POLYASM_BUILD_OPTIONS"]).read_text())
    args = sys.argv[1:] + ["--sysroot", options["sysroot"], "--cfg", "bootstrap", "--check-cfg", "cfg(bootstrap)"]
    if "--crate-name" in args and args[args.index("--crate-name") + 1] == "polyasm_rust":
        libraries = Path(options["libraries"])
        args += ["-Zbinary-dep-depinfo", "-L", f"dependency={libraries}", "-L", f"native={BUILD / 'llvm/lib'}"]
        for crate, path in json.loads((libraries / "crates.json").read_text()).items():
            args += ["--extern", f"{crate}={path}"]
    os.execv(options["compiler"], [options["compiler"], *args])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=["compiler", "extension", "all"])
    parser.add_argument("--command", choices=["build", "check"], default="build")
    parser.add_argument("--compiler", type=Path, default=os.environ.get("POLYASM_STAGE0_RUSTC", BUILD / "stage0/bin/rustc"))
    parser.add_argument("--cargo", type=Path, default=os.environ.get("POLYASM_STAGE0_CARGO", BUILD / "stage0/bin/cargo"))
    parser.add_argument("--jobs", type=int, default=8)
    parser.add_argument("--output", type=Path, default=RUST / "build/polyasm-rust")
    options = parser.parse_args()
    options.output = options.output.resolve()
    options.output.mkdir(parents=True, exist_ok=True)
    options.compiler, options.cargo = Path(options.compiler).resolve(), Path(options.cargo).resolve()
    for action in [compiler, extension] if options.action == "all" else [globals()[options.action]]:
        action(options)


if __name__ == "__main__":
    compile_extension() if "POLYASM_BUILD_OPTIONS" in os.environ else main()
