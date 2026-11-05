#!/usr/bin/env python3
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
PACKAGE = Path(__file__).resolve().parent
RUST = ROOT / "3rd/rust"
HOST = "x86_64-unknown-linux-gnu"


def run(args, *, cwd=ROOT, env=None):
    print(" ".join(map(str, args)), flush=True)
    subprocess.run(list(map(str, args)), cwd=cwd, env=env, check=True)


def source_view(source, destination):
    destination.mkdir(parents=True, exist_ok=True)
    for directory, dirs, files in os.walk(source):
        dirs[:] = [name for name in dirs if name not in {".git", "node_modules"}
                   and not (Path(directory) == source and name in {"build", "target"})
                   and not (name == "target" and (Path(directory) / name / "CACHEDIR.TAG").exists())]
        relative = Path(directory).relative_to(source)
        target = destination / relative
        target.mkdir(parents=True, exist_ok=True)
        for name in files:
            if name == ".git":
                continue
            src, dst = Path(directory) / name, target / name
            if dst.is_symlink():
                if dst.readlink() == src:
                    continue
                dst.unlink()
            if name.endswith((".toml", ".lock")):
                shutil.copy2(src, dst)
            elif not dst.exists():
                dst.symlink_to(src)


def prepare_libraries(build, output):
    source = build / HOST / "stage1-rustc"
    target = source / HOST / "release/build"
    output.mkdir(parents=True, exist_ok=True)
    for link in output.iterdir():
        if link.is_symlink():
            link.unlink()
    for tree in [target, source / "release/build"]:
        for pattern in ["*.rmeta", "*.rlib", "*.so"]:
            for file in tree.rglob(pattern):
                link = output / file.name
                if not link.exists():
                    link.symlink_to(file.resolve())
    selected = {}
    for file in sorted(target.rglob("*.rmeta"), key=lambda path: path.stat().st_mtime):
        if not (file.with_suffix(".rlib").exists() or file.with_suffix(".so").exists()):
            continue
        name = file.stem.removeprefix("lib").split("-")[0]
        if name.startswith("rustc_"):
            selected[name] = str(output / file.name)
    (output / "crates.json").write_text(json.dumps(selected))


def compiler_command():
    options = json.loads(Path(os.environ["POLYASM_BUILD_OPTIONS"]).read_text())
    args = sys.argv[1:]
    args += ["--sysroot", options["sysroot"]]
    name = args[args.index("--crate-name") + 1] if "--crate-name" in args else ""
    if name in {"polyasm_rust", "polyasm_rustc", "rustc_codegen_cranelift"}:
        libraries = Path(options["libraries"])
        args += ["-Zbinary-dep-depinfo", "-Cprefer-dynamic", "-L", f"dependency={libraries}", "-L", f"native={RUST / 'build' / HOST / 'llvm/lib'}"]
        for crate, path in json.loads((libraries / "crates.json").read_text()).items():
            args += ["--extern", f"{crate}={path}"]
            for suffix in [".rlib", ".so"]:
                sibling = Path(path).with_suffix(suffix)
                if sibling.exists():
                    args += ["--extern", f"{crate}={sibling}"]
        if name == "polyasm_rustc":
            args += ["-Clink-arg=-Wl,-rpath,$ORIGIN/../lib"]
        else:
            args += ["-Clink-arg=-Wl,-rpath,$ORIGIN"]
    os.execv(options["compiler"], [options["compiler"], *args])


def host(options):
    source = options.output / "source"
    source_view(RUST, source)
    build = RUST / "build"
    link = source / "build"
    if not link.exists():
        link.symlink_to(build.resolve(), target_is_directory=True)
    release = subprocess.check_output([options.compiler, "--version"], text=True).split()[1].split("-")[0]
    local = release == (RUST / "src/version").read_text().strip()
    args = [sys.executable, source / "x.py", "build", "--src", source, "--stage", "1", "compiler/rustc", "library", "src/tools/clippy", "src/tools/rustfmt", "-j", options.jobs,
            "--set", "build.submodules=false", "--set", "rust.omit-git-hash=true",
            "--set", "build.description=extension-host", "--set", f"build.local-rebuild={str(local).lower()}",
            "--set", f"build.rustc={options.compiler}", "--set", f"build.cargo={options.cargo}",
            "--set", 'rust.codegen-backends=["llvm"]', "--set", "llvm.link-shared=true",
            "--set", 'llvm.build-config={LLVM_APPEND_VC_REV="OFF",GIT_EXECUTABLE="/usr/bin/false"}']
    llvm = build / HOST / "llvm/bin/llvm-config"
    if llvm.exists():
        args += ["--set", f"target.{HOST}.llvm-config={llvm}"]
    env = os.environ.copy()
    commands = options.output / "commands"
    commands.mkdir(exist_ok=True)
    vcs = commands / "git"
    if not vcs.exists():
        vcs.symlink_to(shutil.which("false"))
    env["PATH"] = str(commands) + os.pathsep + env["PATH"]
    env["LD_LIBRARY_PATH"] = str(build / HOST / "llvm/lib") + ":" + env.get("LD_LIBRARY_PATH", "")
    run(args, cwd=source, env=env)
    for file in (build / HOST / "llvm/lib").glob("libLLVM*.so*"):
        shutil.copy2(file, build / HOST / "stage1/lib" / file.name)
    config = options.output / "compiler.json"
    data = json.loads(config.read_text()) if config.exists() else {}
    data["compiler"] = str(options.compiler)
    config.write_text(json.dumps(data))


def extension(options):
    build = RUST / "build"
    libraries = options.output / "compiler-libraries"
    prepare_libraries(build, libraries)
    data = {"compiler": str(options.compiler), "sysroot": str(build / HOST / "stage0-sysroot"), "libraries": str(libraries)}
    config = options.output / "compiler.json"
    config.write_text(json.dumps(data))
    env = os.environ.copy()
    env.update(RUSTC=str(PACKAGE / "build.py"), RUSTC_BOOTSTRAP="1", POLYASM_BUILD_OPTIONS=str(config), RUSTFLAGS="", CARGO_TARGET_DIR=str(options.output / "extension"))
    run([options.cargo, "build", "-p", "polyasm-rust", "--lib", "--bin", "polyasm-rustc", "-j", options.jobs], env=env)


def artifact_tree(options, lane):
    linked = Path(os.environ.get("RUSTUP_HOME", Path.home() / ".rustup")) / "toolchains" / f"polyasm-stage1-{lane}"
    slot = "b" if linked.resolve().name == f"toolchain-{lane}-a" else "a"
    dest = options.output / f"toolchain-{lane}-{slot}"
    if dest.exists():
        shutil.rmtree(dest)
    native = RUST / "build" / HOST / "stage1"
    shutil.copytree(native, dest, symlinks=True, copy_function=shutil.copy2)
    binary = options.output / "extension/debug/polyasm-rustc"
    shutil.copy2(binary, dest / "bin/polyasm-rustc")
    plain = dest / "bin/rustc"
    if plain.exists():
        plain.replace(dest / "bin/rustc-mainstream")
    plain.symlink_to("polyasm-rustc")
    shutil.copy2(options.cargo, dest / "bin/cargo")
    for file in (RUST / "build" / HOST / "llvm/lib").glob("libLLVM*.so*"):
        shutil.copy2(file, dest / "lib" / file.name)
    for file in (options.output / "extension/debug").rglob("*.so"):
        shutil.copy2(file, dest / "lib" / file.name)
    for file in (RUST / "build" / HOST / "stage0-sysroot/lib/rustlib" / HOST / "lib").glob("*.so"):
        shutil.copy2(file, dest / "lib" / file.name)
    assets = dest / "lib/polyasm-rust"
    for name in ["targets", "sysroot"]:
        shutil.copytree(PACKAGE / name, assets / name, dirs_exist_ok=True)
    (assets / "backend").write_text(lane)
    extended = assets / "toolchain"
    shutil.copytree(native / "lib/rustlib", extended / "lib/rustlib", symlinks=True)
    source = extended / "lib/rustlib/src/rust"
    if source.is_symlink():
        source.unlink()
    source.mkdir(parents=True, exist_ok=True)
    library = source / "library"
    if library.is_symlink():
        library.unlink()
    if not library.exists():
        library.symlink_to(options.output / "library-source", target_is_directory=True)
    selection = options.output / "toolchains.json"
    lanes = json.loads(selection.read_text()) if selection.exists() else {}
    lanes[lane] = str(dest)
    selection.write_text(json.dumps(lanes))
    return dest


def library_artifacts(target, destination):
    destination.mkdir(parents=True, exist_ok=True)
    port = "polyasm64-unknown-unknown"
    for pattern in ["*.rlib", "*.rmeta", "*.so"]:
        for file in target.rglob(pattern):
            if file.parent == target:
                continue
            companion = port in file.relative_to(target).parts
            directory = destination / port if companion else destination
            directory.mkdir(parents=True, exist_ok=True)
            shutil.copy2(file, directory / file.name)
            if companion:
                portable = destination.parents[1] / port / "lib"
                portable.mkdir(parents=True, exist_ok=True)
                shutil.copy2(file, portable / file.name)


def libraries(options):
    source = options.output / "library-source"
    source_view(RUST / "library", source)
    manifest = source / "std/Cargo.toml"
    manifest.write_text(manifest.read_text().replace('crate-type = ["dylib", "rlib"]', 'crate-type = ["rlib"]'))
    config = source / ".cargo/config.toml"
    config.parent.mkdir(exist_ok=True)
    config.write_text('[source.crates-io]\nregistry = "sparse+https://index.crates.io/"\n')
    for lane in options.lanes:
        dest = artifact_tree(options, lane)
        sysroot = dest / "lib/polyasm-rust/toolchain"
        for target in options.targets:
            panic = "unwind" if target == HOST else "abort"
            output = options.output / f"library-{lane}-{target}"
            env = os.environ.copy()
            env.update(RUSTC=str(PACKAGE / "build.py"), POLYASM_LIBRARY_COMPILER=str(dest / "bin/polyasm-rustc"), RUSTC_BOOTSTRAP="1", POLYASM_RUST_SOURCE=str(source.parent),
                       LD_LIBRARY_PATH=str(dest / "lib") + ":" + env.get("LD_LIBRARY_PATH", ""),
                       CARGO_TARGET_DIR=str(output),
                       RUSTFLAGS=f"--sysroot={sysroot} -Zforce-unstable-if-unmarked -Zalways-encode-mir -Cpanic={panic} -Awarnings")
            # The source view itself supplies the library root to the file loader.
            env["POLYASM_RUST_LIBRARY"] = str(source)
            common = [options.cargo, "build", "--manifest-path", source / "Cargo.toml", "--release", "--target", target, "-j", options.jobs,
                      "--config", f'patch.crates-io.dlmalloc.path="{ROOT / "3rd/dlmalloc-rs"}"',
                      "--config", f'patch.crates-io.polyasm-format.path="{ROOT / "contrib/polyasm-format"}"']
            target_lib = sysroot / "lib/rustlib" / target / "lib"
            target_libraries = [target_lib]
            if target == "polyasm-unknown-unknown":
                target_libraries.append(sysroot / "lib/rustlib/polyasm64-unknown-unknown/lib")
            for directory in target_libraries:
                if directory.exists():
                    shutil.rmtree(directory)
            if target.startswith("wasm32-wasi"):
                wasi = Path(os.environ.get("POLYASM_WASI_ROOT", RUST / "build" / HOST / "wasi-root")) / "lib" / target
                if not wasi.exists():
                    nightly = subprocess.check_output(["rustup", "run", "nightly", "rustc", "--print", "sysroot"], text=True).strip()
                    wasi = Path(nightly) / "lib/rustlib" / target / "lib/self-contained"
                shutil.copytree(wasi, target_lib / "self-contained", dirs_exist_ok=True)
                env["RUSTFLAGS"] += f" -Lnative={wasi}"
            run([*common, "-p", "alloc", "--features", "compiler-builtins-mem"], cwd=source, env=env)
            library_artifacts(output / target / "release", target_lib)
            features = "compiler-builtins-mem,panic-unwind,backtrace" if target == HOST else "compiler-builtins-mem"
            run([*common, "-p", "sysroot", "--no-default-features", "--features", features], cwd=source, env=env)
            library_artifacts(output / target / "release", target_lib)


def install(options):
    for lane in options.lanes:
        dest = Path(json.loads((options.output / "toolchains.json").read_text())[lane])
        run(["rustup", "toolchain", "link", f"polyasm-stage1-{lane}", dest])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=["compiler", "extension", "library", "install", "all"])
    parser.add_argument("--compiler", type=Path, default=os.environ.get("POLYASM_STAGE0_RUSTC"))
    parser.add_argument("--cargo", type=Path, default=Path(os.environ.get("POLYASM_STAGE0_CARGO", RUST / "build" / HOST / "stage0/bin/cargo")))
    parser.add_argument("--output", type=Path, default=RUST / "build/polyasm-rust")
    parser.add_argument("--jobs", type=int, default=int(os.environ.get("POLYASM_JOBS", "8")))
    parser.add_argument("--lanes", nargs="+", choices=["llvm", "cranelift"], default=os.environ.get("POLYASM_LANES", "llvm cranelift").split())
    parser.add_argument("--targets", nargs="+", default=[HOST, "polyasm-unknown-unknown", "polyasm32-unknown-unknown", "polyasm64-unknown-unknown", "wasm32-unknown-unknown", "wasm32-wasip1", "wasm32-wasip2"])
    options = parser.parse_args()
    options.output = options.output.resolve()
    options.output.mkdir(parents=True, exist_ok=True)
    if options.compiler is None:
        config = options.output / "compiler.json"
        options.compiler = Path(json.loads(config.read_text())["compiler"]) if config.exists() else RUST / "build" / HOST / "stage0/bin/rustc"
    options.compiler = options.compiler.resolve()
    options.cargo = options.cargo.resolve()
    actions = {"compiler": host, "extension": extension, "library": libraries, "install": install}
    for action in actions.values() if options.action == "all" else [actions[options.action]]:
        action(options)


if __name__ == "__main__":
    if "POLYASM_BUILD_OPTIONS" in os.environ:
        compiler_command()
    elif "POLYASM_LIBRARY_COMPILER" in os.environ:
        args = sys.argv[1:]
        if not any(arg == "--sysroot" or arg.startswith("--sysroot=") for arg in args):
            args += ["--sysroot", str(RUST / "build" / HOST / "stage1")]
        compiler = os.environ["POLYASM_LIBRARY_COMPILER"]
        os.execv(compiler, [compiler, *args])
    else:
        main()
