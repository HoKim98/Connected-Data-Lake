pub(super) use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::atomic::{AtomicU64, Ordering},
};

pub(super) use polytime_compiler::{
    capability::Capability,
    graph::{
        BinaryOperator, ByteOrder, Immediate, Instruction as GraphInstruction,
        MemoryAddress, MemoryWidth, Operand, Terminator as GraphTerminator,
        UnaryOperator, ValueType as GraphValueType,
    },
    lower_module, specialize_closed_calls,
};

pub(super) const PACKAGE: &str = "polyasm-cargo-example";
pub(super) const RUST_TARGET: &str = "polyasm-unknown-unknown";
pub(super) const RUST_TOOLCHAIN: &str = "+polyasm-stage1";
pub(super) const ENDIAN_DIAGNOSTIC: &str = "PolyASM byte conversion requires explicit little or big endian; native or unspecified endian is unsupported";

pub(super) fn assert_linked_sysroots() {
    let mut sysroot = Command::new("rustc");
    sysroot.args([RUST_TOOLCHAIN, "--print", "sysroot"]);
    let sysroot = run_required(&mut sysroot, "linked PolyASM sysroot");
    let sysroot = PathBuf::from(
        String::from_utf8(sysroot.stdout)
            .unwrap()
            .trim_end_matches(&['\r', '\n'][..]),
    );

    let mut version = Command::new("rustc");
    version.args([RUST_TOOLCHAIN, "-vV"]);
    let version = run_required(&mut version, "linked PolyASM compiler version");
    let version = String::from_utf8(version.stdout).unwrap();
    let host = version
        .lines()
        .find_map(|line| line.strip_prefix("host: "))
        .expect("linked PolyASM compiler did not report its host triple");

    let cargo = sysroot
        .join("bin")
        .join(format!("cargo{}", ::std::env::consts::EXE_SUFFIX));
    assert!(
        cargo.is_file(),
        "linked stage1 sysroot is missing compiler-owned Cargo: {}",
        cargo.display(),
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        assert_ne!(
            fs::metadata(&cargo).unwrap().permissions().mode() & 0o111,
            0,
            "linked stage1 Cargo is not executable: {}",
            cargo.display(),
        );
    }
    let mut cargo_version = Command::new(&cargo);
    cargo_version.arg("--version");
    run_required(&mut cargo_version, "compiler-owned stage1 Cargo");

    assert_rlib(
        &sysroot.join("lib/rustlib").join(host).join("lib"),
        "libstd-",
        "host std for build scripts and procedural macros",
    );
    assert_rlib(
        &sysroot.join("lib/rustlib").join(host).join("lib"),
        "libproc_macro-",
        "host proc_macro for procedural macros",
    );
    let target = sysroot.join("lib/rustlib").join(RUST_TARGET).join("lib");
    assert_rlib(&target, "libcore-", "PolyASM core");
    assert_rlib(&target, "liballoc-", "PolyASM alloc");
    assert_rlib(
        &target,
        "libcompiler_builtins-",
        "PolyASM compiler_builtins",
    );
    assert_no_rlib(&target, "libstd-", "PolyASM target std");
    assert_no_rlib(&target, "libproc_macro-", "PolyASM target proc_macro");

    let mut cfg = Command::new("rustc");
    cfg.args([RUST_TOOLCHAIN, "--target", RUST_TARGET, "--print", "cfg"]);
    let cfg = run_required(&mut cfg, "PolyASM target cfg");
    let cfg = String::from_utf8(cfg.stdout).unwrap();
    assert!(
        cfg.lines()
            .any(|line| line == "getrandom_backend=\"custom\""),
        "PolyASM target does not provide its implicit custom getrandom cfg:\n{cfg}"
    );
    assert!(
        cfg.lines().all(|line| !line.starts_with("target_endian=")),
        "PolyASM target unexpectedly exposes native endianness:\n{cfg}"
    );
}

fn assert_rlib(directory: &Path, prefix: &str, description: &str) {
    assert!(
        has_rlib(directory, prefix, description),
        "linked stage1 is missing {description}"
    );
}

fn assert_no_rlib(directory: &Path, prefix: &str, description: &str) {
    assert!(
        !has_rlib(directory, prefix, description),
        "linked stage1 unexpectedly contains {description}"
    );
}

fn has_rlib(directory: &Path, prefix: &str, description: &str) -> bool {
    directory
        .read_dir()
        .unwrap_or_else(|error| {
            panic!(
                "missing {description} directory {}: {error}",
                directory.display()
            )
        })
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .any(|path| {
            path.extension().and_then(|extension| extension.to_str())
                == Some("rlib")
                && path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.starts_with(prefix))
        })
}

pub(super) fn cargo_build(root: &Path, target: &Path, release: bool) {
    let mut command = Command::new("cargo");
    command
        .current_dir(root)
        .args([
            RUST_TOOLCHAIN,
            "build",
            "--locked",
            "--package",
            PACKAGE,
            "--target",
            RUST_TARGET,
            "--target-dir",
        ])
        .arg(target);
    if release {
        command.arg("--release");
    }
    run_required(&mut command, "Cargo PolyASM target build");
}

pub(super) fn cargo_build_source(_root: &Path, source: &str) -> Output {
    cargo_build_source_with_manifest(source, None)
}

pub(super) fn cargo_build_source_with_polyasm(
    root: &Path,
    source: &str,
) -> Output {
    cargo_build_source_with_manifest(source, Some(root.join("contrib/polyasm")))
}

pub(super) fn cargo_build_source_with_dependency(
    source: &str,
    dependency_source: &str,
) -> DependencyBuild {
    let directory = TemporaryDirectory::new();
    let package = directory.path();
    let dependency = package.join("native-endian-dependency");
    fs::create_dir(package.join("src")).unwrap();
    fs::create_dir_all(dependency.join("src")).unwrap();
    fs::write(
        package.join("Cargo.toml"),
        "[package]\nname = \"polyasm-dependency-case\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\n[lib]\ncrate-type = [\"cdylib\", \"rlib\"]\n\n[dependencies]\nnative-endian-dependency = { path = \"native-endian-dependency\" }\n",
    )
    .unwrap();
    fs::write(package.join("src/lib.rs"), source).unwrap();
    fs::write(
        dependency.join("Cargo.toml"),
        "[package]\nname = \"native-endian-dependency\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\n[lib]\ncrate-type = [\"rlib\"]\n",
    )
    .unwrap();
    fs::write(dependency.join("src/lib.rs"), dependency_source).unwrap();

    let output = Command::new("cargo")
        .current_dir(package)
        .args([
            RUST_TOOLCHAIN,
            "build",
            "--offline",
            "--target",
            RUST_TARGET,
            "--target-dir",
        ])
        .arg(package.join("target"))
        .output()
        .unwrap_or_else(|error| {
            panic!("could not run Cargo PolyASM dependency case: {error}")
        });
    DependencyBuild {
        _directory: directory,
        output,
    }
}

pub(super) struct DependencyBuild {
    _directory: TemporaryDirectory,
    pub(crate) output: Output,
}

fn cargo_build_source_with_manifest(
    source: &str,
    polyasm_dependency: Option<PathBuf>,
) -> Output {
    let directory = TemporaryDirectory::new();
    let package = directory.path();
    fs::create_dir(package.join("src")).unwrap();
    let color_diagnostic = polyasm_dependency.is_some();
    let dependency = polyasm_dependency.map_or_else(String::new, |path| {
        let path = path
            .to_string_lossy()
            .replace('\\', "\\\\")
            .replace('"', "\\\"");
        format!(
            "\n[dependencies]\npolyasm = {{ path = \"{path}\", default-features = false }}\n"
        )
    });
    let manifest = format!(
        "[package]\nname = \"polyasm-target-case\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\n[lib]\ncrate-type = [\"rlib\"]\n{dependency}"
    );
    fs::write(package.join("Cargo.toml"), manifest).unwrap();
    fs::write(package.join("src/lib.rs"), source).unwrap();

    let mut command = Command::new("cargo");
    command
        .current_dir(package)
        .args([
            RUST_TOOLCHAIN,
            "build",
            "--offline",
            "--target",
            RUST_TARGET,
            "--target-dir",
        ])
        .arg(package.join("target"));
    if color_diagnostic {
        command.args(["--color", "always"]);
    }
    command.output().unwrap_or_else(|error| {
        panic!("could not run Cargo PolyASM endian case: {error}")
    })
}

pub(super) fn artifact(target: &Path, profile: &str) -> PathBuf {
    let profile = target.join(RUST_TARGET).join(profile);
    let canonical = profile.join("polyasm_cargo_example.poly");
    let dependency = profile.join("deps/polyasm_cargo_example.poly");
    for path in [&canonical, &dependency] {
        assert!(
            path.is_file(),
            "Cargo PolyASM artifact is missing: {}",
            path.display()
        );
    }
    assert_eq!(
        fs::read(&canonical).unwrap(),
        fs::read(&dependency).unwrap(),
        "Cargo's canonical and dependency PolyASM artifacts differ"
    );
    let artifacts = dependency
        .parent()
        .unwrap()
        .read_dir()
        .unwrap()
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.extension().and_then(|extension| extension.to_str())
                == Some("poly")
                && path.file_name().and_then(|name| name.to_str()).is_some_and(
                    |name| name.starts_with("polyasm_cargo_example"),
                )
        })
        .collect::<Vec<_>>();
    assert_eq!(
        artifacts,
        [dependency],
        "Cargo must publish exactly one unhashed dependency PolyASM artifact"
    );
    canonical
}

pub(super) fn recover(input: &Path, output: &Path) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_polytime"));
    command.arg("recover-rust").arg(input).arg("-o").arg(output);
    run_required(&mut command, "Cargo artifact Rust recovery");
}

pub(super) fn recover_source(input: &Path, output: &Path) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_polytime"));
    command
        .arg("recover-source")
        .arg(input)
        .arg("-o")
        .arg(output);
    run_required(&mut command, "Cargo artifact source recovery");
}

pub(super) fn run_required(command: &mut Command, context: &str) -> Output {
    let output = command
        .output()
        .unwrap_or_else(|error| panic!("could not run {context}: {error}"));
    assert!(
        output.status.success(),
        "{context} failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

pub(super) fn files_below(root: &Path) -> Vec<PathBuf> {
    let mut pending = vec![root.to_path_buf()];
    let mut files = Vec::new();
    while let Some(directory) = pending.pop() {
        if !directory.is_dir() {
            continue;
        }
        for entry in directory.read_dir().unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                pending.push(path);
            } else {
                files.push(path);
            }
        }
    }
    files
}

pub(super) struct TemporaryDirectory(PathBuf);

impl TemporaryDirectory {
    pub(super) fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        loop {
            let path = ::std::env::temp_dir().join(format!(
                "polyasm-cargo-recovery-{}-{}",
                ::std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(error)
                    if error.kind() == ::std::io::ErrorKind::AlreadyExists => {}
                Err(error) => {
                    panic!("failed to create temporary directory: {error}")
                }
            }
        }
    }

    pub(super) fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TemporaryDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
