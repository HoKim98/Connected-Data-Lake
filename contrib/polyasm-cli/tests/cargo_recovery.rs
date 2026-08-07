use std::{
    ffi::OsString,
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::atomic::{AtomicU64, Ordering},
};

use polyasm_cli::RUST_TARGET;

const PACKAGE: &str = "polyasm-cargo-example";

#[test]
fn cargo_target_recovers_exact_debug_and_executable_release_rust() {
    let directory = TemporaryDirectory::new();
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let source = root.join("contrib/polyasm-cargo-example/src/main.rs");
    let target = directory.path().join("target");

    cargo_build(&root, &target, false);
    let debug = artifact(&target, "debug");
    assert_rustc_mir(&debug);
    let recovered_debug = directory.path().join("debug.rs");
    recover(&debug, &recovered_debug);
    assert_eq!(
        fs::read(&recovered_debug).unwrap(),
        fs::read(&source).unwrap()
    );

    cargo_build(&root, &target, true);
    let release = artifact(&target, "release");
    assert_rustc_mir(&release);
    let module = polyasm::decode(&fs::read(&release).unwrap()).unwrap();
    assert!(module.sources().is_empty());

    let recovered_release = directory.path().join("release.rs");
    recover(&release, &recovered_release);
    let recovered = fs::read_to_string(&recovered_release).unwrap();
    assert!(recovered.starts_with("#![no_std]\n"));
    assert!(recovered.contains("// Original symbol: polyasm_entry"));
    compile_and_execute(&recovered_release, directory.path());
}

fn cargo_build(root: &Path, target: &Path, release: bool) {
    let mut command = Command::new(cargo());
    command
        .current_dir(root)
        .args([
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

fn artifact(target: &Path, profile: &str) -> PathBuf {
    let artifact = target
        .join(RUST_TARGET)
        .join(profile)
        .join(format!("{PACKAGE}.poly"));
    assert!(
        artifact.is_file(),
        "missing artifact: {}",
        artifact.display()
    );
    artifact
}

fn assert_rustc_mir(artifact: &Path) {
    let direct = PathBuf::from(format!("{}.mir", artifact.display()));
    let mir = if direct.is_file() {
        direct
    } else {
        artifact
            .parent()
            .unwrap()
            .join("deps")
            .read_dir()
            .unwrap()
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .find(|path| {
                path.file_name().and_then(|name| name.to_str()).is_some_and(
                    |name| {
                        name.starts_with("polyasm_cargo_example-")
                            && name.ends_with(".poly.mir")
                    },
                )
            })
            .unwrap_or(direct)
    };
    let contents = fs::read_to_string(&mir).unwrap_or_else(|error| {
        panic!("missing rustc MIR {}: {error}", mir.display())
    });
    assert!(contents.contains("fn polyasm_entry() -> u32"));
    assert!(contents.contains("fn require_polyasm_architecture() -> ()"));
}

fn recover(input: &Path, output: &Path) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_polytime"));
    command.arg("recover-rust").arg(input).arg("-o").arg(output);
    run_required(&mut command, "Cargo artifact Rust recovery");
}

fn compile_and_execute(source: &Path, directory: &Path) {
    let library = directory.join("libpolyasm_cargo_recovery.rlib");
    let mut compiler = Command::new("rustc");
    compiler
        .args(["--crate-name=polyasm_cargo_recovery", "--crate-type=rlib"])
        .arg(source)
        .arg("-o")
        .arg(&library);
    run_required(&mut compiler, "recovered release Rust compilation");

    let harness = directory.join("harness.rs");
    let executable = directory.join("harness");
    fs::write(
        &harness,
        "extern crate polyasm_cargo_recovery;\nfn main() { let mut memory = vec![0_u8; 65_536]; println!(\"{}\", polyasm_cargo_recovery::polyasm_fn_0(&mut memory)); }\n",
    )
    .unwrap();
    let mut harness_compiler = Command::new("rustc");
    harness_compiler
        .arg(&harness)
        .arg("--extern")
        .arg(format!("polyasm_cargo_recovery={}", library.display()))
        .arg("-o")
        .arg(&executable);
    run_required(&mut harness_compiler, "recovered release Rust harness");

    let output = run_required(
        &mut Command::new(executable),
        "recovered release Rust execution",
    );
    assert_eq!(output.stdout, b"42\n");
}

fn cargo() -> OsString {
    std::env::var_os("CARGO").unwrap_or_else(|| OsString::from("cargo"))
}

fn run_required(command: &mut Command, context: &str) -> Output {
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

struct TemporaryDirectory(PathBuf);

impl TemporaryDirectory {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        loop {
            let path = std::env::temp_dir().join(format!(
                "polyasm-cargo-recovery-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(error)
                    if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => {
                    panic!("failed to create temporary directory: {error}")
                }
            }
        }
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TemporaryDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
