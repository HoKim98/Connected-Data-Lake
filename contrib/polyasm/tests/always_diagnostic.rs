use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::atomic::{AtomicU64, Ordering},
};

static RUSTC_INVOCATION: AtomicU64 = AtomicU64::new(0);

#[test]
fn reports_a_dedicated_always_proof_failure() {
    let dependencies = ::std::env::current_exe()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    let mut attempts = String::new();
    for library in polyasm_libraries(&dependencies) {
        let output = compile_source(
            &dependencies,
            &library,
            br#"
use polyasm::property::{
    Always, Proof, StaticClock, StaticMemory, arch,
};

fn require<T: Always<StaticMemory, arch::Polyasm>>() {}
fn rejected() { require::<Proof<StaticClock, arch::Polyasm>>(); }
"#,
        );
        let stderr = String::from_utf8(output.stderr).unwrap();
        if stderr.contains("PolyASM cannot prove `Always<") {
            assert!(!output.status.success());
            assert!(stderr.contains("StaticMemory"), "{stderr}");
            assert!(stderr.contains("StaticClock"), "{stderr}");
            assert!(stderr.contains(
                "this code does not satisfy the requested PolyASM property"
            ));
            assert!(stderr.contains(
                "the compiler derives `Always` for each statement, closure, and function"
            ));
            return;
        }
        attempts.push_str(&format!("{}:\n{stderr}\n", library.display()));
    }
    panic!(
        "no compatible PolyASM library produced its diagnostic:\n{attempts}"
    );
}

#[test]
fn proof_has_no_safe_default_construction() {
    let dependencies = ::std::env::current_exe()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    let mut attempts = String::new();
    for library in polyasm_libraries(&dependencies) {
        let output = compile_source(
            &dependencies,
            &library,
            br#"
use polyasm::property::{Proof, StaticMemory, arch};

fn rejected() {
    let _ = Proof::<StaticMemory, arch::Polyasm>::default();
}
"#,
        );
        let stderr = String::from_utf8(output.stderr).unwrap();
        if !output.status.success()
            && (stderr
                .contains("no associated function or constant named `default`")
                || stderr
                    .contains("no function or associated item named `default`"))
        {
            return;
        }
        attempts.push_str(&format!("{}:\n{stderr}\n", library.display()));
    }
    panic!("safe code constructed PolyASM proof evidence:\n{attempts}");
}

#[test]
fn proof_can_only_be_assumed_at_the_explicit_unsafe_boundary() {
    let dependencies = ::std::env::current_exe()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    let mut attempts = String::new();
    for library in polyasm_libraries(&dependencies) {
        let output = compile_source(
            &dependencies,
            &library,
            br#"
use polyasm::property::{Proof, StaticMemory, arch};

const PROOF: Proof<StaticMemory, arch::Polyasm> =
    unsafe { Proof::new_unchecked() };
"#,
        );
        if output.status.success() {
            return;
        }
        attempts.push_str(&format!(
            "{}:\n{}\n",
            library.display(),
            String::from_utf8(output.stderr).unwrap(),
        ));
    }
    panic!("explicit unsafe proof boundary did not compile:\n{attempts}");
}

fn compile_source(
    dependencies: &Path,
    library: &Path,
    source: &[u8],
) -> ::std::process::Output {
    let output_directory = ::std::env::temp_dir().join(format!(
        "polyasm-always-diagnostic-{}-{}",
        ::std::process::id(),
        RUSTC_INVOCATION.fetch_add(1, Ordering::Relaxed),
    ));
    fs::create_dir(&output_directory).unwrap();
    let mut compiler = Command::new("rustc")
        .args(["--crate-type=lib", "--edition=2024"])
        .arg("--out-dir")
        .arg(&output_directory)
        .arg("--extern")
        .arg(format!("polyasm={}", library.display()))
        .arg("-L")
        .arg(format!("dependency={}", dependencies.display()))
        .arg("-")
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    compiler.stdin.take().unwrap().write_all(source).unwrap();
    let output = compiler.wait_with_output().unwrap();
    fs::remove_dir_all(output_directory).unwrap();
    output
}

fn polyasm_libraries(dependencies: &Path) -> Vec<PathBuf> {
    let mut libraries = fs::read_dir(dependencies)
        .unwrap()
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "rlib")
                && path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.starts_with("libpolyasm-"))
        })
        .collect::<Vec<_>>();
    libraries.sort();
    assert!(!libraries.is_empty());
    libraries
}
