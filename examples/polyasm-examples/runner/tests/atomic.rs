//! Execute the proved counter through the public Verilog machine command.

#![cfg(feature = "compiler-tests")]

use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

#[derive(Clone, Copy, Debug)]
enum Backend {
    Cranelift,
    Llvm,
}

impl Backend {
    fn name(self) -> &'static str {
        match self {
            Self::Cranelift => "cranelift",
            Self::Llvm => "llvm",
        }
    }

    fn toolchain(self) -> &'static str {
        match self {
            Self::Cranelift => "+polyasm-stage1",
            Self::Llvm => "+polyasm-stage1-llvm",
        }
    }
}

struct Building<'a> {
    backend: Backend,
    root: &'a Path,
}

fn build(building: Building<'_>) -> PathBuf {
    let Building { backend, root } = building;
    let target =
        root.join(format!("target/polyasm-atomic-cli-{}", backend.name()));
    let output = Command::new("cargo")
        .current_dir(root)
        .env("CARGO_TARGET_DIR", &target)
        .env("RUSTFLAGS", format!("-Zcodegen-backend={}", backend.name()))
        .args([
            backend.toolchain(),
            "build",
            "--locked",
            "--offline",
            "--release",
            "--lib",
            "--target",
            "polyasm32-unknown-unknown",
            "--package",
            "polyasm-atomic-example",
        ])
        .output()
        .expect("the PolyASM compiler starts");
    assert!(
        output.status.success(),
        "the actual increment proof failed with {backend:?}: {}",
        String::from_utf8_lossy(&output.stderr),
    );
    let image = target
        .join("polyasm32-unknown-unknown/release/polyasm_atomic_example.poly");
    let bytes = fs::read(&image).expect("the compiler publishes PolyASM");
    polyasm_format::decode_container(&bytes)
        .expect("the compiler publishes a valid container");
    image
}

struct Invocation<'a> {
    command: &'a Path,
    image: &'a Path,
    initial: u64,
    scratch: &'a Path,
}

fn execute(invocation: Invocation<'_>) {
    let Invocation {
        command,
        image,
        initial,
        scratch,
    } = invocation;
    let input = scratch.join("before.bin");
    let output = scratch.join("after.bin");
    // The function borrows one counter. The remaining bytes provide the
    // invocation's guest stack, which is not a static allocation in its image.
    let mut memory = vec![0_u8; 64 * 1024];
    memory[..8].copy_from_slice(b"counter:");
    memory[8..16].copy_from_slice(&initial.to_le_bytes());
    fs::write(&input, &memory).expect("the caller supplies guest memory");
    let result = Command::new(command)
        .env("RUST_LOG", "info")
        .args([
            "run",
            "--machine",
            "verilog",
            "--machine-register",
            "r0=8",
            "--machine-expect",
            &format!("r0={initial}"),
            "--machine-memory",
        ])
        .arg(&input)
        .arg("--machine-memory-output")
        .arg(&output)
        .arg(image)
        .output()
        .expect("the public machine command starts");
    assert!(
        result.status.success(),
        "the Verilog counter invocation failed: {}",
        String::from_utf8_lossy(&result.stderr),
    );
    let actual = fs::read(&output).expect("the command publishes guest memory");
    assert!(
        actual.len() >= memory.len(),
        "the final machine image retains the caller-supplied extent",
    );
    assert_eq!(&actual[..8], &memory[..8], "the input address is preserved");
    assert_eq!(
        &actual[8..16],
        &initial.wrapping_add(1).to_le_bytes(),
        "the same borrowed counter receives the increment",
    );
    assert_eq!(
        &actual[16..32],
        &memory[16..32],
        "the counter update does not overwrite its neighbor",
    );
}

#[test]
fn proved_counter_executes_with_a_borrowed_address_on_verilog() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(3)
        .expect("the test belongs to the repository workspace");
    let built = Command::new("cargo")
        .current_dir(root)
        .args([
            "build",
            "--locked",
            "--offline",
            "--package",
            "wasm-direct",
            "--features",
            "tracing",
        ])
        .output()
        .expect("the public command builds");
    assert!(
        built.status.success(),
        "the public command did not build: {}",
        String::from_utf8_lossy(&built.stderr),
    );
    let command = root.join("target/debug/wasm-direct");
    let scratch = example_runner::temporary_root()
        .join(format!("polyasm-atomic-cli-{}", std::process::id()));
    fs::create_dir_all(&scratch)
        .expect("the invocation has a scratch directory");
    for backend in [Backend::Llvm, Backend::Cranelift] {
        let image = build(Building { backend, root });
        for initial in [0, 41, u64::MAX] {
            execute(Invocation {
                command: &command,
                image: &image,
                initial,
                scratch: &scratch,
            });
        }
    }
    fs::remove_dir_all(scratch).expect("the invocation files can be removed");
}
