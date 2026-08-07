use std::{
    fs,
    path::PathBuf,
    process::{Command, Output},
};

fn polytime(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_polytime"))
        .args(args)
        .output()
        .unwrap()
}

fn success(output: Output) -> String {
    assert!(
        output.status.success(),
        "polytime failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

#[test]
fn compiles_validates_recovers_and_executes() {
    let directory = temporary_directory();
    let source =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/add.rs");
    let bytecode = directory.join("add.poly");
    let targeted = directory.join("targeted.poly");
    let wasm = directory.join("add.wasm");
    let rust = include_str!("fixtures/add.rs");

    success(polytime(&[
        "compile-rust",
        source.to_str().unwrap(),
        "-o",
        bytecode.to_str().unwrap(),
    ]));
    success(polytime(&[
        "rustc",
        "--target",
        polyasm_cli::RUST_TARGET,
        source.to_str().unwrap(),
        "-o",
        targeted.to_str().unwrap(),
    ]));
    assert_eq!(fs::read(&bytecode).unwrap(), fs::read(&targeted).unwrap());
    assert_eq!(
        success(polytime(&["validate", bytecode.to_str().unwrap()])),
        "valid\n"
    );
    assert_eq!(
        success(polytime(&[
            "run",
            bytecode.to_str().unwrap(),
            "--interpreter",
            "--",
            "19",
            "23",
        ])),
        "42\n"
    );
    assert_eq!(
        success(polytime(&[
            "run",
            bytecode.to_str().unwrap(),
            "--engine",
            "wasm",
            "--",
            "19",
            "23",
        ])),
        "42\n"
    );
    assert_eq!(
        success(polytime(&[
            bytecode.to_str().unwrap(),
            "--engine=wasm",
            "19",
            "23",
        ])),
        "42\n"
    );
    assert_eq!(
        success(polytime(&[
            "run",
            bytecode.to_str().unwrap(),
            "--cost",
            "steady-state",
            "--",
            "19",
            "23",
        ])),
        "42\n"
    );
    assert_eq!(
        success(polytime(&[
            bytecode.to_str().unwrap(),
            "--cost-equation=steady-state",
            "19",
            "23",
        ])),
        "42\n"
    );
    assert_eq!(
        success(polytime(&["recover-rust", bytecode.to_str().unwrap(),])),
        rust
    );
    let plan = success(polytime(&[
        "plan",
        bytecode.to_str().unwrap(),
        "--cost",
        "steady-state",
    ]));
    assert!(plan.contains("cost: steady-state"));
    success(polytime(&[
        "emit",
        bytecode.to_str().unwrap(),
        "--target",
        "wasm",
        "-o",
        wasm.to_str().unwrap(),
    ]));
    assert_eq!(&fs::read(&wasm).unwrap()[..8], b"\0asm\x01\0\0\0");
    if let Ok(status) = Command::new("wasm-tools")
        .arg("validate")
        .arg(&wasm)
        .status()
    {
        assert!(status.success(), "wasm-tools rejected the emitted module");
    }

    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn generates_and_executes_edma_epipe_hello() {
    let directory = temporary_directory();
    let bytecode = directory.join("hello.poly");

    success(polytime(&["hello", "-o", bytecode.to_str().unwrap()]));
    for engine in ["ebpf", "interpreter", "wasm"] {
        assert_eq!(
            success(polytime(&[
                "run",
                bytecode.to_str().unwrap(),
                "--engine",
                engine,
            ])),
            "Hello, PolyASM!\n"
        );
    }

    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn recovers_c_and_cpp_includes_from_debug_bytecode() {
    let directory = temporary_directory();
    for (command, extension, contents) in [
        (
            "compile-c",
            "c",
            "#include <stdint.h>\nuint32_t answer(void) { return 42; }\n",
        ),
        (
            "compile-cpp",
            "cpp",
            "#include <stdint.h>\nuint32_t answer() { return 42; }\n",
        ),
    ] {
        let source = directory.join(format!("source.{extension}"));
        let bytecode = directory.join(format!("source-{extension}.poly"));
        let recovered = directory.join(format!("recovered.{extension}"));
        let release = directory.join(format!("release-{extension}.poly"));
        fs::write(&source, contents).unwrap();

        success(polytime(&[
            command,
            source.to_str().unwrap(),
            "-o",
            bytecode.to_str().unwrap(),
        ]));
        success(polytime(&[
            "recover-source",
            bytecode.to_str().unwrap(),
            "-o",
            recovered.to_str().unwrap(),
        ]));
        assert_eq!(fs::read(&recovered).unwrap(), contents.as_bytes());

        success(polytime(&[
            command,
            source.to_str().unwrap(),
            "--release",
            "-o",
            release.to_str().unwrap(),
        ]));
        assert!(
            !polytime(&["recover-source", release.to_str().unwrap()])
                .status
                .success()
        );
    }

    fs::remove_dir_all(directory).unwrap();
}

fn temporary_directory() -> PathBuf {
    let directory = std::env::temp_dir().join(format!(
        "polyasm-cli-{}-{}",
        std::process::id(),
        std::thread::current().name().unwrap_or("test")
    ));
    fs::create_dir_all(&directory).unwrap();
    directory
}
