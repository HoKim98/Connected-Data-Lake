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
    let c = "long add(long lhs, long rhs) { return lhs + rhs; }\n";
    let source = directory.join("add.c");
    let bytecode = directory.join("add.poly");
    let wasm = directory.join("add.wasm");
    fs::write(&source, c).unwrap();

    success(polytime(&[
        "compile-c",
        source.to_str().unwrap(),
        "-o",
        bytecode.to_str().unwrap(),
    ]));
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
        success(polytime(&["recover-source", bytecode.to_str().unwrap(),])),
        c
    );
    let paper = success(polytime(&["plan", bytecode.to_str().unwrap()]));
    let plan = success(polytime(&[
        "plan",
        bytecode.to_str().unwrap(),
        "--cost",
        "steady-state",
    ]));
    assert!(plan.contains("cost: steady-state"));
    // A replaced equation has to reach the solver, not only the echoed name.
    // `steady-state` is the same measurement without the one-time activation
    // setup the default charges, so the reported objective has to move.
    assert!(paper.contains("equation=paper-indis-2026 version=1"));
    assert!(plan.contains("equation=steady-state version=1"));
    assert_ne!(placement_field(&paper, "activation-setup-ns"), "0");
    assert_eq!(placement_field(&plan, "activation-setup-ns"), "0");
    assert_ne!(
        placement_field(&paper, "objective-ns"),
        placement_field(&plan, "objective-ns"),
    );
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
fn auto_measures_exact_regional_telemetry_before_execution() {
    let directory = temporary_directory();
    let bytecode = directory.join("heterogeneous.poly");
    fs::write(
        &bytecode,
        ::polyasm::encode(&heterogeneous_guest()).unwrap(),
    )
    .unwrap();

    let plan = success(polytime(&["plan", bytecode.to_str().unwrap()]));
    for lane in [
        "lane=EbpfKernel",
        "lane=EbpfUser",
        "lane=VerilogEmulator",
        "lane=Wasm",
    ] {
        assert!(
            plan.lines()
                .any(|line| line.starts_with("candidate:")
                    && line.contains(lane)),
            "missing retained {lane}:\n{plan}",
        );
    }
    assert!(plan.contains("kind=Function"));
    assert!(plan.contains("kind=Statement block="));
    assert!(plan.contains("rejection=Ebpf"));
    assert!(plan.lines().any(|line| {
        line.starts_with("placement:")
            && line.contains("proof=PortableBootstrap")
            && line.contains("optimal=false")
    }));
    assert_eq!(
        success(polytime(&["run", bytecode.to_str().unwrap()])),
        "42\n"
    );
    let execution = success(polytime(&[
        "run",
        bytecode.to_str().unwrap(),
        "--show-placement",
    ]));
    for evidence in [
        "routed:",
        "prepared=true",
        "offload-attempted=false",
        "offload-completed=false",
        "fallback-completed=true",
        "fallback-engine=internal-wasm",
        "outcome=wasm",
    ] {
        assert!(
            execution.contains(evidence),
            "missing {evidence}:\n{execution}"
        );
    }
    assert!(
        execution.lines().any(|line| {
            line.starts_with("placement:")
                && line.contains("proof=ExhaustiveFixedCharge")
                && line.contains("optimal=true")
        }),
        "{execution}"
    );
    assert!(execution.lines().all(|line| {
        !line.starts_with("executed:") || line.contains("completed=true")
    }));
    assert!(execution.ends_with("42\n"));

    let metrics = directory.join("metrics.prom");
    fs::write(
        &metrics,
        concat!(
            "polyasm_execution_ns_per_query{target=\"verilog:xilinx-zynq-7000-100mhz\",device=\"fpga0\",sequence=\"1\"} 1\n",
            "# EOF\n",
        ),
    )
    .unwrap();
    let device = concat!(
        "fpga:fpga0@00000000000000000000000000000000",
        "00000000000000000000000000000001:",
        "verilog:xilinx-zynq-7000-100mhz",
    );
    let cloud_plan = success(polytime(&[
        "plan",
        bytecode.to_str().unwrap(),
        "--dra-device",
        device,
        "--prometheus",
        metrics.to_str().unwrap(),
    ]));
    assert!(cloud_plan.lines().any(|line| {
        line.starts_with("candidate:")
            && line.contains("available=false")
            && line.contains("reason=MissingTelemetry")
            && line.contains("lane=VerilogDevice")
            && line.contains("device=Some(\"fpga0\")")
            && line.contains("generation=2")
    }));
    assert!(cloud_plan.contains("telemetry-samples: 1"));
    assert!(cloud_plan.contains("dra-resources: 2"));

    let unavailable = success(polytime(&[
        "run",
        bytecode.to_str().unwrap(),
        "--dra-device",
        device,
        "--prometheus",
        metrics.to_str().unwrap(),
        "--show-placement",
    ]));
    assert!(unavailable.lines().any(|line| {
        line.starts_with("candidate:")
            && line.contains("available=false")
            && line.contains("reason=MissingTelemetry")
            && line.contains("lane=VerilogDevice")
    }));
    assert!(unavailable.contains("proof=PortableBootstrap"));
    assert!(unavailable.contains("optimal=false"));
    assert!(unavailable.ends_with("42\n"));

    fs::remove_dir_all(directory).unwrap();
}

fn heterogeneous_guest() -> ::polyasm::Module {
    use polyasm::{Function, Instruction, Module, Opcode, Syscall, ValueType};

    let mut code = vec![Instruction::nop(); 8];
    code.extend([
        Instruction::branch(9),
        Instruction::constant(ValueType::U64, 0, 1),
        Instruction::constant(ValueType::U64, 1, 0),
        Instruction::constant(ValueType::U64, 2, 0),
        Instruction::syscall(3, 0, Syscall::EpipeReceive),
        Instruction::branch(14),
        Instruction::constant(ValueType::U64, 4, 19),
        Instruction::constant(ValueType::U64, 5, 23),
        Instruction::binary(Opcode::Add, ValueType::U64, 6, 4, 5),
        Instruction::branch(18),
        Instruction::constant(ValueType::F32, 7, 0x3f80_0000),
        Instruction::return_(ValueType::U64, 6),
    ]);
    let mut module = Module::new(1);
    module.push_function(Function::new(
        "heterogeneous_guest",
        vec![],
        Some(ValueType::U64),
        vec![
            ValueType::U64,
            ValueType::U64,
            ValueType::U64,
            ValueType::U64,
            ValueType::U64,
            ValueType::U64,
            ValueType::U64,
            ValueType::F32,
        ],
        code,
    ));
    module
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

/// `-I` opens a real header, and `-o` restores the whole tree byte-exactly.
#[test]
fn include_directories_compile_and_the_whole_tree_recovers() {
    const LANE: &str = "#ifndef LANE_H\n#define LANE_H\n\n#define LANES 3\n#define SCALE(v) ((v) * LANES)\n\n#endif\n";
    const BLEND: &str = "#include <stdint.h>\n#include \"lane.h\"\n#include \"lane.h\"\n\n/* Both directives above survive the round trip. */\nuint64_t blend(uint64_t a, uint64_t b) {\n#if LANES > 2\n    return (SCALE(a) + (b << 2)) ^ 23130;\n#else\n    return 0;\n#endif\n}\n";

    let directory = temporary_directory();
    let headers = directory.join("include");
    let restored = directory.join("restored");
    fs::create_dir_all(&headers).unwrap();
    fs::create_dir_all(&restored).unwrap();
    let source = directory.join("blend.c");
    let header = headers.join("lane.h");
    let bytecode = directory.join("blend.poly");
    fs::write(&source, BLEND).unwrap();
    fs::write(&header, LANE).unwrap();

    // Without the search path the quoted header stays trivia, so `LANES` is
    // the undefined zero C requires and the `#else` arm is the one compiled.
    success(polytime(&[
        "compile-c",
        source.to_str().unwrap(),
        "-o",
        bytecode.to_str().unwrap(),
    ]));
    assert!(
        success(polytime(&["inspect", bytecode.to_str().unwrap()]))
            .contains("sources: 1")
    );
    assert_eq!(
        success(polytime(&[
            "run",
            bytecode.to_str().unwrap(),
            "--interpreter",
            "--",
            "7",
            "5",
        ])),
        "0\n"
    );

    success(polytime(&[
        "compile-c",
        source.to_str().unwrap(),
        "-I",
        headers.to_str().unwrap(),
        "-o",
        bytecode.to_str().unwrap(),
    ]));
    let inspected = success(polytime(&["inspect", bytecode.to_str().unwrap()]));
    assert!(inspected.contains("sources: 2"), "{inspected}");
    assert!(inspected.contains("path=\"lane.h\""), "{inspected}");

    // The header's macros really drove the compile: (7*3 + (5<<2)) ^ 23130.
    assert_eq!(
        success(polytime(&[
            "run",
            bytecode.to_str().unwrap(),
            "--interpreter",
            "--",
            "7",
            "5",
        ])),
        "23155\n"
    );

    // Every retained unit lands beside the primary, byte for byte.
    let output = restored.join("blend.c");
    success(polytime(&[
        "recover-source",
        bytecode.to_str().unwrap(),
        "-o",
        output.to_str().unwrap(),
    ]));
    assert_eq!(fs::read(&output).unwrap(), BLEND.as_bytes());
    assert_eq!(fs::read(restored.join("lane.h")).unwrap(), LANE.as_bytes());

    // A restored tree recompiles to the identical artifact.
    let again = restored.join("blend.poly");
    success(polytime(&[
        "compile-c",
        output.to_str().unwrap(),
        "-I",
        restored.to_str().unwrap(),
        "-o",
        again.to_str().unwrap(),
    ]));
    assert_eq!(fs::read(&again).unwrap(), fs::read(&bytecode).unwrap());

    // Standard output cannot carry two files, so it is refused, not truncated.
    assert!(
        !polytime(&["recover-source", bytecode.to_str().unwrap()])
            .status
            .success()
    );
    // Rust names no preprocessor, so it takes no search path.
    assert!(
        !polytime(&["compile-rust", "x.rs", "-I", "."])
            .status
            .success()
    );

    fs::remove_dir_all(directory).unwrap();
}

fn placement_field<'report>(report: &'report str, field: &str) -> &'report str {
    let line = report
        .lines()
        .find(|line| line.starts_with("placement: "))
        .expect("plan reported no placement");
    line.split(format!(" {field}=").as_str())
        .nth(1)
        .expect("plan reported no such placement field")
        .split(' ')
        .next()
        .unwrap()
}

fn temporary_directory() -> PathBuf {
    let directory = ::std::env::temp_dir().join(format!(
        "polytime-cli-{}-{}",
        ::std::process::id(),
        ::std::thread::current().name().unwrap_or("test")
    ));
    fs::create_dir_all(&directory).unwrap();
    directory
}
