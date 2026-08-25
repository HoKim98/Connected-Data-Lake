use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::atomic::{AtomicU64, Ordering},
};

use polytime_compiler::{
    emit::{CudaEmitter, DpaEmitter, P4Emitter, PtxEmitter},
    lower_module,
};

/// One entry function over the accelerator subset every tier-2 and tier-3
/// target accepts: compare, select, move, constant, add, multiply, shift and
/// exclusive-or.
const ACCELERATOR_SOURCE: &str = "#include <stdint.h>\nint tier2(int a, int b) { int m = (a < b) ? a : b; return ((a + b) * 3) ^ (m << 4); }\n";
/// The same shape plus a signed remainder, which P4 alone refuses.
const REMAINDER_SOURCE: &str =
    "#include <stdint.h>\nint tier2(int a, int b) { return (a + b) % 7; }\n";
const ARGUMENTS: [&str; 2] = ["7", "11"];
const EXPECTED_RESULT: u32 = 70;
/// The shader model the PTX emitter names in its own preamble.
const PTX_ARCHITECTURE: &str = "sm_70";
const ACCELERATOR_TARGETS: [(Accelerator, &str, &str); 4] = [
    (Accelerator::Cuda, "cuda", "ll"),
    (Accelerator::Dpa, "dpa", "c"),
    (Accelerator::P4, "p4", "p4"),
    (Accelerator::Ptx, "ptx", "ptx"),
];

#[derive(Copy, Clone, PartialEq, Eq)]
enum Accelerator {
    Cuda,
    Dpa,
    P4,
    Ptx,
}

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
fn emits_assembles_and_executes_every_tier2_and_tier3_target() {
    let directory = TemporaryDirectory::new();
    let source = directory.path().join("tier2.c");
    let bytecode = directory.path().join("tier2.poly");
    fs::write(&source, ACCELERATOR_SOURCE).unwrap();

    success(polytime(&[
        "compile-c",
        source.to_str().unwrap(),
        "--release",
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
            ARGUMENTS[0],
            ARGUMENTS[1],
        ])),
        format!("{EXPECTED_RESULT}\n")
    );

    let module = ::polyasm::decode(&fs::read(&bytecode).unwrap()).unwrap();
    ::polyasm::verify(&module).unwrap();
    let graph = lower_module(&module).unwrap();
    let entry = graph.entry.unwrap() as usize;
    let function = &graph.functions[entry];

    for (accelerator, target, extension) in ACCELERATOR_TARGETS {
        let (path, output) =
            emit(&bytecode, directory.path(), target, extension);
        match accelerator {
            Accelerator::Cuda => {
                assert_eq!(output, CudaEmitter.emit(function).unwrap());
                validate_nvvm(&output);
                assemble_cuda_with_installed_tools(&path, directory.path());
            }
            Accelerator::Dpa => {
                assert_eq!(output, DpaEmitter.emit(function).unwrap());
                validate_dpa_c(&output);
                execute_dpa_c_with_installed_tools(&path, directory.path());
            }
            Accelerator::P4 => {
                assert_eq!(output, P4Emitter.emit(function).unwrap());
                validate_p4(&output);
            }
            Accelerator::Ptx => {
                assert_eq!(output, PtxEmitter.emit(function).unwrap());
                validate_ptx(&output);
                assemble_ptx_with_installed_tools(
                    &path,
                    directory.path(),
                    target,
                );
            }
        }
    }
}

#[test]
fn p4_alone_refuses_the_remainder_the_other_accelerators_accept() {
    let directory = TemporaryDirectory::new();
    let source = directory.path().join("remainder.c");
    let bytecode = directory.path().join("remainder.poly");
    fs::write(&source, REMAINDER_SOURCE).unwrap();

    success(polytime(&[
        "compile-c",
        source.to_str().unwrap(),
        "--release",
        "-o",
        bytecode.to_str().unwrap(),
    ]));
    for (accelerator, target, extension) in ACCELERATOR_TARGETS {
        let artifact = directory
            .path()
            .join(format!("remainder-{target}.{extension}"));
        let output = polytime(&[
            "emit",
            bytecode.to_str().unwrap(),
            "--target",
            target,
            "-o",
            artifact.to_str().unwrap(),
        ]);
        if accelerator == Accelerator::P4 {
            assert!(!output.status.success());
            assert!(!artifact.exists());
        } else {
            success(output);
            assert!(artifact.is_file());
        }
    }
}

fn emit(
    bytecode: &Path,
    directory: &Path,
    target: &str,
    extension: &str,
) -> (PathBuf, String) {
    let path = directory.join(format!("tier2-{target}.{extension}"));
    success(polytime(&[
        "emit",
        bytecode.to_str().unwrap(),
        "--target",
        target,
        "-o",
        path.to_str().unwrap(),
    ]));
    let text = fs::read_to_string(&path).unwrap();
    (path, text)
}

fn validate_nvvm(source: &str) {
    assert!(source.starts_with(
        "; PolyASM CUDA artifact translated from verified Cranelift IR\n"
    ));
    assert!(source.contains("target triple = \"nvptx64-nvidia-cuda\"\n"));
    assert!(source.contains("define ptx_kernel void @polyasm_cuda_kernel("));
    assert!(
        source
            .contains("!0 = !{ptr @polyasm_cuda_kernel, !\"kernel\", i32 1}\n")
    );
    for line in source.lines().filter(|line| line.starts_with("declare ")) {
        assert!(
            line.starts_with("declare void @llvm."),
            "the CUDA module declares a host import: {line}"
        );
    }
    assert_balanced(source);
}

fn validate_dpa_c(source: &str) {
    assert!(source.starts_with("#include <stdint.h>\n"));
    assert_eq!(
        source
            .lines()
            .filter(|line| line.starts_with("#include"))
            .count(),
        1,
        "the DPA kernel may include only <stdint.h>"
    );
    assert!(source.contains("#ifndef POLYASM_DPA_GLOBAL\n"));
    assert!(source.contains("\nPOLYASM_DPA_GLOBAL\nvoid polyasm_function("));
    assert!(source.contains("    *out_0 = r"));
    assert_balanced(source);
}

fn validate_ptx(source: &str) {
    assert!(source.starts_with(&format!(
        ".version 8.0\n.target {PTX_ARCHITECTURE}\n.address_size 64\n"
    )));
    assert!(source.contains("\n.visible .func "));
    assert!(source.ends_with("    ret;\n}\n"));
    let widths = ptx_register_widths(source);
    for instruction in source.lines().map(str::trim) {
        let Some(width) = ptx_instruction_width(instruction) else {
            continue;
        };
        for register in ptx_operand_registers(instruction) {
            assert_eq!(
                widths[&register], width,
                "a PTX instruction ignores the width of %r{register}: \
                 {instruction}"
            );
        }
    }
    assert_balanced(source);
}

fn validate_p4(source: &str) {
    assert!(source.starts_with("#include <core.p4>\n"));
    assert!(source.contains("struct polyasm_metadata_t {\n"));
    assert!(
        source.contains(
            "control PolytimeCompute(inout polyasm_metadata_t meta) {\n"
        )
    );
    assert!(source.contains("    apply {\n        execute();\n    }\n"));
    let widths = p4_field_widths(source);
    for statement in source
        .lines()
        .filter_map(|line| line.trim().strip_prefix("meta.r"))
    {
        let (field, expression) = statement.split_once(" = ").unwrap();
        let width = widths[&field.parse::<u16>().unwrap()];
        for cast in ["int<", "bit<"] {
            let Some(rest) = expression.strip_prefix(cast) else {
                continue;
            };
            assert_eq!(
                rest.split_once('>').unwrap().0.parse::<u16>().unwrap(),
                width,
                "a P4 assignment casts to another field's width: {statement}"
            );
        }
    }
    assert_balanced(source);
}

/// Returns the declared width of every `%r` register.
fn ptx_register_widths(source: &str) -> BTreeMap<u16, u16> {
    source
        .lines()
        .filter_map(|line| line.trim().strip_prefix(".reg .b"))
        .filter_map(|declaration| {
            let (width, register) = declaration.split_once(" %r")?;
            Some((
                register.trim_end_matches(';').parse().ok()?,
                width.parse().ok()?,
            ))
        })
        .collect()
}

/// Returns the width every `%r` operand of a typed instruction must have.
/// `cvt` is the one conversion carrying two widths at once.
fn ptx_instruction_width(instruction: &str) -> Option<u16> {
    let mnemonic = instruction.split_whitespace().next()?;
    if mnemonic.starts_with("cvt.") {
        return None;
    }
    mnemonic.get(mnemonic.len().checked_sub(2)?..)?.parse().ok()
}

fn ptx_operand_registers(instruction: &str) -> Vec<u16> {
    instruction
        .split("%r")
        .skip(1)
        .filter_map(|operand| {
            let end = operand
                .find(|character: char| !character.is_ascii_digit())
                .unwrap_or(operand.len());
            operand[..end].parse().ok()
        })
        .collect()
}

/// Returns the declared width of every metadata field.
fn p4_field_widths(source: &str) -> BTreeMap<u16, u16> {
    source
        .lines()
        .filter_map(|line| {
            let declaration = line.trim();
            let rest = declaration
                .strip_prefix("int<")
                .or_else(|| declaration.strip_prefix("bit<"))?;
            let (width, field) = rest.split_once("> r")?;
            Some((
                field.trim_end_matches(';').parse().ok()?,
                width.parse().ok()?,
            ))
        })
        .collect()
}

fn assemble_cuda_with_installed_tools(path: &Path, directory: &Path) {
    let mut assembler = Command::new("llvm-as");
    assembler
        .arg("-o")
        .arg(directory.join("tier2-cuda.bc"))
        .arg(path);
    if run_optional(&mut assembler, "llvm-as NVVM parsing").is_none() {
        return;
    }

    let lowered = directory.join("tier2-cuda.ptx");
    let mut backend = Command::new("llc");
    backend
        .arg(format!("-mcpu={PTX_ARCHITECTURE}"))
        .arg("-o")
        .arg(&lowered)
        .arg(path);
    if run_optional(&mut backend, "llc NVPTX lowering").is_none() {
        return;
    }
    assert!(
        fs::read_to_string(&lowered)
            .unwrap()
            .contains(".visible .entry polyasm_cuda_kernel"),
        "the lowered CUDA module carries no kernel entry"
    );
    assemble_ptx_with_installed_tools(&lowered, directory, "cuda");
}

fn assemble_ptx_with_installed_tools(
    path: &Path,
    directory: &Path,
    name: &str,
) {
    let object = directory.join(format!("tier2-{name}.cubin"));
    let mut assembler = Command::new("ptxas");
    assembler
        .arg(format!("-arch={PTX_ARCHITECTURE}"))
        .arg("-o")
        .arg(&object)
        .arg(path);
    if run_optional(&mut assembler, "ptxas PTX assembly").is_none() {
        return;
    }
    assert!(
        !fs::read(&object).unwrap().is_empty(),
        "ptxas produced an empty cubin"
    );
}

fn execute_dpa_c_with_installed_tools(path: &Path, directory: &Path) {
    let harness = directory.join("tier2-dpa-harness.c");
    let executable = directory.join("tier2-dpa-harness");
    fs::write(
        &harness,
        format!(
            "#include <stdio.h>\n#define POLYASM_DPA_GLOBAL\n#include \"{}\"\nint main(void) {{ uint32_t out = 0; polyasm_function({}U, {}U, &out); printf(\"%u\\n\", out); return 0; }}\n",
            path.display(),
            ARGUMENTS[0],
            ARGUMENTS[1]
        ),
    )
    .unwrap();
    let mut compiler = Command::new("c++");
    compiler
        .args(["-x", "c", "-std=c11", "-Wall", "-Werror", "-o"])
        .arg(&executable)
        .arg(&harness);
    if run_optional(&mut compiler, "C compilation of the DPA kernel").is_none()
    {
        return;
    }
    let mut run = Command::new(executable);
    let output = run_required(&mut run, "DPA kernel execution");
    assert_eq!(output.stdout, format!("{EXPECTED_RESULT}\n").as_bytes());
}

fn assert_balanced(source: &str) {
    assert_eq!(
        source.bytes().filter(|&byte| byte == b'{').count(),
        source.bytes().filter(|&byte| byte == b'}').count()
    );
}

fn run_optional(command: &mut Command, context: &str) -> Option<Output> {
    match command.output() {
        Ok(output) => {
            assert!(
                output.status.success(),
                "{context} failed:\nstdout:\n{}\nstderr:\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            Some(output)
        }
        Err(error) if error.kind() == ::std::io::ErrorKind::NotFound => None,
        Err(error) => panic!("could not run {context}: {error}"),
    }
}

fn run_required(command: &mut Command, context: &str) -> Output {
    run_optional(command, context)
        .unwrap_or_else(|| panic!("{context} tool disappeared"))
}

struct TemporaryDirectory(PathBuf);

impl TemporaryDirectory {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        loop {
            let path = ::std::env::temp_dir().join(format!(
                "polyasm-tier2-{}-{}",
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

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TemporaryDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
