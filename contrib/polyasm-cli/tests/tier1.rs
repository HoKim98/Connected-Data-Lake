use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::atomic::{AtomicU64, Ordering},
};

use polyasm_compiler::{
    emit::{
        EbpfEmitter, EbpfProgramKind, FPGA_TARGET_NAMES, FpgaBoard,
        RustEmitMode, RustEmitter, UserEbpfEmitter, VerilogEmitter,
        WasmEmitter,
    },
    lower_module,
};
#[cfg(not(all(
    feature = "pinned-memory",
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64"
    )
)))]
use polyasm_runtime::LinearMemory as Tier1Memory;
#[cfg(all(
    feature = "pinned-memory",
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64"
    )
))]
use polyasm_runtime::PinnedMemory as Tier1Memory;
use polyasm_runtime::{Limits, Value, WasmArtifact};

const EXPECTED_RESULT: u64 = 2;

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
fn emits_validates_and_executes_every_tier1_target() {
    let directory = TemporaryDirectory::new();
    let source = directory.path().join("tier1.c");
    let bytecode = directory.path().join("tier1.poly");
    fs::write(&source, "uint32_t tier1(void) { return 2; }\n").unwrap();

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
        ])),
        "2\n"
    );

    let module = polyasm::decode(&fs::read(&bytecode).unwrap()).unwrap();
    polyasm::verify(&module).unwrap();
    let graph = lower_module(&module).unwrap();
    let entry = graph.entry.unwrap() as usize;
    let function = &graph.functions[entry];

    for (target, kind, section_name) in [
        ("ebpf", EbpfProgramKind::Ebpf, "socket"),
        ("xdp", EbpfProgramKind::Xdp, "xdp"),
    ] {
        let path = directory.path().join(format!("tier1-{target}.o"));
        success(polytime(&[
            "emit",
            bytecode.to_str().unwrap(),
            "--target",
            target,
            "-o",
            path.to_str().unwrap(),
        ]));
        let object = fs::read(&path).unwrap();
        let expected = EbpfEmitter::new(kind).emit_object(function).unwrap();
        assert_eq!(object, expected, "{target} CLI artifact is not canonical");
        let code = validate_ebpf_elf(&object, section_name);
        validate_ebpf_stream(code, false);
        assert_eq!(execute_constant_ebpf(code), EXPECTED_RESULT);
        validate_ebpf_with_installed_tools(&path, section_name);
    }

    let wasm_path = directory.path().join("tier1.wasm");
    success(polytime(&[
        "emit",
        bytecode.to_str().unwrap(),
        "--target",
        "wasm",
        "-o",
        wasm_path.to_str().unwrap(),
    ]));
    let wasm = fs::read(&wasm_path).unwrap();
    assert_eq!(wasm, WasmEmitter.emit(&graph).unwrap());
    validate_wasm(&wasm);
    let artifact = WasmArtifact::compile(&module).unwrap();
    assert_eq!(wasm, artifact.bytes());
    let mut memory = Tier1Memory::new(module.memory_pages()).unwrap();
    assert_eq!(
        artifact
            .invoke_entry(&[], &mut memory, Limits::default())
            .unwrap(),
        [Value::u32(EXPECTED_RESULT as u32)]
    );
    assert_eq!(
        success(polytime(&[
            "run",
            bytecode.to_str().unwrap(),
            "--engine",
            "wasm",
        ])),
        "2\n"
    );
    validate_wasm_with_installed_tools(&wasm_path);

    let rust_path = directory.path().join("tier1-generated.rs");
    success(polytime(&[
        "emit",
        bytecode.to_str().unwrap(),
        "--target",
        "rust",
        "-o",
        rust_path.to_str().unwrap(),
    ]));
    let rust = fs::read_to_string(&rust_path).unwrap();
    assert_eq!(
        rust,
        RustEmitter.emit(&graph, RustEmitMode::Structural).unwrap()
    );
    validate_structural_rust(&rust);
    compile_and_execute_rust_if_installed(
        &rust_path,
        directory.path(),
        module.memory_pages(),
    );

    for &target in FPGA_TARGET_NAMES {
        let board = FpgaBoard::from_target(target).unwrap();
        let path = directory.path().join(format!("tier1-{target}.v"));
        let target_argument = format!("verilog:{target}");
        success(polytime(&[
            "emit",
            bytecode.to_str().unwrap(),
            "--target",
            &target_argument,
            "-o",
            path.to_str().unwrap(),
        ]));
        let verilog = fs::read_to_string(&path).unwrap();
        assert_eq!(verilog, VerilogEmitter::new(board).emit(function).unwrap());
        let module_name = validate_verilog(&verilog, &board);
        simulate_verilog_if_installed(
            &path,
            directory.path(),
            &module_name,
            target,
        );
    }
}

#[test]
fn strict_kernel_and_user_space_ebpf_are_disjoint() {
    let directory = TemporaryDirectory::new();
    let hello = directory.path().join("hello.poly");
    let kernel_object = directory.path().join("hello.o");

    success(polytime(&["hello", "-o", hello.to_str().unwrap()]));
    let module = polyasm::decode(&fs::read(&hello).unwrap()).unwrap();
    let graph = lower_module(&module).unwrap();
    let function = &graph.functions[graph.entry.unwrap() as usize];

    assert!(
        EbpfEmitter::new(EbpfProgramKind::Ebpf)
            .emit_object(function)
            .is_err(),
        "a user-helper program must not become a kernel-loadable object"
    );
    let output = polytime(&[
        "emit",
        hello.to_str().unwrap(),
        "--target",
        "ebpf",
        "-o",
        kernel_object.to_str().unwrap(),
    ]);
    assert!(!output.status.success());
    assert!(!kernel_object.exists());

    let user_code = UserEbpfEmitter.emit(function).unwrap();
    validate_ebpf_stream(&user_code, true);
    assert!(
        user_code
            .as_chunks::<8>()
            .0
            .iter()
            .any(|instruction| instruction[0] == 0x85),
        "the user artifact should contain its explicit helper ABI"
    );
    assert_eq!(
        success(polytime(&[
            "run",
            hello.to_str().unwrap(),
            "--engine",
            "ebpf",
        ])),
        "Hello, PolyASM!\n"
    );
}

fn validate_ebpf_elf<'a>(bytes: &'a [u8], program_name: &str) -> &'a [u8] {
    assert!(bytes.len() >= 64);
    assert_eq!(&bytes[..16], b"\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\0\0");
    assert_eq!(u16_at(bytes, 16), 1, "eBPF ELF must be relocatable");
    assert_eq!(u16_at(bytes, 18), 247, "ELF machine must be EM_BPF");
    assert_eq!(u32_at(bytes, 20), 1);
    assert_eq!(u64_at(bytes, 24), 0);
    assert_eq!(u64_at(bytes, 32), 0);
    assert_eq!(u32_at(bytes, 48), 0);
    assert_eq!(u16_at(bytes, 52), 64);
    assert_eq!(u16_at(bytes, 54), 0);
    assert_eq!(u16_at(bytes, 56), 0);
    assert_eq!(u16_at(bytes, 58), 64);
    assert_eq!(u16_at(bytes, 60), 7);
    assert_eq!(u16_at(bytes, 62), 4);

    let section_offset = usize::try_from(u64_at(bytes, 40)).unwrap();
    let section_count = usize::from(u16_at(bytes, 60));
    let section_size = usize::from(u16_at(bytes, 58));
    assert_eq!(section_offset + section_count * section_size, bytes.len());
    let raw = (0..section_count)
        .map(|index| {
            RawElfSection::parse(bytes, section_offset + index * section_size)
        })
        .collect::<Vec<_>>();
    assert_eq!(raw[0], RawElfSection::default());

    let names = raw[usize::from(u16_at(bytes, 62))].data(bytes);
    let sections = raw
        .iter()
        .map(|section| ElfSection {
            name: c_string(names, section.name as usize),
            raw: section,
            data: section.data(bytes),
        })
        .collect::<Vec<_>>();
    assert_eq!(
        sections
            .iter()
            .map(|section| section.name)
            .collect::<Vec<_>>(),
        [
            "",
            program_name,
            ".license",
            ".BTF",
            ".shstrtab",
            ".strtab",
            ".symtab",
        ]
    );

    let program = &sections[1];
    assert_eq!(program.raw.ty, 1);
    assert_eq!(program.raw.flags, 0x6);
    assert_eq!(program.raw.alignment, 8);
    assert_eq!(program.raw.entry_size, 8);
    assert!(!program.data.is_empty());
    assert_eq!(program.data.len() % 8, 0);

    assert_eq!(sections[2].data, b"GPL\0");
    assert_eq!(sections[2].raw.ty, 1);
    assert_eq!(sections[2].raw.flags, 0x3);
    validate_btf(sections[3].data);
    assert_eq!(sections[4].raw.ty, 3);
    assert_eq!(sections[5].raw.ty, 3);
    assert_eq!(sections[5].data, b"\0polyasm_fn\0");

    let symbols = &sections[6];
    assert_eq!(symbols.raw.ty, 2);
    assert_eq!(symbols.raw.link, 5);
    assert_eq!(symbols.raw.info, 1);
    assert_eq!(symbols.raw.alignment, 8);
    assert_eq!(symbols.raw.entry_size, 24);
    assert_eq!(symbols.data.len(), 48);
    let function = &symbols.data[24..48];
    assert_eq!(u32_at(function, 0), 1);
    assert_eq!(function[4], 0x12);
    assert_eq!(function[5], 0);
    assert_eq!(u16_at(function, 6), 1);
    assert_eq!(u64_at(function, 8), 0);
    assert_eq!(u64_at(function, 16), program.data.len() as u64);
    assert!(
        sections
            .iter()
            .all(|section| !matches!(section.raw.ty, 4 | 9))
    );

    raw[1].data(bytes)
}

fn validate_btf(bytes: &[u8]) {
    assert!(bytes.len() >= 24);
    assert_eq!(u16_at(bytes, 0), 0xeb9f);
    assert_eq!(bytes[2], 1);
    assert_eq!(bytes[3], 0);
    let header_len = usize::try_from(u32_at(bytes, 4)).unwrap();
    let type_offset = usize::try_from(u32_at(bytes, 8)).unwrap();
    let type_len = usize::try_from(u32_at(bytes, 12)).unwrap();
    let string_offset = usize::try_from(u32_at(bytes, 16)).unwrap();
    let string_len = usize::try_from(u32_at(bytes, 20)).unwrap();
    assert_eq!(header_len, 24);
    assert_eq!(type_offset, 0);
    assert_eq!(string_offset, type_len);
    assert_eq!(header_len + string_offset + string_len, bytes.len());
    let strings = &bytes[header_len + string_offset..];
    assert_eq!(strings.first(), Some(&0));
    assert!(strings.windows(11).any(|window| window == b"polyasm_fn\0"));
}

fn validate_ebpf_stream(code: &[u8], allow_user_helpers: bool) {
    assert!(!code.is_empty());
    assert_eq!(code.len() % 8, 0);
    assert!(code.len() / 8 <= 4_096);
    let count = code.len() / 8;
    let mut continuation = vec![false; count];
    let mut index = 0;
    let mut exits = 0;
    while index < count {
        let instruction = &code[index * 8..index * 8 + 8];
        let opcode = instruction[0];
        let dst = instruction[1] & 0x0f;
        let src = instruction[1] >> 4;
        assert!(dst <= 10 && src <= 10);
        if opcode == 0x18 {
            assert!(index + 1 < count, "truncated LDDW");
            let high = &code[(index + 1) * 8..(index + 2) * 8];
            assert_eq!(&high[..4], &[0, 0, 0, 0]);
            continuation[index + 1] = true;
            index += 2;
            continue;
        }
        assert!(!continuation[index]);
        let class = opcode & 0x07;
        let operation = opcode & 0xf0;
        if matches!(class, 0x05 | 0x06) {
            if operation == 0x80 {
                assert!(
                    allow_user_helpers,
                    "strict kernel stream contains BPF_CALL"
                );
            } else if operation == 0x90 {
                exits += 1;
                assert_eq!(&instruction[1..], &[0; 7]);
            } else {
                let offset =
                    i16::from_le_bytes([instruction[2], instruction[3]]);
                let target =
                    isize::try_from(index).unwrap() + 1 + isize::from(offset);
                assert!(
                    target >= 0 && usize::try_from(target).unwrap() < count
                );
                assert!(!continuation[usize::try_from(target).unwrap()]);
            }
        }
        index += 1;
    }
    assert!(exits > 0);
    assert_eq!(code.last().copied(), Some(0));
    assert_eq!(
        code[(count - 1) * 8],
        0x95,
        "program must terminate in EXIT"
    );
}

fn execute_constant_ebpf(code: &[u8]) -> u64 {
    let mut registers = [0_u64; 11];
    let mut pc = 0;
    loop {
        let instruction = &code[pc * 8..pc * 8 + 8];
        let dst = usize::from(instruction[1] & 0x0f);
        let src = usize::from(instruction[1] >> 4);
        let immediate =
            i32::from_le_bytes(instruction[4..8].try_into().unwrap());
        match instruction[0] {
            0xb4 => registers[dst] = u64::from(immediate as u32),
            0xb7 => registers[dst] = immediate as i64 as u64,
            0xbc => registers[dst] = u64::from(registers[src] as u32),
            0xbf => registers[dst] = registers[src],
            0x18 => {
                let high = u32_at(code, (pc + 1) * 8 + 4);
                registers[dst] =
                    u64::from(immediate as u32) | (u64::from(high) << 32);
                pc += 1;
            }
            0x95 => return registers[0],
            opcode => {
                panic!("unexpected opcode 0x{opcode:02x} in constant module")
            }
        }
        pc += 1;
    }
}

fn validate_ebpf_with_installed_tools(path: &Path, section_name: &str) {
    let mut readelf = Command::new("llvm-readelf");
    readelf.args(["--all", path.to_str().unwrap()]);
    if let Some(output) =
        run_optional(&mut readelf, "llvm-readelf eBPF ELF validation")
    {
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains(".BTF"));
        assert!(stdout.contains(section_name));
    }

    let mut objdump = Command::new("llvm-objdump");
    objdump.args(["--disassemble", path.to_str().unwrap()]);
    if let Some(output) =
        run_optional(&mut objdump, "llvm-objdump eBPF decoding")
    {
        assert!(String::from_utf8_lossy(&output.stdout).contains("exit"));
    }

    let mut bpftool = Command::new("bpftool");
    bpftool.args(["btf", "dump", "file", path.to_str().unwrap()]);
    let _ = run_optional(&mut bpftool, "bpftool BTF validation");
}

fn validate_wasm(bytes: &[u8]) {
    assert_eq!(&bytes[..8], b"\0asm\x01\0\0\0");
    let mut offset = 8;
    let mut sections = Vec::new();
    let mut previous = 0;
    while offset < bytes.len() {
        let id = bytes[offset];
        offset += 1;
        let (length, after_length) = canonical_u32_leb(bytes, offset);
        offset = after_length;
        let end = offset.checked_add(length as usize).unwrap();
        assert!(end <= bytes.len(), "Wasm section exceeds artifact");
        if id != 0 {
            assert!(id > previous, "non-custom Wasm sections are out of order");
            previous = id;
        }
        sections.push(id);
        offset = end;
    }
    assert_eq!(offset, bytes.len());
    assert_eq!(sections, [1, 3, 5, 0, 10]);
    assert!(!sections.contains(&2), "Tier-1 Wasm must be import-free");
    assert!(!sections.contains(&7), "Tier-1 Wasm must be export-free");
    assert!(
        !sections.contains(&8),
        "typed entry must not be a start function"
    );
    assert!(bytes.windows(13).any(|window| window == b"polyasm.entry"));
}

fn canonical_u32_leb(bytes: &[u8], start: usize) -> (u32, usize) {
    let mut value = 0_u32;
    let mut offset = start;
    let mut shift = 0;
    loop {
        assert!(offset < bytes.len(), "truncated unsigned LEB128");
        let byte = bytes[offset];
        offset += 1;
        assert!(shift < 35);
        if shift == 28 {
            assert_eq!(byte & 0x70, 0, "u32 LEB128 overflow");
        }
        value |= u32::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            break;
        }
        shift += 7;
    }
    let mut canonical = Vec::new();
    let mut remaining = value;
    loop {
        let byte = remaining as u8 & 0x7f;
        remaining >>= 7;
        canonical.push(if remaining == 0 { byte } else { byte | 0x80 });
        if remaining == 0 {
            break;
        }
    }
    assert_eq!(&bytes[start..offset], canonical);
    (value, offset)
}

fn validate_wasm_with_installed_tools(path: &Path) {
    let mut command = Command::new("wasm-tools");
    command.args(["validate", path.to_str().unwrap()]);
    let _ = run_optional(&mut command, "wasm-tools core Wasm validation");
}

fn validate_structural_rust(source: &str) {
    assert!(source.starts_with("#![no_std]\n"));
    assert!(source.contains("use core::convert::TryFrom;"));
    assert!(source.contains("const __POLYASM_MEMORY_LEN: usize = 65536;"));
    assert!(source.contains("pub fn polyasm_fn_0(__memory: &mut [u8]) -> u32"));
    assert!(source.contains("return r0;"));
    assert!(!source.contains("unsafe"));
    assert!(!source.contains("std::"));
    assert_eq!(
        source.bytes().filter(|&byte| byte == b'{').count(),
        source.bytes().filter(|&byte| byte == b'}').count()
    );
}

fn compile_and_execute_rust_if_installed(
    path: &Path,
    directory: &Path,
    pages: u32,
) {
    let library = directory.join("libpolyasm_tier1.rlib");
    let mut compiler = Command::new("rustc");
    compiler
        .arg("--crate-name=polyasm_tier1")
        .arg("--crate-type=rlib")
        .arg(path)
        .arg("-o")
        .arg(&library);
    if run_optional(&mut compiler, "plain rustc structural Rust validation")
        .is_none()
    {
        return;
    }

    let harness = directory.join("rust-harness.rs");
    let executable = directory.join("rust-harness");
    fs::write(
        &harness,
        format!(
            "extern crate polyasm_tier1;\nfn main() {{ let mut memory = vec![0_u8; {}]; println!(\"{{}}\", polyasm_tier1::polyasm_fn_0(&mut memory)); }}\n",
            u64::from(pages) * 65_536
        ),
    )
    .unwrap();
    let mut harness_compiler = Command::new("rustc");
    harness_compiler
        .arg(&harness)
        .arg("--extern")
        .arg(format!("polyasm_tier1={}", library.display()))
        .arg("-o")
        .arg(&executable);
    run_required(&mut harness_compiler, "rustc generated-artifact harness");
    let mut run = Command::new(executable);
    let output = run_required(&mut run, "generated Rust execution");
    assert_eq!(output.stdout, b"2\n");
}

fn validate_verilog(source: &str, board: &FpgaBoard) -> String {
    let module_name =
        format!("polyasm_{}_tier1", verilog_identifier(board.target()));
    assert!(source.contains(&format!("module {module_name} (")));
    assert!(source.contains(&format!("module {module_name}_atomic #(")));
    assert!(source.contains(&format!(
        "POLYASM_CLOCK_HZ = 64'd{};",
        board.clock().clock_hz()
    )));
    assert!(source.contains("POLYASM_STATIC_CYCLES = 64'd2;"));
    assert!(source.contains("assign r0 = 32'h00000002;"));
    assert!(source.contains("assign out_0 = r0;"));
    assert!(source.contains("3'd5: begin"));
    assert!(source.contains(
        "write_enable = captured_valid && (current_value == captured_expected);"
    ));
    assert_eq!(
        source
            .lines()
            .filter(|line| line.starts_with("module "))
            .count(),
        2
    );
    assert_eq!(
        source.lines().filter(|line| *line == "endmodule").count(),
        2
    );
    module_name
}

fn simulate_verilog_if_installed(
    verilog: &Path,
    directory: &Path,
    module_name: &str,
    target: &str,
) {
    let testbench = directory.join(format!("testbench-{target}.v"));
    let simulation = directory.join(format!("simulation-{target}"));
    fs::write(
        &testbench,
        format!(
            "module testbench;\n  reg clk = 1'b0;\n  reg reset_n = 1'b1;\n  wire [31:0] result;\n  {module_name} dut (.clk(clk), .reset_n(reset_n), .out_0(result));\n  initial begin\n    #1;\n    if (result !== 32'd2) $fatal(1, \"unexpected result\");\n    $display(\"%0d\", result);\n    $finish;\n  end\nendmodule\n"
        ),
    )
    .unwrap();
    let mut compiler = Command::new("iverilog");
    compiler
        .args(["-g2012", "-s", "testbench", "-o"])
        .arg(&simulation)
        .arg(verilog)
        .arg(&testbench);
    if run_optional(&mut compiler, "Icarus Verilog elaboration").is_none() {
        return;
    }
    let mut runner = Command::new("vvp");
    runner.arg(&simulation);
    if let Some(output) = run_optional(&mut runner, "Icarus Verilog simulation")
    {
        assert_eq!(
            String::from_utf8(output.stdout).unwrap().lines().next(),
            Some("2")
        );
    }
}

fn verilog_identifier(value: &str) -> String {
    value
        .chars()
        .map(|character| {
            if character == '_' || character.is_ascii_alphanumeric() {
                character
            } else {
                '_'
            }
        })
        .collect()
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
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => panic!("could not run {context}: {error}"),
    }
}

fn run_required(command: &mut Command, context: &str) -> Output {
    run_optional(command, context)
        .unwrap_or_else(|| panic!("{context} tool disappeared"))
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct RawElfSection {
    name: u32,
    ty: u32,
    flags: u64,
    offset: usize,
    size: usize,
    link: u32,
    info: u32,
    alignment: u64,
    entry_size: u64,
}

impl RawElfSection {
    fn parse(bytes: &[u8], offset: usize) -> Self {
        Self {
            name: u32_at(bytes, offset),
            ty: u32_at(bytes, offset + 4),
            flags: u64_at(bytes, offset + 8),
            offset: usize::try_from(u64_at(bytes, offset + 24)).unwrap(),
            size: usize::try_from(u64_at(bytes, offset + 32)).unwrap(),
            link: u32_at(bytes, offset + 40),
            info: u32_at(bytes, offset + 44),
            alignment: u64_at(bytes, offset + 48),
            entry_size: u64_at(bytes, offset + 56),
        }
    }

    fn data<'a>(&self, bytes: &'a [u8]) -> &'a [u8] {
        let end = self.offset.checked_add(self.size).unwrap();
        assert!(end <= bytes.len());
        &bytes[self.offset..end]
    }
}

struct ElfSection<'a> {
    name: &'a str,
    raw: &'a RawElfSection,
    data: &'a [u8],
}

fn c_string(bytes: &[u8], offset: usize) -> &str {
    let tail = bytes.get(offset..).unwrap();
    let end = tail.iter().position(|&byte| byte == 0).unwrap();
    std::str::from_utf8(&tail[..end]).unwrap()
}

fn u16_at(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes(bytes[offset..offset + 2].try_into().unwrap())
}

fn u32_at(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
}

fn u64_at(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap())
}

struct TemporaryDirectory(PathBuf);

impl TemporaryDirectory {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        loop {
            let path = std::env::temp_dir().join(format!(
                "polyasm-tier1-{}-{}",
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
