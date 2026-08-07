use alloc::{format, string::String, vec::Vec};

use polyasm::Module;
use polyasm_compiler::{
    capability::MachineClockHint,
    emit::{
        CudaEmitter, DpaEmitter, EbpfEmitter, EbpfProgramKind,
        FPGA_TARGET_NAMES, FpgaBoard, LlvmBridgeEmitter, P4Emitter, PtxEmitter,
        RustEmitMode, RustEmitter, VerilogEmitter, WasmEmitter,
    },
    lower_module,
    native::NativeAotCompiler,
    target::NativeArchitecture,
};

use crate::error::{Error, Result};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Artifact {
    Binary(Vec<u8>),
    Text(String),
}

impl Artifact {
    pub fn into_bytes(self) -> Vec<u8> {
        match self {
            Self::Binary(bytes) => bytes,
            Self::Text(text) => text.into_bytes(),
        }
    }
}

macro_rules! text_function_emitters {
    ($target:expr, $function:expr; $(
        $name:literal => $emitter:expr
    ),+ $(,)?) => {
        match $target {
            $(
                $name => Some(Artifact::Text(($emitter).emit($function)?)),
            )+
            _ => None,
        }
    };
}

pub fn emit(module: &Module, target: &str) -> Result<Artifact> {
    let graph = lower_module(module)?;
    if matches!(target, "cxl" | "wasm") {
        return Ok(Artifact::Binary(emit_wasm(graph)?));
    }
    let function = graph
        .entry
        .and_then(|entry| graph.functions.get(entry as usize))
        .ok_or_else(|| Error::message("module has no entry function"))?;

    if let Some(artifact) = text_function_emitters!(target, function;
        "cuda" => CudaEmitter,
        "dpa" => DpaEmitter,
        "p4" => P4Emitter,
        "ptx" => PtxEmitter,
    ) {
        return Ok(artifact);
    }

    match target {
        "ebpf" | "xdp" => {
            let kind = if target == "xdp" {
                EbpfProgramKind::Xdp
            } else {
                EbpfProgramKind::Ebpf
            };
            Ok(Artifact::Binary(
                EbpfEmitter::new(kind).emit_object(function)?,
            ))
        }
        "llvm-bridge" => Ok(Artifact::Text(LlvmBridgeEmitter.emit(&graph)?)),
        "rust" => Ok(Artifact::Text(
            RustEmitter.emit(&graph, RustEmitMode::Structural)?,
        )),
        target if target.starts_with("native:") => {
            let architecture = native_architecture(&target["native:".len()..])?;
            let artifact = NativeAotCompiler::new()
                .with_memory_pages(module.memory_pages())
                .compile(function, architecture)?;
            Ok(Artifact::Binary(artifact.object))
        }
        target if target.starts_with("verilog:") => {
            let board = &target["verilog:".len()..];
            let board = FpgaBoard::from_target(board).ok_or_else(|| {
                Error::message(format!(
                    "unknown Verilog board target: {board}; supported: {}",
                    FPGA_TARGET_NAMES.join(", ")
                ))
            })?;
            Ok(Artifact::Text(VerilogEmitter::new(board).emit(function)?))
        }
        _ => Err(Error::message(format!(
            "unsupported emission target: {target}"
        ))),
    }
}

fn emit_wasm(graph: polyasm_compiler::graph::Module) -> Result<Vec<u8>> {
    Ok(WasmEmitter.emit(&graph)?)
}

fn native_architecture(name: &str) -> Result<NativeArchitecture> {
    match name {
        "aarch64" => Ok(NativeArchitecture::Aarch64),
        "riscv64" => Ok(NativeArchitecture::Riscv64),
        "x86_64" => Ok(NativeArchitecture::X86_64),
        _ => Err(Error::message(format!(
            "unsupported native architecture: {name}"
        ))),
    }
}

pub fn default_machine_clock() -> MachineClockHint {
    FpgaBoard::from_target(FPGA_TARGET_NAMES[0])
        .expect("stable FPGA target is missing")
        .clock
}

pub fn host_architecture() -> NativeArchitecture {
    NativeArchitecture::current().expect("unsupported PolyASM host")
}

#[cfg(test)]
mod tests {
    use polyasm_compiler::target::NativeArchitecture;

    use crate::{args::Language, source};

    use super::*;

    fn module() -> Module {
        let source = "pub fn add(lhs: i64, rhs: i64) -> i64 { lhs + rhs }";
        polyasm::decode(&source::compile(source, Language::Rust, true).unwrap())
            .unwrap()
    }

    #[test]
    fn emits_every_target_for_an_integer_graph() {
        let module = module();
        let native = match host_architecture() {
            NativeArchitecture::Aarch64 => "native:aarch64",
            NativeArchitecture::Riscv64 => "native:riscv64",
            NativeArchitecture::X86_64 => "native:x86_64",
        };
        for target in [
            "cuda",
            "cxl",
            "dpa",
            "llvm-bridge",
            native,
            "p4",
            "ptx",
            "rust",
            "verilog:xilinx-zynq-7000-100mhz",
            "wasm",
        ] {
            assert!(!emit(&module, target).unwrap().into_bytes().is_empty());
        }
    }

    #[test]
    fn emits_ebpf_and_xdp_only_for_kernel_compatible_abis() {
        let source = "pub fn xdp() -> u32 { 2 }";
        let module = polyasm::decode(
            &source::compile(source, Language::Rust, true).unwrap(),
        )
        .unwrap();

        for target in ["ebpf", "xdp"] {
            let bytes = emit(&module, target).unwrap().into_bytes();
            assert_eq!(&bytes[..4], b"\x7fELF");
            assert_eq!(u16::from_le_bytes([bytes[18], bytes[19]]), 247);
        }
    }

    #[test]
    fn rejects_unknown_fpga_board_targets() {
        assert!(emit(&module(), "verilog:unknown-board").is_err());
    }

    #[test]
    fn planner_clock_matches_the_default_fpga_target() {
        assert_eq!(
            default_machine_clock(),
            FpgaBoard::from_target(FPGA_TARGET_NAMES[0]).unwrap().clock
        );
    }

    #[test]
    fn wasm_artifact_has_a_closed_entry_abi() {
        let bytes = emit(&module(), "wasm").unwrap().into_bytes();
        assert_eq!(&bytes[..8], b"\0asm\x01\0\0\0");
        let sections = top_level_wasm_sections(&bytes);
        assert!(!sections.contains(&2));
        assert!(!sections.contains(&7));
        assert!(!sections.contains(&8));
        assert!(bytes.windows(13).any(|window| window == b"polyasm.entry"));
    }

    fn top_level_wasm_sections(bytes: &[u8]) -> Vec<u8> {
        let mut sections = Vec::new();
        let mut offset = 8;
        while offset < bytes.len() {
            sections.push(bytes[offset]);
            offset += 1;
            let mut length = 0_usize;
            let mut shift = 0;
            loop {
                let byte = bytes[offset];
                offset += 1;
                length |= usize::from(byte & 0x7f) << shift;
                if byte & 0x80 == 0 {
                    break;
                }
                shift += 7;
            }
            offset += length;
        }
        sections
    }
}
