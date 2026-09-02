use alloc::{format, string::String, vec::Vec};

use polyasm::Module;
#[cfg(test)]
use polytime_compiler::capability::MachineClockHint;
use polytime_compiler::{
    AnalysisHints,
    capability::{Capability, FunctionAnalyzer},
    emit::{
        CudaEmitter, DpaEmitter, EbpfEmitter, EbpfProgramKind,
        FPGA_TARGET_NAMES, FpgaBoard, LlvmBridgeEmitter, P4Emitter, PtxEmitter,
        RustEmitMode, RustEmitter, VerilogEmitter, WasmEmitter,
    },
    lower_module,
    native::NativeAotCompiler,
    specialize_closed_calls,
    target::NativeArchitecture,
};

use crate::{
    diagnostic,
    error::{Error, Result},
};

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
    ($module:expr, $index:expr, $target:expr, $function:expr; $(
        $name:literal => $emitter:expr, $capability:ident, $architecture:literal
    ),+ $(,)?) => {
        match $target {
            $(
                $name => {
                    let report = FunctionAnalyzer
                        .analyze($function, AnalysisHints::default())?;
                    diagnostic::require_always(
                        $module,
                        $index,
                        &report,
                        Capability::$capability,
                        $architecture,
                    )?;
                    Some(Artifact::Text(($emitter).emit($function)?))
                }
            )+
            _ => None,
        }
    };
}

#[cfg_attr(feature = "tracing", ::tracing::instrument(
    name = "emit_artifact",
    level = tracing::Level::INFO,
    skip(module),
    err(Display),
))]
pub fn emit(module: &Module, target: &str) -> Result<Artifact> {
    let graph = lower_module(module)?;
    if matches!(target, "cxl" | "wasm") {
        return Ok(Artifact::Binary(emit_wasm(graph)?));
    }
    let function_index = graph
        .entry
        .ok_or_else(|| Error::message("module has no entry function"))?;
    let function = graph
        .functions
        .get(function_index as usize)
        .ok_or_else(|| Error::message("module has no entry function"))?;

    if let Some(artifact) = text_function_emitters!(
        module, function_index, target, function;
        "cuda" => CudaEmitter, Cuda, "arch::Cuda",
        "dpa" => DpaEmitter, Dpa, "arch::Dpa",
        "p4" => P4Emitter, P4, "arch::P4",
        "ptx" => PtxEmitter, Ptx, "arch::Ptx",
    ) {
        return Ok(artifact);
    }

    match target {
        "ebpf" | "xdp" => {
            let specialized = specialize_closed_calls(&graph)?;
            let function = specialized
                .functions
                .get(function_index as usize)
                .ok_or_else(|| {
                Error::message("module has no entry function")
            })?;
            let kind = if target == "xdp" {
                EbpfProgramKind::Xdp
            } else {
                EbpfProgramKind::Ebpf
            };
            let report =
                FunctionAnalyzer.analyze(function, AnalysisHints::default())?;
            let capability = if target == "xdp" {
                Capability::Xdp
            } else {
                Capability::Ebpf
            };
            let architecture = if target == "xdp" {
                "arch::Xdp"
            } else {
                "arch::Ebpf"
            };
            diagnostic::require_always(
                module,
                function_index,
                &report,
                capability,
                architecture,
            )?;
            diagnostic::require_always(
                module,
                function_index,
                &report,
                Capability::LinuxSafe,
                architecture,
            )?;
            Ok(Artifact::Binary(
                EbpfEmitter::new(kind)
                    .emit_object_with_memory(function, module.memory_pages())?,
            ))
        }
        "llvm-bridge" => Ok(Artifact::Text(LlvmBridgeEmitter.emit(&graph)?)),
        "rust" => Ok(Artifact::Text(
            RustEmitter.emit(&graph, RustEmitMode::Structural)?,
        )),
        target if target.starts_with("native:") => {
            let architecture = native_architecture(&target["native:".len()..])?;
            let report = FunctionAnalyzer.analyze_with_memory(
                function,
                AnalysisHints::default(),
                module.memory_pages(),
            )?;
            diagnostic::require_always(
                module,
                function_index,
                &report,
                Capability::Native,
                &format!("arch::{}", architecture.cranelift_name()),
            )?;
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
            let report = FunctionAnalyzer.analyze(
                function,
                AnalysisHints {
                    machine_clock: Some(board.clock()),
                },
            )?;
            diagnostic::require_always(
                module,
                function_index,
                &report,
                Capability::Verilog,
                "arch::Fpga",
            )?;
            Ok(Artifact::Text(VerilogEmitter::new(board).emit(function)?))
        }
        _ => Err(Error::message(format!(
            "unsupported emission target: {target}"
        ))),
    }
}

#[inline]
fn emit_wasm(graph: ::polytime_compiler::graph::Module) -> Result<Vec<u8>> {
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

#[cfg(test)]
pub fn default_machine_clock() -> MachineClockHint {
    FpgaBoard::from_target(FPGA_TARGET_NAMES[0])
        .expect("stable FPGA target is missing")
        .clock()
}

#[cfg(test)]
#[inline]
pub fn host_architecture() -> NativeArchitecture {
    NativeArchitecture::current().expect("unsupported PolyASM host")
}

#[cfg(test)]
mod tests {
    use polytime_compiler::target::NativeArchitecture;

    use crate::always;

    use super::*;

    fn module() -> Module {
        let source = "pub fn add(lhs: i64, rhs: i64) -> i64 { lhs + rhs }";
        rust_module(source, true)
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
            let artifact = emit(&module, target)
                .unwrap_or_else(|error| panic!("{target}: {error}"));
            assert!(!artifact.into_bytes().is_empty(), "{target}");
        }
    }

    #[test]
    fn emits_ebpf_and_xdp_only_for_kernel_compatible_abis() {
        let source = "pub fn xdp() -> u32 { 2 }";
        let module = rust_module(source, true);

        for target in ["ebpf", "xdp"] {
            let bytes = emit(&module, target).unwrap().into_bytes();
            assert_eq!(&bytes[..4], b"\x7fELF");
            assert_eq!(u16::from_le_bytes([bytes[18], bytes[19]]), 247);
        }
    }

    #[test]
    fn actual_ineligible_statement_has_a_source_located_always_diagnostic() {
        let source = "pub fn rejected(value: f32) -> f32 {\n    value + 1.0\n}";
        let module = rust_module(source, false);
        let error = ::alloc::format!("{}", emit(&module, "ebpf").unwrap_err());
        assert!(error.contains("error[E0277]"), "{error}");
        assert!(error.contains("Always<EBPF, arch::Ebpf>"), "{error}");
        assert!(error.contains("module.rs:2:"), "{error}");
        assert!(error.contains("owner: function"), "{error}");
        assert!(error.contains("scope: statement at block 0"), "{error}");
        assert!(
            error.contains("reason: a floating-point operation"),
            "{error}"
        );
        assert!(
            error.contains("function, closure, and normalized statement"),
            "{error}"
        );
    }

    #[test]
    fn accelerator_targets_name_their_own_rejected_property() {
        let source = "pub fn rejected(value: f32) -> f32 {\n    value + 1.0\n}";
        let module = rust_module(source, false);
        for (target, property) in
            [("p4", "P4, arch::P4"), ("ptx", "PTX, arch::Ptx")]
        {
            let error =
                ::alloc::format!("{}", emit(&module, target).unwrap_err());
            assert!(
                error.contains(&::alloc::format!("Always<{property}>")),
                "{target}: {error}"
            );
            assert!(
                error.contains("reason: a floating-point operation"),
                "{target}: {error}"
            );
        }
        for target in ["cuda", "dpa"] {
            assert!(emit(&module, target).is_ok(), "{target}");
        }
    }

    #[test]
    fn rejects_unknown_fpga_board_targets() {
        assert!(emit(&module(), "verilog:unknown-board").is_err());
    }

    fn rust_module(source: &str, release: bool) -> Module {
        let options = if release {
            ::polytime_frontend::CompileOptions::release()
        } else {
            ::polytime_frontend::CompileOptions::debug()
        };
        let mut module =
            ::polytime_frontend::compile_rust(source, options).unwrap();
        always::derive_and_preserve(&mut module).unwrap();
        module
    }

    #[test]
    fn planner_clock_matches_the_default_fpga_target() {
        assert_eq!(
            default_machine_clock(),
            FpgaBoard::from_target(FPGA_TARGET_NAMES[0])
                .unwrap()
                .clock()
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
