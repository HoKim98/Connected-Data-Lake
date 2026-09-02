extern crate alloc;

use alloc::{string::String, sync::Arc, vec::Vec};

use cranelift_codegen::{
    Context,
    control::ControlPlane,
    isa::{self, TargetIsa},
    settings,
};

use crate::{
    bridge::lower_native,
    capability::{AnalysisHints, Capability, FunctionAnalyzer},
    error::{Error, ErrorKind, Result},
    graph::Function,
    target::NativeArchitecture,
};

/// Relocation-free native code produced directly by Cranelift.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativeArtifact {
    pub architecture: NativeArchitecture,
    pub code: Vec<u8>,
    pub clif: String,
    /// True when the native ABI begins with a guest-memory base pointer.
    pub hidden_guest_memory: bool,
    /// Linkable ELF64 object carrying the `polyasm_fn` symbol.
    pub object: Vec<u8>,
}

/// Compiles a normalized graph to a selected native architecture.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct NativeAotCompiler {
    memory_pages: u32,
}

impl NativeAotCompiler {
    /// Creates a compiler with one fixed 64-KiB guest page.
    #[inline]
    pub const fn new() -> Self {
        Self { memory_pages: 1 }
    }

    /// Sets the fixed guest-memory page count used by memory validation.
    #[inline]
    pub const fn with_memory_pages(mut self, memory_pages: u32) -> Self {
        self.memory_pages = memory_pages;
        self
    }

    /// Emits relocation-free raw code. Calls and runtime operations fail
    /// closed. Memory-bearing functions receive the caller's stable guest base
    /// as a hidden first parameter; pure functions retain their source ABI.
    pub fn compile(
        &self,
        function: &Function,
        architecture: NativeArchitecture,
    ) -> Result<NativeArtifact> {
        let report = FunctionAnalyzer.analyze_with_memory(
            function,
            AnalysisHints::default(),
            self.memory_pages,
        )?;
        if !report.proves(Capability::Native) {
            return Err(Error::new(ErrorKind::TargetIneligible));
        }
        let isa = build_isa(architecture)?;
        let validated =
            lower_native(function, self.memory_pages, isa.default_call_conv())?;
        verify(&validated, &*isa)?;
        let clif = validated.text();
        let hidden_guest_memory = validated.has_hidden_guest_memory();
        let mut context = Context::for_function(validated.into_function());
        let mut control = ControlPlane::default();
        let compiled = context
            .compile(&*isa, &mut control)
            .map_err(|_| Error::new(ErrorKind::NativeCompilation))?;
        if !compiled.buffer.relocs().is_empty() {
            return Err(Error::new(ErrorKind::NativeRelocation));
        }
        let code = compiled.code_buffer().to_vec();
        Ok(NativeArtifact {
            architecture,
            object: crate::elf::object(architecture, &code),
            code,
            clif,
            hidden_guest_memory,
        })
    }
}

impl Default for NativeAotCompiler {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "guard-verify")]
#[inline]
fn verify(
    validated: &crate::bridge::ValidatedClif,
    isa: &(impl TargetIsa + ?Sized),
) -> Result<()> {
    ::cranelift_codegen::verify_function(validated.function(), isa)
        .map_err(|_| Error::new(ErrorKind::NativeCompilation))
}

#[cfg(not(feature = "guard-verify"))]
#[inline(always)]
fn verify(
    _validated: &crate::bridge::ValidatedClif,
    _isa: &(impl TargetIsa + ?Sized),
) -> Result<()> {
    Ok(())
}

fn build_isa(architecture: NativeArchitecture) -> Result<Arc<dyn TargetIsa>> {
    let flags = crate::flags::builder()?;
    isa::lookup_by_name(architecture.cranelift_name())
        .map_err(|_| Error::new(ErrorKind::UnsupportedArchitecture))?
        .finish(settings::Flags::new(flags))
        .map_err(|_| Error::new(ErrorKind::NativeCompilation))
}

#[cfg(test)]
mod tests {
    use alloc::{string::ToString, vec};

    use crate::native::NativeAotCompiler;
    use crate::{
        error::ErrorKind,
        graph::{
            BasicBlock, BranchLikelihood, Function, Instruction, MemoryAddress,
            MemoryWidth, Signature, Terminator, ValueType,
        },
        target::NativeArchitecture,
    };

    #[cfg(feature = "cranelift-cross")]
    const ARCHITECTURES: &[NativeArchitecture] = &[
        NativeArchitecture::Aarch64,
        NativeArchitecture::Riscv64,
        NativeArchitecture::X86_64,
    ];

    #[cfg(not(feature = "cranelift-cross"))]
    const ARCHITECTURES: &[NativeArchitecture] = &[NativeArchitecture::X86_64];

    #[test]
    fn emits_raw_code_for_every_native_architecture() {
        let mut function = Function::new(
            "identity",
            Signature {
                params: vec![ValueType::I64],
                returns: vec![ValueType::I64],
            },
        );
        function
            .blocks
            .push(BasicBlock::new(vec![], Terminator::Return(vec![0])));
        let mut canonical_clif = None;
        for &architecture in ARCHITECTURES {
            let artifact = NativeAotCompiler::new()
                .compile(&function, architecture)
                .unwrap();
            assert_eq!(artifact.architecture, architecture);
            assert!(!artifact.code.is_empty());
            assert_eq!(&artifact.object[..4], b"\x7fELF");
            assert!(artifact.clif.contains("function"));
            assert!(!artifact.hidden_guest_memory);
            if let Some(canonical_clif) = &canonical_clif {
                assert_eq!(&artifact.clif, canonical_clif);
            } else {
                canonical_clif = Some(artifact.clif.clone());
            }
        }
    }

    #[test]
    fn compiles_guest_nop_for_every_native_architecture() {
        let mut function = Function::new("nop", Signature::default());
        function.blocks.push(BasicBlock::new(
            vec![Instruction::Nop],
            Terminator::Return(vec![]),
        ));
        for &architecture in ARCHITECTURES {
            let artifact = NativeAotCompiler::new()
                .compile(&function, architecture)
                .unwrap();
            assert!(artifact.clif.contains("nop"));
            assert!(!artifact.code.is_empty());
        }
    }

    #[test]
    fn memory_uses_a_hidden_base_abi() {
        let mut function = Function::new(
            "load",
            Signature {
                params: vec![],
                returns: vec![ValueType::U64],
            },
        );
        function.registers.push(ValueType::U64);
        function.blocks.push(BasicBlock::new(
            vec![Instruction::Load {
                order: ::polyasm::ByteOrder::Big,
                ty: ValueType::U64,
                width: MemoryWidth::U64,
                dst: 0,
                address: MemoryAddress::Fixed(0),
            }],
            Terminator::Return(vec![0]),
        ));
        for &architecture in ARCHITECTURES {
            let artifact = NativeAotCompiler::new()
                .compile(&function, architecture)
                .unwrap_or_else(|error| {
                    panic!("{architecture:?} failed to compile: {error:?}")
                });
            assert!(artifact.hidden_guest_memory);
            assert!(artifact.clif.contains("(i64) -> i64"));
            assert!(artifact.clif.contains(" little"));
            assert!(artifact.clif.contains("bswap"));
            assert!(
                !artifact
                    .clif
                    .contains(&::polyasm::LINEAR_MEMORY_BASE.to_string())
            );
        }
    }

    #[test]
    fn rejects_fixed_access_outside_configured_guest_memory() {
        let mut function = Function::new(
            "load",
            Signature {
                params: vec![],
                returns: vec![ValueType::U64],
            },
        );
        function.registers.push(ValueType::U64);
        function.blocks.push(BasicBlock::new(
            vec![Instruction::Load {
                order: ::polyasm::ByteOrder::Little,
                ty: ValueType::U64,
                width: MemoryWidth::U64,
                dst: 0,
                address: MemoryAddress::Fixed(::polyasm::PAGE_SIZE as u32 - 4),
            }],
            Terminator::Return(vec![0]),
        ));
        let error = NativeAotCompiler::new()
            .compile(&function, NativeArchitecture::X86_64)
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::TargetIneligible);
        assert!(
            NativeAotCompiler::new()
                .with_memory_pages(2)
                .compile(&function, NativeArchitecture::X86_64)
                .is_ok()
        );
    }

    #[test]
    fn compiler_hint_marks_unlikely_successor_cold() {
        let mut function = Function::new("hinted", Signature::default());
        function.registers.push(ValueType::I32);
        function.blocks.push(
            BasicBlock::new(
                vec![],
                Terminator::Branch {
                    condition: 0,
                    when_true: 1,
                    when_false: 2,
                },
            )
            .with_branch_likelihood(BranchLikelihood::True),
        );
        for _ in 0..2 {
            function
                .blocks
                .push(BasicBlock::new(vec![], Terminator::Return(vec![])));
        }
        let artifact = NativeAotCompiler::new()
            .compile(&function, NativeArchitecture::X86_64)
            .unwrap();
        assert!(artifact.clif.contains(" cold:"));
    }
}
