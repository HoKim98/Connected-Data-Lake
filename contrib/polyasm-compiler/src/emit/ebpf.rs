extern crate alloc;

#[path = "ebpf_elf.rs"]
mod elf;
mod encoding;
mod lowering;
#[cfg(test)]
mod tests;
#[path = "ebpf_abi.rs"]
mod user_abi;
mod validation;

use alloc::vec::Vec;

use crate::{
    capability::{AnalysisHints, Capability, FunctionAnalyzer},
    error::{Error, ErrorKind, Result},
    graph::Function,
};

use self::lowering::{lower_program, lower_user_program};

pub(crate) use self::validation::{validate_program, validate_user_program};
pub use self::{
    encoding::{
        EbpfInstruction, EbpfProgramKind, USER_EBPF_LOAD_BIG_HELPER,
        USER_EBPF_LOAD_HELPER, USER_EBPF_STORE_BIG_HELPER,
        USER_EBPF_STORE_HELPER,
    },
    user_abi::{
        USER_EBPF_FIRST_PARAMETER_REGISTER, USER_EBPF_MAX_PARAMETERS,
        USER_EBPF_RESULT_REGISTER, UserEbpfAbi,
    },
};

/// Emits a verifier-oriented raw eBPF/XDP instruction stream.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct EbpfEmitter {
    kind: EbpfProgramKind,
}

impl EbpfEmitter {
    /// Creates an eBPF emitter.
    #[inline]
    pub const fn new(kind: EbpfProgramKind) -> Self {
        Self { kind }
    }

    /// Returns the Linux program type.
    #[inline]
    pub const fn kind(&self) -> EbpfProgramKind {
        self.kind
    }

    /// Emits a raw little-endian `struct bpf_insn` stream.
    #[inline]
    pub fn emit(&self, function: &Function) -> Result<Vec<u8>> {
        self.emit_with_memory(function, 1)
    }

    /// Emits after Cranelift legalization against the exact fixed memory.
    pub fn emit_with_memory(
        &self,
        function: &Function,
        memory_pages: u32,
    ) -> Result<Vec<u8>> {
        let canonical = super::canonicalize_aot(function, memory_pages)?;
        let function = canonical.function();
        let report =
            FunctionAnalyzer.analyze(function, AnalysisHints::default())?;
        let capability = match self.kind {
            EbpfProgramKind::Ebpf => Capability::Ebpf,
            EbpfProgramKind::Xdp => Capability::Xdp,
        };
        if !report.proves(capability) || !report.proves(Capability::LinuxSafe) {
            return Err(Error::new(ErrorKind::TargetIneligible));
        }
        self.emit_canonical(&canonical)
    }

    /// Emits a loader-compatible ELF64 object with license and BTF metadata.
    pub fn emit_object(&self, function: &Function) -> Result<Vec<u8>> {
        self.emit(function)
            .map(|code| elf::object(self.kind, &code))
    }

    /// Emits a loader-compatible object after exact-memory legalization.
    pub fn emit_object_with_memory(
        &self,
        function: &Function,
        memory_pages: u32,
    ) -> Result<Vec<u8>> {
        self.emit_with_memory(function, memory_pages)
            .map(|code| elf::object(self.kind, &code))
    }

    pub(crate) fn emit_canonical(
        &self,
        function: &super::CanonicalAotFunction,
    ) -> Result<Vec<u8>> {
        let instructions = lower_program(function.function())?;
        let mut output = Vec::with_capacity(instructions.len() * 8);
        for instruction in instructions {
            instruction.encode(&mut output);
        }
        Ok(output)
    }
}

impl Default for EbpfEmitter {
    #[inline]
    fn default() -> Self {
        Self::new(EbpfProgramKind::Ebpf)
    }
}

/// Emits a verified eBPF stream with PolyASM's user-space helper ABI.
///
/// Unlike [`EbpfEmitter`], this artifact is never loader-compatible kernel
/// eBPF. It extends `BPF_CALL` with fixed guest-memory and canonical
/// eDMA/ePipe helpers for [`polyasm_runtime`](https://docs.rs/polyasm-runtime)
/// or another trusted user-space executor.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct UserEbpfEmitter;

impl UserEbpfEmitter {
    /// Emits a raw little-endian `struct bpf_insn` stream.
    #[inline]
    pub fn emit(&self, function: &Function) -> Result<Vec<u8>> {
        self.emit_with_memory(function, 1)
    }

    /// Emits after Cranelift legalization against the exact fixed memory.
    pub fn emit_with_memory(
        &self,
        function: &Function,
        memory_pages: u32,
    ) -> Result<Vec<u8>> {
        UserEbpfAbi::for_function(function)?;
        let canonical = super::canonicalize_aot(function, memory_pages)?;
        let function = canonical.function();
        let report =
            FunctionAnalyzer.analyze(function, AnalysisHints::default())?;
        validate_user_program(function, report.cfg())?;
        if !report.proves(Capability::Ebpf) {
            return Err(Error::new(ErrorKind::TargetIneligible));
        }
        let instructions = lower_user_program(function)?;
        let mut output = Vec::with_capacity(instructions.len() * 8);
        for instruction in instructions {
            instruction.encode(&mut output);
        }
        Ok(output)
    }
}
