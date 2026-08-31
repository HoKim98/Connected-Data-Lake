extern crate alloc;

mod eligibility;
mod lowering;
mod source;
#[cfg(test)]
mod tests;
mod value;

use alloc::string::{String, ToString};

use cranelift_codegen::{ir::Function as ClifFunction, isa::CallConv};

use crate::{
    capability::{AnalysisHints, Capability, FunctionAnalyzer},
    error::{Error, ErrorKind, Result},
    graph::Function,
};

#[cfg(feature = "guard-verify")]
#[inline]
fn verify(function: &ClifFunction) -> Result<()> {
    let flags = crate::flags::flags()?;
    ::cranelift_codegen::verify_function(function, &flags)
        .map_err(|_| Error::new(ErrorKind::NativeCompilation))
}

#[cfg(not(feature = "guard-verify"))]
#[inline(always)]
fn verify(_function: &ClifFunction) -> Result<()> {
    Ok(())
}

#[cfg(feature = "cranelift")]
use self::lowering::uses_guest_memory;
use self::lowering::{MemoryEncoding, lower_graph};

pub(crate) use self::{
    eligibility::validate_llvm_eligibility,
    lowering::{GuestMemory, memory_flags},
    source::{AotSourceKind, decode_aot_source_loc},
};

/// A Cranelift function whose graph and IR invariants have both been checked.
#[derive(Clone)]
pub struct ValidatedClif {
    function: ClifFunction,
    hidden_guest_memory: bool,
}

impl ValidatedClif {
    /// Returns the verified Cranelift IR.
    #[inline]
    pub const fn function(&self) -> &ClifFunction {
        &self.function
    }

    /// Returns whether parameter zero is the hidden guest-memory base.
    #[inline]
    pub const fn has_hidden_guest_memory(&self) -> bool {
        self.hidden_guest_memory
    }

    /// Returns the canonical CLIF text used for diagnostics and
    /// reproducibility.
    #[inline]
    pub fn text(&self) -> String {
        self.function.to_string()
    }

    #[cfg(test)]
    #[inline]
    pub(crate) fn function_mut(&mut self) -> &mut ClifFunction {
        &mut self.function
    }

    #[cfg(feature = "cranelift")]
    #[inline]
    pub(crate) fn into_function(self) -> ClifFunction {
        self.function
    }
}

/// Normalized graph to verified Cranelift IR bridge.
#[derive(Copy, Clone, Debug, Default)]
pub struct CraneliftBridge;

impl CraneliftBridge {
    /// Lowers architecture-neutral CLIF for textual target bridges.
    pub fn lower(
        &self,
        function: &Function,
        memory_pages: u32,
    ) -> Result<ValidatedClif> {
        let report = FunctionAnalyzer.analyze_with_memory(
            function,
            AnalysisHints::default(),
            memory_pages,
        )?;
        if !report.proves(Capability::LlvmBridge) {
            return Err(Error::new(ErrorKind::TargetIneligible));
        }
        validate_llvm_eligibility(function)?;
        let function = lower_graph(
            function,
            memory_pages,
            CallConv::SystemV,
            GuestMemory::Hidden,
            MemoryEncoding::Explicit,
        )?;
        verify(&function)?;
        Ok(ValidatedClif {
            function,
            hidden_guest_memory: true,
        })
    }

    /// Lowers every executable operation through verified Cranelift IR before
    /// a portable AOT backend encodes its target representation.
    ///
    /// Calls and PolyASM syscalls become typed external CLIF calls, while
    /// atomic operations remain real Cranelift atomics. This stage therefore
    /// checks the same value, control-flow, and fixed-memory semantics used by
    /// eBPF, Wasm, and Verilog instead of treating Cranelift as a native-only
    /// side path.
    pub fn legalize_aot(
        &self,
        function: &Function,
        memory_pages: u32,
    ) -> Result<ValidatedClif> {
        FunctionAnalyzer.analyze_with_memory(
            function,
            AnalysisHints::default(),
            memory_pages,
        )?;
        let function = lower_graph(
            function,
            memory_pages,
            CallConv::SystemV,
            GuestMemory::Hidden,
            MemoryEncoding::Explicit,
        )?;
        verify(&function)?;
        Ok(ValidatedClif {
            function,
            hidden_guest_memory: true,
        })
    }
}

#[cfg(feature = "cranelift")]
pub(crate) fn lower_native(
    function: &Function,
    memory_pages: u32,
    call_conv: CallConv,
) -> Result<ValidatedClif> {
    let hidden_guest_memory = uses_guest_memory(function);
    let memory = if hidden_guest_memory {
        GuestMemory::Hidden
    } else {
        GuestMemory::Omitted
    };
    Ok(ValidatedClif {
        function: lower_graph(
            function,
            memory_pages,
            call_conv,
            memory,
            MemoryEncoding::NativeLittle,
        )?,
        hidden_guest_memory,
    })
}
