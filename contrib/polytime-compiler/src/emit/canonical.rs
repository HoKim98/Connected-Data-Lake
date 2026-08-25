extern crate alloc;

macro_rules! decode_truthy_compare {
    ($clif:expr, $compare:expr, $source:expr, $error:ident) => {{
        let ::cranelift_codegen::ir::InstructionData::IntCompareImm {
            opcode: ::cranelift_codegen::ir::Opcode::IcmpImm,
            arg,
            cond: ::cranelift_codegen::ir::condcodes::IntCC::NotEqual,
            imm,
        } = $clif.dfg.insts[$compare]
        else {
            return Err($crate::error::Error::new(
                $crate::error::ErrorKind::UnsupportedOpcode,
            ));
        };
        if imm.bits() != 0
            || $clif.dfg.value_def(arg)
                != ::cranelift_codegen::ir::ValueDef::Result($source, 0)
        {
            return Err($crate::error::Error::new(
                $crate::error::ErrorKind::$error,
            ));
        }
    }};
}

mod effect;
mod orchestration;
mod scalar;
#[cfg(test)]
mod tests;
mod value;

use crate::{bridge::ValidatedClif, error::Result, graph::Function};

use self::orchestration::reconstruct;

/// Opaque portable-AOT input reconstructed from verified Cranelift IR.
///
/// Target encoders can observe only this value, never the mutable source
/// graph that preceded Cranelift legalization.
#[derive(Clone, Debug)]
pub struct CanonicalAotFunction {
    function: Function,
    memory_pages: u32,
}

impl CanonicalAotFunction {
    pub(crate) fn from_clif(
        source: &Function,
        clif: &ValidatedClif,
        memory_pages: u32,
    ) -> Result<Self> {
        let function = reconstruct(source, clif.function(), memory_pages)?;
        Ok(Self {
            function,
            memory_pages,
        })
    }

    #[inline]
    pub(crate) const fn function(&self) -> &Function {
        &self.function
    }

    /// Returns the fixed guest-memory page count used for legalization.
    #[inline]
    pub const fn memory_pages(&self) -> u32 {
        self.memory_pages
    }
}
