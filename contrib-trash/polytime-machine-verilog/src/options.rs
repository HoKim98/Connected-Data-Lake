//! Every build decision the Verilog machine reads.
//!
//! The decisions are fields of [`crate::VerilogMachine`]; this module holds
//! the view of them the emitted design reads. Cycle costs live outside the
//! fields. They are immutable properties of the exact FPGA board named by
//! [`crate::VerilogMachine::target`] and come from the shared PolyASM board
//! ABI.

use ::polyasm_format::board::{FpgaBoard, from_target};
use ::polytime_core::Result;
use ::wasm_direct_core::error::error;

/// What the Verilog machine is told about the design it emits and runs, lent
/// from the fields of [`crate::VerilogMachine`].
///
/// The options select the emitted shape; the target resolves the clock,
/// instruction schedule and mandatory atomic implementation together.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct VerilogMachineOptions<'p> {
    /// How many bits wide an address the emitted design carries.
    pub(crate) address_bits: u32,

    /// What every emitted module name begins with.
    pub(crate) module_prefix: &'p str,

    /// How many bits wide one register of the emitted file is.
    pub(crate) register_bits: u32,

    /// Whether the emitted reset is asserted high.
    pub(crate) reset_active_high: bool,

    /// How many bytes at the top of linear memory the guest stack takes at
    /// most.
    pub(crate) stack_bytes: u64,

    /// The exact FPGA board this design is synthesized for.
    pub(crate) target: &'p str,
}

impl VerilogMachineOptions<'_> {
    /// Resolves the exact board ABI this option names.
    #[inline]
    pub(crate) fn board(&self) -> Result<&'static FpgaBoard> {
        from_target(self.target).ok_or_else(|| {
            error!(
                InvalidInput,
                "{} lies outside the registered FPGA targets", self.target
            )
        })
    }
}
