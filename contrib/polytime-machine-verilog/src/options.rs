//! Every build decision the Verilog machine reads.
//!
//! Cycle costs live outside this struct.  They are immutable properties of the
//! exact FPGA board named by [`VerilogMachineOptions::target`] and come from
//! the shared PolyASM board ABI.

use alloc::string::String;

use ::polyasm_format::board::{FpgaBoard, from_target};
use ::polytime_core::Result;
use ::wasm_direct_core::error::error;

/// What the Verilog machine is told about the design it emits and runs.
///
/// The options select the emitted shape; the target resolves the clock,
/// instruction schedule and mandatory atomic implementation together.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerilogMachineOptions {
    /// The number this machine answers when a guest asks which one it is.
    pub identity: u32,

    /// How many bits wide an address the emitted design carries.
    pub address_bits: u32,

    /// What every emitted module name begins with.
    pub module_prefix: String,

    /// How many bits wide one register of the emitted file is.
    pub register_bits: u32,

    /// Whether the emitted reset is asserted high.
    pub reset_active_high: bool,

    /// How many bytes at the top of linear memory the guest stack takes at
    /// most.
    pub stack_bytes: u64,

    /// The exact FPGA board this design is synthesized for.
    ///
    /// A generic FPGA is deliberately absent from the targets: each board has
    /// its own clock table and mandatory atomic implementation in the
    /// shared PolyASM board ABI.
    pub target: String,
}

impl Default for VerilogMachineOptions {
    /// Answers the complete standalone design profile.
    #[inline]
    fn default() -> Self {
        Self {
            identity: crate::consts::IDENTITY,
            address_bits: crate::consts::ADDRESS_BITS,
            module_prefix: String::from(crate::consts::MODULE_PREFIX),
            register_bits: crate::consts::REGISTER_BITS,
            reset_active_high: crate::consts::RESET_ACTIVE_HIGH,
            stack_bytes: crate::consts::STACK_BYTES,
            target: String::from(crate::consts::TARGET),
        }
    }
}

impl VerilogMachineOptions {
    /// Resolves the exact board ABI this option names.
    #[inline]
    pub(crate) fn board(&self) -> Result<&'static FpgaBoard> {
        from_target(&self.target).ok_or_else(|| {
            error!(
                InvalidInput,
                "{} lies outside the registered FPGA targets", self.target
            )
        })
    }
}
