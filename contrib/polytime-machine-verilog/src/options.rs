//! Every tuning decision the Verilog machine reads.
//!
//! What a cycle costs is a property of the design that is synthesized, not
//! of the guest, so each cost is named once here with a long name, an
//! environment variable and a default rather than being a literal in the
//! datapath.

use std::string::String;

use ::clap::Parser;
use ::polyasm_format::board::{FpgaBoard, from_target};
use ::polytime_core::Result;
use ::wasm_direct_core::error::error;

/// What the Verilog machine is told about the design it emits and runs.
///
/// One struct carries both halves because they are one decision: what the
/// emitted arm costs in cycles is what the simulated design charges for it.
#[derive(Clone, Debug, PartialEq, Eq, Parser)]
#[command(next_help_heading = "Polytime Verilog machine")]
pub struct VerilogMachineOptions {
    /// How many cycles a taken transfer costs beyond the instruction itself.
    #[arg(
        long = "machine-verilog-branch-cycles",
        env = "POLYTIME_MACHINE_VERILOG_BRANCH_CYCLES",
        default_value_t = crate::consts::BRANCH_CYCLES
    )]
    pub branch_cycles: u64,

    /// How many cycles the handshake with the host costs.
    #[arg(
        long = "machine-verilog-host-call-cycles",
        env = "POLYTIME_MACHINE_VERILOG_HOST_CALL_CYCLES",
        default_value_t = crate::consts::HOST_CALL_CYCLES
    )]
    pub host_call_cycles: u64,

    /// The number this machine answers when a guest asks which one it is.
    #[arg(
        long = "machine-verilog-identity",
        env = "POLYTIME_MACHINE_VERILOG_IDENTITY",
        default_value_t = crate::consts::IDENTITY
    )]
    pub identity: u32,

    /// How many cycles one instruction takes when nothing stalls it.
    #[arg(
        long = "machine-verilog-instruction-cycles",
        env = "POLYTIME_MACHINE_VERILOG_INSTRUCTION_CYCLES",
        default_value_t = crate::consts::INSTRUCTION_CYCLES
    )]
    pub instruction_cycles: u64,

    /// How many cycles a memory port access stalls the state machine.
    ///
    /// The emitted port is registered (the address is driven on one clock and
    /// the answer taken on the next), so one stall cycle is what the emitted
    /// arm actually costs, and that is what this defaults to.
    #[arg(
        long = "machine-verilog-memory-cycles",
        env = "POLYTIME_MACHINE_VERILOG_MEMORY_CYCLES",
        default_value_t = crate::consts::MEMORY_CYCLES
    )]
    pub memory_cycles: u64,

    /// How many bits wide an address the emitted design carries.
    #[arg(
        long = "machine-verilog-address-bits",
        env = "POLYTIME_MACHINE_VERILOG_ADDRESS_BITS",
        default_value_t = crate::consts::ADDRESS_BITS
    )]
    pub address_bits: u32,

    /// What every emitted module name begins with.
    #[arg(
        long = "machine-verilog-module-prefix",
        env = "POLYTIME_MACHINE_VERILOG_MODULE_PREFIX",
        default_value = crate::consts::MODULE_PREFIX
    )]
    pub module_prefix: String,

    /// How many bits wide one register of the emitted file is.
    #[arg(
        long = "machine-verilog-register-bits",
        env = "POLYTIME_MACHINE_VERILOG_REGISTER_BITS",
        default_value_t = crate::consts::REGISTER_BITS
    )]
    pub register_bits: u32,

    /// Whether the emitted reset is asserted high.
    #[arg(
        long = "machine-verilog-reset-active-high",
        env = "POLYTIME_MACHINE_VERILOG_RESET_ACTIVE_HIGH",
        default_value_t = crate::consts::RESET_ACTIVE_HIGH,
        action = ::clap::ArgAction::Set,
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "true"
    )]
    pub reset_active_high: bool,

    /// How many bytes at the top of linear memory the guest stack may take.
    #[arg(
        long = "machine-verilog-stack-bytes",
        env = "POLYTIME_MACHINE_VERILOG_STACK_BYTES",
        default_value_t = crate::consts::STACK_BYTES
    )]
    pub stack_bytes: u64,

    /// The exact FPGA board this design is synthesized for.
    ///
    /// A generic FPGA is deliberately not a target: each board has its own
    /// clock table and mandatory atomic implementation in the shared PolyASM
    /// board ABI.
    #[arg(
        long = "machine-verilog-target",
        env = "POLYTIME_MACHINE_VERILOG_TARGET",
        default_value = crate::consts::TARGET
    )]
    pub target: String,
}

impl Default for VerilogMachineOptions {
    /// Answers what the environment says, which is what the command line
    /// would have answered had it been given nothing.
    #[inline]
    fn default() -> Self {
        Self::from_env()
    }
}

impl VerilogMachineOptions {
    /// Resolves the exact board ABI this option names.
    #[inline]
    pub fn board(&self) -> Result<&'static FpgaBoard> {
        from_target(&self.target).ok_or_else(|| {
            error!(
                InvalidInput,
                "{} is not a registered FPGA target",
                self.target
            )
        })
    }

    /// Reads every option from the environment alone.
    #[inline]
    pub fn from_env() -> Self {
        Self::parse_from([env!("CARGO_PKG_NAME")])
    }
}
