//! Every choice this machine lets a caller make.
//!
//! One of them decides what the module *is* rather than how it is written.
//! The address width chooses between `wasm32` and `wasm64`, which are two
//! architectures and not one with a flag: a sixty-four-bit memory is a
//! different limits encoding, a different operand type on every access, and a
//! different answer from
//! [`::polytime_core::capability::Capabilities::pointer_width`].
//!
//! One more decides what the module *contains*. The vector file is `v128`
//! globals, and a module that declares one is refused whole by an engine
//! without the simd proposal, taking every record in it down and not only the
//! vector steps. So the switch is not "write vector instructions or refuse
//! them"; it is which of two modules is written, and it is off only for an
//! engine that predates a proposal finished in 2021.
//!
//! There is deliberately no switch for the atomic proposal. Exact atomic rows
//! are always threads-proposal instructions and
//! [`::polytime_core::capability::Capabilities`] reports their sequential
//! ordering; a policy flag that silently weakened the same PolyASM bytecode
//! would make two modules with different memory semantics.
//!
//! Nothing here is a name or a path: a machine may not allocate, so every
//! option is a number or a flag and the few strings the format needs are
//! constants.

use ::clap::Parser;
use ::std::string::String;

use crate::consts::{
    ADDRESS_BITS, LINEAR_BYTES, PAGE_BYTES_WIDE, REGISTER_BANKS,
    REGISTER_BANKS_NARROW, REGISTER_BANKS_VECTOR, REGISTER_BANKS_VECTOR_NARROW,
    STACK_BASE, STACK_BYTES, WIDE_ADDRESS_BITS,
};

/// The policy one WebAssembly emission is asked for.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Parser)]
#[command(next_help_heading = "Polytime WebAssembly machine")]
pub struct WasmMachineOptions {
    /// How wide an address the module is written against.
    ///
    /// Thirty-two is `wasm32` and sixty-four is `wasm64`. Nothing else is a
    /// WebAssembly architecture, so any other answer is refused rather than
    /// rounded.
    #[arg(
        long = "machine-wasm-address-bits",
        env = "POLYTIME_MACHINE_WASM_ADDRESS_BITS",
        default_value_t = ADDRESS_BITS
    )]
    pub address_bits: u32,

    /// Whether every record is exported under its ordinal.
    ///
    /// The runtime that instantiates this module has to reach the record a
    /// run begins at, and an export is the only handle a module offers.
    #[arg(
        long = "machine-wasm-export-records",
        env = "POLYTIME_MACHINE_WASM_EXPORT_RECORDS",
        default_value = "true",
        action = ::clap::ArgAction::Set
    )]
    pub export_records: bool,

    /// Bytes of linear memory the module declares.
    ///
    /// Rounded up to whole pages when the memory is declared, because
    /// [`PAGE_BYTES`] is the only granularity the format has.
    #[arg(
        long = "machine-wasm-linear-bytes",
        env = "POLYTIME_MACHINE_WASM_LINEAR_BYTES",
        default_value_t = LINEAR_BYTES
    )]
    pub linear_bytes: u64,

    /// Whether the module declares a vector file and spells vector steps.
    ///
    /// On by default. `simd128` is part of the language and not a
    /// proposal and every engine in general use carries it, and
    /// PolyASM's own vector instruction set is one this target spells
    /// one-for-one: a splat, a byte compare, an and, an or, a bitmask, a
    /// swizzle, three shifts and a shuffle are twelve steps and twelve
    /// instructions.
    ///
    /// Turning it off is not a policy about what to emit, it is a different
    /// module. The vector file is `v128` globals, and an engine without the
    /// proposal refuses a module declaring one *whole*, so a body that never
    /// touched a vector would fail to load beside one that did. That is why
    /// the option exists at all rather than the machine simply spelling what
    /// the format has.
    #[arg(
        long = "machine-wasm-simd",
        env = "POLYTIME_MACHINE_WASM_SIMD",
        default_value = "true",
        action = ::clap::ArgAction::Set
    )]
    pub simd: bool,

    /// Lowest address the guest stack pointer may name.
    #[arg(
        long = "machine-wasm-stack-base",
        env = "POLYTIME_MACHINE_WASM_STACK_BASE",
        default_value_t = STACK_BASE
    )]
    pub stack_base: u64,

    /// Bytes of stack above that base.
    ///
    /// The guest stack lives in the same linear memory as everything else,
    /// because WebAssembly gives a module no second address space to put it
    /// in: the value stack is the engine's and holds no guest data.
    #[arg(
        long = "machine-wasm-stack-bytes",
        env = "POLYTIME_MACHINE_WASM_STACK_BYTES",
        default_value_t = STACK_BYTES
    )]
    pub stack_bytes: u64,
}

impl Default for WasmMachineOptions {
    /// Answers what the environment says, which is what the command line
    /// would have answered had it been given nothing.
    #[inline]
    fn default() -> Self {
        Self::from_env()
    }
}

impl WasmMachineOptions {
    /// Reads every option from the environment alone.
    #[inline]
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "wasm_machine_from_env",
        level = tracing::Level::INFO,
        skip(),
    ))]
    pub fn from_env() -> Self {
        Self::parse_from([env!("CARGO_PKG_NAME")])
    }

    /// The policy that writes a `wasm32` module.
    #[inline]
    pub const fn wasm32() -> Self {
        Self {
            address_bits: ADDRESS_BITS,
            export_records: true,
            linear_bytes: LINEAR_BYTES,
            simd: true,
            stack_base: STACK_BASE,
            stack_bytes: STACK_BYTES,
        }
    }

    /// The policy that writes a `wasm64` module.
    #[inline]
    pub const fn wasm64() -> Self {
        Self {
            address_bits: WIDE_ADDRESS_BITS,
            ..Self::wasm32()
        }
    }

    /// Whether an address is a sixty-four-bit value on the operand stack.
    #[inline]
    pub const fn wide(&self) -> bool {
        self.address_bits == WIDE_ADDRESS_BITS
    }

    /// How many banks of globals the module declares.
    ///
    /// Two without the vector file and three with it, and the number is read
    /// here rather than counted at each site so that the global the stack
    /// pointer sits in and the count the global section declares cannot come
    /// to disagree. A body indexing a global the module did not declare is a
    /// module a validator refuses whole.
    #[inline]
    pub const fn banks(&self) -> u64 {
        if self.simd {
            REGISTER_BANKS_VECTOR
        } else {
            REGISTER_BANKS
        }
    }

    /// The same count in the width a global index carries.
    #[inline]
    pub const fn banks_narrow(&self) -> u32 {
        if self.simd {
            REGISTER_BANKS_VECTOR_NARROW
        } else {
            REGISTER_BANKS_NARROW
        }
    }

    /// How many pages the declared memory holds.
    #[inline]
    pub const fn pages(&self) -> u64 {
        self.linear_bytes.div_ceil(PAGE_BYTES_WIDE)
    }
}
