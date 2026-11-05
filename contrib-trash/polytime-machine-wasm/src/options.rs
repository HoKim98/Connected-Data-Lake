//! Every choice this machine lets a caller make.
//!
//! One of them decides what the module *is* rather than how it is written.
//! The address width chooses between `wasm32` and `wasm64`, which are two
//! architectures rather than one with a flag: a sixty-four-bit memory is a
//! different limits encoding, a different operand type on every access, and a
//! different answer from
//! [`::polytime_core::capability::Capabilities::pointer_width`].
//!
//! One more decides what the module *contains*. The vector file is `v128`
//! globals, and an engine without the simd proposal fails to load a module
//! that declares one, taking every record in it down along with the vector
//! steps. So the switch picks which of two modules is written, and it is off
//! for an engine without the simd proposal alone.
//!
//! There is deliberately no switch for the atomic proposal. Exact atomic rows
//! are always threads-proposal instructions and
//! [`::polytime_core::capability::Capabilities`] reports their sequential
//! ordering; a policy flag that silently weakened the same PolyASM bytecode
//! would make two modules with different memory semantics.
//!
//! Every option is a number or a flag: a machine allocates nothing, and the
//! few strings the format needs are constants. Every option is a field of
//! [`crate::WasmMachine`]; this module holds the view of them the lowering
//! reads.

use crate::consts::{
    PAGE_BYTES_WIDE, REGISTER_BANKS, REGISTER_BANKS_NARROW,
    REGISTER_BANKS_VECTOR, REGISTER_BANKS_VECTOR_NARROW, WIDE_ADDRESS_BITS,
};

/// The policy one WebAssembly emission is asked for, lent from the fields of
/// [`crate::WasmMachine`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct WasmMachineOptions {
    /// How wide an address the module is written against.
    pub(crate) address_bits: u32,

    /// Whether every record is exported under its ordinal.
    pub(crate) export_records: bool,

    /// Bytes of linear memory the module declares.
    pub(crate) linear_bytes: u64,

    /// Whether the module declares a vector file and spells vector steps.
    pub(crate) simd: bool,

    /// Lowest address the guest stack pointer names.
    pub(crate) stack_base: u64,

    /// Bytes of stack above that base.
    pub(crate) stack_bytes: u64,
}

impl WasmMachineOptions {
    /// Whether an address is a sixty-four-bit value on the operand stack.
    #[inline]
    pub(crate) const fn wide(&self) -> bool {
        self.address_bits == WIDE_ADDRESS_BITS
    }

    /// How many banks of globals the module declares.
    ///
    /// Two without the vector file and three with it, and the number is read
    /// here rather than counted at each site so that the global the stack
    /// pointer sits in and the count the global section declares agree. A
    /// body indexing an undeclared global makes the engine fail the module
    /// whole.
    #[inline]
    pub(crate) const fn banks(&self) -> u64 {
        if self.simd {
            REGISTER_BANKS_VECTOR
        } else {
            REGISTER_BANKS
        }
    }

    /// The same count in the width a global index carries.
    #[inline]
    pub(crate) const fn banks_narrow(&self) -> u32 {
        if self.simd {
            REGISTER_BANKS_VECTOR_NARROW
        } else {
            REGISTER_BANKS_NARROW
        }
    }

    /// How many pages the declared memory holds.
    #[inline]
    pub(crate) const fn pages(&self) -> u64 {
        self.linear_bytes.div_ceil(PAGE_BYTES_WIDE)
    }
}
