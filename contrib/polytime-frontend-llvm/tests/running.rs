//! What a lowered body computes, run rather than read.
//!
//! Every other test here asks the emitted bytes what shape they came out in. A
//! shape assertion cannot tell a correct sequence from a plausible one, so this
//! asks the only question that can: the body is stepped against concrete inputs
//! and the answer it leaves is compared with the answer the source language
//! defines. Nothing here is a measurement (the interpreter is the slowest way
//! this tree runs a guest), so nothing here can pass because the machine is
//! quiet.

#![feature(const_trait_impl)]

use ::polytime_backend_interpret::{
    Environment, InterpretBackend, Reach, Result,
};
use ::polytime_core::{
    capability::{Capabilities, Windows},
    portable::abi::REGISTER_SET_WIDTH,
};
use ::polytime_frontend_llvm::{
    Frontend, LlvmFrontend, options::LlvmFrontendOptions,
};
use ::wasm_direct_core::primitive::Primitive as _;

/// A narrow unsigned multiplication and the overflow flag beside it.
const NARROW_UNSIGNED_MULTIPLY: &str =
    include_str!("fixtures/narrow-unsigned-multiply.ll");

/// Bytes of linear memory a run is lent.
const LINEAR_WIDTH: u64 = 4096;

/// The same count, as the length of the array that holds it.
///
/// Derived rather than restated, so the memory lent and the memory declared
/// cannot drift apart. A width no `usize` holds leaves no memory at all,
/// which refuses every access rather than lending some other amount.
const LINEAR: usize = match LINEAR_WIDTH.try_to_usize() {
    Some(bytes) => bytes,
    None => 0,
};

/// Where the guest stack sits inside that memory.
const STACK_BASE: u64 = 2048;

/// Bytes of stack above that base.
const STACK_BYTES: u64 = 1024;

/// The widest access a run is allowed to make.
const WIDEST_ACCESS: u32 = 8;

/// Every bit a thirty-two-bit answer occupies in the register holding it.
const NARROW_MASK: u64 = 0xffff_ffff;

/// Read-only bytes a run is lent, which is none: no fixture holds a constant.
const READ_ONLY_BYTES: u64 = 0;

/// Frames a run may nest, which the interpreter reads from its own options.
const CALL_DEPTH_LIMIT: u32 = 0;

/// What entering a record answers when nothing had to be done to enter it.
const ENTERED_UNCHANGED: u32 = 0;

/// How many values a host call leaves behind, which is none: none is reached.
const NO_ANSWERS: usize = 0;

/// The state one run is handed, and the whole of what it is handed.
#[derive(Clone, Debug)]
struct Lent {
    linear: [u8; LINEAR],
    registers: [u64; REGISTER_SET_WIDTH],
}

impl Default for Lent {
    /// Lends zeroed memory and a zeroed file, which is where a run begins.
    fn default() -> Self {
        Self {
            linear: [0; LINEAR],
            registers: [0; REGISTER_SET_WIDTH],
        }
    }
}

impl Environment for Lent {
    /// Declares the memory, the stack and the widest access this lends.
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            windows: Windows {
                linear_bytes: LINEAR_WIDTH,
                stack_base: STACK_BASE,
                stack_bytes: STACK_BYTES,
                read_only_bytes: READ_ONLY_BYTES,
                max_access_bytes: WIDEST_ACCESS,
                call_depth_limit: Some(CALL_DEPTH_LIMIT),
            },
            ..Capabilities::default()
        }
    }

    /// Answers the memory a guest addresses.
    fn linear(&mut self) -> &mut [u8] {
        &mut self.linear
    }

    /// Answers the register file a guest holds its values in.
    fn registers(&mut self) -> &mut [u64] {
        &mut self.registers
    }

    /// Enters every record where it stands, ordering no relocation.
    fn enter(&mut self, _record: u32) -> Result<u32> {
        Ok(ENTERED_UNCHANGED)
    }

    /// Answers nothing, because no fixture here reaches the host.
    fn call(
        &mut self,
        _ordinal: u32,
        _arguments: &[u64],
        _answers: &mut [u64],
    ) -> Result<usize> {
        Ok(NO_ANSWERS)
    }
}

/// Lowers one scenario, enters the named record, and answers register zero.
fn answered(source: &str, entry: &str, arguments: &[u64]) -> u64 {
    let mut options = LlvmFrontendOptions::default();
    options.entry = entry.into();
    options.opt_level = 0;
    let frontend = LlvmFrontend::new(options);
    let program = frontend
        .translate(source.as_bytes())
        .expect("the scenario lowers");
    let mut lent = Lent::default();
    for (index, held) in arguments.iter().enumerate() {
        lent.registers[index] = *held;
    }
    let backend = InterpretBackend::default();
    backend
        .perform::<Lent>(&program, Reach::Loaded, &mut lent)
        .expect("the run stands");
    lent.registers[0]
}

#[test]
fn a_narrow_unsigned_product_is_the_low_half_of_the_wide_one() {
    for (left, right) in [
        (0u64, 0u64),
        (1, 1),
        (3, 7),
        (0xffff, 0xffff),
        (0xffff_ffff, 2),
    ] {
        let answered =
            answered(NARROW_UNSIGNED_MULTIPLY, "product", &[left, right]);
        let expected = (left * right) & NARROW_MASK;
        assert_eq!(
            answered & NARROW_MASK,
            expected,
            "{left} times {right} is {expected} in thirty-two bits"
        );
    }
}

#[test]
fn a_narrow_unsigned_multiply_says_it_overflowed_exactly_when_it_did() {
    for (left, right) in [
        (0u64, 0u64),
        (1, 1),
        (0xffff, 0xffff),
        (0x1_0000, 0x1_0000),
        (0xffff_ffff, 1),
        (0xffff_ffff, 2),
        (0x8000_0000, 2),
        (0x8000_0000, 1),
        (0xffff_ffff, 0xffff_ffff),
    ] {
        let answered =
            answered(NARROW_UNSIGNED_MULTIPLY, "overflowed", &[left, right]);
        let expected = u64::from(left * right > NARROW_MASK);
        assert_eq!(
            answered,
            expected,
            "{left} times {right} overflows thirty-two bits: {}",
            expected == 1
        );
    }
}
