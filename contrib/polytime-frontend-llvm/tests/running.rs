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

use ::polyasm_format::{decode_container, decode_sections, ir::Program};
use ::polytime_backend_interpret::{
    Environment, InterpretBackend, Reach, Result,
};
use ::polytime_core::{
    capability::{Capabilities, Windows},
    portable::{abi::REGISTER_SET_WIDTH, link::link},
};
use ::polytime_frontend_llvm::{
    Frontend, LlvmFrontend, options::LlvmFrontendOptions,
};
use ::wasm_direct_core::primitive::Primitive as _;

/// A narrow unsigned multiplication and the overflow flag beside it.
const NARROW_UNSIGNED_MULTIPLY: &str =
    include_str!("fixtures/narrow-unsigned-multiply.ll");

/// A struct holding a struct, built and taken apart a field at a time.
const NESTED_AGGREGATE: &str = include_str!("fixtures/nested-aggregate.ll");

/// A constant this guest reads out of its own image.
const DATA_STRUCT: &str = include_str!("fixtures/data-struct.ll");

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

/// Answers the bytes a loader places in guest memory before a run.
///
/// A body reading a constant reads it out of guest memory, and the memory a
/// run is lent begins blank, so a fixture naming a constant answers zero
/// wherever the loader would have put its bytes. The real path places them:
/// `polytime` hands `LinkedImage::data` to `Memory::new` before a guest takes
/// a step. This walks the same path so a run here is lent what a run there is
/// lent.
fn linked_data<P: Program>(program: &P) -> Vec<u8> {
    let bytes = Program::encoded(program)
        .expect("the program carries its own encoding")
        .to_vec();
    let view = decode_container(&bytes).expect("the container decodes");
    let sections =
        decode_sections(view.payload()).expect("the section table decodes");
    link(&sections, view.header(), None)
        .expect("the image links")
        .data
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
    let placed = linked_data(&program);
    assert!(
        placed.len() <= STACK_BASE.try_to_usize().unwrap_or(0),
        "a fixture's constants reach the stack this run lends"
    );
    match lent.linear.get_mut(..placed.len()) {
        Some(window) => window.copy_from_slice(&placed),
        None => panic!("a fixture's constants outgrow the lent memory"),
    }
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

#[test]
fn a_nested_field_is_the_one_the_index_path_names() {
    for (a, b, c) in [
        (0_u64, 0_u64, 0_u64),
        (1, 2, 3),
        (0x1111_1111, 0x2222_2222, 0x3333_3333_4444_4444),
    ] {
        assert_eq!(
            answered(NESTED_AGGREGATE, "tail", &[a, b, c]),
            c,
            "the outer field sits after the inner struct, not inside it"
        );
        assert_eq!(
            answered(NESTED_AGGREGATE, "deep", &[a, b, c]) & NARROW_MASK,
            b,
            "the path `0, 1` names the inner struct's second field"
        );
        assert_eq!(
            answered(NESTED_AGGREGATE, "whole", &[a, b, c]) & NARROW_MASK,
            b,
            "selecting the inner struct and then its field reaches the same \
             register the path does"
        );
    }
}

#[test]
fn a_nested_field_is_replaced_where_the_index_path_names() {
    for (a, b, c) in [
        (0_u64, 0_u64, 0_u64),
        (1, 2, 3),
        (0x1111_1111, 0x2222_2222, 0x3333_3333_4444_4444),
    ] {
        assert_eq!(
            answered(NESTED_AGGREGATE, "replaced", &[a, b, c]) & NARROW_MASK,
            a,
            "an insertion at `0, 1` overwrites the field that path names"
        );
    }
}

/// A constant the image carries is the constant the guest reads.
///
/// `second` reads the second field of a constant struct out of its own image,
/// so the number it answers is decided by what the loader placed in guest
/// memory and by the displacement the lowering gave the load. A run lent blank
/// memory answers zero here whatever the lowering did, which is what kept this
/// whole class of bodies out of every judgement in this crate.
#[test]
fn a_constant_the_image_carries_is_the_one_the_guest_reads() {
    assert_eq!(
        answered(DATA_STRUCT, "second", &[]) & NARROW_MASK,
        66051,
        "the second field of `@pair` is the number the fixture wrote down"
    );
}
