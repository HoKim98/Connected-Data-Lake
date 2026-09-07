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

use ::polyasm_format::{
    decode_container, decode_sections,
    executable::{Opcode, decode as decode_executable, instructions},
    ir::Program,
};
use ::polytime_backend_interpret::{
    Environment, InterpretBackend, Reach, Result,
};
use ::polytime_core::{
    capability::{Capabilities, Windows},
    environment::Calling,
    portable::{
        abi::REGISTER_SET_WIDTH,
        link::{Linkable, link},
    },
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

/// An address LLVM folded to one symbol stepped by the distance between two,
/// which is the shape the guest's own allocator reaches its heap by.
const FOLDED_SYMBOL_DIFFERENCE: &str =
    include_str!("fixtures/folded-symbol-difference.ll");

/// The same folding where the two symbols do not cancel, so the address names
/// two relocations and no single one holds it.
const FOLDED_SYMBOLS_THAT_DO_NOT_CANCEL: &str =
    include_str!("fixtures/folded-symbols-that-do-not-cancel.ll");

/// The same folding over the two names the linker places the heap between,
/// which are records holding no bytes at all.
const FOLDED_HEAP_BOUNDARY: &str =
    include_str!("fixtures/folded-heap-boundary.ll");

/// A tag compared against a constant narrower than a register.
///
/// LLVM spells a byte's constant signed, so the tag `255` is written `-1`,
/// and a value narrower than a register reaches one through a row that names
/// its width and leaves nothing above it. A constant answered at the whole
/// register's width therefore stands as `0xffffffff` beside a loaded
/// `0x000000ff`, every equality between the two answers false, and the arm
/// the program never wrote is the arm that runs.
///
/// That is not a corner. It is what put a null in `regex`'s builder: a niche
/// tag read `0xff`, the two arms that answer "nothing here" were both passed
/// over, and the arm below them cloned a reference count through a pointer
/// the frame never held. Both regex stages fell on the same atomic add at
/// guest address nought.
const NARROW_CONSTANT_TAGS: &str =
    include_str!("fixtures/narrow-constant-tags.ll");

/// Switch arms whose constants exercise both immediate widths, the wide
/// fallback, and a taken edge that has to enter through a phi landing.
const SWITCH_IMMEDIATE: &str = include_str!("fixtures/switch-immediate.ll");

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
    fn call(&mut self, _calling: Calling<'_>) -> Result<usize> {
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
    link(Linkable {
        sections: &sections,
        header: view.header(),
        heap_end: None,
    })
    .expect("the image links")
    .data
}

/// Lowers one scenario, enters the named record, and answers register zero.
///
/// Every judgement whose body the interpreter walks reaches this, and a run
/// it will not walk is a failure here: the one row that stands unwalked is
/// named by [`judged`] and by nothing else, so a body that begins to reach it
/// turns this red rather than quietly answering nothing.
fn answered(source: &str, entry: &str, arguments: &[u64]) -> u64 {
    match judged(source, entry, arguments) {
        Some(held) => held,
        None => panic!(
            "{entry} opens its frame with a row no machine here walks yet"
        ),
    }
}

/// What one judgement answers, or nothing where the run reached that row.
///
/// A body that calls anything opens its frame with `PushFrameSave`, and the
/// interpreter beside this refuses that row rather than performing it. A
/// refusal reaches no answer at all, so a judgement over such a body has
/// nothing to compare and would stand red for a reason that is not its own,
/// which is what keeps every other answer in this file from being read.
///
/// This is an isolation and never an exemption, and it is written so that it
/// cannot become one. The record is asked whether it actually names the row,
/// so a run refused for any other reason is still a failure and still red.
/// And the moment a machine walks the row the run stands, the answer is
/// `Some`, and every judgement below compares it again with nothing here
/// changed: the isolation lifts itself and no one has to remember it.
fn judged(source: &str, entry: &str, arguments: &[u64]) -> Option<u64> {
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
    match backend.perform::<Lent>(&program, Reach::Loaded, &mut lent) {
        Ok(_) => Some(lent.registers[0]),
        Err(error) => {
            assert!(
                framed(&program, entry).contains(&Opcode::PushFrameSave),
                "the run stands: {error:?}"
            );
            None
        }
    }
}

/// Every framed instruction of one record in an emitted image.
///
/// What [`judged`] asks before it calls a refusal an isolation: the row it
/// stands aside for has to be one the record actually names, and this is
/// where that is read off the emitted bytes rather than believed.
fn framed<P: Program>(program: &P, entry: &str) -> Vec<Opcode> {
    let image = Program::encoded(program)
        .expect("the program carries its own encoding")
        .to_vec();
    let view = decode_container(&image).expect("the image is a container");
    let sections =
        decode_sections(view.payload()).expect("the image has a section table");
    for section in &sections {
        let Ok(decoded) = decode_executable(section) else {
            continue;
        };
        for function in decoded.functions() {
            if function.name() != entry {
                continue;
            }
            let held = instructions(function.code(), function.code_size())
                .expect("the record frames");
            return held.map(|frame| frame.opcode()).collect();
        }
    }
    panic!("the image defines no record named {entry}");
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
        let Some(answered) =
            judged(NARROW_UNSIGNED_MULTIPLY, "product", &[left, right])
        else {
            continue;
        };
        let expected = (left * right) & NARROW_MASK;
        assert_eq!(
            answered & NARROW_MASK,
            expected,
            "{left} times {right} is {expected} in thirty-two bits"
        );
    }
}

#[test]
fn immediate_switch_arms_choose_the_same_answers_as_llvm() {
    for (entry, cases) in [
        (
            "switch_i32",
            &[
                (7_u64, 7_u64),
                (1000, 1000),
                (u32::MAX.into(), u64::MAX),
                (8, 55),
            ][..],
        ),
        (
            "switch_i8",
            &[(7_u64, 7_u64), (u8::MAX.into(), 255), (8, 55)][..],
        ),
        (
            "switch_i64",
            &[(7_u64, 7_u64), (1000, 1000), (2_147_483_648, 33), (8, 55)][..],
        ),
        ("switch_phi", &[(7_u64, 77_u64), (1000, 77), (8, 99)][..]),
    ] {
        for (argument, expected) in cases {
            assert_eq!(
                answered(SWITCH_IMMEDIATE, entry, &[*argument]),
                *expected,
                "{entry}({argument})"
            );
        }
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
        let Some(answered) =
            judged(NARROW_UNSIGNED_MULTIPLY, "overflowed", &[left, right])
        else {
            continue;
        };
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

/// The first four bytes `@high` holds, as the word a load answers.
const HIGH_FIRST_WORD: u64 = 0x1413_1211;

/// The next four, which is `@high` stepped by a word.
const HIGH_SECOND_WORD: u64 = 0x1817_1615;

/// The second word of `@low`, which a difference walked the other way reaches.
const LOW_SECOND_WORD: u64 = 0x0807_0605;

/// An address folded to one symbol plus the distance between two is that
/// symbol.
///
/// The guest's own allocator reaches its heap this way: LLVM writes
/// `heap-base + (heap-end - heap-base)` and never folds the two names away,
/// because only the linker knows either. A selection that reads the index as
/// a sum of names lowers every body that allocates, which is the whole
/// allocator and everything that calls it.
#[test]
fn an_address_folded_to_one_symbol_and_a_difference_is_that_symbol() {
    assert_eq!(
        answered(FOLDED_SYMBOL_DIFFERENCE, "through_a_symbol_difference", &[])
            & NARROW_MASK,
        HIGH_FIRST_WORD,
        "`@low` stepped by `@high - @low` is `@high`"
    );
}

#[test]
fn an_address_folded_to_a_difference_and_a_step_is_stepped_from_there() {
    assert_eq!(
        answered(
            FOLDED_SYMBOL_DIFFERENCE,
            "through_a_symbol_difference_and_a_step",
            &[]
        ) & NARROW_MASK,
        HIGH_SECOND_WORD,
        "`@high` stepped by four is `@high`'s second word"
    );

    assert_eq!(
        answered(
            FOLDED_SYMBOL_DIFFERENCE,
            "through_a_reversed_difference_and_a_step",
            &[]
        ) & NARROW_MASK,
        LOW_SECOND_WORD,
        "`@high` stepped by `@low - @high` and four is `@low`'s second word"
    );
}

/// A displacement behind a symbol is still that symbol's.
///
/// The guest's own allocator writes its heap's footer this way: the address
/// is `heap-end` less a fixed number of bytes, and a relocation carries an
/// unsigned displacement, so a lowering that only ever adds refuses the whole
/// allocator over a negative number.
#[test]
fn a_symbol_stepped_back_reaches_the_bytes_before_it() {
    assert_eq!(
        answered(
            FOLDED_SYMBOL_DIFFERENCE,
            "stepping_back_leaves_the_symbol_alone",
            &[]
        ) & NARROW_MASK,
        HIGH_FIRST_WORD,
        "a write four bytes behind `@high` is no write to `@high`"
    );

    assert_eq!(
        answered(
            FOLDED_SYMBOL_DIFFERENCE,
            "stepping_back_reads_what_it_wrote",
            &[]
        ) & NARROW_MASK,
        NARROW_MASK,
        "the same address behind `@high` reads back the bytes it holds"
    );
}

#[test]
fn a_symbol_subtracted_from_itself_leaves_the_symbol_it_was_added_to() {
    assert_eq!(
        answered(
            FOLDED_SYMBOL_DIFFERENCE,
            "through_a_symbol_that_cancels_itself",
            &[]
        ) & NARROW_MASK,
        HIGH_FIRST_WORD,
        "`@high` stepped by `@low - @low` is `@high`"
    );
}

/// Whether one record of a module lowers and the image it makes verifies.
fn lowers(source: &str, entry: &str) -> bool {
    let mut options = LlvmFrontendOptions::default();
    options.entry = entry.into();
    options.opt_level = 0;
    options.stub_unlowerable = false;
    LlvmFrontend::new(options)
        .translate(source.as_bytes())
        .is_ok()
}

/// A displacement from a heap boundary is an instruction and not a relocation.
///
/// The two names the linker places the heap between are records holding no
/// bytes, and a relocation's displacement has to sit inside the record it
/// names. So an address a few bytes either side of one is stepped by an
/// instruction: carrying it in the relocation makes an image that does not
/// verify, which refuses the whole guest and not one record of it.
#[test]
fn a_displacement_from_a_heap_boundary_still_makes_an_image_that_verifies() {
    for entry in [
        "at_the_heap_extent",
        "past_the_heap_extent",
        "behind_the_heap_extent",
        "past_the_heap_base",
    ] {
        assert!(
            lowers(FOLDED_HEAP_BOUNDARY, entry),
            "{entry} names a boundary the image can carry"
        );
    }
}

#[test]
fn a_byte_equals_the_constant_llvm_spells_signed() {
    for held in [0_u64, 1, 0x7f, 0x80, 0xfe, 0xff, 0x1ff, 0xffff_ff00] {
        let tag = held & 0xff;
        for (entry, expected) in [
            ("byte_is_all_ones", u64::from(tag == 0xff)),
            ("byte_is_not_all_ones", u64::from(tag != 0xff)),
            ("byte_is_the_one_below", u64::from(tag == 0xfe)),
            ("byte_read_from_memory_is_all_ones", u64::from(tag == 0xff)),
        ] {
            let Some(answered) = judged(NARROW_CONSTANT_TAGS, entry, &[held])
            else {
                continue;
            };
            assert_eq!(
                answered, expected,
                "{entry} of {held:#x} reads the byte {tag:#x}"
            );
        }
    }
}

#[test]
fn a_short_and_a_word_equal_the_constant_llvm_spells_signed() {
    for held in [0_u64, 1, 0x7fff, 0x8000, 0xfffe, 0xffff, 0xffff_ffff] {
        for (entry, expected) in [
            ("short_is_all_ones", u64::from(held & 0xffff == 0xffff)),
            (
                "word_is_all_ones",
                u64::from(held & 0xffff_ffff == 0xffff_ffff),
            ),
        ] {
            let Some(answered) = judged(NARROW_CONSTANT_TAGS, entry, &[held])
            else {
                continue;
            };
            assert_eq!(
                answered, expected,
                "{entry} of {held:#x} answers what LLVM's own arithmetic does"
            );
        }
    }
}

#[test]
fn an_address_naming_two_symbols_that_do_not_cancel_is_refused() {
    let mut options = LlvmFrontendOptions::default();
    options.entry = "two_symbols_added".into();
    options.opt_level = 0;
    options.stub_unlowerable = false;

    assert!(
        LlvmFrontend::new(options)
            .translate(FOLDED_SYMBOLS_THAT_DO_NOT_CANCEL.as_bytes())
            .is_err(),
        "one relocation carries one symbol, and this address names two"
    );
}
