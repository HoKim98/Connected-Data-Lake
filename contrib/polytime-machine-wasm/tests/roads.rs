//! The two roads into this machine, held against each other row by row.
//!
//! A walk above this machine reaches the lowering two ways. It hands one
//! [`Selected`] to [`Emitter::select`] and the run to [`Emitter::finish`], or
//! it hands one registry row's own method straight to the machine.
//! `registry.rs` walks the first road over the whole tag space and writes
//! down what it refuses. That census says nothing whatever about the second
//! one.
//!
//! What that costs is written down here. `Assembler::global` refusing to name
//! a `v128` global reads as a check on the directive road, and it is a cover:
//! it holds only of a lowering that touches a vector global, and twenty-one
//! rows name the vector file in a source slot and the integer file in their
//! destination. A constant written for one of those lands in an integer
//! global and answers a module with no vector file in it, which validates and
//! runs. The census stays green through all of it, because the census sees
//! one road.
//!
//! So this file asks the question of both roads and holds the answers
//! together. Not "does each road work", which each road's own tests ask, but
//! **does one road refuse what the other refuses**. A refusal that is the
//! target's is a fact about WebAssembly, and a fact about WebAssembly does
//! not stop being true because a caller arrived by the other door.
//!
//! # What the directive road is now
//!
//! One method per registry row, and no method that takes a tag. The list of
//! sixteen tag-taking directives this file used to walk is gone, and with it
//! the question of which of the sixteen wrote something: the row *is* the
//! directive, so a row that writes and a row that refuses are each one
//! answer. `common::directed` turns a tag into that row's own method by
//! walking the registry itself, so this file still asks the whole tag space
//! and still keeps no list of the instruction set beside the registry's.
//!
//! # What the roads are allowed to differ about
//!
//! Two things, and both are read off the error and never off a list here.
//!
//! `Unsupported` is the target: WebAssembly has no instruction, and no road
//! may write one. Everything else, `InvalidData` and `InvalidInput`, is the
//! shape of the operands the caller handed over, and the two roads hand over
//! different shapes by construction: a selection carries six registers, two
//! immediates and a step target, and a directive carries the three or four
//! its own name states. A row refused for the shape on one road and written
//! on the other is this file's business only insofar as the *target* refusal
//! is concerned.
//!
//! The direct call is the one row where a road and not the target refuses,
//! and it refuses on the selection road alone:
//! [`::polyasm_format::ir::Program::callee`] names the record and a step does
//! not carry the function index the module gave it. Its own method does carry
//! one — the row's `Target` operand *is* the record it enters — so the walks
//! below skip every row [`::polyasm_format::transfer::calls_direct`] names
//! and say so, rather than reading a refusal on one road as a fact about
//! WebAssembly.

use ::polyasm_format::{
    bank::{Bank, SCHEMA_SLOTS},
    executable::Opcode,
    operands::OpCode,
    register::Register,
    transfer::{calls, calls_direct},
};
use ::polytime_core::{
    Result,
    machine::{Emitter, Finishing, Selecting},
};
use ::polytime_machine_wasm::{Selected, WasmMachine, WasmMachineOptions};
use ::wasm_direct_core::error::ErrorKind;

mod common;

use crate::common::Operands;

/// The guest register file every walk here directs.
const REGISTERS: usize = 8;

/// How many instruction bytes one opcode's lowering may take.
const CODE: usize = 4096;

/// How many records one walk opens.
const RECORDS: usize = 4;

/// How many landings and transfers one record may carry.
const STEPS: usize = 64;

/// The machine every walk directs.
type Walked = WasmMachine<REGISTERS, CODE, RECORDS, STEPS>;

/// The registers a step's slots are filled with, distinct and inside the file.
const SLOTS: [Register; SCHEMA_SLOTS] = [
    Register::R1,
    Register::R2,
    Register::R3,
    Register::R4,
    Register::R5,
    Register::R6,
];

/// The immediate every step and every directive carries.
const IMMEDIATE: i64 = 1;

/// The hundred-and-twenty-eight-bit immediate every walk carries.
///
/// The identity permutation, so a shuffle refused is refused for the target.
const MASK: u128 =
    u128::from_le_bytes([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]);

/// Answers every opcode `polyasm-format` holds, in wire order.
fn registry() -> Vec<Opcode> {
    (u16::MIN..=u16::MAX).filter_map(Opcode::from_tag).collect()
}

/// The policy a walk directs, with the vector proposal as `simd` says.
fn policy(simd: bool) -> WasmMachineOptions {
    WasmMachineOptions {
        simd,
        ..WasmMachineOptions::default()
    }
}

/// Answers one step naming this opcode, filled so nothing is refused for the
/// shape of its operands.
fn step_of(opcode: Opcode) -> OpCode<'static> {
    common::instruction(opcode, carried())
}

/// Answers what the selection road says when it is put one opcode.
fn selected(simd: bool, opcode: Opcode) -> Result<usize> {
    let machine = Walked::new(policy(simd));
    let mut emits = [Selected::default(); 1];
    let opcode = step_of(opcode);
    let count = machine.select(Selecting {
        into: &mut emits,
        opcode: &opcode,
    })?;
    let mut bytes = [0_u8; CODE];
    machine.finish(Finishing {
        emits: &emits[..count],
        into: &mut bytes,
    })
}

/// Answers whether the selection road refused an opcode because WebAssembly
/// has no instruction for it, rather than because this walk's operands did
/// not suit the one it has.
///
/// The same reading `registry.rs` takes, and it is the whole of what the two
/// roads are held to: `Unsupported` is the target and everything else is the
/// step.
fn absent(simd: bool, opcode: Opcode) -> bool {
    matches!(
        selected(simd, opcode),
        Err(error) if matches!(error.kind(), ErrorKind::Unsupported)
    )
}

/// The landings a jump table is handed, which is the one this walk marks.
const ARMS: [Option<u32>; 1] = [Some(0)];

/// The operands every ask below hands whichever row it names.
///
/// One set for the whole walk, filled the way the selection beside it fills a
/// step: the registers are distinct and inside the file, the constants are
/// the same [`IMMEDIATE`] and [`MASK`], and the landing is the step this walk
/// marks. So a row refused below is refused for the target and never for an
/// operand this walk chose badly.
fn carried() -> Operands {
    Operands {
        registers: SLOTS,
        immediate: IMMEDIATE,
        word: 1,
        byte: 1,
        displacement: 1,
        mask: MASK,
        target: 0,
        site: 0,
        preserved: 0,
        arms: &ARMS,
    }
}

/// Puts one opcode to the method its own row carries, on a module of its own.
///
/// A module per ask, because a directive that wrote something left the arena
/// holding it and the record open over it.
fn directed(simd: bool, opcode: Opcode) -> Result<()> {
    let mut machine = Box::new(Walked::new(policy(simd)));
    Emitter::open(&mut machine, 0)?;
    common::directed(&mut machine, opcode, carried())
}

/// Nothing the selection road refuses for the target is written by any
/// directive.
///
/// The judge the eleventh proxy would have failed. It is asked under both
/// module policies, because the two disagree about what the target *is*:
/// under `simd` the vector file exists and only the rows WebAssembly has no
/// instruction for are absent, and without it every row naming the file is
/// absent as well. A cover that stood on one policy and not the other would
/// otherwise read as a pass.
#[test]
fn no_directive_writes_what_the_selection_road_says_this_target_has_not_got() {
    let mut written: Vec<(bool, Opcode)> = Vec::new();
    let mut walked = 0_usize;
    for simd in [false, true] {
        for opcode in registry() {
            if calls_direct(opcode) || !absent(simd, opcode) {
                continue;
            }
            walked += 1;
            if directed(simd, opcode).is_ok() {
                written.push((simd, opcode));
            }
        }
    }
    assert!(
        walked > 100,
        "the selection road calls only {walked} rows absent over two \
         policies, so this walk is asserting about almost nothing",
    );
    assert!(
        written.is_empty(),
        "{} rows were written by their own method though the selection road \
         says this target has no instruction for them, at (simd, opcode): \
         {written:?}",
        written.len(),
    );
}

/// Every row the selection road writes is written by its own method too.
///
/// The other half, and it is not the same claim turned around. The walk above
/// is met by a directive road that refuses everything, and a directive road
/// that refuses everything is a road no backend can emit through. This says
/// the road is there.
///
/// The two roads may differ about nothing. Every row of the registry declares
/// an operand list, so every row carries a method, and a row the selection
/// road writes and the method does not is a road this machine only half has.
#[test]
fn every_row_the_selection_road_writes_is_written_by_its_own_method() {
    let mut unwritten: Vec<Opcode> = Vec::new();
    let mut walked = 0_usize;
    for simd in [false, true] {
        for opcode in registry() {
            if calls(opcode) || opcode == Opcode::Nop {
                continue;
            }
            if selected(simd, opcode).is_err() {
                continue;
            }
            walked += 1;
            if directed(simd, opcode).is_ok() {
                continue;
            }
            if !unwritten.contains(&opcode) {
                unwritten.push(opcode);
            }
        }
    }
    assert!(
        walked > 100,
        "the selection road writes only {walked} rows over two policies, so \
         this walk is asserting about almost nothing",
    );
    assert!(
        unwritten.is_empty(),
        "the selection road writes {unwritten:?} and the method each of \
         those rows carries does not, and the registry declares an operand \
         list for every one of them",
    );
}

/// The vector file is refused on both roads, under the policy that has none.
///
/// Named apart from the walk above because it is the row-by-row form of the
/// same fact and it is the one this tree holds a fault of record on. The
/// walk above reads the selection road's answer and then asks the directive
/// road; this reads the registry's own bank declaration and asks *both*, so a
/// selection road that stopped refusing the vector file would not quietly
/// take this walk's question with it.
#[test]
fn both_roads_refuse_the_vector_file_a_module_without_simd_declares_none_of() {
    let mut admitted: Vec<(Opcode, &str)> = Vec::new();
    let mut walked = 0_usize;
    for opcode in registry() {
        if !opcode
            .banks()
            .slots()
            .iter()
            .flatten()
            .any(|bank| *bank == Bank::Vector)
        {
            continue;
        }
        walked += 1;
        if selected(false, opcode).is_ok() {
            admitted.push((opcode, "select"));
        }
        if directed(false, opcode).is_ok() {
            admitted.push((opcode, "the row's own method"));
        }
    }
    assert!(
        walked > 60,
        "only {walked} rows name the vector file and the registry holds far \
         more; the bank reading is wrong",
    );
    assert!(
        admitted.is_empty(),
        "{} roads wrote a row naming the vector file into a module that \
         declares no vector global: {admitted:?}",
        admitted.len(),
    );
}
