//! The two roads into this machine, held against each other row by row.
//!
//! A walk above this machine reaches the lowering two ways. It hands one
//! [`Selected`] to [`Emitter::select`] and the run to [`Emitter::finish`], or
//! it hands a directive — `emit_const`, `emit_binary`, `emit_load` and the
//! thirteen beside them — straight to the machine. `registry.rs` walks the
//! first road over the whole tag space and writes down what it refuses. That
//! census says nothing whatever about the second one.
//!
//! What that costs is already known here. `Assembler::global` refusing to
//! name a `v128` global read as a check on the directive road for as long as
//! anybody looked, and it is a cover: it is true only of a lowering that
//! touches a vector global, and twenty-one rows name the vector file in a
//! source slot and the integer file in their destination. `emit_const`
//! handed one of those wrote `i64.const` into an integer global and answered
//! a module with no vector file in it, which validates and runs. The census
//! was green throughout, because the census cannot see that road.
//!
//! So this file asks the question of both roads and holds the answers
//! together. Not "does each road work" — each road has its own tests — but
//! **does one road refuse what the other refuses**. A refusal that is the
//! target's is a fact about WebAssembly, and a fact about WebAssembly does
//! not stop being true because a caller arrived by the other door.
//!
//! # What the roads are allowed to differ about
//!
//! Two things, and both are read off the error and never off a list here.
//!
//! `Unsupported` is the target: WebAssembly has no instruction, and no road
//! may write one. Everything else — `InvalidData`, `InvalidInput` — is the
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
//! not carry the function index the module gave it. It carries no tag into
//! any directive on the list below — `emit_call` takes a record ordinal — so
//! it never reaches this walk at all.

use ::polyasm_format::{
    bank::Bank,
    executable::Opcode,
    ir::{STEP_REGISTERS, Step},
    register::named,
    transfer::calls,
};
use ::polytime_core::{Result, machine::Emitter};
use ::polytime_machine_wasm::{Selected, WasmMachine, WasmMachineOptions};
use ::wasm_direct_core::error::ErrorKind;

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
const SLOTS: [u8; STEP_REGISTERS] = [1, 2, 3, 4, 5, 6];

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
fn step_of(opcode: Opcode) -> Step {
    Step {
        opcode,
        registers: named(SLOTS),
        immediate: IMMEDIATE,
        auxiliary: 1,
        mask: MASK,
        target: (!calls(opcode)).then_some(0),
        callee: calls(opcode).then_some(0),
        pc: 0,
    }
}

/// Answers what the selection road says when it is put one opcode.
fn selected(simd: bool, opcode: Opcode) -> Result<usize> {
    let machine = Walked::new(policy(simd));
    let mut emits = [Selected::default(); 1];
    let count = machine.select(step_of(opcode), &mut emits)?;
    let mut bytes = [0_u8; CODE];
    machine.finish(&emits[..count], &mut bytes)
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

/// Puts one opcode to one directive, on a module of its own.
///
/// A module per ask, because a directive that wrote something left the arena
/// holding it and the record open over it.
fn directed(
    simd: bool,
    opcode: Opcode,
    act: fn(&mut Walked, u32) -> Result<()>,
) -> Result<()> {
    let mut machine = Box::new(Walked::new(policy(simd)));
    Emitter::open(&mut machine, 0)?;
    act(&mut machine, u32::from(opcode.tag()))
}

/// One named directive of the road, and the way to put an opcode to it.
type Directive = (&'static str, fn(&mut Walked, u32) -> Result<()>);

/// Every directive that carries a PolyASM opcode tag, named.
///
/// The whole surface of the road [`Emitter::select`] is not on. The
/// directives carrying no tag are left out because there is no opcode in them
/// to ask about, and the registers, the lane and the mask are the ones the
/// selection walk beside them fills a step with, so a difference seen below
/// is not an operand one road chose better than the other.
const DIRECTIVES: [Directive; 16] = [
    ("emit_const", |machine, operation| {
        Emitter::emit_const(machine, operation, 1, 1)
    }),
    ("emit_move", |machine, operation| {
        Emitter::emit_move(machine, operation, 1, 2)
    }),
    ("emit_select", |machine, operation| {
        Emitter::emit_select(machine, operation, 1, 2, 3, 4)
    }),
    ("emit_binary", |machine, operation| {
        Emitter::emit_binary(machine, operation, 1, 2, 3)
    }),
    ("emit_binary_constant", |machine, operation| {
        Emitter::emit_binary_constant(machine, operation, 1, 2, IMMEDIATE)
    }),
    ("emit_unary", |machine, operation| {
        Emitter::emit_unary(machine, operation, 1, 2)
    }),
    ("emit_multiply_add", |machine, operation| {
        Emitter::emit_multiply_add(machine, operation, 1, 2, 3, 4)
    }),
    ("emit_multiply_wide", |machine, operation| {
        Emitter::emit_multiply_wide(machine, operation, 1, 2, 3, 4)
    }),
    ("emit_add_wide", |machine, operation| {
        Emitter::emit_add_wide(machine, operation, 1, 2, 3, 4, 5, 6)
    }),
    ("emit_load", |machine, operation| {
        Emitter::emit_load(machine, operation, 1, 2, IMMEDIATE)
    }),
    ("emit_store", |machine, operation| {
        Emitter::emit_store(machine, operation, 1, 2, IMMEDIATE)
    }),
    ("emit_branch", |machine, operation| {
        Emitter::emit_branch(machine, operation, 1, 2, IMMEDIATE, 0)
    }),
    ("emit_atomic", |machine, operation| {
        Emitter::emit_atomic(machine, operation, 1, 2, IMMEDIATE, 3)
    }),
    ("emit_vector", |machine, operation| {
        Emitter::emit_vector(machine, operation, 1, 2, 3)
    }),
    ("emit_shuffle", |machine, operation| {
        Emitter::emit_shuffle(machine, operation, 1, 2, 3, MASK)
    }),
    ("emit_lane", |machine, operation| {
        Emitter::emit_lane(machine, operation, 1, 2, 3, 0)
    }),
];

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
    let mut written: Vec<(bool, Opcode, &str)> = Vec::new();
    let mut walked = 0_usize;
    for simd in [false, true] {
        for opcode in registry() {
            if !absent(simd, opcode) {
                continue;
            }
            walked += 1;
            for (name, act) in DIRECTIVES {
                if directed(simd, opcode, act).is_ok() {
                    written.push((simd, opcode, name));
                }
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
        "{} directives wrote a row the selection road says this target has \
         no instruction for, at (simd, opcode, directive): {written:?}",
        written.len(),
    );
}

/// Every row the selection road writes is written by some directive too.
///
/// The other half, and it is not the same claim turned around. The walk above
/// is met by a directive road that refuses everything, and a directive road
/// that refuses everything is a road no backend can emit through. This says
/// the road is there: a row one road spells, the other spells.
///
/// The rows left out are the two the selection road reaches through something
/// a directive on this list has not got. A direct call names a record and
/// `emit_call` takes the record ordinal, carrying no tag; `Nop` is written as
/// nothing at all and every directive that could carry its tag would have to
/// invent an operation for it.
#[test]
fn every_row_the_selection_road_writes_is_written_by_some_directive() {
    let mut unwritten: Vec<(bool, Opcode)> = Vec::new();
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
            if !DIRECTIVES
                .into_iter()
                .any(|(_, act)| directed(simd, opcode, act).is_ok())
            {
                unwritten.push((simd, opcode));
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
        "{} rows the selection road writes reach no directive at all, at \
         (simd, opcode): {unwritten:?}",
        unwritten.len(),
    );
}

/// The vector file is refused on both roads, under the policy that has none.
///
/// Named apart from the walk above because it is the row-by-row form of the
/// same fact and it is the one this tree has already been wrong about. The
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
        for (name, act) in DIRECTIVES {
            if directed(false, opcode, act).is_ok() {
                admitted.push((opcode, name));
            }
        }
    }
    assert!(
        walked > 200,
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
