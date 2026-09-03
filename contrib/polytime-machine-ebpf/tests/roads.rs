//! The two roads into this machine, held against each other row by row.
//!
//! A walk above this machine reaches the lowering two ways. It hands one
//! [`Selected`] to [`Emitter::select`] and the run to [`Emitter::finish`], or
//! it hands a directive (`emit_const`, `emit_binary`, `emit_load` and the
//! thirteen beside them) straight to the machine. `registry.rs` walks the
//! first road over the whole tag space and writes down every refusal with the
//! reason. That census says nothing whatever about the second road.
//!
//! What that costs shows on the WebAssembly machine first and takes the same
//! shape here. `emit_const` there reads the destination register file and
//! writes a constant for every row that has a destination, so a big-endian
//! atomic add handed to it comes out a constant and the module validates.
//! This machine's `emit_const` asks [`::polytime_machine_ebpf::select`] for
//! the file and nothing else, which is the same question and the same cover:
//! eBPF has one register file, so *every* row this target spells and several
//! hundred it does not name the integer file and pass.
//!
//! So this file asks the question of both roads and holds the answers
//! together. Not "does each road work", which `registry.rs`, `emission.rs`
//! and the fixtures beside them ask, but **does one road refuse what the
//! other refuses**. A refusal that is the target's is a fact about eBPF, and
//! a fact about eBPF stays true whichever door a caller arrives by.
//!
//! # What the roads are allowed to differ about
//!
//! Two things, and both are read off the error and never off a list here.
//!
//! `Unsupported` is the target: eBPF has no instruction, and no road may
//! write one. Everything else, `InvalidData` and `InvalidInput`, is the shape
//! of the operands the caller handed over, and the two roads hand over
//! different shapes by construction: a selection carries six registers, two
//! immediates and a step target, and a directive carries the three or four
//! its own name states.
//!
//! The direct call is the one row where a road and not the target refuses,
//! and it refuses on the selection road alone, for the reason `registry.rs`
//! writes down: a selection has no relocation channel to defer the callee's
//! displacement through. It carries no tag into any directive on the list
//! below, because `emit_call` takes a record ordinal, so it never reaches
//! this walk.

use ::polyasm_format::{
    executable::Opcode,
    ir::{STEP_REGISTERS, Step},
    place::{self, Placement},
    register::named,
    transfer::calls,
};
use ::polytime_core::{Result, machine::Emitter};
use ::polytime_machine_ebpf::{
    BpfMachine, BpfMachineOptions, INSTRUCTION_BYTES, Selected,
};
use ::wasm_direct_core::{error::ErrorKind, primitive::SignedPrimitive};

/// The guest register file every walk here directs.
///
/// Eight, which is the width `registry.rs` beside this file directs: it
/// leaves eBPF registers above the guest's own file to stage a left operand
/// in, so a refusal seen here is the instruction set's and not the allocator
/// running out of room.
const REGISTERS: usize = 8;

/// How many instruction slots one opcode's lowering may take.
const ARENA: usize = 256;

/// The machine every walk directs.
type Walked = BpfMachine<REGISTERS, ARENA>;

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
fn selected(opcode: Opcode) -> Result<usize> {
    let machine = Walked::new(BpfMachineOptions::default());
    let mut emits = [Selected::default(); 1];
    let count = Emitter::select(&machine, step_of(opcode), &mut emits)?;
    let mut bytes = [0_u8; ARENA * INSTRUCTION_BYTES];
    Emitter::finish(&machine, &emits[..count], &mut bytes)
}

/// Answers whether the selection road refused an opcode because eBPF has no
/// instruction for it, rather than because this walk's operands did not suit
/// the one it has.
///
/// The same reading `registry.rs` takes, and it is the whole of what the two
/// roads are held to: `Unsupported` is the target and everything else is the
/// step.
fn absent(opcode: Opcode) -> bool {
    matches!(
        selected(opcode),
        Err(error) if matches!(error.kind(), ErrorKind::Unsupported)
    )
}

/// Puts one opcode to one directive, on a record of its own.
///
/// A machine per ask, because a directive that wrote something left the arena
/// holding it and the record open over it.
fn directed(
    opcode: Opcode,
    act: fn(&mut Walked, u32) -> Result<()>,
) -> Result<()> {
    let mut machine = Box::new(Walked::new(BpfMachineOptions::default()));
    Emitter::open(&mut machine, 0)?;
    act(&mut machine, u32::from(opcode.tag()))
}

/// One named directive of the road, and the way to put an opcode to it.
type Directive = (&'static str, fn(&mut Walked, u32) -> Result<()>);

/// The value `emit_const` is handed for one opcode tag.
///
/// Two rows of the registry name their value in the opcode and carry no field
/// for one, and a directive handed some other number for either of them is
/// directing a row that does not exist. The registry answers which, so this
/// walk hands `Xone` a one without knowing that it is `Xone`.
fn placed(operation: u32) -> u128 {
    match u16::try_from(operation).ok().and_then(Opcode::from_tag) {
        Some(opcode) => match place::placement(opcode) {
            Some(Placement::Opcode(named)) => named,
            _ => u128::from(IMMEDIATE.to_unsigned()),
        },
        None => u128::from(IMMEDIATE.to_unsigned()),
    }
}

/// Every directive that carries a PolyASM opcode tag, named.
///
/// The whole surface of the road [`Emitter::select`] is not on. The
/// directives carrying no tag are left out because there is no opcode in them
/// to ask about, and the registers, the lane and the mask are the ones a
/// selection walk fills a step with, so a difference seen below is not an
/// operand one road chose better than the other.
const DIRECTIVES: [Directive; 16] = [
    ("emit_const", |machine, operation| {
        Emitter::emit_const(machine, operation, 1, placed(operation))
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
/// The judge the census could not be. Every row `registry.rs` writes down as
/// a refusal eBPF's own instruction set produced is put to all sixteen
/// directives, and a directive that wrote one of them wrote an instruction
/// this target has not got.
#[test]
fn no_directive_writes_what_the_selection_road_says_this_target_has_not_got() {
    let mut written: Vec<(Opcode, &str)> = Vec::new();
    let mut walked = 0_usize;
    for opcode in registry() {
        if !absent(opcode) {
            continue;
        }
        walked += 1;
        for (name, act) in DIRECTIVES {
            if directed(opcode, act).is_ok() {
                written.push((opcode, name));
            }
        }
    }
    assert!(
        walked > 100,
        "the selection road calls only {walked} rows absent, so this walk is \
         asserting about almost nothing",
    );
    assert!(
        written.is_empty(),
        "{} directives wrote a row the selection road says this target has \
         no instruction for, at (opcode, directive): {written:?}",
        written.len(),
    );
}

/// The rows the selection road writes that no directive above can carry.
///
/// Every one of them is written by a directive that takes no opcode tag, so
/// there is no tag to put to the list above and the question this file asks
/// cannot be asked of them. They are named, and the walk below is held to
/// this exact list rather than to it being empty, because a row that stops
/// being written by any directive would otherwise read the same as a row no
/// directive ever spells.
///
/// `Ret` is `emit_return`, which takes nothing. `Jump` is `emit_jump`, which
/// takes the step it reaches. `Trap` is `emit_trap`, which takes a kind and a
/// program counter. The frame rows are `emit_frame_open` and
/// `emit_frame_close`, which take a width and a saved-register mask. `XmovFp`
/// is `emit_frame_pointer`, which takes the register to write; it is spelled
/// like a move and is not one, because what it reads is a site of the machine
/// and not a register the guest ever wrote.
///
/// `Nop` is not here because it is skipped: it is written as nothing at all,
/// and a directive handed its tag would have to invent an operation for it.
///
/// Two of the six frame rows are not here either, and it is this walk's shape
/// and not the machine's. `PopFrameRestore` and `StackFree32` release frame
/// bytes, this machine holds the frame it has reserved, and a walk that puts
/// one row on its own reserved none, so both are refused before the question
/// this file asks is reached. They join the list the moment the walk directs
/// a reservation first, which is what `emission.rs` beside this file does.
const TAG_FREE: [Opcode; 8] = [
    Opcode::Ret,
    Opcode::Jump,
    Opcode::PushFrame,
    Opcode::PopFrame,
    Opcode::PushFrameSave,
    Opcode::StackAlloc32,
    Opcode::Trap,
    Opcode::XmovFp,
];

/// Every row the selection road writes is written by some directive too.
///
/// The other half, and it is not the same claim turned around. The walk above
/// is met by a directive road that refuses everything, and a directive road
/// that refuses everything is a road no backend can emit through. This says
/// the road is there: a row one road spells, the other spells, apart from the
/// rows [`TAG_FREE`] names and states the reason for.
#[test]
fn every_row_the_selection_road_writes_is_written_by_some_directive() {
    let mut unwritten: Vec<Opcode> = Vec::new();
    let mut walked = 0_usize;
    for opcode in registry() {
        if calls(opcode) || opcode == Opcode::Nop {
            continue;
        }
        if selected(opcode).is_err() {
            continue;
        }
        walked += 1;
        if DIRECTIVES
            .into_iter()
            .any(|(_, act)| directed(opcode, act).is_ok())
        {
            continue;
        }
        unwritten.push(opcode);
    }
    assert!(
        walked > 100,
        "the selection road writes only {walked} rows, so this walk is \
         asserting about almost nothing",
    );
    assert_eq!(
        unwritten,
        Vec::from(TAG_FREE),
        "the rows the selection road writes and no directive carries are not \
         the ones written down as reached by a tag-free directive",
    );
}

/// Neither road places the constant a relocation resolved.
///
/// Named apart from the walks above because it is the one constant row whose
/// value is not in the step, and both roads reached it by asking a question
/// about the register file instead. `Xpcadd` holds the address the linker
/// resolved in the field a branch spends on a landing, and it names the
/// integer file exactly as `Xconst64` does, so a road reading the file alone
/// answers the two the same way and places whatever number it found.
#[test]
fn neither_road_places_the_address_a_relocation_resolved() {
    let placing: Vec<&str> = registry()
        .into_iter()
        .filter(|opcode| {
            matches!(place::placement(*opcode), Some(Placement::Relocation))
        })
        .flat_map(|opcode| {
            let mut roads: Vec<&str> = Vec::new();
            if selected(opcode).is_ok() {
                roads.push("select");
            }
            for (name, act) in DIRECTIVES {
                if directed(opcode, act).is_ok() {
                    roads.push(name);
                }
            }
            roads
        })
        .collect();
    assert!(
        placing.is_empty(),
        "{} roads placed an address of the linked image into a register of a \
         program that names no such address: {placing:?}",
        placing.len(),
    );
}
