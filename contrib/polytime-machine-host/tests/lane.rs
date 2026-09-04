//! What this machine writes for one lane of a vector register.
//!
//! Thirteen rows: the vector file's own move, the six extractions that read
//! one lane into a scalar file and the six insertions that write one scalar
//! into one lane. Each carries an operand schema and a bank list in the
//! registry, so an image can hold one and a decoder advances past one, and
//! until something spelled them this machine refused all thirteen.
//!
//! # Why a census and not only the byte assertions below
//!
//! A refusal is green about every answer it never gives. A directive that
//! stops being spelled turns no assertion red where the only assertions are
//! about the ones that are, so the census prints how many of the vector rows
//! the registry declares this machine writes anything at all for, and names
//! the ones it does not. The list is the claim. A row that leaves it reddens
//! this, and so does a row that joins it.
//!
//! # Why the bytes and not only the census
//!
//! The other half. A census counts a directive that answered and says
//! nothing about *what* it wrote: a lane access emitted as a whole-register
//! copy answers, walks, and is wrong in exactly the lane the guest asked for.
//! So every one of the thirteen is emitted here and the instruction is read
//! back out of the code buffer, opcode byte, register fields and lane index,
//! against what this silicon spells for that lane width.

#![feature(macro_metavar_expr_concat)]

mod row;

use ::polyasm_format::{bank::Bank, executable::Opcode, packed::packed};
use ::polytime_core::{capability::Capabilities, machine::Emitter};
use ::polytime_machine_host::{
    NativeMachine,
    consts::UNSEATED_WINDOW,
    arch::x86_64::{Entry, FILE, FLOAT_SCRATCH as VECTOR_SCRATCH, Kind},
    options::NativeMachineOptions,
};
use ::wasm_direct_core::primitive::ShortPrimitive;

use self::row::{REGISTERS, Stand, attempted};

/// Room for one machine's code, map and pending tables.
struct Room {
    code: Vec<u8>,
    map: Vec<Entry>,
    placed: Vec<::polytime_machine_host::native::Placed>,
    pending: Vec<::polytime_machine_host::native::Pending>,
    linear: Vec<u8>,
}

impl Room {
    fn new() -> Self {
        Self {
            code: vec![0; 1 << 16],
            map: vec![Entry::EMPTY; 1 << 12],
            placed: vec![::polytime_machine_host::native::Placed::EMPTY; 64],
            pending: vec![::polytime_machine_host::native::Pending::EMPTY; 64],
            linear: Vec::new(),
        }
    }

    fn machine(&mut self) -> NativeMachine<'_, REGISTERS> {
        NativeMachine::new(
            NativeMachineOptions {
                hold_across_branch: true,
                hold_across_landing: false,
                landing_window: UNSEATED_WINDOW,
                counted_extension: false,
                indexed_add: false,
                live_write_back: true,
                preserved_bank: false,
                resident_bank: false,
                promote_frame_cell: false,
                indirect_dispatch_slot: 65,
                status_returned: 0,
                status_trapped: 1,
            },
            Capabilities::default(),
            &mut self.code,
            &mut self.map,
            &mut self.placed,
            &mut self.pending,
            &mut self.linear,
        )
    }
}

/// Answers whether the method one row is writes anything for it.
///
/// A record is opened around each, because a method called outside an open
/// record is refused for the record and not for the row, and a census run
/// that way would count every row as one this machine has not got.
fn directed(opcode: Opcode) -> bool {
    let mut room = Room::new();
    let mut machine = room.machine();
    if machine.open(0).is_err() {
        return false;
    }
    attempted(&mut machine, Stand { lane: 0 }, opcode).is_ok()
}

/// Every row the registry declares operands for and names the vector file in.
///
/// The whole tag space and not a list, because only the registry knows the
/// set. A row naming the file in **any** slot is here, which is what puts
/// `XExtractV8x16` in reach at all: that row reads a vector and writes an
/// integer, and a filter asking only about the destination would never meet
/// it.
fn declared() -> Vec<Opcode> {
    (0..=u16::MAX)
        .filter_map(Opcode::from_tag)
        .filter(|opcode| {
            opcode
                .banks()
                .slots()
                .iter()
                .any(|slot| matches!(slot, Some(Bank::Vector)))
        })
        .collect()
}

/// The thirteen this census was built to find, now the thirteen it walks.
///
/// Written down separately from the census's own answer so the census is
/// checked against something: a counting method that quietly stopped seeing
/// them would answer a shorter list and agree with itself.
const THE_LANE_ROWS: [Opcode; 13] = [
    Opcode::Vmov,
    Opcode::XExtractV8x16,
    Opcode::XExtractV16x8,
    Opcode::XExtractV32x4,
    Opcode::XExtractV64x2,
    Opcode::FExtractV32x4,
    Opcode::FExtractV64x2,
    Opcode::VInsertX8,
    Opcode::VInsertX16,
    Opcode::VInsertX32,
    Opcode::VInsertX64,
    Opcode::VInsertF32,
    Opcode::VInsertF64,
];

/// The census of what this machine writes for the vector rows the registry
/// declares.
#[test]
fn the_declared_vector_rows_this_machine_writes_nothing_for_are_these() {
    let declared = declared();
    let mut walked = Vec::new();
    let mut unwalked = Vec::new();
    for opcode in declared.iter().copied() {
        if directed(opcode) {
            walked.push(opcode);
        } else {
            unwalked.push(opcode);
        }
    }
    let census = format!(
        "census\tplace=machine-host\tdeclared={}\twalked={}\tunwalked={}",
        declared.len(),
        walked.len(),
        unwalked.len(),
    );

    for opcode in THE_LANE_ROWS {
        assert!(
            walked.contains(&opcode),
            "{opcode:?} is one of the thirteen this census exists to find and \
             this machine writes nothing for it\n{census}",
        );
    }
    assert_eq!(
        unwalked,
        [
            Opcode::VLoad128G32,
            Opcode::Vstore128LeG32,
            Opcode::Vconst128,
            Opcode::VLoad8x8SZ,
            Opcode::VLoad8x8UZ,
            Opcode::VLoad16x4LeSZ,
            Opcode::VLoad16x4LeUZ,
            Opcode::VLoad32x2LeSZ,
            Opcode::VLoad32x2LeUZ,
            Opcode::VShuffle,
            Opcode::VectorSplat8X256,
            Opcode::VectorLoadX256,
            Opcode::VectorStoreX256,
            Opcode::VectorCompareEq8X256,
            Opcode::VectorAndX256,
            Opcode::VectorOrX256,
            Opcode::VectorBitmask8X256,
            Opcode::VectorSwizzle8X256,
            Opcode::VectorShiftLeft8X256,
            Opcode::VectorShiftRightUnsigned8X256,
            Opcode::VectorShiftRightSigned8X256,
            Opcode::VectorShuffle8X256,
            Opcode::VectorSplat8X512,
            Opcode::VectorLoadX512,
            Opcode::VectorStoreX512,
            Opcode::VectorCompareEq8X512,
            Opcode::VectorAndX512,
            Opcode::VectorOrX512,
            Opcode::VectorBitmask8X512,
            Opcode::VectorSwizzle8X512,
            Opcode::VectorShiftLeft8X512,
            Opcode::VectorShiftRightUnsigned8X512,
            Opcode::VectorShiftRightSigned8X512,
            Opcode::VectorShuffle8X512,
        ],
        "the declared vector rows this machine writes nothing for are not \
         the ones written down\n{census}",
    );
}

/// One lane instruction as this machine writes it, read back out of the code.
struct Written {
    /// Whether the prefix says the instruction moves a whole quadword.
    wide: bool,
    /// Whether the two-byte escape stood ahead of the opcode.
    extended: bool,
    /// The last byte of the opcode.
    opcode: u8,
    /// The register the operand byte names in its register field.
    ///
    /// The vector register in every one of these eight: both families put the
    /// vector in the register field and the general register in the memory
    /// field, which is the reverse of what a reader expects of an extraction
    /// and is what the encoding fixes.
    vector: u8,
    /// The register the operand byte names in its memory field.
    scalar: u8,
    /// The lane index the instruction ends with.
    lane: u8,
}

/// Reads one lane instruction out of its bytes, or answers nothing.
///
/// Nothing where the bytes are some other instruction, which is what lets a
/// sweep over a whole step skip the file load and store around the lane
/// access without knowing where in the step they sit.
///
/// The register fields are read as three bits each. Every register this
/// fixture names is below eight, so the fourth bit the prefix would carry is
/// clear throughout, and reading it would be reading a bit no assertion here
/// can move.
fn written(bytes: &[u8]) -> Option<Written> {
    let mut at = 0;
    if bytes.get(at).copied()? != 0x66 {
        return None;
    }
    at = at.checked_add(1)?;
    let mut wide = false;
    if let Some(prefix) =
        bytes.get(at).copied().filter(|byte| byte & 0xf0 == 0x40)
    {
        wide = prefix & 0x08 != 0;
        at = at.checked_add(1)?;
    }
    if bytes.get(at).copied()? != 0x0f {
        return None;
    }
    at = at.checked_add(1)?;
    let second = bytes.get(at).copied()?;
    let extended = second == 0x3a;
    at = at.checked_add(1)?;
    let opcode = match extended {
        true => {
            let held = bytes.get(at).copied()?;
            at = at.checked_add(1)?;
            held
        }
        false => second,
    };
    let operands = bytes.get(at).copied()?;
    at = at.checked_add(1)?;
    Some(Written {
        wide,
        extended,
        opcode,
        vector: (operands >> 3) & 7,
        scalar: operands & 7,
        lane: bytes.get(at).copied()?,
    })
}

/// Answers the bytes of one instruction the map placed.
fn bytes_of<'a>(
    machine: &'a NativeMachine<'_, REGISTERS>,
    entry: &Entry,
) -> &'a [u8] {
    let at = entry.offset.to_usize();
    machine
        .code()
        .get(at..at.saturating_add(usize::from(entry.length)))
        .expect("an instruction the map places outside the code")
}

/// Emits one lane row alone in a record and answers what it wrote.
fn emitted(opcode: Opcode, lane: u8) -> (Vec<Written>, Vec<Kind>) {
    let mut room = Room::new();
    let mut machine = room.machine();
    machine.open(0).expect("a record that will not open");
    attempted(&mut machine, Stand { lane }, opcode)
        .expect("a lane access this machine spells");
    machine.emit_Ret().expect("a return");
    machine.close().expect("a record that will not close");
    let instructions =
        machine.instructions(0).expect("no such record").to_vec();
    let read = instructions
        .iter()
        .filter_map(|entry| written(bytes_of(&machine, entry)))
        .collect();
    let kinds = instructions.iter().map(|entry| entry.kind).collect();
    (read, kinds)
}

/// What this silicon spells for one lane of one width, in each direction.
///
/// Read against the registry's own geometry rather than against the opcode's
/// name: the width comes from
/// [`::polyasm_format::packed::Lane::bytes`] and the direction from the bank
/// the registry declares for the first slot.
fn expected(opcode: Opcode) -> (bool, bool, u8) {
    let lane =
        packed(opcode).expect("a lane row declares the lane it indexes");
    let writes =
        matches!(opcode.banks().slots().first(), Some(Some(Bank::Vector)));
    match (writes, lane.bytes) {
        (false, 1) => (false, true, 0x14),
        (false, 2) => (false, true, 0x15),
        (false, 4) => (false, true, 0x16),
        (false, 8) => (true, true, 0x16),
        (true, 1) => (false, true, 0x20),
        (true, 2) => (false, false, 0xc4),
        (true, 4) => (false, true, 0x22),
        (true, 8) => (true, true, 0x22),
        (_, other) => panic!("{opcode:?} names a lane of {other} bytes"),
    }
}

/// Every one of the twelve lane rows writes the instruction its width names.
///
/// The whole set and every lane of each, because an emitter that wrote the
/// lane it was handed for one row and lane zero for the rest would pass a
/// fixture asking about one. The instruction is located by what it is and
/// never by its place in the step: the file load ahead of it and the file
/// store behind it are the same two instructions every whole-register step
/// of this machine begins and ends with, and a lane row that grew one more
/// would move every assertion counted by position.
#[test]
fn every_lane_row_writes_the_instruction_its_own_width_names() {
    for opcode in THE_LANE_ROWS {
        let Some(shape) = packed(opcode) else {
            continue;
        };
        let (wide, extended, byte) = expected(opcode);
        for index in 0..shape.lanes {
            let (read, _kinds) = emitted(opcode, index);
            let named = index;
            let found: Vec<&Written> = read
                .iter()
                .filter(|held| {
                    held.opcode == byte && held.extended == extended
                })
                .collect();

            assert_eq!(
                found.len(),
                1,
                "{opcode:?} at lane {index} wrote {} instructions of the \
                 family its width names",
                found.len(),
            );
            for held in found {
                assert_eq!(
                    held.lane, named,
                    "{opcode:?} wrote lane {} where it was handed {index}",
                    held.lane,
                );
                assert_eq!(
                    held.wide, wide,
                    "{opcode:?} wrote a width its lane does not name",
                );
                assert_eq!(
                    held.vector, VECTOR_SCRATCH,
                    "{opcode:?} named a vector host register the file load \
                     ahead of it did not fill",
                );
                assert_ne!(
                    held.scalar, FILE,
                    "{opcode:?} named the register file's own base as the \
                     scalar half of a lane access",
                );
            }
        }
    }
}

/// A lane index at or past the count the register holds is refused.
///
/// The index arrives as the guest's own byte and the encoding this machine
/// writes would take its low bits: a sixteenth lane of a register holding
/// sixteen would be written as lane zero, which is an answer to a question
/// the guest did not ask. So it is refused, and the refusal is what this
/// asks for.
#[test]
fn a_lane_index_past_the_count_the_register_holds_is_refused() {
    for opcode in THE_LANE_ROWS {
        let Some(shape) = packed(opcode) else {
            continue;
        };
        let mut room = Room::new();
        let mut machine = room.machine();
        machine.open(0).expect("a record that will not open");

        assert!(
            attempted(&mut machine, Stand { lane: shape.lanes }, opcode)
                .is_err(),
            "{opcode:?} wrote lane {} of a register that holds {}",
            shape.lanes,
            shape.lanes,
        );
    }
}

/// The vector file's own move carries a whole register and touches no
/// general one.
///
/// `Vmov` names two registers of the vector file and nothing else, and this
/// machine's file lives in memory, so the move is one whole-register load and
/// one whole-register store. What this exists to refuse is the reading that
/// was there before: the move directive read the integer cache whatever file
/// the registry named, so a vector move copied the integer register numbered
/// the same.
///
/// # Why the instruction and not the kind it was recorded under
///
/// The kinds are what the machine says it is writing. An integer move
/// through the register cache is recorded under the same `FileLoad` and
/// `FileStore` a whole-vector move is, so a fixture reading the kinds alone
/// is green for both — which is what this one answered while the vector arm
/// was switched off. The bytes are what it wrote: an unprefixed `0f 10` and
/// `0f 11` move sixteen bytes, and the integer file's own move is one byte of
/// opcode that is neither.
#[test]
fn the_vector_files_own_move_carries_a_whole_register() {
    let mut room = Room::new();
    let mut machine = room.machine();
    machine.open(0).expect("a record that will not open");
    attempted(&mut machine, Stand { lane: 0 }, Opcode::Vmov)
        .expect("the vector file's own move");
    machine.emit_Ret().expect("a return");
    machine.close().expect("a record that will not close");
    let instructions =
        machine.instructions(0).expect("no such record").to_vec();
    let moved: Vec<u8> = instructions
        .iter()
        .filter_map(|entry| whole_vector(bytes_of(&machine, entry)))
        .collect();
    let kinds: Vec<Kind> =
        instructions.iter().map(|entry| entry.kind).collect();

    assert_eq!(
        moved,
        [0x10, 0x11],
        "the vector move wrote instructions recorded as {kinds:?} and none \
         of them moves a whole vector",
    );
}

/// Answers the opcode byte where the bytes are an unprefixed whole-vector
/// move, and nothing otherwise.
///
/// The absence of a prefix is half the claim. `0f 10` moves sixteen bytes on
/// its own, `66 0f 10` and `f3 0f 10` and `f2 0f 10` are three other
/// instructions moving one lane apiece, and only the bare form is what a
/// whole register costs.
fn whole_vector(bytes: &[u8]) -> Option<u8> {
    let mut at = 0;
    if bytes
        .get(at)
        .copied()
        .is_some_and(|byte| matches!(byte, 0x66 | 0xf2 | 0xf3))
    {
        return None;
    }
    if bytes.get(at).copied().is_some_and(|byte| byte & 0xf0 == 0x40) {
        at = at.checked_add(1)?;
    }
    if bytes.get(at).copied()? != 0x0f {
        return None;
    }
    at = at.checked_add(1)?;
    bytes
        .get(at)
        .copied()
        .filter(|byte| matches!(byte, 0x10 | 0x11))
}
