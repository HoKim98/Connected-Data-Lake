//! What the compiling machine is supposed to have emitted.
//!
//! Handed over from `contrib/polytime-backend-jit/tests/emission.rs`, where
//! these assertions are made about that backend's own output before
//! emission is ruled to be the machine's work. What changed in the move is
//! that the directives are written here rather than walked out of PolyASM by
//! a backend, so what is being tested is this machine and nothing else.
//!
//! Nothing here times anything. Every assertion reads the map this machine
//! carries of its own instructions, and where a claim is about a byte it
//! reads the byte at the offset the map names.

use ::polyasm_format::executable::Opcode;
use ::polyasm_format::saved;
use ::polyasm_format::fault::Refusal;
use ::polytime_core::{
    Result,
    capability::Capabilities,
    machine::{Emitter, Trapped},
};
use ::polytime_machine_host::{
    NativeMachine,
    consts::UNSEATED_WINDOW,
    arch::x86_64::{Entry, FILE, GUEST_STACK_POINTER, HELD, Kind, MEMORY},
    native::SAVES_NOTHING,
    native::{Entered, Pending, Placed, shuffle_masks},
    options::NativeMachineOptions,
};
use ::wasm_direct_core::primitive::{Primitive, ShortPrimitive};

const REGISTERS: usize = 32;

struct Room {
    code: Vec<u8>,
    map: Vec<Entry>,
    placed: Vec<Placed>,
    pending: Vec<Pending>,
    linear: Vec<u8>,
}

impl Room {
    fn new() -> Self {
        Self {
            code: vec![0; 1 << 16],
            map: vec![Entry::EMPTY; 1 << 12],
            placed: vec![Placed::EMPTY; 64],
            pending: vec![Pending::EMPTY; 64],
            linear: Vec::new(),
        }
    }

    fn machine(
        &mut self,
        capabilities: Capabilities,
    ) -> NativeMachine<'_, REGISTERS> {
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
            capabilities,
            &mut self.code,
            &mut self.map,
            &mut self.placed,
            &mut self.pending,
            &mut self.linear,
        )
    }
}

fn kinds(machine: &NativeMachine<'_, REGISTERS>, record: u32) -> Vec<Kind> {
    machine
        .instructions(record)
        .expect("no such record")
        .iter()
        .map(|entry| entry.kind)
        .collect()
}

/// Answers the bytes of one instruction the map placed.
///
/// The map is consulted for *where* an instruction begins and for nothing
/// else. What the instruction is, and which registers it names, is read from
/// the code, because the rest of the entry is what the machine said it is
/// writing rather than what it wrote.
fn bytes_of<'a>(
    machine: &'a NativeMachine<'_, REGISTERS>,
    entry: &Entry,
) -> &'a [u8] {
    let at = entry.offset.to_usize();
    machine
        .code()
        .get(at..at + usize::from(entry.length))
        .expect("an instruction the map places outside the code")
}

/// One decoded instruction prefix, operand byte and register pair.
///
/// It decodes exactly the form this machine writes a register-to-register
/// operation in: an optional wide prefix, one opcode byte, and one operand
/// byte naming two registers directly.
struct Decoded {
    /// The register the operand byte names in its register field.
    register: u8,
    /// The register the operand byte names in its memory field.
    base: u8,
    /// The opcode byte.
    opcode: u8,
    /// The displacement that followed, where the form carried one.
    displacement: i32,
    /// Whether the prefix says the instruction means the whole register.
    ///
    /// Read out of the prefix like the two register bits beside it, and
    /// carried rather than dropped: the width is the whole of what tells a
    /// narrow comparison from a wide one, and a test that wanted it was
    /// reading the first byte of the instruction and comparing it against a
    /// number of its own.
    wide: bool,
}

/// Answers nothing for an instruction that names no registers.
///
/// A push, a pop, a return and the illegal instruction are one or two bytes
/// with no operand byte at all, and a sweep over a whole record meets them. An
/// `Option` is what lets a sweep skip them without a decoder that invents
/// fields for them.
fn decode(bytes: &[u8]) -> Option<Decoded> {
    let mut index = 0;
    let mut wide = 0;
    let mut register_high = 0;
    let mut base_high = 0;
    while let Some(&byte) = bytes.get(index) {
        if byte & 0xf0 != 0x40 {
            break;
        }
        wide = (byte >> 3) & 1;
        register_high = (byte >> 2) & 1;
        base_high = byte & 1;
        index += 1;
    }
    let opcode = *bytes.get(index)?;
    let operands = *bytes.get(index + 1)?;
    let mode = operands >> 6;
    let displacement = match mode {
        0b01 => {
            let held = *bytes.get(index + 2)?;
            i32::from(i8::from_le_bytes([held]))
        }
        0b10 => {
            let at = index + 2;
            let held: [u8; 4] = bytes
                .get(at..at + 4)
                .and_then(|slice| slice.try_into().ok())?;
            i32::from_le_bytes(held)
        }
        _ => 0,
    };
    Some(Decoded {
        register: ((operands >> 3) & 7) | (register_high << 3),
        base: (operands & 7) | (base_high << 3),
        opcode,
        displacement,
        wide: wide == 1,
    })
}

/// Answers the first instruction of one step whose bytes satisfy a test.
///
/// Located by what the instruction *is* rather than by its place in the step,
/// so a directive that grows an instruction (the depth a framed body spends,
/// for one) does not move every assertion about the others.
fn found_in<'a>(
    machine: &'a NativeMachine<'_, REGISTERS>,
    step: &'a [Entry],
    test: impl Fn(&Decoded) -> bool,
) -> Decoded {
    step.iter()
        .find_map(|entry| decode(bytes_of(machine, entry)).filter(&test))
        .expect("no instruction of this step is the one described")
}

/// Answers which slot of the register file one instruction addresses.
///
/// Absent where the instruction does not address the file at all, which is
/// what tells a store into the file apart from a store through a guest
/// pointer that happens to name the same number.
fn file_slot(decoded: &Decoded) -> Option<u8> {
    if decoded.base != ::polytime_machine_host::arch::x86_64::FILE {
        return None;
    }
    let word = i32::from(::polytime_machine_host::arch::x86_64::WORD_BYTES);
    u8::try_from(decoded.displacement / word).ok()
}

/// Counts what one record's emitted bytes actually do with the frame register.
///
/// Byte-level and per body, which is the pair that makes the count mean
/// something: `push %rbp`, `pop %rbp` and `ret` are one byte each and nothing
/// else begins with them, and the illegal instruction that ends a refusing
/// body is the two that follow it.
fn frame_counts(
    machine: &NativeMachine<'_, REGISTERS>,
    record: u32,
) -> (usize, usize, usize, usize) {
    let mut borrowed = 0;
    let mut returned = 0;
    let mut answers = 0;
    let mut refusals = 0;
    for entry in machine.instructions(record).expect("no such record") {
        let at = entry.offset.to_usize();
        match machine.code().get(at) {
            Some(0x55) => borrowed += 1,
            Some(0x5d) => returned += 1,
            Some(0xc3) => answers += 1,
            Some(0x0f) if machine.code().get(at + 1) == Some(&0x0b) => {
                refusals += 1
            }
            _ => {}
        }
    }
    (borrowed, returned, answers, refusals)
}

fn occurrences(
    machine: &NativeMachine<'_, REGISTERS>,
    record: u32,
    kind: Kind,
) -> usize {
    kinds(machine, record)
        .into_iter()
        .filter(|found| *found == kind)
        .count()
}

/// Directs the shape `copy-one-word` leaves the passes as: two constants, one
/// load, one move and one store, with no frame anything can address.
fn copy_eight(machine: &mut NativeMachine<'_, REGISTERS>) {
    machine.open(0).expect("a record that will not open");
    machine.emit_Xconst64(1, 4096).expect("a constant");
    machine.emit_Xconst64(2, 65536).expect("a constant");
    machine.emit_XLoad64LeO32(3, 1, 0).expect("a load");
    machine.emit_Xmov(4, 3).expect("a move");
    machine.emit_XStore64LeO32(4, 2, 0).expect("a store");
    machine.emit_Ret().expect("a return");
    machine.close().expect("a record that will not close");
}

/// Directs the shape `copy-one-word-in-loop` leaves the passes as: a guard at
/// the top, a landing, a body, and one branch at the bottom that reaches back.
fn copy_eight_repeated(machine: &mut NativeMachine<'_, REGISTERS>) {
    machine.open(0).expect("a record that will not open");
    machine.emit_Xconst64(1, 4096).expect("a constant");
    machine.emit_Xconst64(5, 0).expect("a constant");
    machine.emit_Xconst64(6, 1000).expect("a constant");
    machine.emit_BrIfXulteq64(6, 5, 7).expect("a guard");
    machine.emit_label(4).expect("a landing");
    machine.emit_XLoad64LeO32(3, 1, 0).expect("a load");
    machine.emit_XStore64LeO32(3, 1, 8).expect("a store");
    machine.emit_Xconst64(7, 1).expect("a constant");
    machine.emit_Xadd64(5, 5, 7).expect("an add");
    machine.emit_BrIfXult64(5, 6, 4).expect("a backedge");
    machine.emit_Ret().expect("a return");
    machine.close().expect("a record that will not close");
}

/// Directs a body that names more registers than the widest budget holds, so
/// that how many are held decides how much traffic the file takes.
fn pressured(machine: &mut NativeMachine<'_, REGISTERS>) {
    machine.open(0).expect("a record that will not open");
    for register in 1..=7_u8 {
        machine
            .emit_Xconst64(register, i64::from(register))
            .expect("a constant");
    }
    for register in 1..=7_u8 {
        machine
            .emit_Xadd64(register, register, 1)
            .expect("an add");
    }
    for register in (1..=7_u8).rev() {
        machine
            .emit_Xadd64(register, 1, register)
            .expect("an add");
    }
    machine.emit_Ret().expect("a return");
    machine.close().expect("a record that will not close");
}

fn traffic(machine: &NativeMachine<'_, REGISTERS>) -> usize {
    machine
        .map()
        .iter()
        .filter(|entry| matches!(entry.kind, Kind::FileLoad | Kind::FileStore))
        .count()
}

#[test]
fn a_body_that_enters_nothing_is_emitted_with_no_prologue() {
    let mut room = Room::new();
    let mut machine = room.machine(Capabilities::NATIVE);
    copy_eight(&mut machine);

    assert_eq!(occurrences(&machine, 0, Kind::Prologue), 0);
    assert_eq!(occurrences(&machine, 0, Kind::Epilogue), 0);
    assert!(!machine.record(0).expect("no such record").frame);
    assert_ne!(
        machine.body(0).expect("no such record")[0],
        0x55,
        "a body that owes its caller nothing pushed a frame anyway",
    );
}

#[test]
fn a_register_the_body_wrote_first_is_never_fetched() {
    let mut room = Room::new();
    let mut machine = room.machine(Capabilities::NATIVE);
    copy_eight(&mut machine);

    assert_eq!(
        occurrences(&machine, 0, Kind::FileLoad),
        0,
        "every register this body reads it wrote first",
    );
    assert_eq!(occurrences(&machine, 0, Kind::MemoryLoad), 1);
    assert_eq!(occurrences(&machine, 0, Kind::MemoryStore), 1);
}

/// The slot is read out of the instruction's displacement and not out of the
/// name the machine filed beside it. Two writes to one slot are one slot
/// overwritten whatever the two are called.
#[test]
fn no_register_is_written_back_twice_in_one_run() {
    let mut room = Room::new();
    let mut machine = room.machine(Capabilities::NATIVE);
    copy_eight(&mut machine);

    let mut written: Vec<u8> = machine
        .instructions(0)
        .expect("no such record")
        .iter()
        .filter_map(|entry| {
            let decoded = decode(bytes_of(&machine, entry))?;
            (decoded.opcode == 0x89)
                .then(|| file_slot(&decoded))
                .flatten()
        })
        .collect();
    let before = written.len();
    written.sort_unstable();
    written.dedup();
    assert_eq!(before, written.len(), "a register is spilled twice");
}

/// The one bit that separates writing a register back from reading it again
/// is the opcode's, and nothing above the bytes carries it: a landing that
/// emitted a load where a store belongs files the same entry.
#[test]
fn a_landing_writes_every_held_register_back() {
    let mut room = Room::new();
    let mut machine = room.machine(Capabilities::NATIVE);

    machine.open(0).expect("a record that will not open");
    machine
        .emit_Xconst64(1, 7)
        .expect("a constant");
    let before = machine.map().len();
    machine.emit_label(1).expect("a landing");
    let after = machine.map().len();
    machine.emit_Ret().expect("a return");
    machine.close().expect("a record that will not close");

    assert_eq!(
        after - before,
        1,
        "a landing left a register held across something that reaches it",
    );
    let landing = decode(bytes_of(&machine, &machine.map()[before]))
        .expect("a write-back names registers");
    assert_eq!(
        landing.opcode, 0x89,
        "a landing writes the held register back and does not read it",
    );
    assert_eq!(
        file_slot(&landing),
        Some(1),
        "and the slot it writes is the register that is held",
    );
}

#[test]
fn a_turn_reaches_back_once_and_never_jumps() {
    let mut room = Room::new();
    let mut machine = room.machine(Capabilities::NATIVE);
    copy_eight_repeated(&mut machine);

    assert_eq!(occurrences(&machine, 0, Kind::Jump), 0, "no jump in a turn");
    let backward = machine
        .instructions(0)
        .expect("no such record")
        .iter()
        .filter(|entry| {
            matches!(entry.kind, Kind::Branch | Kind::Jump)
                && entry.distance().is_some_and(|distance| distance < 0)
        })
        .count();
    assert_eq!(backward, 1, "exactly one way back, and it tests");
}

/// The fetch is counted by the displacement the instruction carries, so a
/// fetch of a different slot cannot be filed under this one.
#[test]
fn a_turn_fetches_its_counter_from_the_file_exactly_once() {
    let mut room = Room::new();
    let mut machine = room.machine(Capabilities::NATIVE);
    copy_eight_repeated(&mut machine);

    let fetched = machine
        .instructions(0)
        .expect("no such record")
        .iter()
        .filter(|entry| {
            decode(bytes_of(&machine, entry)).is_some_and(|decoded| {
                decoded.opcode == 0x8b && file_slot(&decoded) == Some(5)
            })
        })
        .count();
    assert_eq!(fetched, 1, "the counter is fetched once a use, not a turn");
}

#[test]
fn every_transfer_lands_on_an_instruction() {
    let mut room = Room::new();
    let mut machine = room.machine(Capabilities::NATIVE);
    copy_eight_repeated(&mut machine);

    let entries: Vec<Entry> =
        machine.instructions(0).expect("no such record").to_vec();
    let starts: Vec<u32> = entries.iter().map(|entry| entry.offset).collect();
    for entry in &entries {
        if !matches!(entry.kind, Kind::Branch | Kind::Jump) {
            continue;
        }
        let landed = i64::from(entry.offset)
            + i64::from(entry.length)
            + i64::from(entry.distance().expect("a transfer with no distance"));
        let landed = u32::try_from(landed).expect("a transfer left the body");
        assert!(
            starts.contains(&landed),
            "a transfer landed between instructions",
        );
    }
}

#[test]
fn every_instruction_begins_with_the_byte_its_kind_writes() {
    let mut room = Room::new();
    let mut machine = room.machine(Capabilities::NATIVE);
    copy_eight_repeated(&mut machine);
    let code = machine.code().to_vec();

    for entry in machine.instructions(0).expect("no such record") {
        let at = entry.offset.to_usize();
        let bytes = &code[at..at + entry.length.to_usize()];
        match entry.kind {
            Kind::Return => assert_eq!(bytes, [0xc3]),
            Kind::Trap => assert_eq!(bytes, [0x0f, 0x0b]),
            Kind::Jump => assert_eq!(bytes[0], 0xe9),
            Kind::DirectCall => assert_eq!(bytes[0], 0xe8),
            Kind::Branch => {
                assert_eq!(bytes[0], 0x0f);
                assert!((0x80..0x90).contains(&bytes[1]));
            }
            Kind::IndirectCall => {
                assert_eq!(bytes[0], 0xff);
                assert_eq!(bytes[1] >> 3 & 7, 2);
            }
            Kind::Prologue => assert!(bytes[0] == 0x55 || bytes[0] == 0x48),
            _ => {}
        }
    }
}

/// The register a guest frame is cut from.
///
/// PolyASM's own stack pointer, read from the specification rather than
/// restated: the whole of what the two tests below defend is that a frame
/// comes out of *this* register and not out of the host's stack, so naming it
/// any other way would let the two drift apart and the tests still pass.
fn guest_stack_pointer() -> u8 {
    ::polyasm_format::executable::STACK_POINTER
        .try_to_u8()
        .expect("PolyASM names a stack pointer a register byte can hold")
}

/// Answers the instructions one directed step becomes.
fn step_of(
    machine: &NativeMachine<'_, REGISTERS>,
    record: u32,
    step: u32,
) -> Vec<Entry> {
    machine
        .instructions(record)
        .expect("no such record")
        .iter()
        .filter(|entry| entry.step == step)
        .copied()
        .collect()
}

/// A guest frame is cut from the guest stack pointer, and stood before it is
/// cut.
///
/// Two facts, and neither is a count of bytes. The frame this machine opens is
/// the *guest's*: it is fetched out of the register file, stood up, and the
/// reservation is arithmetic on that same register. The host stack is not moved
/// at all, which is why one prologue instruction stands where a host frame
/// takes two, the second one moving a stack this frame never comes from. And
/// the order is fetch, stand, cut: a body that reserves before it stands
/// addresses a frame that is not yet its own.
///
/// The registers are read from the bytes. `Entry::names` is what the caller
/// tells `close` it is writing, so comparing it against the same constant the
/// machine is built from compares two constants and passes whatever the
/// emitted instruction addresses.
#[test]
fn a_guest_frame_is_cut_from_the_guest_stack_pointer() {
    let mut room = Room::new();
    let mut machine = room.machine(Capabilities::NATIVE);
    let stack = guest_stack_pointer();

    machine.open(0).expect("a record that will not open");
    machine
        .emit_PushFrameSave(16, SAVES_NOTHING)
        .expect("a frame");
    machine.emit_XmovFp(9).expect("a frame pointer");
    machine
        .emit_PopFrameRestore(16, SAVES_NOTHING)
        .expect("a frame");
    machine.emit_Ret().expect("a return");
    machine.close().expect("a record that will not close");

    assert!(machine.record(0).expect("no such record").frame);

    let opened = step_of(&machine, 0, 0);
    assert_eq!(
        opened.first().map(|entry| entry.kind),
        Some(Kind::Prologue),
        "a body that stands a frame borrows the frame register first",
    );
    let fetch = found_in(&machine, &opened, |held| {
        held.opcode == 0x8b && file_slot(held) == Some(stack)
    });
    assert_eq!(
        fetch.base,
        ::polytime_machine_host::arch::x86_64::FILE,
        "the frame is fetched out of the register file",
    );
    assert_eq!(
        fetch.displacement,
        i32::from(stack)
            * i32::from(::polytime_machine_host::arch::x86_64::WORD_BYTES),
        "the slot it is fetched from is the guest stack pointer's",
    );
    let stood = found_in(&machine, &opened, |held| {
        held.opcode == 0x89
            && held.base == ::polytime_machine_host::arch::x86_64::FRAME
    });
    assert_eq!(
        stood.base,
        ::polytime_machine_host::arch::x86_64::FRAME,
        "the frame register is what is written",
    );
    assert_eq!(
        stood.register, fetch.register,
        "what is written into it is the register the guest stack pointer is \
         just fetched into",
    );

    assert_eq!(
        step_of(&machine, 0, 1)
            .iter()
            .map(|entry| entry.kind)
            .collect::<Vec<Kind>>(),
        [Kind::Move],
        "reading the frame pointer is one move",
    );

    let closed = step_of(&machine, 0, 2);
    assert_eq!(
        closed.iter().map(|entry| entry.kind).collect::<Vec<Kind>>(),
        [Kind::Arithmetic],
        "closing a frame gives the bytes back and nothing else",
    );
    let given = decode(bytes_of(
        &machine,
        closed.first().expect("a close writes something"),
    ))
    .expect("a cut names registers");
    assert_eq!(
        given.opcode, 0x81,
        "the bytes go back by an arithmetic instruction over a constant",
    );
    assert_eq!(
        given.register, 0,
        "and that instruction is the addition of that group",
    );
}

/// A frame of no bytes is stood and nothing is cut from it.
///
/// The counterpart, and it is what says the reservation is a separate act
/// from standing the frame, and no wider version of it: a body that
/// opens a frame holding nothing still fetches and stands the guest stack
/// pointer, and no arithmetic touches it at all.
#[test]
fn a_frame_of_no_bytes_is_stood_and_nothing_is_cut() {
    let mut room = Room::new();
    let mut machine = room.machine(Capabilities::NATIVE);
    let stack = guest_stack_pointer();

    machine.open(0).expect("a record that will not open");
    machine
        .emit_PushFrameSave(0, SAVES_NOTHING)
        .expect("a frame");
    machine.emit_Ret().expect("a return");
    machine.close().expect("a record that will not close");

    assert_eq!(
        step_of(&machine, 0, 0).first().map(|entry| entry.kind),
        Some(Kind::Prologue),
        "a body that stands a frame borrows the frame register first",
    );
    let opened = step_of(&machine, 0, 0);
    let fetch = found_in(&machine, &opened, |held| {
        held.opcode == 0x8b && file_slot(held) == Some(stack)
    });
    assert_eq!(
        file_slot(&fetch),
        Some(stack),
        "the frame is fetched from the guest stack pointer's slot",
    );
    let stood = found_in(&machine, &opened, |held| {
        held.opcode == 0x89
            && held.base == ::polytime_machine_host::arch::x86_64::FRAME
    });
    assert_eq!(
        stood.base,
        ::polytime_machine_host::arch::x86_64::FRAME,
        "and it is written into the frame register",
    );
    assert_eq!(
        stood.register, fetch.register,
        "from the register it is just fetched into",
    );
    assert!(
        !machine
            .instructions(0)
            .expect("no such record")
            .iter()
            .any(|entry| decode(bytes_of(&machine, entry))
                .is_some_and(|held| held.opcode == 0x81)),
        "nothing is reserved, so nothing is taken from the stack pointer",
    );
}

#[test]
fn one_body_enters_another_with_one_direct_call() {
    let mut room = Room::new();
    let mut machine = room.machine(Capabilities::NATIVE);

    machine.open(7).expect("a record that will not open");
    machine.emit_Call(9).expect("a call");
    machine.emit_Ret().expect("a return");
    machine.close().expect("a record that will not close");

    machine.open(9).expect("a record that will not open");
    machine.emit_Ret().expect("a return");
    machine.close().expect("a record that will not close");

    assert_eq!(machine.link().expect("a call that will not link"), 1);
    assert_eq!(occurrences(&machine, 7, Kind::DirectCall), 1);
    assert_eq!(occurrences(&machine, 7, Kind::IndirectCall), 0);

    let call = machine
        .instructions(7)
        .expect("no such record")
        .iter()
        .find(|entry| entry.kind == Kind::DirectCall)
        .copied()
        .expect("the body enters nothing");
    let reached = i64::from(call.offset)
        + i64::from(call.length)
        + i64::from(call.distance().expect("the call reaches nowhere"));
    assert_eq!(
        reached,
        i64::from(machine.record(9).expect("no such record").code),
        "the call reached somewhere other than the body it named",
    );
}

#[test]
fn entering_a_record_nothing_was_emitted_for_is_refused() {
    let mut room = Room::new();
    let mut machine = room.machine(Capabilities::NATIVE);

    machine.open(7).expect("a record that will not open");
    machine.emit_Call(9).expect("a call");
    machine.emit_Ret().expect("a return");
    machine.close().expect("a record that will not close");

    assert!(machine.link().is_err());
}

/// A step that writes into the register it reads on the right keeps it.
///
/// Two operands and one answer become two registers on this host, so the
/// answer is written over the left operand. Where the answer's register is the
/// *right* operand's, that copy lands on the right operand and the arithmetic
/// that follows combines the left operand with itself. A guest forming an
/// address as `base + offset` into the register that held the offset then
/// stores at `base + base`, which is how a real guest reached memory it never
/// named.
///
/// The assertion is over the bytes: the arithmetic instruction must name two
/// different registers. Reading the map's own account of it would have agreed
/// with the machine either way.
#[test]
fn a_step_that_writes_into_its_right_operand_keeps_that_operand() {
    let mut room = Room::new();
    let mut machine = room.machine(Capabilities::NATIVE);

    machine.open(0).expect("a record that will not open");
    machine
        .emit_Xconst64(1, 100)
        .expect("a constant");
    machine.emit_Xconst64(2, 12).expect("a constant");
    machine
        .emit_Xadd64(2, 1, 2)
        .expect("an addition into its own right operand");
    machine.emit_Ret().expect("a return");
    machine.close().expect("a record that will not close");

    let combining = step_of(&machine, 0, 2);
    let arithmetic = combining
        .iter()
        .find(|entry| entry.kind == Kind::Arithmetic)
        .expect("an addition writes an arithmetic instruction");
    let decoded = decode(bytes_of(&machine, arithmetic))
        .expect("an arithmetic instruction names registers");
    assert_ne!(
        decoded.register, decoded.base,
        "the addition combines a register with itself, so the right operand \
         is written over before it is read",
    );
}

/// The frame register a body borrows is one it gives back on every path.
///
/// Three assertions over every body shape this machine emits, read from the
/// bytes rather than from the machine's account of them. They are wider than
/// any one crash: a body that borrows twice, a body that gives back what it
/// never borrowed, and a body that answers more times than it gives back are
/// all refused here, and the last of those is the shape that ran a real guest
/// into a return address it had pushed itself.
///
/// The shapes are the ones a real guest carries: no frame at all, a frame with
/// one exit, a frame whose close and return sit on different paths, and a
/// frame that ends in a refusal where an answer would go.
#[test]
fn a_borrowed_frame_register_is_given_back_on_every_path() {
    let shapes: [(&str, &dyn Fn(&mut NativeMachine<'_, REGISTERS>)); 5] = [
        ("no frame", &|machine| {
            machine.emit_Ret().expect("a return");
        }),
        ("one frame, one exit", &|machine| {
            machine
        .emit_PushFrameSave(16, SAVES_NOTHING)
        .expect("a frame");
            machine
                .emit_PopFrameRestore(16, SAVES_NOTHING)
                .expect("a frame that will not close");
            machine.emit_Ret().expect("a return");
        }),
        ("one frame, two exits", &|machine| {
            machine
        .emit_PushFrameSave(16, SAVES_NOTHING)
        .expect("a frame");
            machine
                .emit_PopFrameRestore(16, SAVES_NOTHING)
                .expect("a frame that will not close");
            machine.emit_Ret().expect("a return");
            machine.emit_Ret().expect("a second return");
        }),
        ("one frame, an exit that refuses", &|machine| {
            machine
        .emit_PushFrameSave(16, SAVES_NOTHING)
        .expect("a frame");
            machine
                .emit_trap(Trapped {
                    refusal: Refusal::Unsupported,
                    site: 0,
                })
                .expect("a refusal");
            machine.emit_Ret().expect("a return");
        }),
        ("one frame, closed twice", &|machine| {
            machine
        .emit_PushFrameSave(16, SAVES_NOTHING)
        .expect("a frame");
            machine
                .emit_PopFrameRestore(16, SAVES_NOTHING)
                .expect("a frame that will not close");
            machine
        .emit_PushFrameSave(16, SAVES_NOTHING)
        .expect("a frame");
            machine
                .emit_PopFrameRestore(16, SAVES_NOTHING)
                .expect("a frame that will not close");
            machine.emit_Ret().expect("a return");
        }),
    ];

    for (shape, build) in shapes {
        let mut room = Room::new();
        let mut machine = room.machine(Capabilities::NATIVE);
        machine.open(0).expect("a record that will not open");
        build(&mut machine);
        machine.close().expect("a record that will not close");

        let (borrowed, returned, answers, refusals) = frame_counts(&machine, 0);
        let exits = answers + refusals;
        assert!(
            borrowed <= 1,
            "{shape}: the frame register is borrowed {borrowed} times and can \
             be given back only once",
        );
        if borrowed == 0 {
            assert_eq!(
                returned, 0,
                "{shape}: a body that borrowed nothing gave something back",
            );
            continue;
        }
        assert!(
            returned >= exits,
            "{shape}: {exits} exit(s) and only {returned} of them give the \
             borrowed register back",
        );
        assert_eq!(
            returned, exits,
            "{shape}: the register is given back {returned} times over \
             {exits} exit(s)",
        );
    }
}

/// Every exit of a framed body gives the pushed register back.
///
/// The body below is the shape that crashed a real guest: a frame is stood up
/// once, one path takes it down and returns, and a second path returns after
/// it. Pairing the pop with the guest frame rather than with the push left the
/// second `ret` taking the pushed register for its return address.
#[test]
fn every_exit_of_a_framed_body_takes_the_frame_back_down() {
    let mut room = Room::new();
    let mut machine = room.machine(Capabilities::NATIVE);

    machine.open(0).expect("a record that will not open");
    machine
        .emit_PushFrameSave(16, SAVES_NOTHING)
        .expect("a frame");
    machine
        .emit_PopFrameRestore(16, SAVES_NOTHING)
        .expect("a frame that will not close");
    machine.emit_Ret().expect("a return");
    machine.emit_Ret().expect("a second return");
    machine.close().expect("a record that will not close");

    assert_eq!(
        occurrences(&machine, 0, Kind::Prologue),
        1,
        "a body pushes the register it borrows exactly once",
    );
    assert_eq!(
        occurrences(&machine, 0, Kind::Epilogue),
        occurrences(&machine, 0, Kind::Return),
        "every path that returns gives the pushed register back first",
    );
}

/// One conditional transfer's own method, named by a fixture that drives four
/// of them.
///
/// A method and never a tag, because the trait carries no method that takes
/// one, and the four are not one shape: two ride a whole word of immediate
/// and two ride a byte, which is the difference their schemas state.
type Branched = fn(&mut NativeMachine<'_, REGISTERS>) -> Result<()>;

/// The narrow equality against every bit of a word.
///
/// Every bit set and not some smaller number: what the fixture below is about
/// is a value the guest zero-extended read against an immediate this host
/// sign-extended, and the two readings only part where the top bit is set.
fn eq32_against_a_full_word(
    machine: &mut NativeMachine<'_, REGISTERS>,
) -> Result<()> {
    machine.emit_BrIfXeq32I32(1, u32::MAX, 1)
}

/// The whole-width equality against every bit of a word.
fn eq64_against_a_full_word(
    machine: &mut NativeMachine<'_, REGISTERS>,
) -> Result<()> {
    machine.emit_BrIfXeq64I32(1, u32::MAX, 1)
}

/// The narrow signed order against every bit of a byte.
fn slt32_against_a_full_byte(
    machine: &mut NativeMachine<'_, REGISTERS>,
) -> Result<()> {
    machine.emit_BrIfXslt32I8(1, u8::MAX, 1)
}

/// The whole-width signed order against every bit of a byte.
fn slt64_against_a_full_byte(
    machine: &mut NativeMachine<'_, REGISTERS>,
) -> Result<()> {
    machine.emit_BrIfXslt64I8(1, u8::MAX, 1)
}

/// A branch compares at the width its own opcode names.
///
/// The narrow spellings are not a subset of the wide ones. A guest loads a
/// thirty-two-bit cell zero-extended and this host sign-extends the immediate
/// a comparison rides with, so the two halves of a wide comparison disagree
/// about what `0xffff_ffff` is: the register holds
/// `0x0000_0000_ffff_ffff` and the instruction asks about
/// `0xffff_ffff_ffff_ffff`. That is the niche of an `Option<Vec<u8>>` on a
/// thirty-two-bit guest, so every `None` compared unequal, was dropped as a
/// `Some`, and freed a null pointer with a length of `u32::MAX`.
///
/// The prefix byte is read rather than the map's `kind`, because the width
/// rides in the prefix and the kind is an argument `close` was handed.
#[test]
fn a_branch_compares_at_the_width_its_opcode_names() {
    let rows: [(Opcode, Branched, bool); 4] = [
        (Opcode::BrIfXeq32I32, self::eq32_against_a_full_word, false),
        (Opcode::BrIfXeq64I32, self::eq64_against_a_full_word, true),
        (Opcode::BrIfXslt32I8, self::slt32_against_a_full_byte, false),
        (Opcode::BrIfXslt64I8, self::slt64_against_a_full_byte, true),
    ];
    for (opcode, row, wide) in rows {
        let mut room = Room::new();
        let mut machine = room.machine(Capabilities::NATIVE);

        machine.open(0).expect("a record that will not open");
        row(&mut machine).expect("a branch");
        machine.emit_label(1).expect("a landing");
        machine.emit_Ret().expect("a return");
        machine.close().expect("a record that will not close");

        let compared = machine
            .instructions(0)
            .expect("no such record")
            .iter()
            .find(|entry| entry.kind == Kind::Compare)
            .copied()
            .expect("a branch that compared nothing");
        let decoded = decode(bytes_of(&machine, &compared))
            .expect("a comparison that names no register");
        assert_eq!(
            decoded.wide, wide,
            "{opcode:?} compares at the other width, so a value the guest \
             zero-extended is read against an immediate this host \
             sign-extended",
        );
    }
}

/// A host call is one direct call between the two registers it saves, and
/// what it enters is in the table.
///
/// What tells one host operation from another used to be a number placed in a
/// register, and it is the symbol the call is bound to now, so there is
/// nothing in the instruction to read it out of. The table of open call sites
/// is where it stands, and that is what is read here; the instruction itself
/// is read from the bytes, because the map's `kind` is an argument `close` was
/// handed and would agree with itself whatever was written.
///
/// The saves are asserted here and not left to read as an optimisation
/// detail. A host operation is an ordinary function of this host's C
/// convention, which owns the two argument registers the file and the guest
/// memory arrive in, and it left a host stack address in both every time.
/// Without the saves the body that made the call went on reading the host's
/// own stack as the guest's register file and writing it as the guest's
/// memory, which is a fault at the first store and silence before it.
#[test]
fn a_host_call_is_one_direct_call_between_the_registers_it_saves() {
    let mut room = Room::new();
    let mut machine = room.machine(Capabilities::NATIVE);

    machine.open(0).expect("a record that will not open");
    machine.emit_CallIndirectHost(3).expect("a host call");
    machine.emit_Ret().expect("a return");
    machine.close().expect("a record that will not close");

    assert_eq!(occurrences(&machine, 0, Kind::DirectCall), 1);
    assert_eq!(
        occurrences(&machine, 0, Kind::IndirectCall),
        0,
        "a host call still goes through a register it has to fetch first",
    );

    let raised = step_of(&machine, 0, 0);
    let shape: Vec<Kind> = raised.iter().map(|entry| entry.kind).collect();
    assert_eq!(
        shape,
        [
            Kind::Preserved,
            Kind::Preserved,
            Kind::DirectCall,
            Kind::Recovered,
            Kind::Recovered,
            Kind::Compare,
            Kind::Branch,
            Kind::Constant,
            Kind::Return,
        ],
        "a host call does not save the two registers its callee owns and \
         read the status it answered",
    );
    let saved: Vec<u8> = raised
        .iter()
        .take(5)
        .filter_map(|entry| bytes_of(&machine, entry).first().copied())
        .collect();
    assert_eq!(
        saved,
        [
            0x50 | (FILE & 7),
            0x50 | (MEMORY & 7),
            0xe8,
            0x58 | (MEMORY & 7),
            0x58 | (FILE & 7),
        ],
        "a host call is not entered by a direct call between a matched push \
         and pop of the file and the guest memory",
    );

    let open: Vec<Entered> =
        machine.pending().iter().map(|site| site.entered).collect();
    assert_eq!(
        open,
        [Entered::Host(3)],
        "the one open call site does not name the operation the guest asked \
         for, so the linker binds it to some other host operation",
    );
}

/// Every entry a body writes reads back the status its callee answered.
///
/// The three kinds of entry are asserted together because the silence they
/// shared was one silence. A record this machine refused to spell answers the
/// trapped status and returns, a computed call whose counter no body is
/// emitted for answers the same, and a host operation the process serves no
/// symbol for answers it too; all three were dropped where they landed. The
/// guest carried on holding the answer register the call before them had
/// filled, which is how a guest that asked to sleep came to wait on an eDMA
/// identity it had read out of a previous call while the host span in its
/// poll loop.
///
/// The comparison is read as well as counted, because a wide one would ask
/// about the whole of a register a host operation answers a `u32` in.
#[test]
fn every_entry_reads_back_the_status_its_callee_answered() {
    for entered in 0..3 {
        let mut room = Room::new();
        let mut machine = room.machine(Capabilities::NATIVE);

        machine.open(0).expect("a record that will not open");
        match entered {
            0 => machine.emit_Call(7).expect("a record entry"),
            1 => machine.emit_CallIndirect(1).expect("a computed entry"),
            _ => machine.emit_CallIndirectHost(3).expect("a host operation"),
        }
        machine.emit_Ret().expect("a return");
        machine.close().expect("a record that will not close");

        let shape: Vec<Kind> = step_of(&machine, 0, 0)
            .iter()
            .map(|entry| entry.kind)
            .skip_while(|kind| {
                !matches!(kind, Kind::DirectCall | Kind::IndirectCall)
            })
            .collect();
        assert_eq!(
            shape.get(shape.len().saturating_sub(4)..),
            Some(
                [Kind::Compare, Kind::Branch, Kind::Constant, Kind::Return]
                    .as_slice()
            ),
            "entry {entered} drops the status its callee answered, so a \
             callee that refused is indistinguishable from one that ran",
        );
        let compared = step_of(&machine, 0, 0)
            .into_iter()
            .find(|entry| entry.kind == Kind::Compare)
            .expect("an entry that compared nothing");
        assert_eq!(
            bytes_of(&machine, &compared).first().copied(),
            Some(0x81),
            "entry {entered} reads the status behind a prefix, so it asks \
             about the whole of a register the callee answered a `u32` in",
        );
    }
}

/// A number the closed table registers nothing under is refused where it is
/// written.
///
/// It would otherwise become a relocation naming a symbol no process defines,
/// and the failure would arrive as a library that opens nowhere rather than as
/// a body this machine says it cannot spell.
///
/// One ordinal is asked and not two. A second stood here, wider than the byte
/// an ordinal is, and asserted that a number outside the byte was refused.
/// The row carries a byte now — the schema says so and the method takes one —
/// so the wider number is not a call this fixture can make, and a test whose
/// premise the types removed is gone rather than restated at a value that
/// fits.
#[test]
fn a_host_call_no_operation_is_registered_under_is_refused() {
    let mut room = Room::new();
    let mut machine = room.machine(Capabilities::NATIVE);

    machine.open(0).expect("a record that will not open");
    assert!(machine.emit_CallIndirectHost(200).is_err());
}

/// Nothing binds a host call inside one buffer, because nothing there can.
///
/// The other answer to an open call site is a byte distance, and a host
/// operation stands outside the image entirely: a caller that kept the whole
/// image in memory and wrote distances would have written one to an address it
/// never had. It is refused rather than written wrong.
#[test]
fn linking_in_one_buffer_refuses_a_host_call() {
    let mut room = Room::new();
    let mut machine = room.machine(Capabilities::NATIVE);

    machine.open(0).expect("a record that will not open");
    machine.emit_CallIndirectHost(3).expect("a host call");
    machine.emit_Ret().expect("a return");
    machine.close().expect("a record that will not close");

    assert!(machine.link().is_err());
}

#[test]
fn a_narrower_register_budget_costs_more_traffic_to_the_file() {
    let narrow = Capabilities {
        held_registers: 3,
        ..Capabilities::NATIVE
    };
    let mut wide_room = Room::new();
    let mut wide = wide_room.machine(Capabilities::NATIVE);
    pressured(&mut wide);
    let held = traffic(&wide);

    let mut narrow_room = Room::new();
    let mut thin = narrow_room.machine(narrow);
    pressured(&mut thin);
    let fetched = traffic(&thin);

    assert!(
        fetched > held,
        "holding three registers cost no more traffic than holding six",
    );
}

#[test]
fn a_transfer_naming_a_step_nothing_emitted_is_refused() {
    let mut room = Room::new();
    let mut machine = room.machine(Capabilities::NATIVE);

    machine.open(0).expect("a record that will not open");
    machine.emit_Jump(9).expect("a jump");
    assert!(machine.close().is_err());
}

#[test]
fn a_record_opened_while_one_is_open_is_refused() {
    let mut room = Room::new();
    let mut machine = room.machine(Capabilities::NATIVE);

    machine.open(0).expect("a record that will not open");
    assert!(machine.open(1).is_err());
}

#[test]
fn a_buffer_shorter_than_the_body_is_refused() {
    let mut code = [0_u8; 4];
    let mut map = [Entry::EMPTY; 8];
    let mut placed = [Placed::EMPTY; 2];
    let mut pending = [Pending::EMPTY; 2];
    let mut linear = [];
    let mut machine = NativeMachine::<REGISTERS>::new(
        NativeMachineOptions {
            hold_across_branch: true,
            counted_extension: false,
            hold_across_landing: false,
            landing_window: UNSEATED_WINDOW,
            indexed_add: false,
            live_write_back: true,
            preserved_bank: false,
            resident_bank: false,
            promote_frame_cell: false,
            indirect_dispatch_slot: 65,
            status_returned: 0,
            status_trapped: 1,
        },
        Capabilities::NATIVE,
        &mut code,
        &mut map,
        &mut placed,
        &mut pending,
        &mut linear,
    );

    machine.open(0).expect("a record that will not open");
    let refused =
        (0..8).any(|value| machine.emit_Xconst64(1, value).is_err());
    assert!(refused, "a buffer with no room took every instruction");
}

#[test]
fn the_widths_a_tag_carries_are_the_widths_that_are_emitted() {
    let mut room = Room::new();
    let mut machine = room.machine(Capabilities::NATIVE);

    machine.open(0).expect("a record that will not open");
    machine.emit_Xconst64(1, 0).expect("a constant");
    machine
        .emit_XLoad8S32O32(2, 1, 0)
        .expect("a signed byte load");
    machine
        .emit_XLoad8U32O32(3, 1, 0)
        .expect("an unsigned byte load");
    machine.emit_Ret().expect("a return");
    machine.close().expect("a record that will not close");
    let code = machine.code().to_vec();

    let loads: Vec<Entry> = machine
        .instructions(0)
        .expect("no such record")
        .iter()
        .filter(|entry| entry.kind == Kind::MemoryLoad)
        .copied()
        .collect();
    assert_eq!(loads.len(), 2);
    let signed =
        &code[loads[0].offset.to_usize()..][..loads[0].length.to_usize()];
    let plain =
        &code[loads[1].offset.to_usize()..][..loads[1].length.to_usize()];
    assert!(
        signed.windows(2).any(|pair| pair == [0x0f, 0xbe]),
        "a signed byte load is not sign-extended",
    );
    assert!(
        plain.windows(2).any(|pair| pair == [0x0f, 0xb6]),
        "an unsigned byte load is not zero-extended",
    );
}

/// The directed step the fixtures below place their select at.
///
/// Three constants stand ahead of it, and a machine numbers a step for every
/// directive it takes, so the fourth is the one the assertions read.
const CHOICE: u32 = 3;

/// One six-register doubled-width row's own method, named by a fixture that
/// drives two of them.
type Doubled =
    fn(&mut NativeMachine<'_, REGISTERS>, u8, u8, u8, u8, u8, u8) -> Result<()>;

/// The doubled-width sum, through its own method.
fn doubled_sum(
    machine: &mut NativeMachine<'_, REGISTERS>,
    low: u8,
    high: u8,
    left_low: u8,
    left_high: u8,
    right_low: u8,
    right_high: u8,
) -> Result<()> {
    machine
        .emit_Xadd128(low, high, left_low, left_high, right_low, right_high)
}

/// The doubled-width difference, through its own method.
fn doubled_difference(
    machine: &mut NativeMachine<'_, REGISTERS>,
    low: u8,
    high: u8,
    left_low: u8,
    left_high: u8,
    right_low: u8,
    right_high: u8,
) -> Result<()> {
    machine
        .emit_Xsub128(low, high, left_low, left_high, right_low, right_high)
}

/// One vector load's own method, named by a fixture that drives two of them.
///
/// A method and never a tag: a vector this host does not move is a row of its
/// own, and what the fixture below is asking is that the row refuses rather
/// than answering with the sixteen bytes it can move.
type Wider = fn(&mut NativeMachine<'_, REGISTERS>, u8, u8, i32) -> Result<()>;

/// The two-hundred-and-fifty-six-bit vector load, through its own method.
///
/// A named function and not the method itself, for the reason every name
/// below is one: a method reached through a type names one machine's
/// lifetime, and every fixture here builds a fresh machine per row.
fn vector_load_256(
    machine: &mut NativeMachine<'_, REGISTERS>,
    value: u8,
    base: u8,
    displacement: i32,
) -> Result<()> {
    machine.emit_VectorLoadX256(value, base, displacement)
}

/// The five-hundred-and-twelve-bit vector load, through its own method.
fn vector_load_512(
    machine: &mut NativeMachine<'_, REGISTERS>,
    value: u8,
    base: u8,
    displacement: i32,
) -> Result<()> {
    machine.emit_VectorLoadX512(value, base, displacement)
}

/// One three-register vector operation's own method, named by fixtures that
/// drive several of them.
type Packed = fn(&mut NativeMachine<'_, REGISTERS>, u8, u8, u8) -> Result<()>;

/// The left shift of byte lanes, through its own method.
fn lanes_shifted_left(
    machine: &mut NativeMachine<'_, REGISTERS>,
    into: u8,
    left: u8,
    right: u8,
) -> Result<()> {
    machine.emit_VectorShiftLeft8X128(into, left, right)
}

/// The signed right shift of byte lanes, through its own method.
fn lanes_shifted_right_signed(
    machine: &mut NativeMachine<'_, REGISTERS>,
    into: u8,
    left: u8,
    right: u8,
) -> Result<()> {
    machine.emit_VectorShiftRightSigned8X128(into, left, right)
}

/// The signed lane-wise `<`, through its own method.
fn lanes_signed_below(
    machine: &mut NativeMachine<'_, REGISTERS>,
    into: u8,
    left: u8,
    right: u8,
) -> Result<()> {
    machine.emit_VectorCompareSlt8X128(into, left, right)
}

/// The signed lane-wise `<=`, through its own method.
fn lanes_signed_at_or_below(
    machine: &mut NativeMachine<'_, REGISTERS>,
    into: u8,
    left: u8,
    right: u8,
) -> Result<()> {
    machine.emit_VectorCompareSlteq8X128(into, left, right)
}

/// The unsigned lane-wise `<`, through its own method.
fn lanes_below(
    machine: &mut NativeMachine<'_, REGISTERS>,
    into: u8,
    left: u8,
    right: u8,
) -> Result<()> {
    machine.emit_VectorCompareUlt8X128(into, left, right)
}

/// The unsigned lane-wise `<=`, through its own method.
fn lanes_at_or_below(
    machine: &mut NativeMachine<'_, REGISTERS>,
    into: u8,
    left: u8,
    right: u8,
) -> Result<()> {
    machine.emit_VectorCompareUlteq8X128(into, left, right)
}

/// The whole-vector exclusive or, through its own method.
fn vector_exclusive_or(
    machine: &mut NativeMachine<'_, REGISTERS>,
    into: u8,
    left: u8,
    right: u8,
) -> Result<()> {
    machine.emit_VectorXorX128(into, left, right)
}

/// One four-register choice's own method, named by fixtures that drive both
/// of them.
///
/// A method and never a tag: the two widths of the choice are two rows, and
/// the trait carries no method that takes a tag to tell them apart.
type Chosen =
    fn(&mut NativeMachine<'_, REGISTERS>, u8, u8, u8, u8) -> Result<()>;

/// The unsigned widening product, through its own method.
fn widening_product_unsigned(
    machine: &mut NativeMachine<'_, REGISTERS>,
    low: u8,
    high: u8,
    left: u8,
    right: u8,
) -> Result<()> {
    machine.emit_Xwidemul64U(low, high, left, right)
}

/// The signed widening product, through its own method.
fn widening_product_signed(
    machine: &mut NativeMachine<'_, REGISTERS>,
    low: u8,
    high: u8,
    left: u8,
    right: u8,
) -> Result<()> {
    machine.emit_Xwidemul64S(low, high, left, right)
}

/// The narrow choice, which reads its condition and answers in a word.
fn select_narrow(
    machine: &mut NativeMachine<'_, REGISTERS>,
    into: u8,
    condition: u8,
    taken: u8,
    fallen: u8,
) -> Result<()> {
    machine.emit_XSelect32(into, condition, taken, fallen)
}

/// The whole-width choice.
fn select_whole(
    machine: &mut NativeMachine<'_, REGISTERS>,
    into: u8,
    condition: u8,
    taken: u8,
    fallen: u8,
) -> Result<()> {
    machine.emit_XSelect64(into, condition, taken, fallen)
}

/// Directs three constants and one choice between two of them.
///
/// `into` is a parameter because the whole of what a select has to be careful
/// about is whether the register it writes is one of the ones it reads: a
/// destination that holds the value taken cannot be copied over
/// before the move reads it.
fn selecting(
    machine: &mut NativeMachine<'_, REGISTERS>,
    row: Chosen,
    into: u8,
) {
    machine.open(0).expect("a record that will not open");
    machine.emit_Xconst64(1, 7).expect("a constant");
    machine.emit_Xconst64(2, 9).expect("a constant");
    machine.emit_Xconst64(3, 1).expect("a constant");
    row(machine, into, 3, 1, 2).expect("a select");
    machine.emit_Ret().expect("a return");
    machine.close().expect("a record that will not close");
}

/// Answers every instruction one directed step becomes.
fn at_step(
    machine: &NativeMachine<'_, REGISTERS>,
    record: u32,
    step: u32,
) -> Vec<Entry> {
    machine
        .instructions(record)
        .expect("no such record")
        .iter()
        .filter(|entry| entry.step == step)
        .copied()
        .collect()
}

/// Answers the bytes one instruction occupies.
fn spelling(machine: &NativeMachine<'_, REGISTERS>, entry: &Entry) -> Vec<u8> {
    let at = entry.offset.to_usize();
    machine
        .code()
        .get(at..at + entry.length.to_usize())
        .expect("an instruction the map places outside the code")
        .to_vec()
}

/// Answers whether one instruction carries the prefix that widens it to
/// sixty-four bits.
fn widened(bytes: &[u8]) -> bool {
    bytes
        .first()
        .is_some_and(|byte| (0x48..0x50).contains(byte))
}

#[test]
fn a_select_tests_its_condition_before_it_moves_anything() {
    let mut room = Room::new();
    let mut machine = room.machine(Capabilities::NATIVE);
    selecting(&mut machine, self::select_whole, 4);

    let written: Vec<Kind> = at_step(&machine, 0, CHOICE)
        .iter()
        .map(|entry| entry.kind)
        .collect();
    let Some(compared) = written.iter().position(|kind| *kind == Kind::Compare)
    else {
        panic!("a select decided nothing")
    };
    assert!(
        written
            .iter()
            .take(compared)
            .all(|kind| *kind != Kind::Move),
        "a select moved a value before it knew which one to move, and the \
         move that answers a condition reads flags nothing after it sets",
    );
}

/// A select tests its condition at the width its own row carries.
///
/// This once asserted the opposite — thirty-two bits at both widths — and said
/// the format called for it. The format called for nothing: no statement of
/// how wide a condition is read existed anywhere, and the three machines that
/// answered it for themselves gave three answers. A judge running this host
/// against `polytime-backend-interpret` on one record found six places where
/// the two parted, all six at a condition empty in its low word and set above
/// it. [`::polyasm_format::width::Width::truth`] is the sentence now, and both
/// machines read it.
#[test]
fn a_select_reads_its_condition_at_the_width_its_row_carries() {
    let rows: [(Opcode, Chosen, bool); 2] = [
        (Opcode::XSelect32, self::select_narrow, false),
        (Opcode::XSelect64, self::select_whole, true),
    ];
    for (opcode, row, whole) in rows {
        let mut room = Room::new();
        let mut machine = room.machine(Capabilities::NATIVE);
        selecting(&mut machine, row, 4);

        let compared: Vec<Entry> = at_step(&machine, 0, CHOICE)
            .into_iter()
            .filter(|entry| entry.kind == Kind::Compare)
            .collect();
        let [test] = compared.as_slice() else {
            panic!("a select tested its condition other than once")
        };
        assert_eq!(
            widened(&spelling(&machine, test)),
            whole,
            "{} tested its condition at the wrong width, so a condition \
             empty in its low word and set above it decides the wrong way",
            opcode.tag(),
        );
    }
}

#[test]
fn a_select_writes_its_destination_at_the_width_its_opcode_names() {
    let rows: [(Opcode, Chosen, bool); 2] = [
        (Opcode::XSelect32, self::select_narrow, false),
        (Opcode::XSelect64, self::select_whole, true),
    ];
    for (opcode, row, wide) in rows {
        let mut room = Room::new();
        let mut machine = room.machine(Capabilities::NATIVE);
        selecting(&mut machine, row, 4);

        let moved: Vec<Vec<u8>> = at_step(&machine, 0, CHOICE)
            .iter()
            .filter(|entry| entry.kind == Kind::Move)
            .map(|entry| spelling(&machine, entry))
            .collect();
        let Some(chosen) = moved.iter().find(|bytes| bytes.contains(&0x0f))
        else {
            panic!("a select answered without a move that reads a condition")
        };
        assert_eq!(
            widened(chosen),
            wide,
            "{} wrote its answer at a width its opcode does not name, so \
             the half above the answer is not what the format says it is",
            opcode.tag(),
        );
    }
}

#[test]
fn a_select_that_answers_into_the_value_it_takes_copies_nothing_over_it() {
    let mut room = Room::new();
    let mut into_a_third = room.machine(Capabilities::NATIVE);
    selecting(&mut into_a_third, self::select_whole, 4);
    let apart = at_step(&into_a_third, 0, CHOICE)
        .iter()
        .filter(|entry| entry.kind == Kind::Move)
        .count();
    drop(into_a_third);

    let mut room = Room::new();
    let mut into_the_taken = room.machine(Capabilities::NATIVE);
    selecting(&mut into_the_taken, self::select_whole, 1);
    let together = at_step(&into_the_taken, 0, CHOICE)
        .iter()
        .filter(|entry| entry.kind == Kind::Move)
        .count();

    assert_eq!(
        apart, 2,
        "a select writing a register it reads neither of takes other than a \
         copy and a move that answers a condition",
    );
    assert_eq!(
        together, 1,
        "a select whose destination holds the value taken copies the \
         other one over it, destroying the operand the move is to read",
    );
}

/// The directed step the fused multiply-add fixture places its step at.
const FUSED: u32 = 2;

/// Directs two constants and one product accumulated into a register.
///
/// `addend` is a parameter because the case the fused directive exists for is
/// the one where it is the destination: the product may not be formed there.
fn accumulating(
    machine: &mut NativeMachine<'_, REGISTERS>,
    into: u8,
    addend: u8,
) {
    machine.open(0).expect("a record that will not open");
    machine
        .emit_Xconst64(1, 3)
        .expect("a constant");
    machine.emit_Xconst64(2, 5).expect("a constant");
    machine
        .emit_Xmadd64(into, 1, 2, addend)
        .expect("a fused multiply-add");
    machine.emit_Ret().expect("a return");
    machine.close().expect("a record that will not close");
}

/// Answers the register a wide two-operand instruction writes.
///
/// The high bit rides in the prefix and the low three in the ModRM byte,
/// which is the encoding's own split and why neither byte answers this alone.
fn written_by(bytes: &[u8]) -> Option<u8> {
    let prefix = bytes.first().copied()?;
    let modrm = bytes.last().copied()?;
    Some((((prefix >> 2) & 1) << 3) | ((modrm >> 3) & 7))
}

#[test]
fn a_fused_multiply_add_forms_its_product_outside_the_held_bank() {
    let mut room = Room::new();
    let mut machine = room.machine(Capabilities::NATIVE);
    accumulating(&mut machine, 3, 3);

    let product = at_step(&machine, 0, FUSED)
        .into_iter()
        .map(|entry| spelling(&machine, &entry))
        .find(|bytes| bytes.windows(2).any(|pair| pair == [0x0f, 0xaf]))
        .expect("a fused multiply-add that multiplied nothing");
    let destination =
        written_by(&product).expect("a multiply with no destination");
    assert!(
        !HELD.contains(&destination),
        "the product landed in the held bank, where the value it is about to \
         be added to is the one it would have destroyed",
    );
}

#[test]
fn a_fused_multiply_add_into_its_addend_copies_nothing_over_it() {
    let mut room = Room::new();
    let mut apart = room.machine(Capabilities::NATIVE);
    accumulating(&mut apart, 4, 3);
    let moved_apart = at_step(&apart, 0, FUSED)
        .iter()
        .filter(|entry| entry.kind == Kind::Move)
        .count();
    drop(apart);

    let mut room = Room::new();
    let mut together = room.machine(Capabilities::NATIVE);
    accumulating(&mut together, 3, 3);
    let moved_together = at_step(&together, 0, FUSED)
        .iter()
        .filter(|entry| entry.kind == Kind::Move)
        .count();

    assert_eq!(
        moved_apart, 2,
        "a step writing a register it does not accumulate took other than \
         the product's own copy and the addend's",
    );
    assert_eq!(
        moved_together, 1,
        "a step accumulating into the register it writes copied the addend \
         over itself",
    );
}

#[test]
fn a_transfer_to_a_step_that_became_no_instruction_lands_on_what_follows() {
    let mut room = Room::new();
    let mut machine = room.machine(Capabilities::NATIVE);

    machine.open(0).expect("a record that will not open");
    machine
        .emit_Xconst64(1, 7)
        .expect("a constant");
    machine.emit_Xmov(1, 1).expect("a copy");
    machine.emit_Xconst64(2, 1).expect("a constant");
    machine
        .emit_BrIfXeq64(2, 2, 1)
        .expect("a branch");
    machine.emit_Ret().expect("a return");
    machine
        .close()
        .expect("a body that branches to a copy which proves free");

    assert!(
        at_step(&machine, 0, 1).is_empty(),
        "the copy this test is about wrote an instruction, so nothing here \
         is about a step that becomes none",
    );
    let entries: Vec<Entry> =
        machine.instructions(0).expect("no such record").to_vec();
    let starts: Vec<u32> = entries.iter().map(|entry| entry.offset).collect();
    let branch = entries
        .iter()
        .find(|entry| entry.kind == Kind::Branch)
        .expect("a body with no branch in it");
    let landed = i64::from(branch.offset)
        + i64::from(branch.length)
        + i64::from(branch.distance().expect("a branch with no distance"));
    let landed = u32::try_from(landed).expect("a branch left the body");
    assert!(
        starts.contains(&landed),
        "a transfer naming a step that becomes no instruction landed between \
         instructions rather than on the one that follows it",
    );
}

#[test]
fn a_branch_against_a_constant_no_field_holds_puts_it_in_a_register() {
    let mut room = Room::new();
    let mut machine = room.machine(Capabilities::NATIVE);
    let above_a_signed_word = u32::MAX;

    machine.open(0).expect("a record that will not open");
    machine.emit_Xconst64(1, 1).expect("a constant");
    machine
        .emit_BrIfXulteq64U32(1, above_a_signed_word, 0)
        .expect(
            "a branch against an unsigned constant above two thousand \
             million is refused over a field width",
        );
    machine.emit_Ret().expect("a return");
    machine.close().expect("a record that will not close");

    let placed = at_step(&machine, 0, 1)
        .into_iter()
        .filter(|entry| entry.kind == Kind::Constant)
        .count();
    assert_eq!(
        placed, 1,
        "a constant no immediate field holds is compared against without \
         ever being written down",
    );
}

#[test]
fn a_select_takes_the_value_named_when_its_condition_holds() {
    let condition_of = |bytes: &[u8]| -> Option<u8> {
        let at = bytes.iter().position(|byte| *byte == 0x0f)?;
        bytes.get(at + 1).copied()
    };
    let spelling_of = |into: u8| -> Option<u8> {
        let mut room = Room::new();
        let mut machine = room.machine(Capabilities::NATIVE);
        selecting(&mut machine, self::select_whole, into);
        at_step(&machine, 0, CHOICE)
            .iter()
            .filter(|entry| entry.kind == Kind::Move)
            .map(|entry| spelling(&machine, entry))
            .find_map(|bytes| condition_of(&bytes))
    };

    assert_eq!(
        spelling_of(4),
        Some(0x45),
        "a select writing a third register moves its answer in when the \
         condition is zero, which is the value the format says is false",
    );
    assert_eq!(
        spelling_of(1),
        Some(0x44),
        "a select holding the value taken moves the other one in \
         when the condition holds, which is when it must keep what it has",
    );
}

#[test]
fn a_vector_access_moves_a_whole_vector_and_not_a_scalar() {
    let mut room = Room::new();
    let mut machine = room.machine(Capabilities::NATIVE);

    machine.open(0).expect("a record that will not open");
    machine
        .emit_Xconst64(1, 4096)
        .expect("a constant");
    machine
        .emit_VectorLoadX128(2, 1, 0)
        .expect("a vector load");
    machine.emit_Ret().expect("a return");
    machine.close().expect("a record that will not close");

    let moved: Vec<Vec<u8>> = at_step(&machine, 0, 1)
        .iter()
        .map(|entry| spelling(&machine, entry))
        .collect();
    assert!(
        moved.iter().all(|bytes| !bytes.contains(&0xf3)
            && !bytes.contains(&0xf2)
            && !bytes.contains(&0x66)),
        "a vector move carried the prefix that narrows it to one scalar \
         lane, so fifteen of its sixteen bytes are left behind",
    );
    assert_eq!(
        at_step(&machine, 0, 1)
            .iter()
            .filter(|entry| entry.kind == Kind::FileStore)
            .count(),
        1,
        "a vector load answered nothing into the file",
    );
}

#[test]
fn a_vector_slot_is_as_wide_as_a_vector_and_not_as_a_word() {
    let displacement_of = |guest: u8| -> i32 {
        let mut room = Room::new();
        let mut machine = room.machine(Capabilities::NATIVE);
        machine.open(0).expect("a record that will not open");
        machine.emit_Xconst64(1, 4096).expect("a constant");
        machine
            .emit_VectorLoadX128(guest, 1, 0)
            .expect("a vector load");
        machine.emit_Ret().expect("a return");
        machine.close().expect("a record that will not close");
        let stored = at_step(&machine, 0, 1)
            .into_iter()
            .find(|entry| entry.kind == Kind::FileStore)
            .expect("a vector load that wrote nothing back");
        let bytes = spelling(&machine, &stored);
        let tail = bytes.len().saturating_sub(4);
        let word = bytes.get(tail..).unwrap_or_default();
        i32::from_le_bytes([
            word.first().copied().unwrap_or_default(),
            word.get(1).copied().unwrap_or_default(),
            word.get(2).copied().unwrap_or_default(),
            word.get(3).copied().unwrap_or_default(),
        ])
    };

    assert_eq!(
        displacement_of(3) - displacement_of(2),
        i32::from(::polytime_machine_host::arch::x86_64::VECTOR_BYTES),
        "two neighbouring vector registers sit a scalar word apart, so each \
         one overlaps the next by half of itself",
    );
}

#[test]
fn a_vector_wider_than_this_host_moves_is_refused_and_not_halved() {
    let rows: [(Opcode, Wider); 2] = [
        (
            Opcode::VectorLoadX256,
            self::vector_load_256,
        ),
        (
            Opcode::VectorLoadX512,
            self::vector_load_512,
        ),
    ];
    for (opcode, row) in rows {
        let mut room = Room::new();
        let mut machine = room.machine(Capabilities::NATIVE);
        machine.open(0).expect("a record that will not open");
        machine.emit_Xconst64(1, 4096).expect("a constant");

        assert!(
            row(&mut machine, 2, 1, 0).is_err(),
            "{} is emitted by the move that carries sixteen bytes, so the \
             rest of the vector is left in memory",
            opcode.tag(),
        );
    }
}

#[test]
fn a_packed_step_carries_the_prefix_that_makes_it_touch_the_whole_vector() {
    let mut room = Room::new();
    let mut machine = room.machine(Capabilities::NATIVE);

    machine.open(0).expect("a record that will not open");
    machine
        .emit_VectorCompareEq8X128(4, 2, 3)
        .expect("a whole-vector comparison");
    machine.emit_Ret().expect("a return");
    machine.close().expect("a record that will not close");

    let combined = at_step(&machine, 0, 0)
        .into_iter()
        .filter(|entry| entry.kind == Kind::Arithmetic)
        .map(|entry| spelling(&machine, &entry))
        .next()
        .expect("a comparison that combined nothing");
    assert_eq!(
        combined.first().copied(),
        Some(0x66),
        "a packed comparison went out without the prefix that names the \
         sixteen-byte form, so it compared eight bytes and left the other \
         eight of the answer as it found them",
    );
    assert!(
        combined.windows(2).any(|pair| pair == [0x0f, 0x74]),
        "the instruction emitted for a byte-lane equality is not the one \
         that spells it",
    );
}

/// Answers the packed instructions one directed step wrote, by their opcode
/// bytes after the prefix.
///
/// Only the ones carrying the prefix that makes an instruction touch the
/// whole vector *and* naming no wide operand after it, so neither the
/// integer step that prepares a count nor the move that carries that count
/// into a vector register is read as one of them: both of those carry a REX
/// prefix between the two bytes this reads.
fn packed_tails(
    machine: &NativeMachine<'_, REGISTERS>,
    step: u32,
) -> Vec<Vec<u8>> {
    at_step(machine, 0, step)
        .iter()
        .map(|entry| spelling(machine, entry))
        .filter(|bytes| bytes.get(..2) == Some(&[0x66, 0x0f][..]))
        .filter_map(|bytes| bytes.get(1..3).map(<[u8]>::to_vec))
        .collect()
}

#[test]
fn a_packed_shift_of_byte_lanes_clears_what_the_wider_shift_carried_across() {
    let mut room = Room::new();
    let mut machine = room.machine(Capabilities::NATIVE);
    machine.open(0).expect("a record that will not open");

    machine
        .emit_VectorShiftRightUnsigned8X128(4, 2, 3)
        .expect("a shift of byte lanes");
    machine.emit_Ret().expect("a return");
    machine.close().expect("a record that will not close");

    assert_eq!(
        packed_tails(&machine, 0),
        [
            vec![0x0f, 0xd1],
            vec![0x0f, 0x74],
            vec![0x0f, 0xd1],
            vec![0x0f, 0x67],
            vec![0x0f, 0xdb],
        ],
        "a shift of byte lanes is spelled by the packed shift this host has \
         and nothing else; that shift moves sixteen-bit lanes, so each \
         lane's bits reach its neighbour and the mask that clears them is \
         what makes the answer the one the format names",
    );
    let read: Vec<(Option<u8>, Option<Vec<u8>>)> = at_step(&machine, 0, 0)
        .iter()
        .filter(|entry| entry.kind == Kind::FileLoad)
        .map(|entry| {
            let bytes = spelling(&machine, entry);
            (entry.names, bytes.get(..2).map(<[u8]>::to_vec))
        })
        .collect();
    assert_eq!(
        read,
        [
            (Some(2), Some(vec![0x0f, 0x10])),
            (Some(3), Some(vec![0x48, 0x8b])),
        ],
        "a byte-lane shift reads its source out of the vector bank and its \
         amount out of the integer file, in that order; the two are told \
         apart by the instruction and not by the entry, because the entry \
         calls both of them a file read and a count fetched from the vector \
         bank would shift by whatever a vector register happened to hold",
    );
}

#[test]
fn each_direction_of_a_byte_lane_shift_fills_in_what_its_own_opcode_says() {
    let tails = |row: Packed| -> Vec<Vec<u8>> {
        let mut room = Room::new();
        let mut machine = room.machine(Capabilities::NATIVE);
        machine.open(0).expect("a record that will not open");
        row(&mut machine, 4, 2, 3).expect("a shift of byte lanes");
        machine.emit_Ret().expect("a return");
        machine.close().expect("a record that will not close");
        packed_tails(&machine, 0)
    };

    assert_eq!(
        tails(self::lanes_shifted_left),
        [
            vec![0x0f, 0xf1],
            vec![0x0f, 0x74],
            vec![0x0f, 0xd1],
            vec![0x0f, 0x67],
            vec![0x0f, 0xdf],
        ],
        "a left shift keeps the bits its mask names rather than removing \
         them, so every bit the wider shift carried out of a lane's low end \
         stays in the lane above it",
    );
    assert_eq!(
        tails(self::lanes_shifted_right_signed),
        [
            vec![0x0f, 0x6f],
            vec![0x0f, 0x60],
            vec![0x0f, 0xe1],
            vec![0x0f, 0x6f],
            vec![0x0f, 0x68],
            vec![0x0f, 0xe1],
            vec![0x0f, 0x63],
        ],
        "an arithmetic shift is spelled by masking, and no one mask carries \
         sixteen different signs; widening each lane to a word that holds it \
         twice is what puts the sign above the bits being shifted",
    );
}

/// Every byte-lane order comparison is built out of the one this silicon has.
///
/// The registry carries four order comparisons at byte width and this host
/// spells one of them. Which instructions each of the four becomes is the
/// whole of the claim, and the register order is half of it: `<` and `>` are
/// the same instruction with its operands the other way round, so a lowering
/// that read them in the order the directive names would answer the opposite
/// comparison and nothing about the emitted bytes would look wrong.
///
/// The unsigned half has no comparison to reach for at all. It asks for the
/// lane-wise unsigned minimum and holds it against one of the two operands,
/// which is why those two read three registers where the signed pair reads
/// two: the operand the answer is held against is fetched a second time.
#[test]
fn each_byte_lane_order_comparison_is_built_from_the_one_this_host_spells() {
    let written = |row: Packed| -> (Vec<Vec<u8>>, Vec<Option<u8>>) {
        let mut room = Room::new();
        let mut machine = room.machine(Capabilities::NATIVE);
        machine.open(0).expect("a record that will not open");
        row(&mut machine, 4, 2, 3)
            .expect("a whole-vector order comparison");
        machine.emit_Ret().expect("a return");
        machine.close().expect("a record that will not close");
        let read: Vec<Option<u8>> = at_step(&machine, 0, 0)
            .iter()
            .filter(|entry| entry.kind == Kind::FileLoad)
            .map(|entry| entry.names)
            .collect();
        (packed_tails(&machine, 0), read)
    };

    assert_eq!(
        written(self::lanes_signed_below),
        (vec![vec![0x0f, 0x64]], vec![Some(3), Some(2)]),
        "a signed lane-wise `<` is the packed signed `>` this host has, read \
         with its operands the other way round; reading them in the order \
         the directive names would answer `>` and emit the same instruction",
    );
    assert_eq!(
        written(self::lanes_signed_at_or_below),
        (
            vec![vec![0x0f, 0x64], vec![0x0f, 0x74], vec![0x0f, 0xef]],
            vec![Some(2), Some(3)],
        ),
        "a signed lane-wise `<=` is the complement of the packed signed `>`, \
         and the complement is an exclusive or against the all-ones vector a \
         lane-wise equality of a register with itself builds",
    );
    assert_eq!(
        written(self::lanes_at_or_below),
        (
            vec![vec![0x0f, 0xda], vec![0x0f, 0x74]],
            vec![Some(2), Some(3), Some(2)],
        ),
        "an unsigned lane-wise `<=` is the unsigned minimum of the two held \
         against the first operand: a lane that is the smaller of the two is \
         at or below the other",
    );
    assert_eq!(
        written(self::lanes_below),
        (
            vec![
                vec![0x0f, 0xda],
                vec![0x0f, 0x74],
                vec![0x0f, 0x74],
                vec![0x0f, 0xef],
            ],
            vec![Some(2), Some(3), Some(3)],
        ),
        "an unsigned lane-wise `<` is that same minimum held against the \
         *second* operand and complemented; holding it against the first \
         would answer `<=` and holding it against the second without \
         complementing would answer `>=`",
    );
    assert_eq!(
        written(self::vector_exclusive_or),
        (vec![vec![0x0f, 0xef]], vec![Some(2), Some(3)]),
        "a whole-vector exclusive or is one instruction and the one the \
         complements above are written with",
    );
}

#[test]
fn a_whole_vector_step_reads_and_writes_the_vector_bank_only() {
    let mut room = Room::new();
    let mut machine = room.machine(Capabilities::NATIVE);

    machine.open(0).expect("a record that will not open");
    machine
        .emit_VectorAndX128(4, 2, 3)
        .expect("a whole-vector and");
    machine.emit_Ret().expect("a return");
    machine.close().expect("a record that will not close");

    let touched: Vec<Kind> = at_step(&machine, 0, 0)
        .iter()
        .map(|entry| entry.kind)
        .collect();
    assert_eq!(
        touched,
        [
            Kind::FileLoad,
            Kind::FileLoad,
            Kind::Arithmetic,
            Kind::FileStore
        ],
        "a whole-vector step took other than two fetches, one combine and \
         one write-back, so something of it is held across the directive",
    );
}

#[test]
fn a_constant_lands_in_the_file_the_registry_names_and_not_the_value_kind() {
    let mut room = Room::new();
    let mut machine = room.machine(Capabilities::NATIVE);

    machine.open(0).expect("a record that will not open");
    machine.emit_Xconst64(1, 7).expect("an integer constant");
    machine.emit_FConst64(1, 7).expect("a floating constant");
    machine.emit_Ret().expect("a return");
    machine.close().expect("a record that will not close");

    assert_eq!(
        at_step(&machine, 0, 0)
            .iter()
            .filter(|entry| entry.kind == Kind::FileStore)
            .count(),
        0,
        "an integer constant is written back to the file instead of being \
         left in the register that holds it",
    );
    assert_eq!(
        at_step(&machine, 0, 1)
            .iter()
            .filter(|entry| entry.kind == Kind::FileStore)
            .count(),
        1,
        "a floating constant answered nothing into the floating bank, so \
         the same number went to the integer register of that name",
    );
}

#[test]
fn a_lane_bitmask_reads_the_vector_bank_and_answers_the_integer_file() {
    let mut room = Room::new();
    let mut machine = room.machine(Capabilities::NATIVE);

    machine.open(0).expect("a record that will not open");
    machine
        .emit_VectorBitmask8X128(3, 2)
        .expect("a lane bitmask");
    machine.emit_Ret().expect("a return");
    machine.close().expect("a record that will not close");

    let written: Vec<Kind> = at_step(&machine, 0, 0)
        .iter()
        .map(|entry| entry.kind)
        .collect();
    assert_eq!(
        written,
        [Kind::FileLoad, Kind::Arithmetic],
        "a lane bitmask took other than one fetch of the vector it reads \
         and the one instruction that gathers it",
    );
    let gathered = at_step(&machine, 0, 0)
        .into_iter()
        .find(|entry| entry.kind == Kind::Arithmetic)
        .map(|entry| spelling(&machine, &entry))
        .expect("a bitmask that gathered nothing");
    assert_eq!(
        gathered.first().copied(),
        Some(0x66),
        "a lane bitmask went out without the prefix that names the \
         sixteen-lane form, so it answered a bit for eight lanes",
    );
    assert!(
        gathered.windows(2).any(|pair| pair == [0x0f, 0xd7]),
        "the instruction emitted for a lane bitmask is not the one that \
         spells it",
    );
}

#[test]
fn a_widening_multiply_writes_both_halves_of_its_product_back() {
    let mut room = Room::new();
    let mut machine = room.machine(Capabilities::NATIVE);

    machine.open(0).expect("a record that will not open");
    machine
        .emit_Xwidemul64U(3, 4, 1, 2)
        .expect("a widening multiply");
    machine.emit_Ret().expect("a return");
    machine.close().expect("a record that will not close");

    let stored: Vec<Option<u8>> = at_step(&machine, 0, 0)
        .iter()
        .filter(|entry| entry.kind == Kind::FileStore)
        .map(|entry| entry.names)
        .collect();
    assert_eq!(
        stored,
        [Some(3), Some(4)],
        "a product twice as wide as a register answered into other than the \
         two registers the step names, so half of it is dropped",
    );
}

#[test]
fn a_fence_orders_a_store_against_the_load_after_it() {
    let mut room = Room::new();
    let mut machine = room.machine(Capabilities::NATIVE);
    machine.open(0).expect("a record that will not open");

    machine.emit_AtomicFence().expect("a fence names no address");
    machine.emit_Ret().expect("a return");
    machine.close().expect("a record that will not close");

    let fenced = at_step(&machine, 0, 0)
        .into_iter()
        .map(|entry| spelling(&machine, &entry))
        .next()
        .expect("a fence that emitted nothing");
    assert_eq!(
        fenced,
        [0x0f, 0xae, 0xf0],
        "the instruction emitted for a fence is not the one that orders a \
         store against the load after it",
    );
}

/// Answers the bytes of the one indivisible instruction one directed step
/// emitted.
fn indivisible_at(
    machine: &NativeMachine<'_, REGISTERS>,
    step: u32,
) -> Vec<u8> {
    at_step(machine, 0, step)
        .into_iter()
        .filter(|entry| entry.kind == Kind::MemoryAtomic)
        .map(|entry| spelling(machine, &entry))
        .next()
        .expect("a step that emitted no indivisible instruction")
}

#[test]
fn an_atomic_reaches_the_address_the_guest_named_and_not_its_base() {
    const OFFSET: i32 = 0x40;

    let mut room = Room::new();
    let mut machine = room.machine(Capabilities::NATIVE);
    machine.open(0).expect("a record that will not open");

    machine
        .emit_AtomicAddI32Little(3, 1, OFFSET, 2)
        .expect("an atomic add");
    machine.emit_Ret().expect("a return");
    machine.close().expect("a record that will not close");

    let spelled = indivisible_at(&machine, 0);
    assert_eq!(
        spelled.first().copied(),
        Some(0xf0),
        "an atomic add is written without the prefix that holds the bus, so \
         two threads observe it half done",
    );
    assert_eq!(
        spelled.get(1..3),
        Some(&[0x0f, 0xc1][..]),
        "an atomic add is spelled as something other than the exchanging add",
    );
    let displacement = spelled
        .len()
        .checked_sub(4)
        .and_then(|at| spelled.get(at..))
        .and_then(|bytes| <[u8; 4]>::try_from(bytes).ok())
        .map(i32::from_le_bytes)
        .expect("an atomic that wrote no displacement");
    assert_eq!(
        displacement, OFFSET,
        "an atomic reached its base register rather than the address the \
         guest named, which under concurrency is a wrong answer no run \
         reports",
    );
}

#[test]
fn an_atomic_store_is_the_exchange_and_never_a_plain_write() {
    let mut room = Room::new();
    let mut machine = room.machine(Capabilities::NATIVE);
    machine.open(0).expect("a record that will not open");

    machine
        .emit_AtomicStoreI64Little(1, 0, 2)
        .expect("an atomic store");
    machine.emit_Ret().expect("a return");
    machine.close().expect("a record that will not close");

    let spelled = indivisible_at(&machine, 0);
    assert!(
        spelled.contains(&0x87),
        "an atomic store is spelled as something other than the exchange, so \
         nothing orders it against the load after it",
    );
    assert_eq!(
        occurrences(&machine, 0, Kind::MemoryStore),
        0,
        "an atomic store emitted a plain write, which another thread may \
         observe before every write this one made before it",
    );
}

#[test]
fn a_compare_and_swap_reads_its_expectation_out_of_the_accumulator() {
    let mut room = Room::new();
    let mut machine = room.machine(Capabilities::NATIVE);
    machine.open(0).expect("a record that will not open");

    machine
        .emit_AtomicCompareAndSwapI32Little(3, 1, 0, 2)
        .expect("a compare and swap");
    machine.emit_Ret().expect("a return");
    machine.close().expect("a record that will not close");

    let loaded: Vec<Option<u8>> = at_step(&machine, 0, 0)
        .iter()
        .filter(|entry| entry.kind == Kind::FileLoad)
        .map(|entry| entry.names)
        .collect();
    assert_eq!(
        loaded,
        [Some(1), Some(3), Some(2)],
        "a compare and swap read something other than the address, the \
         register it answers into and the value it offers, in that order; \
         the expectation is the destination's own value and the encoding \
         names no register but the accumulator for it",
    );
    let spelled = indivisible_at(&machine, 0);
    assert_eq!(
        spelled.get(1..3),
        Some(&[0x0f, 0xb1][..]),
        "a compare and swap is spelled as something other than the compare \
         and exchange",
    );
    let stored: Vec<Option<u8>> = at_step(&machine, 0, 0)
        .iter()
        .filter(|entry| entry.kind == Kind::FileStore)
        .map(|entry| entry.names)
        .collect();
    assert_eq!(
        stored,
        [Some(3)],
        "a compare and swap answered somewhere other than the one register \
         the format says it observes into",
    );
}

#[test]
fn an_atomic_this_silicon_has_no_instruction_for_repeats_until_it_takes() {
    let mut room = Room::new();
    let mut machine = room.machine(Capabilities::NATIVE);
    machine.open(0).expect("a record that will not open");

    machine
        .emit_AtomicOrI64Little(3, 1, 0, 2)
        .expect("an atomic or");
    machine.emit_Ret().expect("a return");
    machine.close().expect("a record that will not close");

    let entries = at_step(&machine, 0, 0);
    let branch = entries
        .iter()
        .find(|entry| entry.kind == Kind::Branch)
        .expect(
            "a fold that never repeats, so a lost race answers a value \
                 no thread ever stored",
        );
    let distance = branch
        .distance()
        .expect("a branch inside one directive that was left unresolved");
    assert!(
        distance < 0,
        "the fold's branch reaches forwards, so a compare and swap that did \
         not take is never attempted again",
    );
    let landing = i64::from(branch.offset)
        + i64::from(branch.length)
        + i64::from(distance);
    let exchanged = entries
        .iter()
        .find(|entry| entry.kind == Kind::MemoryAtomic)
        .expect("a fold that exchanges nothing");
    assert!(
        landing < i64::from(exchanged.offset)
            && landing > i64::from(exchanged.offset) - i64::from(u8::MAX),
        "the fold repeats from somewhere other than just above the exchange, \
         so either the value it offers or the value it observed is fetched \
         again after the race was lost",
    );
}

/// The mask the shuffle fixtures below are given.
///
/// Every even lane reads the second source and every odd lane the first, and
/// the last lane names neither. Alternating is what makes the two spelled
/// masks each other's complement, so a lowering that used one mask for both
/// shuffles, or the same mask twice, answers a different vector; and the lane
/// naming neither is what says an index outside both sources is zeroed rather
/// than wrapped into one of them.
const SHUFFLE_MASK: [u8; 16] =
    [16, 1, 18, 3, 20, 5, 22, 7, 24, 9, 26, 11, 28, 13, 30, 200];

#[test]
fn a_call_places_every_argument_it_carries_before_it_writes_any_of_them() {
    let mut room = Room::new();
    let mut machine = room.machine(Capabilities::NATIVE);
    machine.open(0).expect("a record that will not open");

    machine.emit_Call2(5, 0, 1).expect("a call carrying two");
    machine.emit_Ret().expect("a return");
    machine.close().expect("a record that will not close");

    let touched: Vec<(Kind, Option<u8>)> = at_step(&machine, 0, 0)
        .iter()
        .filter(|entry| matches!(entry.kind, Kind::FileLoad | Kind::FileStore))
        .map(|entry| (entry.kind, entry.names))
        .collect();
    assert_eq!(
        touched,
        [
            (Kind::FileLoad, Some(5)),
            (Kind::FileLoad, Some(0)),
            (Kind::FileStore, Some(0)),
            (Kind::FileStore, Some(1)),
        ],
        "a call that carries its arguments fetched one and stored it before \
         fetching the next; the second argument here names register zero, \
         which is the first argument's destination, so storing as it went \
         passes the first argument twice and the callee never sees the \
         second",
    );
}

#[test]
fn a_shuffle_splits_its_mask_so_no_output_lane_is_written_twice() {
    let (first, second) = shuffle_masks(u128::from_le_bytes(SHUFFLE_MASK))
        .expect("a mask this machine spells");
    assert_eq!(
        first.to_le_bytes(),
        [
            0x80, 1, 0x80, 3, 0x80, 5, 0x80, 7, 0x80, 9, 0x80, 11, 0x80, 13,
            0x80, 0x80
        ],
        "the mask the first source is shuffled by selects a lane the second \
         source supplies, so their union writes that lane twice and answers \
         the two ored together rather than the one the guest named",
    );
    assert_eq!(
        second.to_le_bytes(),
        [
            0, 0x80, 2, 0x80, 4, 0x80, 6, 0x80, 8, 0x80, 10, 0x80, 12, 0x80,
            14, 0x80
        ],
        "the mask the second source is shuffled by does not rebase its \
         indices onto that source, so every lane it supplies is read from \
         sixteen lanes below the one the guest named",
    );
    for (lane, (left, right)) in first
        .to_le_bytes()
        .iter()
        .zip(second.to_le_bytes())
        .enumerate()
    {
        assert!(
            *left == 0x80 || right == 0x80,
            "lane {lane} is selected by both masks, so the union writes it \
             twice",
        );
    }
}

#[test]
fn a_shuffle_reads_both_sources_and_ors_what_each_supplied() {
    let mut room = Room::new();
    let mut machine = room.machine(Capabilities::NATIVE);
    machine.open(0).expect("a record that will not open");

    machine
        .emit_VectorShuffle8X128(3, 1, 2, u128::from_le_bytes(SHUFFLE_MASK))
        .expect("a byte shuffle");
    machine.emit_Ret().expect("a return");
    machine.close().expect("a record that will not close");

    let entries = at_step(&machine, 0, 0);
    let packed: Vec<Vec<u8>> = entries
        .iter()
        .filter(|entry| entry.kind == Kind::Arithmetic)
        .map(|entry| spelling(&machine, entry))
        .collect();
    assert_eq!(
        packed
            .iter()
            .map(|bytes| bytes.get(1..4).map(<[u8]>::to_vec))
            .collect::<Vec<_>>(),
        [
            Some(vec![0x0f, 0x38, 0x00]),
            Some(vec![0x0f, 0x38, 0x00]),
            Some(vec![0x0f, 0xeb, 0xc1]),
        ],
        "a byte shuffle is not one shuffle of each source followed by their \
         union, so one of the two sources reaches the answer unshuffled or \
         not at all",
    );
    for bytes in &packed {
        assert_eq!(
            bytes.first().copied(),
            Some(0x66),
            "a packed step is written without the prefix that makes it touch \
             the whole vector, so it moves eight of the sixteen bytes and \
             leaves the rest as it found them",
        );
    }
    let touched: Vec<Option<u8>> = entries
        .iter()
        .filter(|entry| matches!(entry.kind, Kind::FileLoad | Kind::FileStore))
        .map(|entry| entry.names)
        .collect();
    assert_eq!(
        touched,
        [Some(1), Some(2), Some(3)],
        "a byte shuffle read something other than its two sources or \
         answered somewhere other than the register the step names",
    );
}

#[test]
fn a_doubled_width_sum_reads_all_four_halves_before_it_writes_either() {
    let mut room = Room::new();
    let mut machine = room.machine(Capabilities::NATIVE);
    machine.open(0).expect("a record that will not open");

    machine
        .emit_Xadd128(5, 6, 1, 2, 3, 4)
        .expect("a doubled-width sum");
    machine.emit_Ret().expect("a return");
    machine.close().expect("a record that will not close");

    let entries = at_step(&machine, 0, 0);
    let loaded: Vec<Option<u8>> = entries
        .iter()
        .filter(|entry| entry.kind == Kind::FileLoad)
        .map(|entry| entry.names)
        .collect();
    assert_eq!(
        loaded,
        [Some(1), Some(3), Some(2), Some(4)],
        "a doubled-width sum fetched something other than both halves of \
         both operands, or fetched them somewhere other than before the low \
         sum; a fetch between the halves clears the carry the high half \
         reads, and a fetch after the low answer is stored reads a register \
         the answer has already been written over",
    );
    let stored: Vec<Option<u8>> = entries
        .iter()
        .filter(|entry| entry.kind == Kind::FileStore)
        .map(|entry| entry.names)
        .collect();
    assert_eq!(
        stored,
        [Some(5), Some(6)],
        "a sum twice as wide as a register answered into other than the two \
         registers the step names, so half of it is dropped",
    );
    let arithmetic: Vec<usize> = entries
        .iter()
        .enumerate()
        .filter(|(_, entry)| entry.kind == Kind::Arithmetic)
        .map(|(at, _)| at)
        .collect();
    assert_eq!(
        arithmetic.len(),
        2,
        "a doubled-width sum is not two instructions, so one of its halves \
         is computed by something other than the carry chain",
    );
    let adjacent = arithmetic
        .first()
        .copied()
        .zip(arithmetic.get(1).copied())
        .is_some_and(|(low, high)| high == low + 1);
    assert!(
        adjacent,
        "an instruction stands between the low sum and the high one, and \
         every instruction that writes a flag clears the carry the high half \
         is reading",
    );
}

#[test]
fn a_doubled_width_difference_borrows_where_the_sum_carries() {
    let spelled = |row: Doubled| -> Vec<Vec<u8>> {
        let mut room = Room::new();
        let mut machine = room.machine(Capabilities::NATIVE);
        machine.open(0).expect("a record that will not open");
        row(&mut machine, 5, 6, 1, 2, 3, 4)
            .expect("a doubled-width step");
        machine.emit_Ret().expect("a return");
        machine.close().expect("a record that will not close");
        at_step(&machine, 0, 0)
            .into_iter()
            .filter(|entry| entry.kind == Kind::Arithmetic)
            .map(|entry| spelling(&machine, &entry))
            .collect()
    };

    let sum = spelled(self::doubled_sum);
    let difference = spelled(self::doubled_difference);
    assert_ne!(
        sum, difference,
        "a doubled-width difference is spelled as the sum, so a guest \
         subtracting one wide value from another is answered their sum",
    );
    assert_eq!(
        sum.iter()
            .map(|bytes| bytes.get(1).copied())
            .collect::<Vec<_>>(),
        [Some(0x01), Some(0x11)],
        "a doubled-width sum's halves are not the plain add and the add that \
         reads the carry",
    );
    assert_eq!(
        difference
            .iter()
            .map(|bytes| bytes.get(1).copied())
            .collect::<Vec<_>>(),
        [Some(0x29), Some(0x19)],
        "a doubled-width difference's halves are not the plain subtract and \
         the subtract that reads the borrow",
    );
}

#[test]
fn a_widening_multiply_reads_its_operands_with_the_sign_its_opcode_names() {
    let digit_of = |row: Chosen| -> u8 {
        let mut room = Room::new();
        let mut machine = room.machine(Capabilities::NATIVE);
        machine.open(0).expect("a record that will not open");
        row(&mut machine, 3, 4, 1, 2).expect("a widening multiply");
        machine.emit_Ret().expect("a return");
        machine.close().expect("a record that will not close");
        let product = at_step(&machine, 0, 0)
            .into_iter()
            .filter(|entry| entry.kind == Kind::Arithmetic)
            .map(|entry| spelling(&machine, &entry))
            .next()
            .expect("a multiply that multiplied nothing");
        let modrm = product.last().copied().unwrap_or_default();
        (modrm >> 3) & 7
    };

    assert_ne!(
        digit_of(self::widening_product_unsigned),
        digit_of(self::widening_product_signed),
        "the unsigned widening product and the signed one went out as the \
         same instruction, so one of them sign-extends operands the format \
         says are not signed",
    );
    assert_eq!(
        digit_of(self::widening_product_unsigned),
        4,
        "an unsigned widening product is spelled by the instruction that \
         reads its operands as signed",
    );
}

/// Answers the guest registers a frame opening and its closing each name.
///
/// The map is asked for *which* register each access belongs to and for
/// nothing else, because that is the whole of what a bank is: a set of guest
/// registers, written on the way in and read on the way out.
fn banked(
    machine: &NativeMachine<'_, REGISTERS>,
    kind: Kind,
) -> Vec<Option<u8>> {
    machine
        .instructions(0)
        .expect("no such record")
        .iter()
        .filter(|entry| entry.kind == kind)
        .map(|entry| entry.names)
        .collect()
}

/// The bank this machine writes is the bank the format names, register for
/// register.
///
/// This machine held a bank of its own once, a first register and a width,
/// and walked `first + bit` across it. The format holds one register out of
/// that span, the guest stack pointer, because a body that preserved it would
/// restore the frame's own base out from under the release that follows. So
/// the two answered differently about which registers a mask may name, and a
/// mask naming the stack pointer was refused where it was stepped and
/// silently emitted where it was compiled.
///
/// What is asked here is that one reading answers both: the registers stored
/// on the way in are exactly [`::polyasm_format::saved::named`]'s answer over
/// the bits of the mask, and the registers loaded on the way out are the same
/// registers in the same order.
#[test]
fn the_bank_a_frame_preserves_is_the_bank_the_format_names() {
    let mut room = Room::new();
    let mut machine = room.machine(Capabilities::default());
    machine.open(0).expect("a record that will not open");
    machine
        .emit_PushFrameSave(128, saved::every())
        .expect("a frame the format packs");
    machine
        .emit_PopFrameRestore(128, saved::every())
        .expect("a frame the format packs");
    machine.emit_Ret().expect("a return");
    machine.close().expect("a record that will not close");

    let named: Vec<Option<u8>> = (0..u32::BITS)
        .filter(|bit| saved::every() & (1 << bit) != 0)
        .filter_map(saved::named)
        .map(|register| u8::try_from(register).ok())
        .collect();
    assert!(!named.is_empty(), "the bank a frame save promises is empty");

    assert_eq!(
        banked(&machine, Kind::MemoryStore),
        named,
        "the registers a frame opening stores are not the bank the format \
         names",
    );
    assert_eq!(
        banked(&machine, Kind::MemoryLoad),
        named,
        "the registers a frame closing reads back are not the ones its \
         opening stored",
    );
    assert!(
        !named.contains(&Some(GUEST_STACK_POINTER)),
        "a frame save writes the guest stack pointer into its own frame",
    );
}

/// A frame promising a register no body may keep a value in is refused here
/// too.
///
/// The refusal the interpreter writes, asked of this machine, because a
/// record refused in one lane and emitted in the other is a body whose
/// meaning depends on which lane opened it. The bit is found rather than
/// written down: it is the one bit inside the bank the format answers no
/// register for, and the register it would fall on is the stack pointer.
#[test]
fn a_frame_promising_the_stack_pointer_is_refused() {
    let hole = (0..u32::BITS)
        .find(|bit| {
            saved::named(*bit).is_none()
                && (bit + 1..u32::BITS)
                    .any(|above| saved::named(above).is_some())
        })
        .expect("the bank's one hole");
    assert_eq!(
        saved::named(hole.wrapping_add(1))
            .and_then(|register| u8::try_from(register).ok()),
        GUEST_STACK_POINTER.checked_add(1),
        "the hole in the bank does not fall on the stack pointer",
    );

    let mut room = Room::new();
    let mut machine = room.machine(Capabilities::default());
    machine.open(0).expect("a record that will not open");
    assert!(
        machine.emit_PushFrameSave(128, 1 << hole).is_err(),
        "a frame promising the stack pointer was emitted rather than refused",
    );
}

/// No register a frame save preserves is one a call places an argument in.
///
/// Why the bank is the upper half of the file and not a span carved out of
/// the low registers: a caller writes its arguments into the low registers
/// immediately before it enters, so a bank reaching them would have the
/// callee's opening store the caller's arguments and its closing hand them
/// back over whatever the body computed. This is that split asked of the
/// emitted body rather than of the constant, so a bank that moved down would
/// answer here and not only where it was written.
#[test]
fn no_register_a_frame_preserves_carries_an_argument() {
    let mut room = Room::new();
    let mut machine = room.machine(Capabilities::default());
    machine.open(0).expect("a record that will not open");
    machine
        .emit_PushFrameSave(128, saved::every())
        .expect("a frame the format packs");
    machine.emit_Ret().expect("a return");
    machine.close().expect("a record that will not close");

    let arguments =
        u8::try_from(::polyasm_format::executable::INTEGER_ARGUMENT_REGISTERS)
            .expect("an argument count one register name spans");
    for register in banked(&machine, Kind::MemoryStore).into_iter().flatten() {
        assert!(
            register >= arguments,
            "a frame save preserves register {register}, which a call places \
             an argument in",
        );
    }
}
