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
use ::polytime_core::{capability::Capabilities, machine::Emitter};
use ::polytime_machine_host::{
    NativeMachine,
    encode::{Entry, HELD, Kind},
    native::SAVES_NOTHING,
    native::{Pending, Placed},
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
                host_dispatch_slot: 64,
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

fn tag(opcode: Opcode) -> u32 {
    u32::from(opcode.tag())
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
    let _ = wide;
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

/// Answers the four-byte immediate one instruction ends with.
///
/// Every form this machine writes an immediate in puts it last, so the last
/// four bytes are it. A test that wants to know *which* host operation a body
/// asked for has to read this: the ordinal travels in an immediate and in
/// nothing else.
fn immediate_of(bytes: &[u8]) -> i32 {
    let at = bytes
        .len()
        .checked_sub(4)
        .expect("an instruction with no room");
    let held: [u8; 4] = bytes
        .get(at..at + 4)
        .and_then(|slice| slice.try_into().ok())
        .expect("four bytes of immediate");
    i32::from_le_bytes(held)
}

/// Answers which slot of the register file one instruction addresses.
///
/// Absent where the instruction does not address the file at all, which is
/// what tells a store into the file apart from a store through a guest
/// pointer that happens to name the same number.
fn file_slot(decoded: &Decoded) -> Option<u8> {
    if decoded.base != ::polytime_machine_host::encode::FILE {
        return None;
    }
    let word = i32::from(::polytime_machine_host::encode::WORD_BYTES);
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
    machine
        .emit_const(tag(Opcode::Xconst64), 1, 4096)
        .expect("a constant");
    machine
        .emit_const(tag(Opcode::Xconst64), 2, 65536)
        .expect("a constant");
    machine
        .emit_load(tag(Opcode::XLoad64LeO32), 3, 1, 0)
        .expect("a load");
    machine.emit_move(tag(Opcode::Xmov), 4, 3).expect("a move");
    machine
        .emit_store(tag(Opcode::XStore64LeO32), 4, 2, 0)
        .expect("a store");
    machine.emit_return().expect("a return");
    machine.close().expect("a record that will not close");
}

/// Directs the shape `copy-one-word-in-loop` leaves the passes as: a guard at
/// the top, a landing, a body, and one branch at the bottom that reaches back.
fn copy_eight_repeated(machine: &mut NativeMachine<'_, REGISTERS>) {
    machine.open(0).expect("a record that will not open");
    machine
        .emit_const(tag(Opcode::Xconst64), 1, 4096)
        .expect("a constant");
    machine
        .emit_const(tag(Opcode::Xconst64), 5, 0)
        .expect("a constant");
    machine
        .emit_const(tag(Opcode::Xconst64), 6, 1000)
        .expect("a constant");
    machine
        .emit_branch(tag(Opcode::BrIfXulteq64), 6, 5, 0, 7)
        .expect("a guard");
    machine.emit_label(4).expect("a landing");
    machine
        .emit_load(tag(Opcode::XLoad64LeO32), 3, 1, 0)
        .expect("a load");
    machine
        .emit_store(tag(Opcode::XStore64LeO32), 3, 1, 8)
        .expect("a store");
    machine
        .emit_const(tag(Opcode::Xconst64), 7, 1)
        .expect("a constant");
    machine
        .emit_binary(tag(Opcode::Xadd64), 5, 5, 7)
        .expect("an add");
    machine
        .emit_branch(tag(Opcode::BrIfXult64), 5, 6, 0, 4)
        .expect("a backedge");
    machine.emit_return().expect("a return");
    machine.close().expect("a record that will not close");
}

/// Directs a body that names more registers than the widest budget holds, so
/// that how many are held decides how much traffic the file takes.
fn pressured(machine: &mut NativeMachine<'_, REGISTERS>) {
    machine.open(0).expect("a record that will not open");
    for register in 1..=7 {
        machine
            .emit_const(tag(Opcode::Xconst64), register, u128::from(register))
            .expect("a constant");
    }
    for register in 1..=7 {
        machine
            .emit_binary(tag(Opcode::Xadd64), register, register, 1)
            .expect("an add");
    }
    for register in (1..=7).rev() {
        machine
            .emit_binary(tag(Opcode::Xadd64), register, 1, register)
            .expect("an add");
    }
    machine.emit_return().expect("a return");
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
        .emit_const(tag(Opcode::Xconst64), 1, 7)
        .expect("a constant");
    let before = machine.map().len();
    machine.emit_label(1).expect("a landing");
    let after = machine.map().len();
    machine.emit_return().expect("a return");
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
/// at all, which is why one prologue instruction stands where a host frame took
/// two, the second one moved a stack this frame no longer comes from. And the
/// order is fetch, stand, cut: a body that reserved before it stood would be
/// addressing a frame that is not yet its own.
///
/// The registers are read from the bytes. `Entry::names` is what the caller
/// told `close` it is writing, so comparing it against the same constant the
/// machine is built from compares two constants and passes whatever the
/// emitted instruction addresses.
#[test]
fn a_guest_frame_is_cut_from_the_guest_stack_pointer() {
    let mut room = Room::new();
    let mut machine = room.machine(Capabilities::NATIVE);
    let stack = guest_stack_pointer();

    machine.open(0).expect("a record that will not open");
    machine.emit_frame_open(16, SAVES_NOTHING).expect("a frame");
    machine.emit_frame_pointer(9).expect("a frame pointer");
    machine
        .emit_frame_close(16, SAVES_NOTHING)
        .expect("a frame");
    machine.emit_return().expect("a return");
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
        ::polytime_machine_host::encode::FILE,
        "the frame is fetched out of the register file",
    );
    assert_eq!(
        fetch.displacement,
        i32::from(stack)
            * i32::from(::polytime_machine_host::encode::WORD_BYTES),
        "the slot it is fetched from is the guest stack pointer's",
    );
    let stood = found_in(&machine, &opened, |held| {
        held.opcode == 0x89
            && held.base == ::polytime_machine_host::encode::FRAME
    });
    assert_eq!(
        stood.base,
        ::polytime_machine_host::encode::FRAME,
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
    machine.emit_frame_open(0, SAVES_NOTHING).expect("a frame");
    machine.emit_return().expect("a return");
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
            && held.base == ::polytime_machine_host::encode::FRAME
    });
    assert_eq!(
        stood.base,
        ::polytime_machine_host::encode::FRAME,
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
    machine.emit_call(9).expect("a call");
    machine.emit_return().expect("a return");
    machine.close().expect("a record that will not close");

    machine.open(9).expect("a record that will not open");
    machine.emit_return().expect("a return");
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
    machine.emit_call(9).expect("a call");
    machine.emit_return().expect("a return");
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
        .emit_const(tag(Opcode::Xconst64), 1, 100)
        .expect("a constant");
    machine
        .emit_const(tag(Opcode::Xconst64), 2, 12)
        .expect("a constant");
    machine
        .emit_binary(tag(Opcode::Xadd64), 2, 1, 2)
        .expect("an addition into its own right operand");
    machine.emit_return().expect("a return");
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
            machine.emit_return().expect("a return");
        }),
        ("one frame, one exit", &|machine| {
            machine.emit_frame_open(16, SAVES_NOTHING).expect("a frame");
            machine
                .emit_frame_close(16, SAVES_NOTHING)
                .expect("a frame that will not close");
            machine.emit_return().expect("a return");
        }),
        ("one frame, two exits", &|machine| {
            machine.emit_frame_open(16, SAVES_NOTHING).expect("a frame");
            machine
                .emit_frame_close(16, SAVES_NOTHING)
                .expect("a frame that will not close");
            machine.emit_return().expect("a return");
            machine.emit_return().expect("a second return");
        }),
        ("one frame, an exit that refuses", &|machine| {
            machine.emit_frame_open(16, SAVES_NOTHING).expect("a frame");
            machine.emit_trap(0, 0).expect("a refusal");
            machine.emit_return().expect("a return");
        }),
        ("one frame, closed twice", &|machine| {
            machine.emit_frame_open(16, SAVES_NOTHING).expect("a frame");
            machine
                .emit_frame_close(16, SAVES_NOTHING)
                .expect("a frame that will not close");
            machine.emit_frame_open(16, SAVES_NOTHING).expect("a frame");
            machine
                .emit_frame_close(16, SAVES_NOTHING)
                .expect("a frame that will not close");
            machine.emit_return().expect("a return");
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
    machine.emit_frame_open(16, SAVES_NOTHING).expect("a frame");
    machine
        .emit_frame_close(16, SAVES_NOTHING)
        .expect("a frame that will not close");
    machine.emit_return().expect("a return");
    machine.emit_return().expect("a second return");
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

/// The ordinal is read from the bytes. It is what tells one host operation
/// from another and it is carried by an immediate, so an assertion over the
/// instruction map's `names` compares two constants and stays green while the
/// emitted call asks the host for a different operation than the guest named.
#[test]
fn a_host_call_is_reached_through_the_slot_it_was_given() {
    let mut room = Room::new();
    let mut machine = room.machine(Capabilities::NATIVE);

    machine.open(0).expect("a record that will not open");
    machine.emit_host_call(3).expect("a host call");
    machine.emit_return().expect("a return");
    machine.close().expect("a record that will not close");

    assert_eq!(occurrences(&machine, 0, Kind::IndirectCall), 1);
    assert_eq!(occurrences(&machine, 0, Kind::DirectCall), 0);

    let raised = step_of(&machine, 0, 0);
    assert_eq!(raised.len(), 3, "a host call is three instructions");

    let ordinal = decode(bytes_of(&machine, &raised[0]))
        .expect("an instruction that names registers");
    assert_eq!(
        ordinal.base,
        ::polytime_machine_host::encode::HOST_CALL_ORDINAL,
        "the ordinal is placed in the register the dispatcher reads it from",
    );
    assert_eq!(
        immediate_of(bytes_of(&machine, &raised[0])),
        3,
        "and the number placed there is the one the guest named",
    );

    let dispatcher = decode(bytes_of(&machine, &raised[1]))
        .expect("an instruction that names registers");
    assert_eq!(
        dispatcher.opcode, 0x8b,
        "the dispatch pointer is read out of the file",
    );
    assert_eq!(
        file_slot(&dispatcher),
        Some(64),
        "the dispatcher came from another slot",
    );
    assert_eq!(
        dispatcher.register,
        ::polytime_machine_host::encode::SCRATCH,
        "and it is read into the register the call goes through",
    );

    let entered = decode(bytes_of(&machine, &raised[2]))
        .expect("an instruction that names registers");
    assert_eq!(entered.opcode, 0xff, "the body enters through a register");
    assert_eq!(entered.register, 2, "and the entry is a call, not a jump");
    assert_eq!(
        entered.base,
        ::polytime_machine_host::encode::SCRATCH,
        "through the register the dispatch pointer is just read into",
    );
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
    machine.emit_jump(9).expect("a jump");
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
fn a_step_this_machine_cannot_spell_is_refused_rather_than_dropped() {
    let mut room = Room::new();
    let mut machine = room.machine(Capabilities::NATIVE);
    machine.open(0).expect("a record that will not open");

    assert!(machine.emit_vector(0, 1, 2, 3).is_err());
    assert!(machine.emit_atomic(0, 1, 2, 3).is_err());
    assert!(machine.emit_memory(0, 1, 2, 3).is_err());
    assert!(machine.emit_binary(0, 1, 2, 3).is_err());
    assert!(machine.emit_load(0, 1, 2, 0).is_err());
    assert!(
        !machine
            .emit_memory_constant(0, 1, 2, 8)
            .expect("a copy this machine declines"),
    );
}

#[test]
fn a_load_directed_as_a_store_is_refused() {
    let mut room = Room::new();
    let mut machine = room.machine(Capabilities::NATIVE);
    machine.open(0).expect("a record that will not open");

    assert!(
        machine
            .emit_store(tag(Opcode::XLoad64LeO32), 1, 2, 0)
            .is_err(),
    );
    assert!(
        machine
            .emit_load(tag(Opcode::XStore64LeO32), 1, 2, 0)
            .is_err(),
    );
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
            host_dispatch_slot: 64,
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
    let refused = (0..8).any(|value| {
        machine.emit_const(tag(Opcode::Xconst64), 1, value).is_err()
    });
    assert!(refused, "a buffer with no room took every instruction");
}

#[test]
fn the_widths_a_tag_carries_are_the_widths_that_are_emitted() {
    let mut room = Room::new();
    let mut machine = room.machine(Capabilities::NATIVE);

    machine.open(0).expect("a record that will not open");
    machine
        .emit_const(tag(Opcode::Xconst64), 1, 0)
        .expect("a constant");
    machine
        .emit_load(tag(Opcode::XLoad8S32O32), 2, 1, 0)
        .expect("a signed byte load");
    machine
        .emit_load(tag(Opcode::XLoad8U32O32), 3, 1, 0)
        .expect("an unsigned byte load");
    machine.emit_return().expect("a return");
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

/// Directs three constants and one choice between two of them.
///
/// `into` is a parameter because the whole of what a select has to be careful
/// about is whether the register it writes is one of the ones it reads: a
/// destination that already holds the value taken cannot be copied over
/// before the move reads it.
fn selecting(
    machine: &mut NativeMachine<'_, REGISTERS>,
    opcode: Opcode,
    into: u8,
) {
    machine.open(0).expect("a record that will not open");
    machine
        .emit_const(tag(Opcode::Xconst64), 1, 7)
        .expect("a constant");
    machine
        .emit_const(tag(Opcode::Xconst64), 2, 9)
        .expect("a constant");
    machine
        .emit_const(tag(Opcode::Xconst64), 3, 1)
        .expect("a constant");
    machine
        .emit_select(tag(opcode), into, 3, 1, 2)
        .expect("a select");
    machine.emit_return().expect("a return");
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
    selecting(&mut machine, Opcode::XSelect64, 4);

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

#[test]
fn a_select_reads_its_condition_at_thirty_two_bits_at_both_widths() {
    for opcode in [Opcode::XSelect32, Opcode::XSelect64] {
        let mut room = Room::new();
        let mut machine = room.machine(Capabilities::NATIVE);
        selecting(&mut machine, opcode, 4);

        let compared: Vec<Entry> = at_step(&machine, 0, CHOICE)
            .into_iter()
            .filter(|entry| entry.kind == Kind::Compare)
            .collect();
        let [test] = compared.as_slice() else {
            panic!("a select tested its condition other than once")
        };
        assert!(
            !widened(&spelling(&machine, test)),
            "{} read a condition whose only set bits sit above bit \
             thirty-one as true, which the format calls false",
            opcode.tag(),
        );
    }
}

#[test]
fn a_select_writes_its_destination_at_the_width_its_opcode_names() {
    for (opcode, wide) in
        [(Opcode::XSelect32, false), (Opcode::XSelect64, true)]
    {
        let mut room = Room::new();
        let mut machine = room.machine(Capabilities::NATIVE);
        selecting(&mut machine, opcode, 4);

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
    selecting(&mut into_a_third, Opcode::XSelect64, 4);
    let apart = at_step(&into_a_third, 0, CHOICE)
        .iter()
        .filter(|entry| entry.kind == Kind::Move)
        .count();
    drop(into_a_third);

    let mut room = Room::new();
    let mut into_the_taken = room.machine(Capabilities::NATIVE);
    selecting(&mut into_the_taken, Opcode::XSelect64, 1);
    let together = at_step(&into_the_taken, 0, CHOICE)
        .iter()
        .filter(|entry| entry.kind == Kind::Move)
        .count();

    assert_eq!(
        apart, 2,
        "a select writing a register it reads neither of took other than a \
         copy and a move that answers a condition",
    );
    assert_eq!(
        together, 1,
        "a select whose destination already held the value taken copied the \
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
        .emit_const(tag(Opcode::Xconst64), 1, 3)
        .expect("a constant");
    machine
        .emit_const(tag(Opcode::Xconst64), 2, 5)
        .expect("a constant");
    machine
        .emit_multiply_add(tag(Opcode::Xmadd64), into, 1, 2, addend)
        .expect("a fused multiply-add");
    machine.emit_return().expect("a return");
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
        .emit_const(tag(Opcode::Xconst64), 1, 7)
        .expect("a constant");
    machine.emit_move(tag(Opcode::Xmov), 1, 1).expect("a copy");
    machine
        .emit_const(tag(Opcode::Xconst64), 2, 1)
        .expect("a constant");
    machine
        .emit_branch(tag(Opcode::BrIfXeq64), 2, 2, 0, 1)
        .expect("a branch");
    machine.emit_return().expect("a return");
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
    let above_a_signed_word = i64::from(u32::MAX);

    machine.open(0).expect("a record that will not open");
    machine
        .emit_const(tag(Opcode::Xconst64), 1, 1)
        .expect("a constant");
    machine
        .emit_branch(tag(Opcode::BrIfXulteq64U32), 1, 0, above_a_signed_word, 0)
        .expect(
            "a branch against an unsigned constant above two thousand \
             million is refused over a field width",
        );
    machine.emit_return().expect("a return");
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
        selecting(&mut machine, Opcode::XSelect64, into);
        at_step(&machine, 0, CHOICE)
            .iter()
            .filter(|entry| entry.kind == Kind::Move)
            .map(|entry| spelling(&machine, entry))
            .find_map(|bytes| condition_of(&bytes))
    };

    assert_eq!(
        spelling_of(4),
        Some(0x45),
        "a select writing a third register moved its answer in when the \
         condition is zero, which is the value the format says is false",
    );
    assert_eq!(
        spelling_of(1),
        Some(0x44),
        "a select already holding the value taken moved the other one in \
         when the condition held, which is when it must keep what it has",
    );
}

#[test]
fn a_vector_access_moves_a_whole_vector_and_not_a_scalar() {
    let mut room = Room::new();
    let mut machine = room.machine(Capabilities::NATIVE);

    machine.open(0).expect("a record that will not open");
    machine
        .emit_const(tag(Opcode::Xconst64), 1, 4096)
        .expect("a constant");
    machine
        .emit_load(tag(Opcode::VectorLoadX128), 2, 1, 0)
        .expect("a vector load");
    machine.emit_return().expect("a return");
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
        machine
            .emit_const(tag(Opcode::Xconst64), 1, 4096)
            .expect("a constant");
        machine
            .emit_load(tag(Opcode::VectorLoadX128), guest, 1, 0)
            .expect("a vector load");
        machine.emit_return().expect("a return");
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
        i32::from(::polytime_machine_host::encode::VECTOR_BYTES),
        "two neighbouring vector registers sit a scalar word apart, so each \
         one overlaps the next by half of itself",
    );
}

#[test]
fn a_vector_wider_than_this_host_moves_is_refused_and_not_halved() {
    for opcode in [Opcode::VectorLoadX256, Opcode::VectorLoadX512] {
        let mut room = Room::new();
        let mut machine = room.machine(Capabilities::NATIVE);
        machine.open(0).expect("a record that will not open");
        machine
            .emit_const(tag(Opcode::Xconst64), 1, 4096)
            .expect("a constant");

        assert!(
            machine.emit_load(tag(opcode), 2, 1, 0).is_err(),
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
        .emit_vector(tag(Opcode::VectorCompareEq8X128), 4, 2, 3)
        .expect("a whole-vector comparison");
    machine.emit_return().expect("a return");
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

#[test]
fn a_packed_step_this_host_has_no_instruction_for_is_refused() {
    let mut room = Room::new();
    let mut machine = room.machine(Capabilities::NATIVE);
    machine.open(0).expect("a record that will not open");

    assert!(
        machine
            .emit_vector(tag(Opcode::VectorShiftLeft8X128), 4, 2, 3)
            .is_err(),
        "a shift of byte lanes is spelled by the packed shift this host \
         has, which moves sixteen-bit lanes and carries each lane's bits \
         into its neighbour",
    );
}

#[test]
fn a_whole_vector_step_reads_and_writes_the_vector_bank_only() {
    let mut room = Room::new();
    let mut machine = room.machine(Capabilities::NATIVE);

    machine.open(0).expect("a record that will not open");
    machine
        .emit_vector(tag(Opcode::VectorAndX128), 4, 2, 3)
        .expect("a whole-vector and");
    machine.emit_return().expect("a return");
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
    machine
        .emit_const(tag(Opcode::Xconst64), 1, 7)
        .expect("an integer constant");
    machine
        .emit_const(tag(Opcode::FConst64), 1, 7)
        .expect("a floating constant");
    machine.emit_return().expect("a return");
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
        .emit_unary(tag(Opcode::VectorBitmask8X128), 3, 2)
        .expect("a lane bitmask");
    machine.emit_return().expect("a return");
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
        .emit_multiply_wide(tag(Opcode::Xwidemul64U), 3, 4, 1, 2)
        .expect("a widening multiply");
    machine.emit_return().expect("a return");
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
fn an_atomic_that_names_an_address_is_refused_until_it_carries_all_of_it() {
    let mut room = Room::new();
    let mut machine = room.machine(Capabilities::NATIVE);
    machine.open(0).expect("a record that will not open");

    machine
        .emit_atomic(tag(Opcode::AtomicFence), 0, 0, 0)
        .expect("a fence names no address");
    assert!(
        machine
            .emit_atomic(tag(Opcode::AtomicAddI32Little), 3, 1, 2)
            .is_err(),
        "an atomic add is emitted from a base register alone, so it reached \
         the guest's memory at an address the guest never named",
    );
    machine.emit_return().expect("a return");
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

#[test]
fn a_widening_multiply_reads_its_operands_with_the_sign_its_opcode_names() {
    let digit_of = |opcode: Opcode| -> u8 {
        let mut room = Room::new();
        let mut machine = room.machine(Capabilities::NATIVE);
        machine.open(0).expect("a record that will not open");
        machine
            .emit_multiply_wide(tag(opcode), 3, 4, 1, 2)
            .expect("a widening multiply");
        machine.emit_return().expect("a return");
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
        digit_of(Opcode::Xwidemul64U),
        digit_of(Opcode::Xwidemul64S),
        "the unsigned widening product and the signed one went out as the \
         same instruction, so one of them sign-extends operands the format \
         says are not signed",
    );
    assert_eq!(
        digit_of(Opcode::Xwidemul64U),
        4,
        "an unsigned widening product is spelled by the instruction that \
         reads its operands as signed",
    );
}
