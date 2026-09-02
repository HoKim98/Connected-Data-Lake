//! What the compiling machine is supposed to have emitted.
//!
//! Handed over from `contrib/polytime-backend-jit/tests/emission.rs`, where
//! these assertions were made about that backend's own output before
//! emission was ruled to be the machine's work. What changed in the move is
//! that the directives are written here rather than walked out of PolyASM by
//! a backend, so what is being tested is this machine and nothing else.
//!
//! Nothing here times anything. Every assertion reads the map this machine
//! carries of its own instructions, and where a claim is about a byte it
//! reads the byte at the offset the map names.

use ::polyasm_format::executable::Opcode;
use ::polytime_core::{capability::Capabilities, machine::Machine};
use ::polytime_machine_host::{
    NativeMachine,
    encode::{Entry, Kind},
    native::{Pending, Placed},
    options::NativeMachineOptions,
};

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
                host_dispatch_slot: 32,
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
    machine.emit_const(1, 4096).expect("a constant");
    machine.emit_const(2, 65536).expect("a constant");
    machine
        .emit_load(tag(Opcode::XLoad64LeO32), 3, 1, 0)
        .expect("a load");
    machine.emit_move(4, 3).expect("a move");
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
    machine.emit_const(1, 4096).expect("a constant");
    machine.emit_const(5, 0).expect("a constant");
    machine.emit_const(6, 1000).expect("a constant");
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
    machine.emit_const(7, 1).expect("a constant");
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
            .emit_const(register, u64::from(register))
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

#[test]
fn no_register_is_written_back_twice_in_one_run() {
    let mut room = Room::new();
    let mut machine = room.machine(Capabilities::NATIVE);
    copy_eight(&mut machine);

    let mut written: Vec<u8> = machine
        .instructions(0)
        .expect("no such record")
        .iter()
        .filter(|entry| entry.kind == Kind::FileStore)
        .map(|entry| entry.names)
        .collect();
    let before = written.len();
    written.sort_unstable();
    written.dedup();
    assert_eq!(before, written.len(), "a register was spilled twice");
}

#[test]
fn a_landing_writes_every_held_register_back() {
    let mut room = Room::new();
    let mut machine = room.machine(Capabilities::NATIVE);

    machine.open(0).expect("a record that will not open");
    machine.emit_const(1, 7).expect("a constant");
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
    assert_eq!(machine.map()[before].kind, Kind::FileStore);
    assert_eq!(machine.map()[before].names, 1);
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
                && entry.distance < 0
        })
        .count();
    assert_eq!(backward, 1, "exactly one way back, and it tests");
}

#[test]
fn a_turn_fetches_its_counter_from_the_file_exactly_once() {
    let mut room = Room::new();
    let mut machine = room.machine(Capabilities::NATIVE);
    copy_eight_repeated(&mut machine);

    let fetched = machine
        .instructions(0)
        .expect("no such record")
        .iter()
        .filter(|entry| entry.kind == Kind::FileLoad && entry.names == 5)
        .count();
    assert_eq!(fetched, 1, "the counter was fetched once a use, not a turn");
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
        let landed = entry.offset as i64
            + i64::from(entry.length)
            + i64::from(entry.distance);
        assert!(
            starts.contains(&(landed as u32)),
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
        let at = entry.offset as usize;
        let bytes = &code[at..at + entry.length as usize];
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

#[test]
fn a_body_that_opens_a_frame_stands_in_one() {
    let mut room = Room::new();
    let mut machine = room.machine(Capabilities::NATIVE);

    machine.open(0).expect("a record that will not open");
    machine.emit_frame_open(16).expect("a frame");
    machine.emit_frame_pointer(9).expect("a frame pointer");
    machine.emit_frame_close(16).expect("a frame");
    machine.emit_return().expect("a return");
    machine.close().expect("a record that will not close");

    assert!(machine.record(0).expect("no such record").frame);
    assert_eq!(machine.body(0).expect("no such record")[0], 0x55);
    assert_eq!(occurrences(&machine, 0, Kind::Prologue), 2, "push and sub");
    assert_eq!(occurrences(&machine, 0, Kind::Epilogue), 2, "add and pop");
    assert_eq!(occurrences(&machine, 0, Kind::Move), 1, "the frame pointer");
}

#[test]
fn a_body_that_returns_inside_a_frame_pops_it_first() {
    let mut room = Room::new();
    let mut machine = room.machine(Capabilities::NATIVE);

    machine.open(0).expect("a record that will not open");
    machine.emit_frame_open(0).expect("a frame");
    machine.emit_return().expect("a return");
    machine.close().expect("a record that will not close");

    assert_eq!(
        kinds(&machine, 0),
        [Kind::Prologue, Kind::Constant, Kind::Epilogue, Kind::Return],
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
    let reached =
        call.offset as i64 + i64::from(call.length) + i64::from(call.distance);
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
    let fetched: Vec<u8> = machine
        .instructions(0)
        .expect("no such record")
        .iter()
        .filter(|entry| entry.kind == Kind::FileLoad)
        .map(|entry| entry.names)
        .collect();
    assert_eq!(fetched, [32], "the dispatcher came from another slot");
    let entered = machine
        .instructions(0)
        .expect("no such record")
        .iter()
        .find(|entry| entry.kind == Kind::IndirectCall)
        .copied()
        .expect("the body enters no host");
    assert_eq!(entered.names, 3, "the ordinal the guest named");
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
            host_dispatch_slot: 32,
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
    let refused = (0..8).any(|value| machine.emit_const(1, value).is_err());
    assert!(refused, "a buffer with no room took every instruction");
}

#[test]
fn the_widths_a_tag_carries_are_the_widths_that_are_emitted() {
    let mut room = Room::new();
    let mut machine = room.machine(Capabilities::NATIVE);

    machine.open(0).expect("a record that will not open");
    machine.emit_const(1, 0).expect("a constant");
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
    let signed = &code[loads[0].offset as usize..][..loads[0].length as usize];
    let plain = &code[loads[1].offset as usize..][..loads[1].length as usize];
    assert!(
        signed.windows(2).any(|pair| pair == [0x0f, 0xbe]),
        "a signed byte load was not sign-extended",
    );
    assert!(
        plain.windows(2).any(|pair| pair == [0x0f, 0xb6]),
        "an unsigned byte load was not zero-extended",
    );
}
