//! What the recording machine is supposed to write down.
//!
//! A backend is tested against this machine, so this machine has to be worth
//! being tested against: it refuses a directive that arrived with nothing
//! open, it answers a constant copy the way its capabilities say it would,
//! and it keeps each record's directives apart from every other record's.

use ::polytime_analysis::recording::{Directive, RecordingMachine};
use ::polytime_core::{
    capability::Capabilities, environment::Environment, machine::Machine,
};

const REGISTERS: usize = 32;

fn machine(capabilities: Capabilities) -> RecordingMachine<REGISTERS> {
    RecordingMachine::new(capabilities, 0)
}

#[test]
fn a_directive_with_nothing_open_is_refused() {
    let mut machine = machine(Capabilities::NATIVE);

    assert!(machine.emit_return().is_err());
    assert!(machine.close().is_err());
}

#[test]
fn a_record_opened_while_one_is_open_is_refused() {
    let mut machine = machine(Capabilities::NATIVE);

    machine.open(0).expect("a record that will not open");
    assert!(machine.open(1).is_err());
}

#[test]
fn each_record_keeps_its_own_directives() {
    let mut machine = machine(Capabilities::NATIVE);

    machine.open(0).expect("a record that will not open");
    machine
        .emit_const(1, 7)
        .expect("a constant that will not go");
    machine.emit_return().expect("a return that will not go");
    assert_eq!(machine.close().expect("a record that will not close"), 2);

    machine.open(4).expect("a record that will not open");
    machine.emit_return().expect("a return that will not go");
    assert_eq!(machine.close().expect("a record that will not close"), 1);

    assert_eq!(
        machine.record(0),
        Some(
            &[
                Directive::Const {
                    register: 1,
                    value: 7
                },
                Directive::Return
            ][..]
        ),
    );
    assert_eq!(machine.record(4), Some(&[Directive::Return][..]));
    assert_eq!(machine.record(9), None);
    assert_eq!(machine.count(0), 2);
    assert_eq!(machine.opened().len(), 2);
}

#[test]
fn a_record_nothing_was_directed_for_cannot_be_entered() {
    let mut machine = machine(Capabilities::NATIVE);

    assert!(machine.enter(0).is_err());
    machine.open(0).expect("a record that will not open");
    machine.emit_return().expect("a return that will not go");
    machine.close().expect("a record that will not close");
    assert_eq!(machine.enter(0).expect("a record that will not run"), 0);
}

#[test]
fn a_constant_copy_is_taken_exactly_where_the_ceiling_admits_one() {
    let mut wide = machine(Capabilities::NATIVE);
    wide.open(0).expect("a record that will not open");
    let near = wide
        .emit_memory_constant(0, 1, 2, 64)
        .expect("a copy that will not go");
    let far = wide
        .emit_memory_constant(0, 1, 2, 65)
        .expect("a copy that will not go");

    assert!(near, "the native ceiling is sixty-four bytes");
    assert!(!far);

    let mut narrow = machine(Capabilities::WASM32);
    narrow.open(0).expect("a record that will not open");
    let refused = narrow
        .emit_memory_constant(0, 1, 2, 8)
        .expect("a copy that will not go");

    assert!(!refused, "a machine with no ceiling expands nothing");
}

#[test]
fn a_machine_with_no_vector_refuses_a_vector_step() {
    let mut machine = machine(Capabilities::BPF);
    machine.open(0).expect("a record that will not open");

    assert!(machine.emit_vector(0, 1, 2, 3).is_err());
}

#[test]
fn a_transfer_reaching_no_further_than_itself_is_a_backedge() {
    let mut machine = machine(Capabilities::NATIVE);

    machine.open(0).expect("a record that will not open");
    machine
        .emit_const(1, 0)
        .expect("a constant that will not go");
    machine.emit_jump(1).expect("a jump that will not go");
    machine
        .emit_branch(0, 1, 2, 0, 0)
        .expect("a branch that will not go");
    machine.emit_jump(9).expect("a jump that will not go");
    machine.close().expect("a record that will not close");

    assert_eq!(machine.backedges(0), 2, "the jump back and the branch back");
    assert_eq!(machine.unconditional_backedges(0), 1);
}

#[test]
fn a_label_naming_the_wrong_step_is_refused() {
    let mut machine = machine(Capabilities::NATIVE);
    machine.open(0).expect("a record that will not open");

    machine.emit_label(0).expect("a label that will not go");
    machine
        .emit_const(1, 0)
        .expect("a constant that will not go");
    assert!(
        machine.emit_label(3).is_err(),
        "a label that named a step other than the one it stands before",
    );
    machine.emit_label(1).expect("a label that will not go");
}

#[test]
fn a_label_is_not_a_step_a_transfer_can_name() {
    let mut machine = machine(Capabilities::NATIVE);

    machine.open(0).expect("a record that will not open");
    machine.emit_label(0).expect("a label that will not go");
    machine
        .emit_const(1, 0)
        .expect("a constant that will not go");
    machine
        .emit_frame_pointer(2)
        .expect("a pointer that will not go");
    machine
        .emit_branch(0, 1, 2, 0, 0)
        .expect("a branch that will not go");
    machine.close().expect("a record that will not close");

    assert_eq!(machine.count(0), 4, "the label is written down");
    assert_eq!(
        machine.steps_of(0).len(),
        3,
        "the label is not one of the steps an ordinal counts",
    );
    assert_eq!(machine.backedges(0), 1);
}

#[test]
fn forgetting_keeps_what_the_machine_can_do() {
    let mut machine = machine(Capabilities::NATIVE);
    machine.open(0).expect("a record that will not open");
    machine.emit_return().expect("a return that will not go");
    machine.close().expect("a record that will not close");

    machine.forget();

    assert!(machine.directives().is_empty());
    assert!(machine.opened().is_empty());
    assert_eq!(machine.capabilities(), Capabilities::NATIVE);
}
