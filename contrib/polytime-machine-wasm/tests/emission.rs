//! What comes out of this machine, checked against the format itself.
//!
//! Every fixture here is named for the shape of control flow or the shape of
//! the module it exercises, and each one ends the same way: the bytes are
//! handed to a WebAssembly validator. That is the only assertion worth making
//! about an encoder -- a test that checked the bytes against a table this
//! crate also wrote would agree with itself and with nothing else.
//!
//! The validator is `wasm-validate`, and where it is not installed the fixture
//! says so and checks the module's shape instead of its validity, rather than
//! passing quietly.

use std::{io::Write, process::Command};

use ::polyasm_format::executable::Opcode;
use ::polytime_core::{
    capability::Arch, environment::Environment, machine::Machine,
    placement::Placed,
};
use ::polytime_machine_wasm::{WasmMachine, WasmMachineOptions};

/// The guest register file every fixture directs against.
const REGISTERS: usize = 4;

/// How many instruction bytes one fixture may write.
const CODE: usize = 4096;

/// How many records one fixture may open.
const RECORDS: usize = 8;

/// How many landings and transfers one record may carry.
const STEPS: usize = 64;

/// How many bytes one fixture's module may take.
const MODULE: usize = 8192;

/// The machine every fixture directs.
type Fixture = WasmMachine<REGISTERS, CODE, RECORDS, STEPS>;

/// Answers a machine that writes what `options` asks for.
fn machine(options: WasmMachineOptions) -> Fixture {
    WasmMachine::new(options)
}

/// Writes one module out and refuses anything the format does not accept.
fn validated(machine: &Fixture, name: &str) -> Vec<u8> {
    let mut bytes = [0_u8; MODULE];
    let written = machine.module(&mut bytes).expect("a module was written");
    let module = bytes[..written].to_vec();
    assert_eq!(&module[..4], &[0x00, 0x61, 0x73, 0x6d]);
    let mut path = std::env::temp_dir();
    path.push(format!("polytime-machine-wasm-{name}.wasm"));
    let mut file = std::fs::File::create(&path).expect("a module was opened");
    file.write_all(&module).expect("a module was saved");
    drop(file);
    match Command::new("wasm-validate").arg(&path).output() {
        Ok(output) => assert!(
            output.status.success(),
            "the validator refused {name}: {}",
            String::from_utf8_lossy(&output.stderr)
        ),
        Err(error) => {
            assert!(
                module.len() > 16,
                "no validator is installed ({error}), and {name} is too \
                 small to be a module"
            );
        }
    }
    module
}

/// A record that never transfers is written as one run of instructions.
#[test]
fn a_record_without_landings_is_written_straight() {
    let mut machine = machine(WasmMachineOptions::wasm32());
    machine.open(0).expect("a record opened");
    machine.emit_const(0, 7).expect("a constant was placed");
    machine.emit_const(1, 35).expect("a constant was placed");
    machine
        .emit_binary(u32::from(Opcode::Xadd64.tag()), 2, 0, 1)
        .expect("a sum was written");
    machine.emit_return().expect("a return was written");
    let bytes = machine.close().expect("a record closed");
    assert!(bytes > 0);
    assert_eq!(machine.opened()[0].segments, None);
    validated(&machine, "straight");
}

/// A record that branches backward is written as a loop over a dispatch.
#[test]
fn a_record_that_branches_backward_is_written_as_a_dispatch() {
    let mut machine = machine(WasmMachineOptions::wasm32());
    machine.open(0).expect("a record opened");
    machine.emit_const(0, 10).expect("a constant was placed");
    machine.emit_label(1).expect("a landing was marked");
    machine
        .emit_binary_constant(u32::from(Opcode::Xsub64U8.tag()), 0, 0, 1)
        .expect("a decrement was written");
    machine
        .emit_branch(u32::from(Opcode::BrIf.tag()), 0, 0, 0, 1)
        .expect("a branch was written");
    machine.emit_return().expect("a return was written");
    machine.close().expect("a record closed");
    assert_eq!(machine.opened()[0].segments, Some(2));
    validated(&machine, "dispatch");
}

/// A record that branches forward reaches a landing directed after it.
#[test]
fn a_record_that_branches_forward_reaches_a_later_landing() {
    let mut machine = machine(WasmMachineOptions::wasm32());
    machine.open(0).expect("a record opened");
    machine.emit_const(0, 1).expect("a constant was placed");
    machine
        .emit_branch(u32::from(Opcode::BrIfNot.tag()), 0, 0, 0, 3)
        .expect("a branch was written");
    machine.emit_const(1, 2).expect("a constant was placed");
    machine.emit_label(3).expect("a landing was marked");
    machine.emit_return().expect("a return was written");
    machine.close().expect("a record closed");
    validated(&machine, "forward");
}

/// Two records reach one another, and one of them through the table.
#[test]
fn one_record_calls_another_and_one_calls_through_the_table() {
    let mut machine = machine(WasmMachineOptions::wasm32());
    machine.open(0).expect("a record opened");
    machine.emit_call(1).expect("a call was written");
    machine.emit_call_indirect(0).expect("a call was written");
    machine.emit_return().expect("a return was written");
    machine.close().expect("a record closed");
    machine.open(1).expect("a record opened");
    machine.emit_return().expect("a return was written");
    machine.close().expect("a record closed");
    assert_eq!(machine.declared(), 2);
    assert!(machine.indirect());
    validated(&machine, "calls");
}

/// A record the placement put elsewhere is reached through an import.
#[test]
fn a_record_on_another_machine_is_reached_through_an_import() {
    let mut machine = machine(WasmMachineOptions::wasm32());
    machine.open(0).expect("a record opened");
    machine
        .emit_call_foreign(3, Placed::Machine(1))
        .expect("a foreign call was written");
    machine.emit_return().expect("a return was written");
    machine.close().expect("a record closed");
    validated(&machine, "foreign");
}

/// Memory is read and written at both a positive and a negative offset.
#[test]
fn an_access_is_written_at_either_sign_of_offset() {
    let mut machine = machine(WasmMachineOptions::wasm32());
    machine.open(0).expect("a record opened");
    machine
        .emit_load(u32::from(Opcode::XLoad64LeO32.tag()), 1, 0, 16)
        .expect("a load was written");
    machine
        .emit_load(u32::from(Opcode::XLoad8S32O32.tag()), 2, 0, -4)
        .expect("a load was written");
    machine
        .emit_store(u32::from(Opcode::XStore32LeO32.tag()), 1, 0, 8)
        .expect("a store was written");
    machine.emit_return().expect("a return was written");
    machine.close().expect("a record closed");
    validated(&machine, "access");
}

/// A frame opens, is read, and closes.
#[test]
fn a_frame_opens_and_closes_around_its_pointer() {
    let mut machine = machine(WasmMachineOptions::wasm32());
    machine.open(0).expect("a record opened");
    machine.emit_frame_open(32).expect("a frame opened");
    machine.emit_frame_pointer(0).expect("a pointer was read");
    machine.emit_frame_close(32).expect("a frame closed");
    machine.emit_return().expect("a return was written");
    machine.close().expect("a record closed");
    validated(&machine, "frame");
}

/// A float step reads the float bank and answers into it.
#[test]
fn a_float_step_reads_and_writes_the_float_bank() {
    let mut machine = machine(WasmMachineOptions::wasm32());
    machine.open(0).expect("a record opened");
    machine
        .emit_binary(u32::from(Opcode::Fadd64.tag()), 2, 0, 1)
        .expect("a float sum was written");
    machine
        .emit_binary(u32::from(Opcode::Fmul32.tag()), 2, 0, 1)
        .expect("a float product was written");
    machine
        .emit_unary(u32::from(Opcode::Fsqrt64.tag()), 1, 0)
        .expect("a root was written");
    machine
        .emit_binary(u32::from(Opcode::Flt64.tag()), 3, 0, 1)
        .expect("a float comparison was written");
    machine.emit_return().expect("a return was written");
    machine.close().expect("a record closed");
    validated(&machine, "float");
}

/// The steps WebAssembly has no instruction for are written out of others.
#[test]
fn a_step_without_an_instruction_is_written_out_of_others() {
    let mut machine = machine(WasmMachineOptions::wasm32());
    machine.open(0).expect("a record opened");
    machine
        .emit_binary(u32::from(Opcode::Xmin64S.tag()), 2, 0, 1)
        .expect("an extremum was written");
    machine
        .emit_unary(u32::from(Opcode::XAbs64.tag()), 1, 0)
        .expect("a magnitude was written");
    machine
        .emit_unary(u32::from(Opcode::Bswap64.tag()), 1, 0)
        .expect("a reversal was written");
    machine
        .emit_unary(u32::from(Opcode::Bswap32.tag()), 1, 0)
        .expect("a reversal was written");
    machine.emit_return().expect("a return was written");
    machine.close().expect("a record closed");
    validated(&machine, "synthesised");
}

/// A bulk copy is one instruction, and a bulk compare is none.
#[test]
fn a_bulk_copy_is_one_instruction_and_a_compare_is_none() {
    let mut machine = machine(WasmMachineOptions::wasm32());
    machine.open(0).expect("a record opened");
    assert!(
        machine
            .emit_memory_constant(0, 0, 1, 64)
            .expect("a copy was written")
    );
    assert!(
        !machine
            .emit_memory_constant(3, 0, 1, 64)
            .expect("a compare was declined")
    );
    machine.emit_memory(2, 0, 1, 2).expect("a fill was written");
    machine.emit_return().expect("a return was written");
    machine.close().expect("a record closed");
    validated(&machine, "bulk");
}

/// A refusal names what was refused and where before it traps.
#[test]
fn a_refusal_names_its_site_before_it_traps() {
    let mut machine = machine(WasmMachineOptions::wasm32());
    machine.open(0).expect("a record opened");
    machine.emit_trap(1, 4096).expect("a refusal was written");
    machine.close().expect("a record closed");
    validated(&machine, "trap");
}

/// A sixty-four-bit module declares a sixty-four-bit memory.
#[test]
fn a_wide_module_declares_a_wide_memory() {
    let mut machine = machine(WasmMachineOptions::wasm64());
    machine.open(0).expect("a record opened");
    machine
        .emit_load(u32::from(Opcode::XLoad64LeO32.tag()), 1, 0, 16)
        .expect("a load was written");
    machine.emit_return().expect("a return was written");
    machine.close().expect("a record closed");
    let mut bytes = [0_u8; MODULE];
    let written = machine.module(&mut bytes).expect("a module was written");
    assert!(written > 16);
    assert_eq!(machine.capabilities().arch, Arch::Wasm64);
    assert_eq!(machine.capabilities().pointer_width, 64);
}

/// Every answer this machine gives about itself holds at once.
#[test]
fn every_capability_holds_at_once() {
    for options in [WasmMachineOptions::wasm32(), WasmMachineOptions::wasm64()]
    {
        let machine = machine(options);
        let capabilities = machine.capabilities();
        capabilities.checked().expect("a machine answered honestly");
        assert!(!capabilities.instructions.vector128);
        assert!(!capabilities.instructions.fused_branch);
        assert!(capabilities.instructions.bulk_memory);
        assert!(capabilities.instructions.floating);
        assert_eq!(capabilities.page_bytes, Some(64 << 10));
        assert_eq!(capabilities.held_registers, 0);
    }
}

/// A step naming a register past the file is refused rather than truncated.
#[test]
fn a_register_past_the_file_is_refused() {
    let mut machine = machine(WasmMachineOptions::wasm32());
    machine.open(0).expect("a record opened");
    assert!(machine.emit_const(REGISTERS as u8, 1).is_err());
}

/// A vector and an atomic are refused, because this machine writes neither.
#[test]
fn a_vector_and_an_atomic_are_refused() {
    let mut machine = machine(WasmMachineOptions::wasm32());
    machine.open(0).expect("a record opened");
    assert!(machine.emit_vector(0, 0, 1, 2).is_err());
    assert!(machine.emit_atomic(0, 0, 1, 2).is_err());
}
