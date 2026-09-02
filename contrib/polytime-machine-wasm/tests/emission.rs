//! What comes out of this machine, checked against the format itself.
//!
//! Every fixture here is named for the shape of control flow or the shape of
//! the module it exercises, and each one ends the same way: the bytes are
//! handed to a WebAssembly validator. That is the only assertion worth making
//! about an encoder, because a test that checked the bytes against a table
//! this crate also wrote would agree with itself and with nothing else.
//!
//! The validator is `wasm-validate`. A machine without it fails every fixture
//! here rather than passing them, because a check that is never made and a
//! check that succeeded look identical in a report, and the second is what
//! these fixtures exist to claim.

use std::{io::Write, process::Command};

use ::polyasm_format::{
    executable::Opcode,
    ir::{STEP_REGISTERS, Step},
};
use ::polytime_core::{
    capability::{Arch, Instructions},
    environment::Environment,
    machine::Emitter,
    placement::Placed,
};
use ::polytime_machine_wasm::{Selected, WasmMachine, WasmMachineOptions};

/// The callee-saved set a fixture frame preserves.
///
/// Empty: these bodies open a frame for their locals and save no
/// register, which is the plain `PushFrame` PolyASM spells.
const SAVES_NOTHING: u32 = 0;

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

/// The validator this crate's emitted bytes are checked against.
///
/// `wasm-validate`, because a claim that these bytes are a WebAssembly module
/// is a claim about what a WebAssembly validator accepts and nothing weaker.
/// A missing validator fails the assertion rather than skipping it: an unmade
/// check reported as a pass is the exact trap these tests exist to avoid.
const VALIDATOR: &str = "wasm-validate";

/// The four bytes every WebAssembly module opens with.
const MAGIC: [u8; 4] = [0x00, 0x61, 0x73, 0x6d];

/// Writes one module out and refuses anything the format does not accept.
fn validated(machine: &Fixture, name: &str) -> Vec<u8> {
    let mut bytes = [0_u8; MODULE];
    let written = machine.module(&mut bytes).expect("a module is written");
    let module = bytes[..written].to_vec();
    assert_eq!(&module[..MAGIC.len()], &MAGIC);
    let mut path = std::env::temp_dir();
    path.push(format!("polytime-machine-wasm-{name}.wasm"));
    let mut file = std::fs::File::create(&path).expect("a module is opened");
    file.write_all(&module).expect("a module is saved");
    drop(file);
    let answer =
        Command::new(VALIDATOR)
            .arg(&path)
            .output()
            .unwrap_or_else(|error| {
                panic!(
                    "this assertion needs {VALIDATOR} and it is not on this \
                 machine ({error}); the claim that {name} is a WebAssembly \
                 module cannot be checked without it"
                )
            });
    assert!(
        answer.status.success(),
        "the validator refused {name}: {}",
        String::from_utf8_lossy(&answer.stderr)
    );
    module
}

/// A record that never transfers is written as one run of instructions.
#[test]
fn a_record_without_landings_is_written_straight() {
    let mut machine = machine(WasmMachineOptions::wasm32());
    Emitter::open(&mut machine, 0).expect("a record opened");
    Emitter::emit_const(&mut machine, u32::from(Opcode::Xconst64.tag()), 0, 7)
        .expect("a constant is placed");
    Emitter::emit_const(&mut machine, u32::from(Opcode::Xconst64.tag()), 1, 35)
        .expect("a constant is placed");
    Emitter::emit_binary(
        &mut machine,
        u32::from(Opcode::Xadd64.tag()),
        2,
        0,
        1,
    )
    .expect("a sum is written");
    Emitter::emit_return(&mut machine).expect("a return is written");
    let bytes = Emitter::close(&mut machine).expect("a record closed");
    assert!(bytes > 0);
    assert_eq!(machine.opened()[0].segments, None);
    validated(&machine, "straight");
}

/// A record that branches backward is written as a loop over a dispatch.
#[test]
fn a_record_that_branches_backward_is_written_as_a_dispatch() {
    let mut machine = machine(WasmMachineOptions::wasm32());
    Emitter::open(&mut machine, 0).expect("a record opened");
    Emitter::emit_const(&mut machine, u32::from(Opcode::Xconst64.tag()), 0, 10)
        .expect("a constant is placed");
    Emitter::emit_label(&mut machine, 1).expect("a landing is marked");
    Emitter::emit_binary_constant(
        &mut machine,
        u32::from(Opcode::Xsub64U8.tag()),
        0,
        0,
        1,
    )
    .expect("a decrement is written");
    Emitter::emit_branch(
        &mut machine,
        u32::from(Opcode::BrIf.tag()),
        0,
        0,
        0,
        1,
    )
    .expect("a branch is written");
    Emitter::emit_return(&mut machine).expect("a return is written");
    Emitter::close(&mut machine).expect("a record closed");
    assert_eq!(machine.opened()[0].segments, Some(2));
    validated(&machine, "dispatch");
}

/// A record that branches forward reaches a landing directed after it.
#[test]
fn a_record_that_branches_forward_reaches_a_later_landing() {
    let mut machine = machine(WasmMachineOptions::wasm32());
    Emitter::open(&mut machine, 0).expect("a record opened");
    Emitter::emit_const(&mut machine, u32::from(Opcode::Xconst64.tag()), 0, 1)
        .expect("a constant is placed");
    Emitter::emit_branch(
        &mut machine,
        u32::from(Opcode::BrIfNot.tag()),
        0,
        0,
        0,
        3,
    )
    .expect("a branch is written");
    Emitter::emit_const(&mut machine, u32::from(Opcode::Xconst64.tag()), 1, 2)
        .expect("a constant is placed");
    Emitter::emit_label(&mut machine, 3).expect("a landing is marked");
    Emitter::emit_return(&mut machine).expect("a return is written");
    Emitter::close(&mut machine).expect("a record closed");
    validated(&machine, "forward");
}

/// Two records reach one another, and one of them through the table.
#[test]
fn one_record_calls_another_and_one_calls_through_the_table() {
    let mut machine = machine(WasmMachineOptions::wasm32());
    Emitter::open(&mut machine, 0).expect("a record opened");
    Emitter::emit_call(&mut machine, 1).expect("a call is written");
    Emitter::emit_call_indirect(&mut machine, 0).expect("a call is written");
    Emitter::emit_return(&mut machine).expect("a return is written");
    Emitter::close(&mut machine).expect("a record closed");
    Emitter::open(&mut machine, 1).expect("a record opened");
    Emitter::emit_return(&mut machine).expect("a return is written");
    Emitter::close(&mut machine).expect("a record closed");
    assert_eq!(machine.declared(), 2);
    assert!(machine.indirect());
    validated(&machine, "calls");
}

/// A record the placement put elsewhere is reached through an import.
#[test]
fn a_record_on_another_machine_is_reached_through_an_import() {
    let mut machine = machine(WasmMachineOptions::wasm32());
    Emitter::open(&mut machine, 0).expect("a record opened");
    Emitter::emit_call_foreign(&mut machine, 3, Placed::Machine(1))
        .expect("a foreign call is written");
    Emitter::emit_return(&mut machine).expect("a return is written");
    Emitter::close(&mut machine).expect("a record closed");
    validated(&machine, "foreign");
}

/// Memory is read and written at both a positive and a negative offset.
#[test]
fn an_access_is_written_at_either_sign_of_offset() {
    let mut machine = machine(WasmMachineOptions::wasm32());
    Emitter::open(&mut machine, 0).expect("a record opened");
    Emitter::emit_load(
        &mut machine,
        u32::from(Opcode::XLoad64LeO32.tag()),
        1,
        0,
        16,
    )
    .expect("a load is written");
    Emitter::emit_load(
        &mut machine,
        u32::from(Opcode::XLoad8S32O32.tag()),
        2,
        0,
        -4,
    )
    .expect("a load is written");
    Emitter::emit_store(
        &mut machine,
        u32::from(Opcode::XStore32LeO32.tag()),
        1,
        0,
        8,
    )
    .expect("a store is written");
    Emitter::emit_return(&mut machine).expect("a return is written");
    Emitter::close(&mut machine).expect("a record closed");
    validated(&machine, "access");
}

/// A frame opens, is read, and closes.
#[test]
fn a_frame_opens_and_closes_around_its_pointer() {
    let mut machine = machine(WasmMachineOptions::wasm32());
    Emitter::open(&mut machine, 0).expect("a record opened");
    Emitter::emit_frame_open(&mut machine, 32, SAVES_NOTHING)
        .expect("a frame opened");
    Emitter::emit_frame_pointer(&mut machine, 0).expect("a pointer is read");
    Emitter::emit_frame_close(&mut machine, 32, SAVES_NOTHING)
        .expect("a frame closed");
    Emitter::emit_return(&mut machine).expect("a return is written");
    Emitter::close(&mut machine).expect("a record closed");
    validated(&machine, "frame");
}

/// A float step reads the float bank and answers into it.
#[test]
fn a_float_step_reads_and_writes_the_float_bank() {
    let mut machine = machine(WasmMachineOptions::wasm32());
    Emitter::open(&mut machine, 0).expect("a record opened");
    Emitter::emit_binary(
        &mut machine,
        u32::from(Opcode::Fadd64.tag()),
        2,
        0,
        1,
    )
    .expect("a float sum is written");
    Emitter::emit_binary(
        &mut machine,
        u32::from(Opcode::Fmul32.tag()),
        2,
        0,
        1,
    )
    .expect("a float product is written");
    Emitter::emit_unary(&mut machine, u32::from(Opcode::Fsqrt64.tag()), 1, 0)
        .expect("a root is written");
    Emitter::emit_binary(&mut machine, u32::from(Opcode::Flt64.tag()), 3, 0, 1)
        .expect("a float comparison is written");
    Emitter::emit_return(&mut machine).expect("a return is written");
    Emitter::close(&mut machine).expect("a record closed");
    validated(&machine, "float");
}

/// The steps WebAssembly has no instruction for are written out of others.
#[test]
fn a_step_without_an_instruction_is_written_out_of_others() {
    let mut machine = machine(WasmMachineOptions::wasm32());
    Emitter::open(&mut machine, 0).expect("a record opened");
    Emitter::emit_binary(
        &mut machine,
        u32::from(Opcode::Xmin64S.tag()),
        2,
        0,
        1,
    )
    .expect("an extremum is written");
    Emitter::emit_unary(&mut machine, u32::from(Opcode::XAbs64.tag()), 1, 0)
        .expect("a magnitude is written");
    Emitter::emit_unary(&mut machine, u32::from(Opcode::Bswap64.tag()), 1, 0)
        .expect("a reversal is written");
    Emitter::emit_unary(&mut machine, u32::from(Opcode::Bswap32.tag()), 1, 0)
        .expect("a reversal is written");
    Emitter::emit_return(&mut machine).expect("a return is written");
    Emitter::close(&mut machine).expect("a record closed");
    validated(&machine, "synthesised");
}

/// A bulk copy is one instruction, and a bulk compare is none.
#[test]
fn a_bulk_copy_is_one_instruction_and_a_compare_is_none() {
    let mut machine = machine(WasmMachineOptions::wasm32());
    Emitter::open(&mut machine, 0).expect("a record opened");
    assert!(
        Emitter::emit_memory_constant(&mut machine, 0, 0, 1, 64)
            .expect("a copy is written")
    );
    assert!(
        !Emitter::emit_memory_constant(&mut machine, 3, 0, 1, 64)
            .expect("a compare is declined")
    );
    Emitter::emit_memory(&mut machine, 2, 0, 1, 2).expect("a fill is written");
    Emitter::emit_return(&mut machine).expect("a return is written");
    Emitter::close(&mut machine).expect("a record closed");
    validated(&machine, "bulk");
}

/// A refusal names what is refused and where before it traps.
#[test]
fn a_refusal_names_its_site_before_it_traps() {
    let mut machine = machine(WasmMachineOptions::wasm32());
    Emitter::open(&mut machine, 0).expect("a record opened");
    Emitter::emit_trap(&mut machine, 1, 4096).expect("a refusal is written");
    Emitter::close(&mut machine).expect("a record closed");
    validated(&machine, "trap");
}

/// A sixty-four-bit module declares a sixty-four-bit memory.
#[test]
fn a_wide_module_declares_a_wide_memory() {
    let mut machine = machine(WasmMachineOptions::wasm64());
    Emitter::open(&mut machine, 0).expect("a record opened");
    Emitter::emit_load(
        &mut machine,
        u32::from(Opcode::XLoad64LeO32.tag()),
        1,
        0,
        16,
    )
    .expect("a load is written");
    Emitter::emit_return(&mut machine).expect("a return is written");
    Emitter::close(&mut machine).expect("a record closed");
    let mut bytes = [0_u8; MODULE];
    let written = machine.module(&mut bytes).expect("a module is written");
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
        assert!(!capabilities.instructions.contains(Instructions::VECTOR128));
        assert!(
            !capabilities
                .instructions
                .contains(Instructions::FUSED_BRANCH)
        );
        assert!(
            capabilities
                .instructions
                .contains(Instructions::BULK_MEMORY)
        );
        assert!(capabilities.instructions.contains(Instructions::FLOATING));
        assert_eq!(capabilities.page_bytes, Some(64 << 10));
        assert_eq!(capabilities.held_registers, 0);
    }
}

/// A step naming a register past the file is refused rather than truncated.
#[test]
fn a_register_past_the_file_is_refused() {
    let mut machine = machine(WasmMachineOptions::wasm32());
    Emitter::open(&mut machine, 0).expect("a record opened");
    let past = u8::try_from(REGISTERS).expect("the file is narrow enough");
    assert!(
        Emitter::emit_const(
            &mut machine,
            u32::from(Opcode::Xconst64.tag()),
            past,
            1
        )
        .is_err()
    );
}

/// A vector and an atomic are refused, because this machine writes neither.
#[test]
fn a_vector_and_an_atomic_are_refused() {
    let mut machine = machine(WasmMachineOptions::wasm32());
    Emitter::open(&mut machine, 0).expect("a record opened");
    assert!(Emitter::emit_vector(&mut machine, 0, 0, 1, 2).is_err());
    assert!(Emitter::emit_atomic(&mut machine, 0, 0, 1, 2).is_err());
}

/// Answers the wire tag one opcode carries.
fn tag(opcode: Opcode) -> u32 {
    u32::from(opcode.tag())
}

/// Answers one step naming registers and no transfer.
fn step(opcode: Opcode, registers: [u8; STEP_REGISTERS], pc: u32) -> Step {
    Step {
        opcode,
        registers: ::polyasm_format::register::named(registers),
        immediate: 0,
        auxiliary: 0,
        target: None,
        callee: None,
        pc,
    }
}

/// The steps both roads are driven with.
///
/// A constant, an addition, a load, a branch back to the first step and a
/// return: enough that the record lands, so the dispatch is built, and enough
/// that every family the two roads share is exercised at once.
fn shared_steps() -> [Step; 5] {
    [
        Step {
            opcode: Opcode::Xconst64,
            registers: ::polyasm_format::register::named([1, 0, 0, 0, 0, 0]),
            immediate: 42,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        },
        step(Opcode::Xadd64, [3, 1, 2, 0, 0, 0], 1),
        Step {
            opcode: Opcode::XLoad32LeO32,
            registers: ::polyasm_format::register::named([2, 3, 0, 0, 0, 0]),
            immediate: 8,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 2,
        },
        Step {
            opcode: Opcode::BrIfXeq64,
            registers: ::polyasm_format::register::named([3, 2, 0, 0, 0, 0]),
            immediate: 0,
            auxiliary: 0,
            target: Some(0),
            callee: None,
            pc: 3,
        },
        step(Opcode::Ret, [0; STEP_REGISTERS], 4),
    ]
}

#[test]
fn a_selection_becomes_the_same_body_the_validator_accepted() {
    let steps = shared_steps();
    let mut directed = machine(WasmMachineOptions::default());
    Emitter::open(&mut directed, 0).expect("the record opens");
    Emitter::emit_label(&mut directed, 0).expect("a landing");
    Emitter::emit_const(&mut directed, tag(Opcode::Xconst64), 1, 42)
        .expect("a constant");
    Emitter::emit_binary(&mut directed, tag(Opcode::Xadd64), 3, 1, 2)
        .expect("an addition");
    Emitter::emit_load(&mut directed, tag(Opcode::XLoad32LeO32), 2, 3, 8)
        .expect("a load");
    Emitter::emit_branch(&mut directed, tag(Opcode::BrIfXeq64), 3, 2, 0, 0)
        .expect("a branch");
    Emitter::emit_return(&mut directed).expect("a return");
    Emitter::close(&mut directed).expect("the record closes");

    let module = validated(&directed, "a-selection-becomes-the-same-body");
    assert!(
        module.len() > MAGIC.len(),
        "the validator saw a real module"
    );
    let body = directed.record(0).expect("the record is written").to_vec();

    let selecting = machine(WasmMachineOptions::default());
    let mut emits = [Selected::default(); 8];
    let mut written = 0;
    for held in &steps {
        written += Emitter::select(&selecting, *held, &mut emits[written..])
            .expect("the step is selected");
    }
    assert_eq!(written, steps.len(), "one emit names one step");
    let mut bytes = [0_u8; CODE];
    let length = Emitter::finish(&selecting, &emits[..written], &mut bytes)
        .expect("the selection is written");

    assert_eq!(
        &bytes[..length],
        &body[..],
        "the selection writes the very bytes the validator accepted inside \
         the module the directive road built"
    );
}

#[test]
fn refuses_a_vector_step_rather_than_writing_a_module_no_engine_loads() {
    let selecting = machine(WasmMachineOptions::default());
    let mut emits = [Selected::default(); 1];

    let refusal = Emitter::select(
        &selecting,
        step(Opcode::Vconst128, [1, 0, 0, 0, 0, 0], 0),
        &mut emits,
    );
    assert!(
        refusal.is_err(),
        "a v128 instruction is refused whole by an engine without the simd \
         proposal, so the module must never carry one"
    );
}

#[test]
fn refuses_a_direct_call_because_a_step_does_not_carry_the_record_it_enters() {
    let selecting = machine(WasmMachineOptions::default());
    let mut emits = [Selected::default(); 1];
    let refusal = Emitter::select(
        &selecting,
        step(Opcode::Call, [0; STEP_REGISTERS], 0),
        &mut emits,
    );

    assert!(
        refusal.is_err(),
        "what a call enters is `Program::callee`'s answer, so a selection \
         holding one step has no function index to write"
    );
}

/// The module namespace every import this machine writes is drawn from.
const NAMESPACE: &str = "polytime";

/// The two numbers a running fixture adds, and what they come to.
const LEFT: u64 = 7;

/// The right operand of the sum one running fixture performs.
const RIGHT: u64 = 35;

/// What the two operands above come to.
const SUM: u64 = LEFT + RIGHT;

/// Runs one emitted module on a WebAssembly engine and answers what it left.
///
/// The three functions this machine imports are given stubs, because what is
/// under test is the body and not the host: a fixture that reaches the host
/// would be testing the stub. The record is called by the name it is exported
/// under, and what comes back is the register it answered through, read out of
/// the global this machine exports for exactly that.
fn ran(module: &[u8], name: &str) -> u64 {
    use ::wasmtime::{Engine, Instance, Linker, Module, Store};

    let engine = Engine::default();
    let module = Module::new(&engine, module)
        .unwrap_or_else(|error| panic!("the engine refused {name}: {error}"));
    let mut store = Store::new(&engine, ());
    let mut linker = Linker::new(&engine);
    linker
        .func_wrap(NAMESPACE, "host", |_: i32| {})
        .expect("a host stub is defined");
    linker
        .func_wrap(NAMESPACE, "trap", |_: i32, _: i32| {})
        .expect("a trap stub is defined");
    linker
        .func_wrap(NAMESPACE, "foreign", |_: i32, _: i32| {})
        .expect("a foreign stub is defined");
    let instance: Instance = linker
        .instantiate(&mut store, &module)
        .unwrap_or_else(|error| {
            panic!("the engine would not instantiate {name}: {error}")
        });
    let record = instance
        .get_typed_func::<(), ()>(&mut store, "r0")
        .expect("the record is exported under the name it is written with");
    record.call(&mut store, ()).unwrap_or_else(|error| {
        panic!("{name} trapped while running: {error}")
    });
    let answer = instance
        .get_global(&mut store, "answer")
        .expect("the module exports the register a record answers through");
    let held = answer
        .get(&mut store)
        .i64()
        .expect("the answer register holds a machine word");
    u64::from_le_bytes(held.to_le_bytes())
}

/// A record this machine wrote computes what its body spelled.
///
/// This is the assertion the validator cannot make. `wasm-validate` says the
/// bytes are a module. That every type lines up and every instruction is one
/// the format has. It says nothing about the module computing anything, and a
/// module that adds the wrong two registers, or writes its sum to the wrong
/// global, or stores at the wrong address, is a valid module every time.
///
/// The body adds two constants into the register a record answers through
/// and stops. Nothing stores the sum: this machine exports that register, so
/// the answer is observable where it is left and the fixture does not have
/// to spell a store to make it so.
///
/// It did once. The module exported its memory and kept its registers to
/// itself, and a body's whole result sat in a global no embedder could
/// reach, so the only way to see anything a record computed is to write it
/// into memory by hand in the fixture. That proved the fixture could store,
/// not that the machine could answer.
#[test]
fn a_record_this_machine_wrote_computes_what_its_body_spelled() {
    let mut machine = machine(WasmMachineOptions::wasm32());
    Emitter::open(&mut machine, 0).expect("a record opened");
    Emitter::emit_const(
        &mut machine,
        u32::from(Opcode::Xconst64.tag()),
        0,
        u128::from(LEFT),
    )
    .expect("a constant is placed");
    Emitter::emit_const(
        &mut machine,
        u32::from(Opcode::Xconst64.tag()),
        1,
        u128::from(RIGHT),
    )
    .expect("a constant is placed");
    Emitter::emit_binary(
        &mut machine,
        u32::from(Opcode::Xadd64.tag()),
        0,
        0,
        1,
    )
    .expect("a sum is written");
    Emitter::emit_return(&mut machine).expect("a return is written");
    Emitter::close(&mut machine).expect("a record closed");

    let module = validated(&machine, "running");
    let held = ran(&module, "running");

    assert_eq!(
        held, SUM,
        "the record ran and left {held} where {SUM} is spelled, so the \
         module the validator accepted does not compute its body",
    );
}
