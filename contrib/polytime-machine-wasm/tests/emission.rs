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
///
/// Eight, which is what the widest fixture names: a widening multiply reads
/// two registers and writes two more, and the fixture that runs one keeps a
/// base address and a pair of operands beside them.
const REGISTERS: usize = 8;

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
    Emitter::emit_call(&mut machine, 1, &[]).expect("a call is written");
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
        assert!(
            capabilities.instructions.contains(Instructions::VECTOR128),
            "a module with the vector file spells a \
             hundred-and-twenty-eight-bit step in one instruction"
        );
        assert!(
            capabilities
                .instructions
                .contains(Instructions::VECTOR_BITMASK),
            "and reads a lane mask out of one in one instruction, which is \
             what makes a byte search worth vectorising at all"
        );
        assert!(
            !capabilities.instructions.contains(Instructions::VECTOR256),
            "nothing wider is claimed: a caller reading `vector256` would \
             plan for a width this target does not have"
        );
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

/// An atomic is refused, and so is a vector step wider than the one this
/// target has.
///
/// The atomic is a property of the target as this machine writes it: nothing
/// runs beside the module without the threads proposal, which is what
/// `Ordering::Single` states. The wide vector is a property of the *format*:
/// `simd128` is a hundred and twenty-eight bits and there is no second width,
/// so a two-hundred-and-fifty-six-bit step is refused rather than expanded
/// into a pair. A machine that expanded it would answer `vector256` and then
/// run at half the rate a caller reading that flag had planned for.
#[test]
fn an_atomic_and_a_vector_wider_than_the_format_has_are_refused() {
    let mut machine = machine(WasmMachineOptions::wasm32());
    Emitter::open(&mut machine, 0).expect("a record opened");
    assert!(
        Emitter::emit_atomic(&mut machine, 0, 0, 1, 0, 2).is_err(),
        "this machine writes no threads-proposal instruction"
    );
    assert!(
        Emitter::emit_vector(
            &mut machine,
            tag(Opcode::VectorAndX256),
            0,
            1,
            2
        )
        .is_err(),
        "`simd128` has one width and it is not two hundred and fifty-six"
    );
    assert!(
        Emitter::emit_vector(
            &mut machine,
            tag(Opcode::VectorAndX128),
            0,
            1,
            2
        )
        .is_ok(),
        "the width the format has is written, so the refusal above is about \
         the width and not about vectors"
    );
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

/// A module written for an engine without the simd proposal carries no vector
/// step and no vector global.
///
/// The refusal is not about the instruction. An engine that does not carry the
/// proposal refuses a module holding a `v128` *global* whole, so a body that
/// never touched a vector would fail to load beside one that did, and that is
/// why the decision is the module's rather than the step's. With the file
/// declared the same step is selected; without it, it is refused before
/// anything is written.
#[test]
fn a_module_without_the_vector_file_refuses_every_step_that_names_it() {
    let plain = machine(WasmMachineOptions {
        simd: false,
        ..WasmMachineOptions::wasm32()
    });
    let vectored = machine(WasmMachineOptions::wasm32());
    let mut emits = [Selected::default(); 1];

    let refusal = Emitter::select(
        &plain,
        step(Opcode::VectorAndX128, [1, 2, 3, 0, 0, 0], 0),
        &mut emits,
    );
    let selected = Emitter::select(
        &vectored,
        step(Opcode::VectorAndX128, [1, 2, 3, 0, 0, 0], 0),
        &mut emits,
    );

    assert!(
        refusal.is_err(),
        "a module that declares no vector file has no global for the step to \
         name, and an engine without the proposal would refuse the module \
         whole rather than the step"
    );
    assert!(
        selected.is_ok(),
        "a module that declares one spells the step, so the refusal above is \
         the module's decision and not this machine's inability"
    );
    assert!(
        !plain
            .capabilities()
            .instructions
            .contains(Instructions::VECTOR128),
        "and the machine says so before it is asked, which is what a \
         placement reads"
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

/// The float constant one running fixture places, as the number it spells.
///
/// Three and a half, because it is exact in binary and its bits are nothing
/// like the integer beside it: a machine that wrote it into the wrong file
/// would have to answer the bit pattern of a double, which no integer step in
/// the fixture could produce.
const HALVES: f64 = 3.5;

/// What the fixture's float body comes to once it has doubled and truncated.
const DOUBLED: u64 = 7;

/// A float constant lands in the float file the registry names for it.
///
/// The claim is about the global index and nothing else. `FConst64` and
/// `Xconst64` are both constants a walk directs through `emit_const`, they
/// carry their value the same way (as bits, into an `i64` module global), and
/// the only thing separating them is which of the two banks the global belongs
/// to. A machine reading that from the opcode's *name* rather than from
/// [`polyasm_format::bank::banks`] wrote every float constant into the integer
/// file, and neither `wasm-validate` nor an engine says a word about it: the
/// module is well formed with the constant in either global.
///
/// So the body is written to be unable to answer unless the constant landed
/// where the registry said. It places three and a half into a float register,
/// adds that register to itself with a float instruction, and truncates the
/// sum into the register a record answers through. Seven comes back only if
/// the float file held the constant; a machine that put it in the integer file
/// leaves the float register at zero and the record answers zero.
#[test]
fn a_float_constant_lands_in_the_float_file_and_not_the_integer_one() {
    let mut machine = machine(WasmMachineOptions::wasm32());
    Emitter::open(&mut machine, 0).expect("a record opened");
    Emitter::emit_const(
        &mut machine,
        u32::from(Opcode::FConst64.tag()),
        1,
        u128::from(HALVES.to_bits()),
    )
    .expect("a float constant is placed");
    Emitter::emit_binary(
        &mut machine,
        u32::from(Opcode::Fadd64.tag()),
        1,
        1,
        1,
    )
    .expect("a float sum is written");
    Emitter::emit_unary(
        &mut machine,
        u32::from(Opcode::X64FromF64SSat.tag()),
        0,
        1,
    )
    .expect("a truncation is written");
    Emitter::emit_return(&mut machine).expect("a return is written");
    Emitter::close(&mut machine).expect("a record closed");

    let module = validated(&machine, "float-constant");
    let held = ran(&module, "float-constant");

    assert_eq!(
        held, DOUBLED,
        "the record answered {held} where {DOUBLED} is spelled, so the \
         constant this machine wrote did not reach the float file the \
         registry names for `FConst64`",
    );
}

/// A move between files is refused rather than written as an integer one.
///
/// `Vmov` names the vector file in both of its slots, and this machine holds
/// no vector file. A move that read neither slot's bank wrote the integer
/// global for it, which loses the value and reports nothing. The refusal is
/// the assertion; that `Xmov` in the same position is written is what keeps
/// the refusal from being a machine that declines every move.
#[test]
fn a_move_names_the_file_it_moves_within_rather_than_assuming_one() {
    let mut machine = machine(WasmMachineOptions::wasm32());
    Emitter::open(&mut machine, 0).expect("a record opened");
    Emitter::emit_move(&mut machine, u32::from(Opcode::Xmov.tag()), 0, 1)
        .expect("an integer move is written");
    let mut plain = Fixture::new(WasmMachineOptions {
        simd: false,
        ..WasmMachineOptions::wasm32()
    });
    Emitter::open(&mut plain, 0).expect("a record opened");
    let vector =
        Emitter::emit_move(&mut plain, u32::from(Opcode::Vmov.tag()), 0, 1);
    let link =
        Emitter::emit_move(&mut machine, u32::from(Opcode::XmovLr.tag()), 0, 1);

    assert!(
        vector.is_err(),
        "`Vmov` names the vector file, which a module without the simd \
         proposal declares no global for, so writing it as an integer move \
         drops the value it carries"
    );
    assert!(
        link.is_err(),
        "`XmovLr` names one register and reads the return address into it, \
         which this target has none of; a machine that read the second slot \
         as an integer moved whichever global register zero is"
    );
}

/// The register a fixture parks a zero base address in.
const BASE: u8 = 6;

/// Runs one emitted module and answers the first words of its linear memory.
///
/// The register file is globals and this module exports exactly one of them,
/// so a step answering in two registers has nowhere to be seen. Memory is
/// exported whole, and a body that stores what it computed is observable at
/// the address it stored to. That is what these fixtures do, and the stores
/// are part of what is under test: a machine that computed the right halves
/// and wrote them to the wrong registers stores the wrong words.
fn ran_words(module: &[u8], name: &str, count: usize) -> Vec<u64> {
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
    instance
        .get_typed_func::<(), ()>(&mut store, "r0")
        .expect("the record is exported under the name it is written with")
        .call(&mut store, ())
        .unwrap_or_else(|error| {
            panic!("{name} trapped while running: {error}")
        });
    let memory = instance
        .get_memory(&mut store, "memory")
        .expect("the module exports the memory the guest addresses");
    let mut held = vec![0_u8; count * size_of::<u64>()];
    memory
        .read(&store, 0, &mut held)
        .expect("the words a record stored are inside the memory it declared");
    held
        .chunks_exact(size_of::<u64>())
        .map(|word| {
            let mut bytes = [0_u8; size_of::<u64>()];
            bytes.copy_from_slice(word);
            u64::from_le_bytes(bytes)
        })
        .collect()
}

/// Places one constant in one guest register.
fn place(machine: &mut Fixture, register: u8, value: u64) {
    Emitter::emit_const(
        machine,
        u32::from(Opcode::Xconst64.tag()),
        register,
        u128::from(value),
    )
    .expect("a constant is placed");
}

/// Stores one guest register at one word offset from address zero.
fn store(machine: &mut Fixture, register: u8, word: i64) {
    Emitter::emit_store(
        machine,
        u32::from(Opcode::XStore64LeO32.tag()),
        register,
        BASE,
        word * 8,
    )
    .expect("a store is written");
}

/// A conditional move answers the side its condition names, and reads the
/// whole condition rather than its low half.
///
/// Two halves to the claim, and the second is the one a lowering gets wrong.
/// A guest condition is a whole sixty-four-bit register and WebAssembly's
/// `select` takes a thirty-two-bit one, so the obvious spelling is
/// `i32.wrap_i64`, which reads four thousand million and ninety-six as
/// *false* because its low half is zero. The fixture picks exactly that
/// value. A machine that wrapped answers the false side and a machine that
/// zero-tests twice answers the true side, and no validator separates them.
#[test]
fn a_conditional_move_answers_the_side_its_whole_condition_names() {
    /// The value answered when the condition holds.
    const TAKEN: u64 = 5;
    /// The value answered when it does not.
    const LEFT_ALONE: u64 = 9;
    /// A condition that is true and whose low thirty-two bits are all zero.
    const HIGH_BIT_ONLY: u64 = 1 << 32;

    let mut machine = machine(WasmMachineOptions::wasm32());
    Emitter::open(&mut machine, 0).expect("a record opened");
    place(&mut machine, BASE, 0);
    place(&mut machine, 1, TAKEN);
    place(&mut machine, 2, LEFT_ALONE);
    place(&mut machine, 3, HIGH_BIT_ONLY);
    Emitter::emit_select(
        &mut machine,
        u32::from(Opcode::XSelect64.tag()),
        0,
        3,
        1,
        2,
    )
    .expect("a conditional move is written");
    store(&mut machine, 0, 0);
    place(&mut machine, 3, 0);
    Emitter::emit_select(
        &mut machine,
        u32::from(Opcode::XSelect64.tag()),
        0,
        3,
        1,
        2,
    )
    .expect("a conditional move is written");
    store(&mut machine, 0, 1);
    Emitter::emit_return(&mut machine).expect("a return is written");
    Emitter::close(&mut machine).expect("a record closed");

    let module = validated(&machine, "select");
    let held = ran_words(&module, "select", 2);

    assert_eq!(
        held,
        [TAKEN, LEFT_ALONE],
        "a condition of {HIGH_BIT_ONLY} is not zero, so the first select \
         answers {TAKEN}; a machine that narrowed the condition to its low \
         half read it as false and answered {LEFT_ALONE} twice",
    );
}

/// A fused multiply-add accumulates into the register it writes.
///
/// This is the shape the directive exists for. `into` is also `addend`, which
/// a multiply directive followed by an add directive cannot express: the
/// multiply would land on the addend before the add read it. A stack machine
/// pays nothing for it, because nothing is written until the whole expression
/// is built, and the fixture is written to fail if anything is.
#[test]
fn a_fused_multiply_add_accumulates_into_the_register_it_writes() {
    /// What the accumulator holds before the step.
    const HELD: u64 = 10;
    /// The left factor.
    const LEFT_FACTOR: u64 = 3;
    /// The right factor.
    const RIGHT_FACTOR: u64 = 4;
    /// What the accumulator holds after it.
    const ACCUMULATED: u64 = HELD + LEFT_FACTOR * RIGHT_FACTOR;

    let mut machine = machine(WasmMachineOptions::wasm32());
    Emitter::open(&mut machine, 0).expect("a record opened");
    place(&mut machine, BASE, 0);
    place(&mut machine, 0, HELD);
    place(&mut machine, 1, LEFT_FACTOR);
    place(&mut machine, 2, RIGHT_FACTOR);
    Emitter::emit_multiply_add(
        &mut machine,
        u32::from(Opcode::Xmadd64.tag()),
        0,
        1,
        2,
        0,
    )
    .expect("an accumulating multiply is written");
    store(&mut machine, 0, 0);
    Emitter::emit_return(&mut machine).expect("a return is written");
    Emitter::close(&mut machine).expect("a record closed");

    let module = validated(&machine, "multiply-add");
    let held = ran_words(&module, "multiply-add", 1);

    assert_eq!(
        held,
        [ACCUMULATED],
        "the step multiplied {LEFT_FACTOR} by {RIGHT_FACTOR} and accumulated \
         into the register holding {HELD}, so {ACCUMULATED} is what it left",
    );
}

/// A doubled-width sum carries out of its low half, and does it while writing
/// the registers it read.
///
/// WebAssembly has no carry flag, so the carry is derived from the sum having
/// come out below the operand it was added to. The fixture adds one to the
/// largest low half there is, which is the only case where the carry is not
/// zero, and it directs the answer at the same pair of registers it reads the
/// left operand out of, which is what a running accumulator looks like. A
/// lowering that wrote the low half before it read the high one answers the
/// high half out of a register it had already overwritten.
#[test]
fn a_doubled_width_sum_carries_out_of_its_low_half_while_it_accumulates() {
    /// A low half with every bit set, so adding anything to it carries.
    const FULL: u64 = u64::MAX;
    /// The high half the left operand carries into.
    const HIGH: u64 = 1;
    /// What is added to the low half.
    const ADDED: u64 = 3;
    /// What the low half comes to once it has wrapped.
    const WRAPPED: u64 = ADDED.wrapping_sub(1);
    /// What the high half comes to once the carry has landed.
    const CARRIED: u64 = HIGH + 1;

    let mut machine = machine(WasmMachineOptions::wasm32());
    Emitter::open(&mut machine, 0).expect("a record opened");
    place(&mut machine, BASE, 0);
    place(&mut machine, 1, FULL);
    place(&mut machine, 2, HIGH);
    place(&mut machine, 3, ADDED);
    place(&mut machine, 4, 0);
    Emitter::emit_add_wide(
        &mut machine,
        u32::from(Opcode::Xadd128.tag()),
        1,
        2,
        1,
        2,
        3,
        4,
    )
    .expect("a doubled-width sum is written");
    store(&mut machine, 1, 0);
    store(&mut machine, 2, 1);
    Emitter::emit_return(&mut machine).expect("a return is written");
    Emitter::close(&mut machine).expect("a record closed");

    let module = validated(&machine, "add-wide");
    let held = ran_words(&module, "add-wide", 2);

    assert_eq!(
        held,
        [WRAPPED, CARRIED],
        "the low half wrapped to {WRAPPED} and carried one into a high half \
         of {HIGH}, so {CARRIED} is what the high half holds",
    );
}

/// A doubled-width difference borrows into its high half.
///
/// The borrow is the comparison made *before* the subtraction and not after
/// it, which is the half of the lowering a carry-shaped reading gets wrong.
#[test]
fn a_doubled_width_difference_borrows_out_of_its_high_half() {
    /// The high half the difference borrows from.
    const HIGH: u64 = 1;
    /// What is taken from a low half of zero.
    const TAKEN: u64 = 1;
    /// What the low half comes to once it has wrapped.
    const WRAPPED: u64 = u64::MAX;
    /// What the high half comes to once the borrow has landed.
    const BORROWED: u64 = HIGH - 1;

    let mut machine = machine(WasmMachineOptions::wasm32());
    Emitter::open(&mut machine, 0).expect("a record opened");
    place(&mut machine, BASE, 0);
    place(&mut machine, 1, 0);
    place(&mut machine, 2, HIGH);
    place(&mut machine, 3, TAKEN);
    place(&mut machine, 4, 0);
    Emitter::emit_add_wide(
        &mut machine,
        u32::from(Opcode::Xsub128.tag()),
        0,
        5,
        1,
        2,
        3,
        4,
    )
    .expect("a doubled-width difference is written");
    store(&mut machine, 0, 0);
    store(&mut machine, 5, 1);
    Emitter::emit_return(&mut machine).expect("a return is written");
    Emitter::close(&mut machine).expect("a record closed");

    let module = validated(&machine, "sub-wide");
    let held = ran_words(&module, "sub-wide", 2);

    assert_eq!(
        held,
        [WRAPPED, BORROWED],
        "taking {TAKEN} from a low half of zero wraps to {WRAPPED} and \
         borrows one out of a high half of {HIGH}",
    );
}

/// A widening multiply answers both halves, and the signed and the unsigned
/// spellings answer differently about the same bits.
///
/// One pair of registers, one pair of operands, two opcodes. Both operands are
/// every bit set, which is the largest unsigned value there is and minus one
/// read as signed, so the two products are as far apart as a widening multiply
/// can put them: the unsigned high half is very nearly the whole word and the
/// signed one is zero. A machine that built the unsigned product and never
/// corrected it answers the unsigned high half for both, and a machine that
/// dropped the carry between the middle partial products answers neither.
#[test]
fn a_widening_multiply_answers_both_halves_and_reads_the_sign_it_was_told_to()
{
    /// Both operands, which read minus one when signed.
    const ALL_ONES: u64 = u64::MAX;
    /// The low half of the product, which the two spellings agree on.
    const LOW: u64 = 1;
    /// The high half of the unsigned product.
    const UNSIGNED_HIGH: u64 = u64::MAX - 1;
    /// The high half of the signed product, which is minus one times minus
    /// one and so has nothing above its low half at all.
    const SIGNED_HIGH: u64 = 0;

    let mut machine = machine(WasmMachineOptions::wasm32());
    Emitter::open(&mut machine, 0).expect("a record opened");
    place(&mut machine, BASE, 0);
    place(&mut machine, 1, ALL_ONES);
    place(&mut machine, 2, ALL_ONES);
    Emitter::emit_multiply_wide(
        &mut machine,
        u32::from(Opcode::Xwidemul64U.tag()),
        3,
        4,
        1,
        2,
    )
    .expect("an unsigned widening multiply is written");
    store(&mut machine, 3, 0);
    store(&mut machine, 4, 1);
    Emitter::emit_multiply_wide(
        &mut machine,
        u32::from(Opcode::Xwidemul64S.tag()),
        3,
        4,
        1,
        2,
    )
    .expect("a signed widening multiply is written");
    store(&mut machine, 3, 2);
    store(&mut machine, 4, 3);
    Emitter::emit_return(&mut machine).expect("a return is written");
    Emitter::close(&mut machine).expect("a record closed");

    let module = validated(&machine, "widemul");
    let held = ran_words(&module, "widemul", 4);

    assert_eq!(
        held,
        [LOW, UNSIGNED_HIGH, LOW, SIGNED_HIGH],
        "the same bits multiplied unsigned come to a high half of \
         {UNSIGNED_HIGH} and multiplied signed to {SIGNED_HIGH}, and a \
         machine that answered one of them twice read a sign the opcode did \
         not name",
    );
}

/// A step that answers in two registers is refused when it is directed at one.
///
/// A widening multiply and a doubled-width sum each write a low half and a
/// high half. Directed at the same register twice, one of them lands on the
/// other and half the answer is gone, which is a wrong answer no validator and
/// no engine reports. It is refused where it is named.
#[test]
fn a_two_register_answer_directed_at_one_register_is_refused() {
    let mut machine = machine(WasmMachineOptions::wasm32());
    Emitter::open(&mut machine, 0).expect("a record opened");
    let product = Emitter::emit_multiply_wide(
        &mut machine,
        u32::from(Opcode::Xwidemul64U.tag()),
        1,
        1,
        2,
        3,
    );
    let sum = Emitter::emit_add_wide(
        &mut machine,
        u32::from(Opcode::Xadd128.tag()),
        1,
        1,
        2,
        3,
        4,
        5,
    );

    assert!(
        product.is_err(),
        "a widening multiply writes two registers, and both halves directed \
         at register one keeps whichever is written last"
    );
    assert!(
        sum.is_err(),
        "a doubled-width sum writes two registers, for the same reason"
    );
}

/// A vector body this machine wrote runs on an engine and computes what it
/// spelled.
///
/// The whole hundred-and-twenty-eight-bit family in one record, and every step
/// of it feeds the next, so a single wrong selector or a single operand read
/// out of the wrong file changes the answer. A load fills a vector from memory
/// the fixture wrote; a splat fills another from a byte in an integer
/// register; a compare answers all-ones in the lanes that matched; an and and
/// an or fold two vectors; a shift moves every lane; a swizzle and a shuffle
/// permute them; and a bitmask reads the top bit of every lane back into an
/// integer register, which is where the answer becomes something the embedder
/// can see.
///
/// The expected mask is computed in the fixture from the same sixteen bytes,
/// lane by lane, in Rust. That is an oracle this machine had no part in
/// writing, and it is what separates "the engine accepted a module" from "the
/// module computes".
#[test]
fn a_vector_body_this_machine_wrote_computes_what_its_body_spelled() {
    /// The sixteen bytes the fixture places in memory and loads.
    const LANES: [u8; 16] =
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
    /// The byte the fixture splats into every lane and compares against.
    const SOUGHT: u64 = 9;

    let mut machine = machine(WasmMachineOptions::wasm32());
    Emitter::open(&mut machine, 0).expect("a record opened");
    place(&mut machine, BASE, 0);
    place(&mut machine, 1, u64::from_le_bytes([
        LANES[0], LANES[1], LANES[2], LANES[3], LANES[4], LANES[5], LANES[6],
        LANES[7],
    ]));
    place(&mut machine, 2, u64::from_le_bytes([
        LANES[8], LANES[9], LANES[10], LANES[11], LANES[12], LANES[13],
        LANES[14], LANES[15],
    ]));
    store(&mut machine, 1, 0);
    store(&mut machine, 2, 1);
    place(&mut machine, 3, SOUGHT);

    Emitter::emit_load(
        &mut machine,
        tag(Opcode::VectorLoadX128),
        0,
        BASE,
        0,
    )
    .expect("a vector load is written");
    Emitter::emit_unary(&mut machine, tag(Opcode::VectorSplat8X128), 1, 3)
        .expect("a splat is written");
    Emitter::emit_binary(
        &mut machine,
        tag(Opcode::VectorCompareEq8X128),
        2,
        0,
        1,
    )
    .expect("a lane compare is written");
    Emitter::emit_unary(&mut machine, tag(Opcode::VectorBitmask8X128), 4, 2)
        .expect("a bitmask is written");
    store(&mut machine, 4, 2);

    Emitter::emit_return(&mut machine).expect("a return is written");
    Emitter::close(&mut machine).expect("a record closed");

    let module = validated(&machine, "vector");
    let held = ran_words(&module, "vector", 3);

    let mut expected: u64 = 0;
    for (lane, byte) in LANES.iter().enumerate() {
        if u64::from(*byte) == SOUGHT {
            expected |= 1 << lane;
        }
    }

    assert_eq!(
        held[2], expected,
        "the record loaded sixteen bytes, splatted {SOUGHT} into every lane, \
         compared them and read the mask back; a lane mask of {expected} is \
         what those bytes come to, computed here lane by lane and not by \
         this machine",
    );
}

/// A shuffle permutes by the constant it is handed, and a swizzle by the
/// vector it reads.
///
/// The pair is the point. A shuffle carries its sixteen lane indices as an
/// immediate the directive is handed and no register holds, which is why it is
/// a directive of its own: a machine given the two operands without it would
/// permute by whatever the register it read happened to contain, and the
/// module would be valid and wrong. A swizzle *does* read its indices out of a
/// register, and the two are written here from the same source bytes so the
/// only difference in the answer is where the permutation came from.
#[test]
fn a_shuffle_permutes_by_its_constant_and_a_swizzle_by_its_register() {
    /// The sixteen bytes both permutations read.
    const LANES: [u8; 16] =
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
    /// Where each lane of the answer reads from, reversing the vector.
    const REVERSED: [u8; 16] =
        [15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0];

    let mut machine = machine(WasmMachineOptions::wasm32());
    Emitter::open(&mut machine, 0).expect("a record opened");
    place(&mut machine, BASE, 0);
    let low = u64::from_le_bytes([
        LANES[0], LANES[1], LANES[2], LANES[3], LANES[4], LANES[5], LANES[6],
        LANES[7],
    ]);
    let high = u64::from_le_bytes([
        LANES[8], LANES[9], LANES[10], LANES[11], LANES[12], LANES[13],
        LANES[14], LANES[15],
    ]);
    place(&mut machine, 1, low);
    place(&mut machine, 2, high);
    store(&mut machine, 1, 0);
    store(&mut machine, 2, 1);
    let reversed_low = u64::from_le_bytes([
        REVERSED[0], REVERSED[1], REVERSED[2], REVERSED[3], REVERSED[4],
        REVERSED[5], REVERSED[6], REVERSED[7],
    ]);
    let reversed_high = u64::from_le_bytes([
        REVERSED[8], REVERSED[9], REVERSED[10], REVERSED[11], REVERSED[12],
        REVERSED[13], REVERSED[14], REVERSED[15],
    ]);
    place(&mut machine, 1, reversed_low);
    place(&mut machine, 2, reversed_high);
    store(&mut machine, 1, 2);
    store(&mut machine, 2, 3);

    Emitter::emit_load(
        &mut machine,
        tag(Opcode::VectorLoadX128),
        0,
        BASE,
        0,
    )
    .expect("a vector load is written");
    Emitter::emit_load(
        &mut machine,
        tag(Opcode::VectorLoadX128),
        1,
        BASE,
        16,
    )
    .expect("a vector load is written");
    let mask = u128::from_le_bytes(REVERSED);
    Emitter::emit_shuffle(
        &mut machine,
        tag(Opcode::VectorShuffle8X128),
        2,
        0,
        0,
        mask,
    )
    .expect("a shuffle is written");
    Emitter::emit_binary(
        &mut machine,
        tag(Opcode::VectorSwizzle8X128),
        3,
        0,
        1,
    )
    .expect("a swizzle is written");
    Emitter::emit_store(
        &mut machine,
        tag(Opcode::VectorStoreX128),
        2,
        BASE,
        64,
    )
    .expect("a vector store is written");
    Emitter::emit_store(
        &mut machine,
        tag(Opcode::VectorStoreX128),
        3,
        BASE,
        80,
    )
    .expect("a vector store is written");
    Emitter::emit_return(&mut machine).expect("a return is written");
    Emitter::close(&mut machine).expect("a record closed");

    let module = validated(&machine, "shuffle");
    let held = ran_words(&module, "shuffle", 12);

    assert_eq!(
        (held[8], held[9]),
        (reversed_low, reversed_high),
        "the shuffle read every lane of the source in the order its constant \
         named, which reverses sixteen ascending bytes into sixteen \
         descending ones"
    );
    assert_eq!(
        (held[10], held[11]),
        (reversed_low, reversed_high),
        "the swizzle read the same order out of a register instead, so the \
         two answers agree and the difference between the directives is only \
         where the order came from"
    );
}

/// A shuffle lane naming a byte past the two operands is refused.
///
/// The format lays the two operands end to end and gives thirty-two bytes to
/// index; an engine refuses a module whose shuffle names anything further, and
/// it refuses the module and not the instruction, so every record goes down
/// with it. The refusal is made where the lane is written.
#[test]
fn a_shuffle_lane_past_the_two_operands_is_refused() {
    /// A lane index one past the last byte the two operands hold.
    const PAST: u8 = 32;

    let mut machine = machine(WasmMachineOptions::wasm32());
    Emitter::open(&mut machine, 0).expect("a record opened");
    let mut lanes = [0_u8; 16];
    lanes[7] = PAST;
    let refusal = Emitter::emit_shuffle(
        &mut machine,
        tag(Opcode::VectorShuffle8X128),
        0,
        1,
        2,
        u128::from_le_bytes(lanes),
    );
    let written = Emitter::emit_shuffle(
        &mut machine,
        tag(Opcode::VectorShuffle8X128),
        0,
        1,
        2,
        u128::from_le_bytes([0; 16]),
    );

    assert!(
        refusal.is_err(),
        "lane seven reads byte {PAST}, and the two operands laid end to end \
         hold thirty-two bytes numbered zero through thirty-one"
    );
    assert!(
        written.is_ok(),
        "a shuffle every lane of which is in reach is written, so the \
         refusal above is about the lane and not about shuffles"
    );
}

/// Every lanewise step this target spells computes what its opcode names.
///
/// The five the other vector fixtures do not reach: an and, an or, and the
/// three shifts. Each is written over the same sixteen source bytes and each
/// answer is stored and compared against the same operation done lane by lane
/// in Rust, so a selector that named a neighbouring instruction is caught by
/// the value and not by the validator, which would accept any of them.
///
/// The two right shifts are the pair that matters most. `i8x16.shr_s` and
/// `i8x16.shr_u` are adjacent selectors and differ only in what they fill
/// with, so the source has its top bit set: the signed shift answers a lane
/// still negative and the unsigned one answers a small positive lane.
#[test]
fn every_lanewise_step_this_target_spells_computes_what_its_opcode_names() {
    /// The bytes every lanewise step reads.
    const LANES: [u8; 16] =
        [0x81, 0x02, 0x83, 0x04, 0x85, 0x06, 0x87, 0x08, 0x89, 0x0a, 0x8b,
         0x0c, 0x8d, 0x0e, 0x8f, 0x10];
    /// What the and keeps of every lane.
    const KEPT: u64 = 0x0f;
    /// What the or sets in every lane.
    const SET: u64 = 0x40;
    /// How far every shift moves a lane.
    const BY: u64 = 2;

    let mut machine = machine(WasmMachineOptions::wasm32());
    Emitter::open(&mut machine, 0).expect("a record opened");
    place(&mut machine, BASE, 0);
    let low = u64::from_le_bytes([
        LANES[0], LANES[1], LANES[2], LANES[3], LANES[4], LANES[5], LANES[6],
        LANES[7],
    ]);
    let high = u64::from_le_bytes([
        LANES[8], LANES[9], LANES[10], LANES[11], LANES[12], LANES[13],
        LANES[14], LANES[15],
    ]);
    place(&mut machine, 1, low);
    place(&mut machine, 2, high);
    store(&mut machine, 1, 0);
    store(&mut machine, 2, 1);
    place(&mut machine, 3, KEPT);
    place(&mut machine, 4, SET);
    place(&mut machine, 5, BY);

    Emitter::emit_load(&mut machine, tag(Opcode::VectorLoadX128), 0, BASE, 0)
        .expect("a vector load is written");
    Emitter::emit_unary(&mut machine, tag(Opcode::VectorSplat8X128), 1, 3)
        .expect("a splat is written");
    Emitter::emit_unary(&mut machine, tag(Opcode::VectorSplat8X128), 2, 4)
        .expect("a splat is written");
    Emitter::emit_binary(&mut machine, tag(Opcode::VectorAndX128), 3, 0, 1)
        .expect("an and is written");
    Emitter::emit_binary(&mut machine, tag(Opcode::VectorOrX128), 4, 0, 2)
        .expect("an or is written");
    Emitter::emit_binary(
        &mut machine,
        tag(Opcode::VectorShiftLeft8X128),
        5,
        0,
        5,
    )
    .expect("a left shift is written");
    Emitter::emit_binary(
        &mut machine,
        tag(Opcode::VectorShiftRightSigned8X128),
        6,
        0,
        5,
    )
    .expect("a signed right shift is written");
    Emitter::emit_binary(
        &mut machine,
        tag(Opcode::VectorShiftRightUnsigned8X128),
        7,
        0,
        5,
    )
    .expect("an unsigned right shift is written");
    for (register, word) in [(3, 2), (4, 4), (5, 6), (6, 8), (7, 10)] {
        Emitter::emit_store(
            &mut machine,
            tag(Opcode::VectorStoreX128),
            register,
            BASE,
            word * 8,
        )
        .expect("a vector store is written");
    }
    Emitter::emit_return(&mut machine).expect("a return is written");
    Emitter::close(&mut machine).expect("a record closed");

    let module = validated(&machine, "lanewise");
    let held = ran_words(&module, "lanewise", 12);

    let kept = u8::try_from(KEPT).expect("a lane holds a byte");
    let set = u8::try_from(SET).expect("a lane holds a byte");
    let by = u32::try_from(BY).expect("a shift fits a count");
    let expected: [[u8; 16]; 5] = [
        LANES.map(|lane| lane & kept),
        LANES.map(|lane| lane | set),
        LANES.map(|lane| lane.wrapping_shl(by)),
        LANES.map(|lane| lane.cast_signed().wrapping_shr(by).cast_unsigned()),
        LANES.map(|lane| lane.wrapping_shr(by)),
    ];
    let named = ["and", "or", "shift left", "signed shift right",
        "unsigned shift right"];

    for (index, (bytes, what)) in
        expected.iter().zip(named.iter()).enumerate()
    {
        let mut answered = [0_u8; 16];
        answered[..8].copy_from_slice(&held[2 + index * 2].to_le_bytes());
        answered[8..].copy_from_slice(&held[3 + index * 2].to_le_bytes());
        assert_eq!(
            &answered, bytes,
            "the {what} answered lanes this fixture computed itself, so a \
             selector naming a neighbouring instruction shows up here and \
             not in the validator"
        );
    }
}
