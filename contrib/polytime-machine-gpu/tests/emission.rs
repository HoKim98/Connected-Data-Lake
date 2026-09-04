//! What the GPU machine writes, and what it refuses.
//!
//! Two kinds of assertion live here. One is that the PTX written is the PTX
//! each directive asks for, read off the text rather than off a length. The
//! other is that every refusal is the refusal this target genuinely owes:
//! a host call, an indirect call and a vector step are named one by one, so
//! that a change turning any of them into silence fails here. No assertion
//! reads a clock.

use polyasm_format::{
    executable::Opcode,
    ir::{STEP_REGISTERS, Step},
    width::{Width, condition, operand_precision, precision},
};
use polytime_core::{
    capability::{Arch, Ground, Instructions, Ordering},
    environment::Environment,
    placement::Placed,
};
use polytime_machine_gpu::{
    Emitter, GpuMachine, GpuMachineOptions, Selected, select::landed,
};
use wasm_direct_core::primitive::Primitive;

/// The machine a placement is asked from.
///
/// The default one, because these fixtures weigh one record against a set of
/// offers and hold no caller: a record nothing calls is entered from wherever
/// the host is, which is what the default machine names.
const FROM_HOST: usize = 0;

/// The record these placements are asked about.
///
/// Zero, and it names nothing in particular: these fixtures weigh a
/// set of demands against a set of offers and hold no program for the
/// policy to read, so the ordinal is simply the first one, carrying no
/// choice.
const NO_RECORD: u32 = 0;

/// The callee-saved set a fixture frame preserves.
///
/// Empty: these bodies open a frame for their locals and save no
/// register, which is the plain `PushFrame` PolyASM spells.
const SAVES_NOTHING: u32 = 0;

/// How wide a register file the emitted body carries.
const REGISTERS: usize = 16;

/// How many records the table holds.
const RECORDS: usize = 4;

/// How much room the emitted image is given.
const OBJECT_BYTES: usize = 1 << 20;

/// The displacement the fixture's atomic adds to its base register.
///
/// Not zero, because zero reads the same in the text whether the emitter
/// carried the displacement or dropped it, and an atomic that reached its
/// base rather than the address the guest named is a wrong answer no run
/// reports.
const ATOMIC_OFFSET: i64 = 64;

/// Answers the wire tag one opcode carries.
fn tag(opcode: Opcode) -> u32 {
    u32::from(opcode.tag())
}

fn options() -> GpuMachineOptions {
    GpuMachineOptions {
        divergent_branches: true,
        frame_bytes: 4096,
        module_prefix: "polytime".into(),
        scope: "gpu".into(),
        target: "sm_70".into(),
        threads: 256,
    }
}

/// Answers the text one emission wrote.
fn written(machine: &GpuMachine<'_, REGISTERS, RECORDS>) -> String {
    String::from_utf8(machine.emitted().to_vec()).expect("it is text")
}

#[test]
fn a_record_becomes_a_function_a_launch_can_be_dispatched_into() {
    let mut object = vec![0_u8; OBJECT_BYTES];
    let mut machine =
        GpuMachine::<REGISTERS, RECORDS>::new(&mut object, options())
            .expect("the machine takes the buffer");
    Emitter::open(&mut machine, 0).expect("the record opens");
    Emitter::emit_const(&mut machine, tag(Opcode::Xconst64), 1, 42)
        .expect("a constant");
    Emitter::emit_return(&mut machine).expect("a return");
    Emitter::close(&mut machine).expect("the record closes");
    machine.emit_entry().expect("the entry is written");
    let text = written(&machine);
    assert!(text.starts_with(".version 8.0\n.target sm_70\n"));
    assert!(text.contains(".visible .func (.param .b64 answer)"));
    assert!(text.contains(".local .align 8 .b8 frame[4096];"));
    assert!(text.contains("mov.u64 %r1, 42;"));
    assert!(text.contains(".visible .entry polytime_entry ("));
    assert!(text.contains(".maxntid 256, 1, 1"));
    assert!(text.contains("call.uni (%answer), polytime_r0, (%given);"));
    assert_eq!(machine.records().len(), 1);
}

#[test]
fn a_branch_is_a_predicate_and_a_transfer_rather_than_one_instruction() {
    let mut object = vec![0_u8; OBJECT_BYTES];
    let mut machine =
        GpuMachine::<REGISTERS, RECORDS>::new(&mut object, options())
            .expect("the machine takes the buffer");
    Emitter::open(&mut machine, 0).expect("the record opens");
    Emitter::emit_label(&mut machine, 0).expect("a landing");
    Emitter::emit_branch(&mut machine, tag(Opcode::BrIfXult64), 1, 2, 0, 0)
        .expect("a branch");
    Emitter::emit_branch(&mut machine, tag(Opcode::BrIfXeq64I32), 3, 0, 7, 0)
        .expect("a branch against a constant");
    Emitter::emit_jump(&mut machine, 0).expect("a jump");
    Emitter::close(&mut machine).expect("the record closes");
    let text = written(&machine);
    assert!(text.contains("$L0:"));
    assert!(text.contains("setp.lt.u64 %p0, %r1, %r2;"));
    assert!(text.contains("@%p0 bra $L0;"));
    assert!(text.contains("setp.eq.u64 %p0, %r3, 7;"));
    assert!(
        text.contains("bra.uni $L0;"),
        "a transfer no comparison decided is uniform"
    );
    assert!(
        !machine
            .capabilities()
            .instructions
            .contains(Instructions::FUSED_BRANCH),
        "a compare and a branch are two instructions here"
    );
}

#[test]
fn a_uniform_branch_is_a_callers_claim_and_never_an_inference() {
    let mut object = vec![0_u8; OBJECT_BYTES];
    let mut machine = GpuMachine::<REGISTERS, RECORDS>::new(
        &mut object,
        GpuMachineOptions {
            divergent_branches: false,
            ..options()
        },
    )
    .expect("the machine takes the buffer");
    Emitter::open(&mut machine, 0).expect("the record opens");
    Emitter::emit_label(&mut machine, 0).expect("a landing");
    Emitter::emit_branch(&mut machine, tag(Opcode::BrIfXult64), 1, 2, 0, 0)
        .expect("a branch");
    Emitter::close(&mut machine).expect("the record closes");
    let text = written(&machine);
    assert!(
        text.contains("@%p0 bra.uni $L0;"),
        "the uniform form is written only where a caller asked for it"
    );
}

#[test]
fn an_access_is_the_global_window_because_no_directive_names_another() {
    let mut object = vec![0_u8; OBJECT_BYTES];
    let mut machine =
        GpuMachine::<REGISTERS, RECORDS>::new(&mut object, options())
            .expect("the machine takes the buffer");
    Emitter::open(&mut machine, 0).expect("the record opens");
    Emitter::emit_load(&mut machine, tag(Opcode::XLoad64LeO32), 1, 2, 8)
        .expect("a wide load");
    Emitter::emit_load(&mut machine, tag(Opcode::XLoad8S32O32), 3, 2, 0)
        .expect("a signed byte");
    Emitter::emit_store(&mut machine, tag(Opcode::XStore16LeO32), 1, 2, -4)
        .expect("a halfword store");
    Emitter::close(&mut machine).expect("the record closes");
    let text = written(&machine);
    assert!(text.contains("add.s64 %addr, %base, %r2;"));
    assert!(text.contains("add.s64 %addr, %addr, 8;"));
    assert!(text.contains("ld.global.u64 %r1, [%addr];"));
    assert!(text.contains("ld.global.s8 %r3, [%addr];"));
    assert!(text.contains("add.s64 %addr, %addr, -4;"));
    assert!(text.contains("st.global.u16 [%addr], %r1;"));
    assert_eq!(
        text.matches("ld.shared").count() + text.matches("st.shared").count(),
        0,
        "no directive can ask for the space that would make this fast"
    );
}

#[test]
fn a_comparison_costs_a_predicate_and_a_select() {
    let mut object = vec![0_u8; OBJECT_BYTES];
    let mut machine =
        GpuMachine::<REGISTERS, RECORDS>::new(&mut object, options())
            .expect("the machine takes the buffer");
    Emitter::open(&mut machine, 0).expect("the record opens");
    Emitter::emit_binary(&mut machine, tag(Opcode::Xult64), 1, 1, 2)
        .expect("a comparison");
    Emitter::emit_binary(&mut machine, tag(Opcode::Xshl64), 3, 4, 5)
        .expect("a shift");
    Emitter::emit_binary_constant(
        &mut machine,
        tag(Opcode::Xadd64U32),
        6,
        6,
        4096,
    )
    .expect("a folded sum");
    Emitter::close(&mut machine).expect("the record closes");
    let text = written(&machine);
    assert!(text.contains("setp.lt.u64 %p0, %r1, %r2;"));
    assert!(text.contains("selp.u64 %r1, 1, 0, %p0;"));
    assert!(
        text.contains("cvt.u32.u64 %shift, %r5;"),
        "PTX takes a shift amount as a word however wide the value is"
    );
    assert!(text.contains("shl.b64 %r3, %r4, %shift;"));
    assert!(text.contains("add.s64 %r6, %r6, 4096;"));
}

#[test]
fn the_refusals_this_target_owes_are_each_refused_by_name() {
    let mut object = vec![0_u8; OBJECT_BYTES];
    let mut machine =
        GpuMachine::<REGISTERS, RECORDS>::new(&mut object, options())
            .expect("the machine takes the buffer");
    Emitter::open(&mut machine, 0).expect("the record opens");
    assert!(
        Emitter::emit_host_call(&mut machine, 1).is_err(),
        "a running kernel cannot reach its launcher"
    );
    assert!(
        Emitter::emit_call_indirect(&mut machine, 1).is_err(),
        "PTX calls indirectly only through a prototype"
    );
    assert!(
        Emitter::emit_vector(&mut machine, tag(Opcode::Xadd64), 1, 2, 3)
            .is_err(),
        "the width here is the lanes and not the lane"
    );
    assert!(
        Emitter::emit_memory(&mut machine, 0, 1, 2, 8).is_err(),
        "a bulk move is a launch geometry, and no instruction spells it"
    );
    assert!(
        !Emitter::emit_memory_constant(&mut machine, 0, 1, 2, 8)
            .expect("it answers"),
        "the constant form is declined rather than refused"
    );
    assert!(
        Emitter::emit_call_foreign(&mut machine, 1, Placed::Machine(0))
            .is_err(),
        "a record placed elsewhere is reached by a launch this machine has \
         no way to spell from inside a kernel"
    );
    assert!(
        Emitter::emit_frame_open(&mut machine, 1 << 20, SAVES_NOTHING).is_err(),
        "a frame is per-thread and is refused where it will not fit"
    );
    assert!(
        machine.enter(0).is_err(),
        "running this is a launch and not an entry"
    );
}

#[test]
fn what_this_machine_offers_is_what_a_placement_reads() {
    let mut object = vec![0_u8; OBJECT_BYTES];
    let machine = GpuMachine::<REGISTERS, RECORDS>::new(&mut object, options())
        .expect("the machine takes the buffer");
    let capabilities = machine.capabilities();
    assert_eq!(capabilities.arch, Arch::Nvptx64);
    assert_eq!(capabilities.ground, Ground::Bare);
    assert_eq!(capabilities.ordering, Ordering::Relaxed);
    assert!(capabilities.needs_atomics());
    assert!(capabilities.needs_fences());
    assert!(capabilities.instructions.contains(Instructions::FLOATING));
    assert!(
        capabilities
            .instructions
            .contains(Instructions::INTEGER_DIVIDE)
    );
    assert!(
        !capabilities.instructions.contains(Instructions::VECTOR128),
        "a vector directive asks one lane for what many lanes are here for"
    );
    assert_eq!(capabilities.vector_bytes(), 0);
    assert!(!capabilities.vectorises_search());
    assert!(!capabilities.cache.coherent);
    assert!(!capabilities.heap);
    assert_eq!(capabilities.windows.linear_bytes, 0);
    assert_eq!(capabilities.windows.stack_bytes, 4096);
    assert_eq!(capabilities.windows.max_access_bytes, 8);
    assert_eq!(
        capabilities.held_registers,
        u32::try_from_usize(REGISTERS).unwrap()
    );
    assert!(capabilities.checked().is_ok());
}

/// Each refusal a placement makes here is made for its own reason.
///
/// This machine names [`::polyasm_format::plugin::Role::Loops`] among the
/// plugins it requires, so `met_by` declines every record whose loops no walk
/// has bounded, whatever else that record asks for. A fixture handing
/// [`Demands::NONE`] a single need therefore reads `Placed::Interpreted` off
/// the loops requirement while claiming to read it off the need, and a
/// machine that stopped answering [`Instructions::VECTOR128`] correctly, or
/// stopped standing on bare ground, would keep passing.
///
/// So every set of demands below carries [`Attributes::BOUNDED_LOOPS`] as its
/// verdict, which is what a bounds walk establishes, and the loops
/// requirement is then satisfied for all of them alike. What separates the
/// float from the vector and from the host call is the need each names, and
/// the last case takes the verdict away again so the requirement itself is
/// stated once by value.
#[test]
fn what_a_placement_reads_keeps_this_machine_from_being_offered_too_much() {
    use polyasm_format::ir::Attributes;
    use polytime_core::placement::{
        Demands, FirstFit, Needs, Placed, Placement,
    };

    let mut object = vec![0_u8; OBJECT_BYTES];
    let machine = GpuMachine::<REGISTERS, RECORDS>::new(&mut object, options())
        .expect("the machine takes the buffer");
    let offers = [machine.capabilities()];
    let bounded = Demands {
        proven: Attributes::BOUNDED_LOOPS,
        ..Demands::NONE
    };

    let floating = Demands {
        needs: Needs::FLOATING,
        ..bounded
    };
    assert!(
        floating.met_by(&offers[0]),
        "a float is spelled here, so nothing keeps such a record out"
    );
    assert_eq!(
        FirstFit.machine_for(&(), NO_RECORD, &floating, &offers, FROM_HOST),
        Placed::Machine(0),
        "a float record with its loops bounded is placed on this machine, \
         which is what makes the refusals below refusals about the need"
    );

    let vector = Demands {
        needs: Needs::VECTOR,
        ..bounded
    };
    assert_eq!(
        FirstFit.machine_for(&(), NO_RECORD, &vector, &offers, FROM_HOST),
        Placed::Interpreted,
        "a vector step is refused before a record is walked"
    );

    let reaching = Demands {
        needs: Needs::HOST_CALL,
        ..bounded
    };
    assert_eq!(
        FirstFit.machine_for(&(), NO_RECORD, &reaching, &offers, FROM_HOST),
        Placed::Interpreted,
        "a record that reaches the host is kept out before it is walked, \
         because a body on bare ground has no launcher to ask"
    );

    let unbounded = Demands {
        needs: Needs::FLOATING,
        ..Demands::NONE
    };
    assert_eq!(
        FirstFit.machine_for(&(), NO_RECORD, &unbounded, &offers, FROM_HOST),
        Placed::Interpreted,
        "the plugin roles this machine requires are read as well, so a record \
         nothing has bounded stays off it even where every need is met"
    );
}

#[test]
fn the_same_record_is_emitted_the_same_way_twice() {
    let mut first = Vec::new();
    let mut second = Vec::new();
    for kept in [&mut first, &mut second] {
        let mut object = vec![0_u8; OBJECT_BYTES];
        let mut machine =
            GpuMachine::<REGISTERS, RECORDS>::new(&mut object, options())
                .expect("the machine takes the buffer");
        Emitter::open(&mut machine, 0).expect("the record opens");
        Emitter::emit_frame_open(&mut machine, 64, SAVES_NOTHING)
            .expect("a frame opening");
        Emitter::emit_frame_pointer(&mut machine, 1).expect("a frame pointer");
        Emitter::emit_binary(&mut machine, tag(Opcode::Xadd64), 2, 1, 1)
            .expect("a sum");
        Emitter::emit_unary(&mut machine, tag(Opcode::Zext8), 3, 2)
            .expect("an extension");
        Emitter::emit_atomic(
            &mut machine,
            tag(Opcode::AtomicAddI64Little),
            4,
            1,
            ATOMIC_OFFSET,
            2,
        )
        .expect("an atomic");
        Emitter::emit_trap(&mut machine, 3, 7).expect("a guard");
        Emitter::emit_frame_close(&mut machine, 64, SAVES_NOTHING)
            .expect("a frame closing");
        Emitter::emit_return(&mut machine).expect("a return");
        Emitter::close(&mut machine).expect("the record closes");
        machine.emit_entry().expect("the entry is written");
        kept.extend_from_slice(machine.emitted());
    }
    assert_eq!(first, second);
    let text = String::from_utf8(first).expect("it is text");
    assert!(text.contains("sub.s64 %sp, %sp, 64;"));
    assert!(text.contains("mov.u64 %r1, %sp;"));
    assert!(text.contains("and.b64 %r3, %r2, 255;"));
    assert!(
        text.contains(&format!("add.s64 %addr, %addr, {ATOMIC_OFFSET};")),
        "an atomic reached its base register rather than the address the \
         guest named"
    );
    assert!(
        text.contains("atom.gpu.global.add.u64 %r4, [%addr], %r2;"),
        "an atomic names a scope the program never asked for"
    );
    assert!(text.contains("trap;"));
    assert!(text.contains("st.param.b64 [answer], %r0;"));
}

/// The assembler this crate's emitted text is checked against.
///
/// `ptxas`, because a claim that this machine emits PTX is a claim about what
/// NVIDIA's PTX assembler accepts and nothing weaker. A missing assembler
/// fails the assertion rather than skipping it: an unmade check reported as a
/// pass is the exact trap these tests exist to avoid.
const ASSEMBLER: &str = "ptxas";

/// How wide a buffer one selection is written into.
const SELECTION_BYTES: usize = 1 << 14;

/// Answers what `ptxas` said about one module of PTX.
///
/// Assembled to nothing, so the assertion is exactly "this is PTX the
/// assembler accepts for this architecture" and never "this links".
///
/// `named` is what the module's own file is called, and it is a parameter
/// because the test harness runs these in parallel: one path shared by every
/// caller lets one test overwrite the module another assembles, and the
/// failure that produces names a test whose own text is fine.
fn assembled(text: &str, target: &str, named: &str) -> std::process::Output {
    use std::process::Command;

    let path = std::env::temp_dir().join(format!("{named}-{target}.ptx"));
    std::fs::write(&path, text).expect("the module reaches a file");
    Command::new(ASSEMBLER)
        .arg(format!("-arch={target}"))
        .arg("-o")
        .arg("/dev/null")
        .arg(&path)
        .output()
        .unwrap_or_else(|error| {
            panic!(
                "this assertion needs {ASSEMBLER} and it is not on this \
                 machine ({error}); the claim that this text is PTX cannot be \
                 checked without it"
            )
        })
}

/// Answers the selection one run of steps becomes.
fn selected(
    machine: &GpuMachine<'_, REGISTERS, RECORDS>,
    steps: &[Step],
) -> Vec<Selected> {
    let mut emits = vec![Selected::default(); steps.len()];
    let mut written = 0;
    for step in steps {
        let room = &mut emits[written..];
        written += Emitter::select(machine, *step, room)
            .expect("the step is selected");
    }
    emits.truncate(written);
    emits
}

/// Answers one step naming registers and no transfer.
fn step(opcode: Opcode, registers: [u8; STEP_REGISTERS], pc: u32) -> Step {
    Step {
        opcode,
        registers: ::polyasm_format::register::named(registers),
        immediate: 0,
        auxiliary: 0,
        mask: 0,
        target: None,
        callee: None,
        pc,
    }
}

/// Answers the whole PTX module one selection of steps becomes.
///
/// The body ends by summing into register zero, which is where `Ret` answers
/// from. Nothing stores that sum: the entry this machine writes carries the
/// record's answer out to the pointer a launch hands it, so the answer
/// register is observable on its own and the body survives compilation
/// without a store spelled into the fixture to keep it alive.
///
/// It did not always. An entry that dropped the answer left a body reaching
/// nothing a host could read, and the assembler deleted all of it, the machine
/// code for these very steps held no load and no store at all.
fn one_module() -> String {
    let steps = [
        Step {
            opcode: Opcode::Xconst64,
            registers: ::polyasm_format::register::named([1, 0, 0, 0, 0, 0]),
            immediate: 42,
            auxiliary: 0,
            mask: 0,
            target: None,
            callee: None,
            pc: 0,
        },
        step(Opcode::Xadd64, [3, 1, 2, 0, 0, 0], 1),
        Step {
            opcode: Opcode::XLoad32LeO32,
            registers: ::polyasm_format::register::named([4, 2, 0, 0, 0, 0]),
            immediate: 8,
            auxiliary: 0,
            mask: 0,
            target: None,
            callee: None,
            pc: 2,
        },
        Step {
            opcode: Opcode::BrIfXeq64,
            registers: ::polyasm_format::register::named([3, 2, 0, 0, 0, 0]),
            immediate: 0,
            auxiliary: 0,
            mask: 0,
            target: Some(0),
            callee: None,
            pc: 3,
        },
        step(Opcode::Xadd64, [0, 3, 4, 0, 0, 0], 4),
        step(Opcode::Ret, [0; STEP_REGISTERS], 5),
    ];

    let mut object = vec![0_u8; OBJECT_BYTES];
    let mut machine =
        GpuMachine::<REGISTERS, RECORDS>::new(&mut object, options())
            .expect("the machine takes the buffer");
    let emits = selected(&machine, &steps);
    assert_eq!(emits.len(), steps.len(), "one emit names one step");
    let mut bytes = vec![0_u8; SELECTION_BYTES];
    let written = Emitter::finish(&machine, &emits, &mut bytes)
        .expect("the selection is written");
    bytes.truncate(written);
    let body = String::from_utf8(bytes).expect("it is text");

    assert!(
        body.contains("$L0:"),
        "the step a transfer reaches is where the landing is written: {body}"
    );
    assert!(
        body.contains("bra $L0;"),
        "the transfer reaches that landing by the name it is written \
         under: {body}"
    );

    Emitter::open(&mut machine, 0).expect("the record opens");
    let opened = machine.emitted().len();
    Emitter::close(&mut machine).expect("the record closes");
    machine.emit_entry().expect("the entry is written");
    let emitted =
        String::from_utf8(machine.emitted().to_vec()).expect("it is text");
    let (head, tail) = emitted.split_at(opened);
    let module = format!("{head}{body}{tail}");

    module
}

#[test]
fn a_selection_becomes_ptx_the_assembler_accepts_inside_a_record() {
    let module = one_module();
    let answer = assembled(&module, &options().target, "one-module");
    assert!(
        answer.status.success(),
        "the PTX assembler refused this module:\n{module}\n{}",
        String::from_utf8_lossy(&answer.stderr)
    );
}

/// Every scalar floating-point row this machine writes.
///
/// Listed here rather than derived, because the point of the list is to be a
/// second statement of the set: a row dropped from `float::shape` and from
/// this list at once is a row nothing notices, and a row dropped from one of
/// them fails here.
const FLOAT_ROWS: &[(Opcode, [u8; STEP_REGISTERS])] = &[
    (Opcode::Fadd32, [1, 2, 3, 0, 0, 0]),
    (Opcode::Fadd64, [1, 2, 3, 0, 0, 0]),
    (Opcode::Fsub32, [1, 2, 3, 0, 0, 0]),
    (Opcode::Fsub64, [1, 2, 3, 0, 0, 0]),
    (Opcode::Fmul32, [1, 2, 3, 0, 0, 0]),
    (Opcode::Fmul64, [1, 2, 3, 0, 0, 0]),
    (Opcode::Fdiv32, [1, 2, 3, 0, 0, 0]),
    (Opcode::Fdiv64, [1, 2, 3, 0, 0, 0]),
    (Opcode::Fmaximum32, [1, 2, 3, 0, 0, 0]),
    (Opcode::Fmaximum64, [1, 2, 3, 0, 0, 0]),
    (Opcode::Fminimum32, [1, 2, 3, 0, 0, 0]),
    (Opcode::Fminimum64, [1, 2, 3, 0, 0, 0]),
    (Opcode::FCopySign32, [1, 2, 3, 0, 0, 0]),
    (Opcode::FCopySign64, [1, 2, 3, 0, 0, 0]),
    (Opcode::Fneg32, [1, 2, 0, 0, 0, 0]),
    (Opcode::Fneg64, [1, 2, 0, 0, 0, 0]),
    (Opcode::Fabs32, [1, 2, 0, 0, 0, 0]),
    (Opcode::Fabs64, [1, 2, 0, 0, 0, 0]),
    (Opcode::Fsqrt32, [1, 2, 0, 0, 0, 0]),
    (Opcode::Fsqrt64, [1, 2, 0, 0, 0, 0]),
    (Opcode::Ftrunc32, [1, 2, 0, 0, 0, 0]),
    (Opcode::Ftrunc64, [1, 2, 0, 0, 0, 0]),
    (Opcode::Ffloor32, [1, 2, 0, 0, 0, 0]),
    (Opcode::Ffloor64, [1, 2, 0, 0, 0, 0]),
    (Opcode::Fceil32, [1, 2, 0, 0, 0, 0]),
    (Opcode::Fceil64, [1, 2, 0, 0, 0, 0]),
    (Opcode::Fnearest32, [1, 2, 0, 0, 0, 0]),
    (Opcode::Fnearest64, [1, 2, 0, 0, 0, 0]),
    (Opcode::Feq32, [1, 2, 3, 0, 0, 0]),
    (Opcode::Feq64, [1, 2, 3, 0, 0, 0]),
    (Opcode::Fneq32, [1, 2, 3, 0, 0, 0]),
    (Opcode::Fneq64, [1, 2, 3, 0, 0, 0]),
    (Opcode::Flt32, [1, 2, 3, 0, 0, 0]),
    (Opcode::Flt64, [1, 2, 3, 0, 0, 0]),
    (Opcode::Flteq32, [1, 2, 3, 0, 0, 0]),
    (Opcode::Flteq64, [1, 2, 3, 0, 0, 0]),
    (Opcode::FSelect32, [1, 2, 3, 4, 0, 0]),
    (Opcode::FSelect64, [1, 2, 3, 4, 0, 0]),
    (Opcode::Fmov, [1, 2, 0, 0, 0, 0]),
    (Opcode::F32FromF64, [1, 2, 0, 0, 0, 0]),
    (Opcode::F64FromF32, [1, 2, 0, 0, 0, 0]),
    (Opcode::F32FromX32S, [1, 2, 0, 0, 0, 0]),
    (Opcode::F32FromX32U, [1, 2, 0, 0, 0, 0]),
    (Opcode::F32FromX64S, [1, 2, 0, 0, 0, 0]),
    (Opcode::F32FromX64U, [1, 2, 0, 0, 0, 0]),
    (Opcode::F64FromX32S, [1, 2, 0, 0, 0, 0]),
    (Opcode::F64FromX32U, [1, 2, 0, 0, 0, 0]),
    (Opcode::F64FromX64S, [1, 2, 0, 0, 0, 0]),
    (Opcode::F64FromX64U, [1, 2, 0, 0, 0, 0]),
    (Opcode::X32FromF32SSat, [1, 2, 0, 0, 0, 0]),
    (Opcode::X32FromF32USat, [1, 2, 0, 0, 0, 0]),
    (Opcode::X32FromF64SSat, [1, 2, 0, 0, 0, 0]),
    (Opcode::X32FromF64USat, [1, 2, 0, 0, 0, 0]),
    (Opcode::X64FromF32SSat, [1, 2, 0, 0, 0, 0]),
    (Opcode::X64FromF32USat, [1, 2, 0, 0, 0, 0]),
    (Opcode::X64FromF64SSat, [1, 2, 0, 0, 0, 0]),
    (Opcode::X64FromF64USat, [1, 2, 0, 0, 0, 0]),
    (Opcode::BitcastIntFromFloat32, [1, 2, 0, 0, 0, 0]),
    (Opcode::BitcastIntFromFloat64, [1, 2, 0, 0, 0, 0]),
    (Opcode::BitcastFloatFromInt32, [1, 2, 0, 0, 0, 0]),
    (Opcode::BitcastFloatFromInt64, [1, 2, 0, 0, 0, 0]),
    (Opcode::Fload32LeO32, [1, 2, 0, 0, 0, 0]),
    (Opcode::Fload64LeO32, [1, 2, 0, 0, 0, 0]),
    (Opcode::Fstore32LeO32, [1, 2, 0, 0, 0, 0]),
    (Opcode::Fstore64LeO32, [1, 2, 0, 0, 0, 0]),
    (Opcode::Fload32LeZ, [1, 2, 0, 0, 0, 0]),
    (Opcode::Fload64LeZ, [1, 2, 0, 0, 0, 0]),
    (Opcode::Fstore32LeZ, [1, 2, 0, 0, 0, 0]),
    (Opcode::Fstore64LeZ, [1, 2, 0, 0, 0, 0]),
];

/// The bit pattern of the `f32` nearest to pi.
///
/// A constant whose decimal spelling and whose bit pattern share no digits,
/// which is what makes it able to tell a machine that placed the pattern from
/// one that placed a number.
const PI_SINGLE: u32 = 0x4049_0FDB;

/// The bit pattern of the `f64` nearest to pi.
const PI_DOUBLE: i64 = 0x4009_21FB_5444_2D18;

/// Answers the body one run of steps is written as.
fn body(steps: &[Step]) -> String {
    let mut object = vec![0_u8; OBJECT_BYTES];
    let machine = GpuMachine::<REGISTERS, RECORDS>::new(&mut object, options())
        .expect("the machine takes the buffer");
    let emits = selected(&machine, steps);
    assert_eq!(emits.len(), steps.len(), "one emit names one step");
    let mut bytes = vec![0_u8; SELECTION_BYTES];
    let written = Emitter::finish(&machine, &emits, &mut bytes)
        .expect("the selection is written");
    bytes.truncate(written);
    String::from_utf8(bytes).expect("it is text")
}

/// Wraps one body in the head and tail of a record, so it is a whole module.
fn module_around(body: &str) -> String {
    let mut object = vec![0_u8; OBJECT_BYTES];
    let mut machine =
        GpuMachine::<REGISTERS, RECORDS>::new(&mut object, options())
            .expect("the machine takes the buffer");
    Emitter::open(&mut machine, 0).expect("the record opens");
    let opened = machine.emitted().len();
    Emitter::close(&mut machine).expect("the record closes");
    machine.emit_entry().expect("the entry is written");
    let emitted =
        String::from_utf8(machine.emitted().to_vec()).expect("it is text");
    let (head, tail) = emitted.split_at(opened);
    format!("{head}{body}{tail}")
}

/// Every float row this machine claims becomes PTX the assembler accepts.
///
/// The capability [`Instructions::FLOATING`] is a promise about this set, and
/// before this test the crate made that promise while refusing every row in
/// it. What is asserted is not that the text looks like PTX but that `ptxas`
/// takes it for the architecture the machine names: two rows in the first
/// draft of the table spelled `cvt.f64.s32`, which is exactly correct by the
/// rule that a conversion which cannot round names no rounding mode, and
/// which `ptxas` refuses.
#[test]
fn every_float_row_this_machine_claims_becomes_ptx_the_assembler_accepts() {
    let steps: Vec<Step> = FLOAT_ROWS
        .iter()
        .enumerate()
        .map(|(at, (opcode, registers))| {
            let pc = u32::try_from(at).expect("a fixture is short");
            step(*opcode, *registers, pc)
        })
        .collect();
    let module = module_around(&body(&steps));
    let answer = assembled(&module, &options().target, "every-float-row");
    assert!(
        answer.status.success(),
        "the PTX assembler refused a module holding every float row:\n\
         {module}\n{}",
        String::from_utf8_lossy(&answer.stderr)
    );
}

/// A float select tests its condition at the width the format states, and
/// never at one this machine picked.
///
/// `ptxas` cannot answer this: `setp.ne.u32` against a narrowed copy and
/// `setp.ne.u64` against the register itself are both PTX it accepts, and the
/// test above that assembles every float row went green through the whole
/// time this machine narrowed a condition the format reads whole. So the
/// assertion is on the spelling and on which register reaches the compare.
///
/// The width each row is expected at is **written out here** and read from
/// the format separately, and the two are asserted against each other. A
/// first draft of this test took its expectation from
/// [`::polyasm_format::width::condition`] alone and stayed green through a
/// mutation that narrowed both the format and this machine together: an
/// expectation derived from the rule under test agrees with that rule however
/// the rule changes. Written out, the number is a third statement, and a
/// change to either the format or the machine parts it from one of them.
///
/// The narrowing instruction is asserted absent as well as the compare being
/// wide. Emitting `cvt.u32.u64` and then ignoring its answer would leave this
/// machine right about the value and wrong about what it costs, and the two
/// are separate claims.
#[test]
fn a_float_select_tests_its_condition_at_the_width_the_format_states() {
    for (opcode, at) in [
        (Opcode::FSelect32, Width::Whole),
        (Opcode::FSelect64, Width::Whole),
    ] {
        assert_eq!(
            condition(opcode),
            Some(at),
            "the format and this fixture state different condition widths \
             for {opcode:?}, and one of the two has moved"
        );
        let text = body(&[step(opcode, [1, 2, 3, 4, 0, 0], 0)]);
        let compare = match at {
            Width::Low => "setp.ne.u32",
            Width::Whole => "setp.ne.u64",
        };
        assert!(
            text.contains(compare),
            "{opcode:?} reads its condition at {at:?}, so the predicate is \
             `{compare}`, and this machine wrote:\n{text}"
        );
        assert_eq!(
            text.contains("cvt.u32.u64"),
            at.is_narrowed(),
            "{opcode:?} reads its condition at {at:?} and this machine \
             cut it to a width that is not that one:\n{text}"
        );
    }
}

/// A float select answers at the precision the format states, and never at
/// one this machine picked.
///
/// The condition test above is about which of two values travels. This is
/// about the rest of the answer: `selp.f32` writes a `%f` register, which is
/// thirty-two bits and reaches the guest's slot with nothing above it, and
/// `selp.f64` writes a `%fd`, which is the whole of one.
/// [`::polyasm_format::width::Width::answered`] states that a narrow answer
/// leaves zeroes above it in every bank, and
/// [`::polyasm_format::width::precision`] says which rows are narrow.
/// `ptxas` accepts both spellings, so the test above that assembles every
/// float row cannot tell them apart.
///
/// This machine held its own table of the two files, read off the opcode's
/// name, as three others did; `polytime-machine-host` held none and blended
/// whole slots at both spellings, which is the value a judge running it
/// against the interpreter reads back as `0xaaaa_bbbb` above the answer.
///
/// The file each spelling is expected in is **written out here** and read
/// from the format separately, for the reason the condition test gives.
#[test]
fn a_float_select_answers_at_the_precision_the_format_states() {
    for (opcode, answered, chosen, prefix) in [
        (Opcode::FSelect32, Width::Low, "selp.f32", "%f1"),
        (Opcode::FSelect64, Width::Whole, "selp.f64", "%fd1"),
    ] {
        assert_eq!(
            precision(opcode),
            Some(answered),
            "the format and this fixture state different precisions for \
             {opcode:?}, and one of the two has moved"
        );
        let text = body(&[step(opcode, [1, 2, 3, 4, 0, 0], 0)]);
        assert!(
            text.contains(chosen),
            "{opcode:?} answers at {answered:?}, so the select is `{chosen}`, \
             and this machine wrote:\n{text}"
        );
        assert!(
            text.contains(prefix),
            "{opcode:?} answers at {answered:?}, so its destination is \
             `{prefix}`, and this machine wrote:\n{text}"
        );
        let other = match answered {
            Width::Low => "selp.f64",
            Width::Whole => "selp.f32",
        };
        assert!(
            !text.contains(other),
            "{opcode:?} answers at {answered:?} and this machine also wrote \
             `{other}`:\n{text}"
        );
    }
}

/// Every shape this machine writes a float row as names the two widths the
/// registry states for that row.
///
/// The crossing `polytime-machine-dpu` carries, over this machine's own
/// table. Two tables state each float row's widths and they were never held
/// together: [`::polyasm_format::width::precision`] and
/// [`::polyasm_format::width::operand_precision`] over there, and
/// `float::shape`'s `Width::Single` against `Width::Double` here, written out
/// row by row for the PTX type suffix. The select above reads one pair of
/// rows against the format; this reads every one of them.
///
/// What it catches is the mutation neither the assembler nor the list beside
/// it can see. `Fadd32` and `Fadd64` assemble equally well as `add.f32` and
/// `add.f64`, and [`FLOAT_ROWS`] names both rows whichever file each got, so
/// two rows written at each other's file leave every other fixture in this
/// file green. Here they are two disagreements with the registry.
///
/// The move is the one row that states no file of its own. That is the
/// registry's own sentence — `crate::place::moves` says the row carries a
/// slot's bits and computes no value — so what is asserted for it is that the
/// format calls it whole on both sides and this machine spells it without a
/// file.
#[test]
fn every_float_shape_names_the_two_widths_the_registry_states() {
    use polytime_machine_gpu::float::{Shape, Width as File, accessed, shape};

    fn tested(file: File) -> Width {
        match file {
            File::Single => Width::Low,
            File::Double => Width::Whole,
        }
    }

    let mut crossed = 0_usize;
    for opcode in (0..=u16::MAX).filter_map(Opcode::from_tag) {
        let Some(held) = shape(opcode) else {
            continue;
        };
        crossed += 1;
        let (reads, writes) = match held {
            Shape::Binary { width, .. }
            | Shape::Select { width, .. }
            | Shape::Unary { width, .. } => (Some(width), Some(width)),
            Shape::Bitcast { to_float, width } => {
                if to_float {
                    (None, Some(width))
                } else {
                    (Some(width), None)
                }
            }
            Shape::Compare { width, .. } => (Some(width), None),
            Shape::Constant { width } => (None, Some(width)),
            Shape::Convert { into, from, .. } => (Some(from), Some(into)),
            Shape::FromInteger { into, .. } => (None, Some(into)),
            Shape::ToInteger { from, .. } => (Some(from), None),
            Shape::Move => {
                assert_eq!(
                    (operand_precision(opcode), precision(opcode)),
                    (Some(Width::Whole), Some(Width::Whole)),
                    "{opcode:?} is spelled here without a file because it \
                     carries a slot's bits, and the registry states \
                     something narrower on one of its two sides"
                );
                continue;
            }
        };
        assert_eq!(
            reads.map(tested),
            operand_precision(opcode),
            "{opcode:?} is written reading a file the registry does not \
             state it reads at"
        );
        assert_eq!(
            writes.map(tested),
            precision(opcode),
            "{opcode:?} is written answering a file the registry does not \
             state it answers at"
        );
    }
    let mut moved = 0_usize;
    for opcode in (0..=u16::MAX).filter_map(Opcode::from_tag) {
        let Some(file) = accessed(opcode) else {
            continue;
        };
        moved += 1;
        let stated = match (precision(opcode), operand_precision(opcode)) {
            (Some(written), None) => written,
            (None, Some(read)) => read,
            answered => panic!(
                "{opcode:?} moves a float between a register and memory, so \
                 the registry states a width on exactly one of its two \
                 sides, and it states {answered:?}"
            ),
        };
        assert_eq!(
            tested(file),
            stated,
            "{opcode:?} is written at a file the registry does not state for \
             the side of it that names a register"
        );
    }

    let unread: Vec<String> = FLOAT_ROWS
        .iter()
        .filter(|(opcode, _)| {
            shape(*opcode).is_none() && accessed(*opcode).is_none()
        })
        .map(|(opcode, _)| format!("{opcode:?}"))
        .collect();
    assert!(
        unread.is_empty(),
        "these rows stand in the list beside this machine's tables and \
         neither table shapes them: {unread:#?}"
    );
    assert_eq!(
        (crossed, moved),
        (63, 16),
        "the two tables this machine shapes float rows with are not the size \
         this crossing covers"
    );
}

/// A float constant is placed as the bit pattern, not as a decimal number.
///
/// The failure this guards is one a machine reaches on its own: `FConst32`
/// emitted as `mov.u64` with the bit pattern read as an integer, under a test
/// that compares bytes against a constant and goes green for it. PTX
/// spells a float literal as `0f` and the exact pattern, so the assertion is
/// on the spelling and on the file, and pi is used because its decimal
/// spelling and its bit pattern share no digits.
#[test]
fn a_float_constant_is_the_bit_pattern_in_the_float_file_and_not_a_number() {
    let single = Step {
        opcode: Opcode::FConst32,
        registers: ::polyasm_format::register::named([1, 0, 0, 0, 0, 0]),
        immediate: 0,
        auxiliary: PI_SINGLE,
        mask: 0,
        target: None,
        callee: None,
        pc: 0,
    };
    let double = Step {
        opcode: Opcode::FConst64,
        registers: ::polyasm_format::register::named([2, 0, 0, 0, 0, 0]),
        immediate: PI_DOUBLE,
        auxiliary: 0,
        mask: 0,
        target: None,
        callee: None,
        pc: 1,
    };
    let text = body(&[single, double]);

    assert!(
        text.contains("mov.f32 %f1, 0f40490FDB;"),
        "a single-width float constant is the bit pattern in the `.f32` \
         file: {text}"
    );
    assert!(
        text.contains("mov.f64 %fd2, 0d400921FB54442D18;"),
        "a double-width float constant is the bit pattern in the `.f64` \
         file: {text}"
    );
    assert!(
        !text.contains("mov.u64"),
        "a float constant reached the integer file, which is a silence no \
         reader of this module hears: {text}"
    );
    assert!(
        !text.contains("1078530011"),
        "a float constant is spelled as the decimal reading of its own bit \
         pattern: {text}"
    );

    let module = module_around(&text);
    let answer = assembled(&module, &options().target, "float-constant");
    assert!(
        answer.status.success(),
        "the assembler refused these constants:\n{module}\n{}",
        String::from_utf8_lossy(&answer.stderr)
    );
}

/// Not-equal is the unordered form, because a NaN is not equal to itself.
///
/// PTX has both, they differ only on NaN, and the wrong one assembles. This
/// is the assertion no external tool can make for this machine: `ptxas`
/// accepts `setp.ne.f32` and `setp.neu.f32` alike, and only the format says
/// which one `Fneq32` is. Equal is asserted beside it so the test fails if
/// the two are swapped rather than only if one is dropped.
#[test]
fn not_equal_is_the_unordered_comparison_and_equal_is_the_ordered_one() {
    let text = body(&[
        step(Opcode::Fneq32, [1, 2, 3, 0, 0, 0], 0),
        step(Opcode::Fneq64, [1, 2, 3, 0, 0, 0], 1),
        step(Opcode::Feq32, [1, 2, 3, 0, 0, 0], 2),
        step(Opcode::Feq64, [1, 2, 3, 0, 0, 0], 3),
    ]);

    assert!(
        text.contains("setp.neu.f32") && text.contains("setp.neu.f64"),
        "`Fneq` answers true for a NaN and PTX's ordered `setp.ne` answers \
         false, so the unordered form is the only one that is this \
         opcode: {text}"
    );
    assert!(
        !text.contains("setp.ne.f32") && !text.contains("setp.ne.f64"),
        "the ordered not-equal is a different instruction and this machine \
         writes none of it: {text}"
    );
    assert!(
        text.contains("setp.eq.f32") && text.contains("setp.eq.f64"),
        "`Feq` is the ordered equal, which answers false for a NaN: {text}"
    );
}

/// A comparison writes the integer file and reads the float files.
///
/// The registry says so slot by slot (`three(Integer, Float, Float)`), and a
/// machine that read the destination out of the float file would emit text
/// the assembler takes and that answers into a register nothing else reads.
#[test]
fn a_float_comparison_writes_the_integer_file_and_reads_the_float_one() {
    let text = body(&[step(Opcode::Flt32, [1, 2, 3, 0, 0, 0], 0)]);
    assert!(
        text.contains("setp.lt.f32 %p0, %f2, %f3;"),
        "both sources of a float comparison are the float file: {text}"
    );
    assert!(
        text.contains("selp.u64 %r1, 1, 0, %p0;"),
        "the answer of a float comparison lands in the integer file: {text}"
    );
}

/// The conversions that end a record are refused, not spelled as clamping.
///
/// PTX float-to-integer conversions clamp to the destination range. The
/// registry's non-`Sat` rows are `i32.trunc_f32_s` and its family, which the
/// format defines as ending the record when the value does not fit. The first
/// draft of this crate's table wrote both families as `cvt`, `ptxas` accepted
/// every line of it, and the whole float suite passed: an assembler cannot
/// tell a clamping conversion asked for from a clamping conversion
/// substituted. This assertion is what does.
#[test]
fn a_conversion_that_ends_the_record_is_refused_and_its_clamping_twin_is_not() {
    let mut object = vec![0_u8; OBJECT_BYTES];
    let machine = GpuMachine::<REGISTERS, RECORDS>::new(&mut object, options())
        .expect("the machine takes the buffer");
    let mut emits = [Selected::default(); 4];

    for opcode in [
        Opcode::X32FromF32S,
        Opcode::X32FromF32U,
        Opcode::X32FromF64S,
        Opcode::X32FromF64U,
        Opcode::X64FromF32S,
        Opcode::X64FromF32U,
        Opcode::X64FromF64S,
        Opcode::X64FromF64U,
    ] {
        let refusal = Emitter::select(
            &machine,
            step(opcode, [1, 2, 0, 0, 0, 0], 0),
            &mut emits,
        );
        assert!(
            refusal.is_err(),
            "{opcode:?} ends the record when the value does not fit and \
             `cvt.rzi` answers the largest representable integer, so \
             writing it as `cvt.rzi` answers a number where the format ends \
             the body"
        );
    }

    for opcode in [
        Opcode::X32FromF32SSat,
        Opcode::X64FromF64USat,
        Opcode::X32FromF64USat,
    ] {
        Emitter::select(
            &machine,
            step(opcode, [1, 2, 0, 0, 0, 0], 0),
            &mut emits,
        )
        .unwrap_or_else(|error| {
            panic!(
                "{opcode:?} is the clamping row `cvt.rzi.sat` exactly is, \
                 and this machine refuses it: {error:?}"
            )
        });
    }
}

/// A vector step is refused by its own name and never by the bank beside it.
///
/// Floating point arriving does not make this machine wide within a lane. The
/// refusal covers exactly the packed rows and no float row beside them, and
/// what this asserts is that boundary and never the refusal alone: a float
/// row is selected where a vector row is refused.
#[test]
fn a_vector_step_is_refused_while_the_scalar_float_beside_it_is_selected() {
    let mut object = vec![0_u8; OBJECT_BYTES];
    let machine = GpuMachine::<REGISTERS, RECORDS>::new(&mut object, options())
        .expect("the machine takes the buffer");
    let mut emits = [Selected::default(); 1];

    for opcode in [Opcode::Vconst128, Opcode::VAddF32x4, Opcode::Vmov] {
        let refusal = Emitter::select(
            &machine,
            step(opcode, [1, 2, 3, 0, 0, 0], 0),
            &mut emits,
        );
        assert!(
            refusal.is_err(),
            "{opcode:?} asks one lane to do several things at once, which \
             this machine has no file for"
        );
        assert_eq!(
            emits[0],
            Selected::default(),
            "{opcode:?} is refused and a directive is still written"
        );
    }

    for (opcode, registers) in FLOAT_ROWS {
        Emitter::select(&machine, step(*opcode, *registers, 0), &mut emits)
            .unwrap_or_else(|error| {
                panic!(
                    "{opcode:?} is a scalar float row this machine claims \
                     and it refuses: {error:?}"
                )
            });
    }
}

#[test]
fn refuses_every_call_because_a_kernel_reaches_no_other_body_from_a_step() {
    let mut object = vec![0_u8; OBJECT_BYTES];
    let machine = GpuMachine::<REGISTERS, RECORDS>::new(&mut object, options())
        .expect("the machine takes the buffer");
    let mut emits = [Selected::default(); 1];

    for opcode in [Opcode::Call, Opcode::CallIndirect, Opcode::CallIndirectHost]
    {
        let refusal = Emitter::select(
            &machine,
            step(opcode, [1, 0, 0, 0, 0, 0], 0),
            &mut emits,
        );
        assert!(
            refusal.is_err(),
            "{opcode:?} reaches a body a selection cannot name"
        );
    }
}

/// The compiler this crate's emitted PTX is taken to a binary by.
///
/// `nvcc --cubin`, which runs the PTX the whole way to a loadable module for
/// one architecture rather than stopping at "the assembler accepted it".
const COMPILER: &str = "nvcc";

/// The tool a compiled module's machine instructions are read back with.
const DISASSEMBLER: &str = "cuobjdump";

/// The name the entry a host would launch is written under.
const ENTRY: &str = "polytime_entry";

/// How many machine instructions a module holding no body compiles to.
///
/// An entry whose only statement is `ret` still becomes a cubin, still passes
/// the assembler, and still disassembles, to eight instructions of launch and
/// return. It is the floor every module clears without computing anything,
/// which is why a count alone is a weak thing to assert and the memory
/// instructions below are asserted instead.
const EMPTY_KERNEL_INSTRUCTIONS: usize = 8;

/// Answers the machine instructions one emitted module compiles to.
///
/// The module is taken to a cubin for the target this machine names and then
/// disassembled. Both tools are required: a missing one fails the assertion
/// rather than skipping it. `named` separates one caller's files from
/// another's, for the reason [`assembled`] takes the same parameter.
fn machine_code(text: &str, target: &str, named: &str) -> String {
    use std::process::Command;

    let source = std::env::temp_dir().join(format!("{named}-{target}.ptx"));
    let binary = std::env::temp_dir().join(format!("{named}-{target}.cubin"));
    std::fs::write(&source, text).expect("the module reaches a file");
    let built = Command::new(COMPILER)
        .arg(format!("-arch={target}"))
        .arg("--cubin")
        .arg("-o")
        .arg(&binary)
        .arg(&source)
        .output()
        .unwrap_or_else(|error| {
            panic!(
                "this assertion needs {COMPILER} and it is not on this \
                 machine ({error}); the claim that this PTX becomes a module \
                 cannot be checked without it"
            )
        });
    assert!(
        built.status.success(),
        "{COMPILER} refused this module:\n{text}\n{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let read = Command::new(DISASSEMBLER)
        .arg("-sass")
        .arg(&binary)
        .output()
        .unwrap_or_else(|error| {
            panic!(
                "this assertion needs {DISASSEMBLER} and it is not on this \
                 machine ({error}); what a compiled module holds cannot be \
                 read without it"
            )
        });
    assert!(
        read.status.success(),
        "{DISASSEMBLER} would not read the module {COMPILER} wrote: {}",
        String::from_utf8_lossy(&read.stderr)
    );
    String::from_utf8_lossy(&read.stdout).into_owned()
}

/// Answers how many machine instructions one disassembly named.
///
/// Each is written with its offset in a comment ahead of it, so the offsets
/// are what get counted rather than the mnemonics, which wrap.
fn instructions(sass: &str) -> usize {
    sass.lines()
        .filter(|line| {
            let trimmed = line.trim_start();
            trimmed.starts_with("/*")
                && trimmed
                    .get(2..6)
                    .is_some_and(|at| at.chars().all(|c| c.is_ascii_hexdigit()))
                && trimmed.get(6..8) == Some("*/")
        })
        .count()
}

/// A module this machine emits compiles to machine code that holds the body.
///
/// This is the assertion `ptxas` cannot make. The assembler accepting PTX
/// says the text is PTX; it says nothing about the body surviving, because
/// a body whose result reaches nothing is deleted and deletion is something
/// a compiler does gladly and quietly. A module holding no body at all still
/// assembles, still becomes a cubin, and still disassembles.
///
/// What is asserted instead is that the accesses the body spells are in the
/// machine code: the load it reads the global window with and the store it
/// writes back through. Those cannot be folded away, because the store is
/// the one thing in this body a host could observe.
#[test]
fn a_module_this_machine_emits_compiles_to_code_that_holds_the_body() {
    let sass = machine_code(&one_module(), &options().target, "integer-body");

    assert!(
        sass.contains(ENTRY),
        "the compiled module names no entry a host could launch:\n{sass}"
    );
    assert!(
        sass.contains("LDG"),
        "the load this body spells is not in the machine code, so the body \
         is folded away and this module computes nothing:\n{sass}"
    );
    assert!(
        sass.contains("STG"),
        "the store this body spells is not in the machine code, so nothing \
         this module computes reaches memory a host could read:\n{sass}"
    );

    let held = instructions(&sass);
    assert!(
        held > EMPTY_KERNEL_INSTRUCTIONS,
        "this module compiled to {held} instructions and one holding no body \
         compiles to {EMPTY_KERNEL_INSTRUCTIONS}, so nothing here is the \
         body:\n{sass}"
    );
}

/// A float body compiles to machine code holding floating-point instructions.
///
/// This is the assertion neither `ptxas` nor any comparison against a string
/// can make. `ptxas` accepting `add.f32` says the text is PTX; it does not
/// say the hardware adds floats, and a machine that had written the whole
/// body into the integer file would have produced text an assembler takes
/// just as readily. What is read here is the SASS the device actually runs,
/// and what is asserted is that the single-width add, the double-width add
/// and the widening between them are each in it under their own names.
///
/// The body is built so that nothing in it can be folded away: both operands
/// are loaded from the window a launch hands in, and the result reaches
/// register zero, which is what `Ret` answers and what the entry stores out
/// to memory a host can read.
#[test]
fn a_float_body_compiles_to_machine_code_that_adds_floats_and_not_integers() {
    let steps = [
        Step {
            opcode: Opcode::Fload32LeO32,
            registers: ::polyasm_format::register::named([1, 5, 0, 0, 0, 0]),
            immediate: 0,
            auxiliary: 0,
            mask: 0,
            target: None,
            callee: None,
            pc: 0,
        },
        Step {
            opcode: Opcode::Fload32LeO32,
            registers: ::polyasm_format::register::named([2, 5, 0, 0, 0, 0]),
            immediate: 4,
            auxiliary: 0,
            mask: 0,
            target: None,
            callee: None,
            pc: 1,
        },
        step(Opcode::Fadd32, [3, 1, 2, 0, 0, 0], 2),
        step(Opcode::Fmul32, [4, 3, 3, 0, 0, 0], 3),
        step(Opcode::F64FromF32, [6, 4, 0, 0, 0, 0], 4),
        step(Opcode::Fadd64, [7, 6, 6, 0, 0, 0], 5),
        step(Opcode::X64FromF64SSat, [0, 7, 0, 0, 0, 0], 6),
        step(Opcode::Ret, [0; STEP_REGISTERS], 7),
    ];
    let sass = machine_code(
        &module_around(&body(&steps)),
        &options().target,
        "float-body",
    );

    for held in ["FADD", "FMUL", "DADD"] {
        assert!(
            sass.contains(held),
            "this body spells a float add, a float multiply and a \
             double-width add, and {held} is not in the machine code, so \
             what the device runs is not the arithmetic the record \
             asked for:\n{sass}"
        );
    }
    assert!(
        sass.contains("LDG"),
        "both operands are loaded from the window and the load is not in \
         the machine code, so this body is folded away:\n{sass}"
    );
    assert!(
        sass.contains("STG"),
        "the answer is stored out and the store is not in the machine \
         code:\n{sass}"
    );
}

/// A width-less float move copies both files, because it names neither.
///
/// [`Opcode::Fmov`] is the one floating-point row in the registry that does
/// not say what width it moves, and PTX has no register that is both a `.f32`
/// and a `.f64`. Copying one file and guessing is the failure with no
/// symptom: the guest's value survives wherever the guess lands right and
/// vanishes silently wherever it lands wrong, and every external tool accepts
/// both spellings. So both are written, and this is the assertion that says
/// so, because nothing else in this suite catches one of them going missing.
#[test]
fn a_width_less_float_move_copies_both_files_because_it_names_neither() {
    let text = body(&[step(Opcode::Fmov, [1, 2, 0, 0, 0, 0], 0)]);
    assert!(
        text.contains("mov.f32 %f1, %f2;"),
        "a move that names no width has to carry the single file: {text}"
    );
    assert!(
        text.contains("mov.f64 %fd1, %fd2;"),
        "a move that names no width has to carry the double file too, and \
         copying one and guessing is a value that vanishes with no \
         diagnostic anywhere: {text}"
    );
}

/// What this machine demands of a chain is what its emission cannot state.
///
/// Both roles are read off the emitted text and not off an intention.
/// `bounds`, because every access this machine writes is an add and an
/// `ld.global`, and the guarded family (the one bound the format spells
/// inside an instruction) is refused; `loops`, because a launch cannot be
/// taken back and every host call is refused, so nothing outside a body can
/// end it. The context is `None` for the second of those reasons: a body with
/// no point at which it hands the device over cannot be handed over at one.
#[test]
fn what_this_machine_demands_of_a_chain_is_what_its_emission_cannot_state() {
    use polyasm_format::plugin::Role;
    use polytime_core::capability::Context;

    let mut object = vec![0_u8; OBJECT_BYTES];
    let machine = GpuMachine::<REGISTERS, RECORDS>::new(&mut object, options())
        .expect("the machine takes the buffer");
    let capabilities = machine.capabilities();

    assert!(
        capabilities.requires.contains(&Role::Bounds),
        "no access this machine writes is checked and the guarded family is \
         refused, so a chain with no bounds plugin places records here that \
         address whatever a launch has mapped"
    );
    assert!(
        capabilities.requires.contains(&Role::Loops),
        "a launch cannot be interrupted and every host call is refused, so a \
         record that does not end holds the device"
    );
    assert_eq!(
        capabilities.context,
        Context::None,
        "a body here names no point at which it hands the device over, so \
         there is none to switch at"
    );

    let mut object = vec![0_u8; OBJECT_BYTES];
    let mut machine =
        GpuMachine::<REGISTERS, RECORDS>::new(&mut object, options())
            .expect("the machine takes the buffer");
    Emitter::open(&mut machine, 0).expect("the record opens");
    assert!(
        Emitter::emit_host_call(&mut machine, 0).is_err(),
        "the refusal `loops` is required for has to still be a refusal, or \
         the demand above is a demand for nothing"
    );
    assert!(
        Emitter::emit_load(&mut machine, tag(Opcode::XLoad32LeG32), 1, 2, 0)
            .is_err(),
        "the guarded access `bounds` is required for has to still be \
         refused, or the bound is spelled after all and the demand is a \
         demand for nothing"
    );
}

/// The registry rows this machine writes are counted, so a loss is visible.
///
/// A count of `bail!(Unsupported, ...)` sites in the source measures nothing:
/// splitting one refusal that covered a whole register file into a precise
/// one per row *raises* it while the machine writes strictly more. What can
/// only go one way is how many of the registry's rows survive selection and
/// then emission, so that is what is counted here, and the floor is asserted
/// rather than the exact number: a row added to `polyasm-format` must not
/// have to be spelled here before this test passes again.
///
/// The two counts differ and the difference is the point. Selection weighs
/// the opcode alone, so a guarded access passes it; emission weighs the
/// operands, and that is where the bound this machine has no instruction for
/// is refused.
#[test]
fn the_registry_rows_this_machine_writes_are_counted_so_a_loss_is_visible() {
    /// The rows this machine carries through both selection and emission at
    /// the reading this floor stands on.
    ///
    /// Written down rather than computed, because a floor computed from the
    /// machine is a tautology. It moves only when somebody moves it.
    const WRITES_AT_LEAST: usize = 282;

    let mut object = vec![0_u8; OBJECT_BYTES];
    let machine = GpuMachine::<REGISTERS, RECORDS>::new(&mut object, options())
        .expect("the machine takes the buffer");

    let mut rows = 0_usize;
    let mut selects = 0_usize;
    let mut writes = 0_usize;
    for tag in 0..=u16::MAX {
        let Some(opcode) = Opcode::from_tag(tag) else {
            continue;
        };
        rows += 1;
        let asked = Step {
            opcode,
            registers: ::polyasm_format::register::named([1, 2, 3, 4, 1, 2]),
            immediate: 8,
            auxiliary: 8,
            mask: 0,
            target: Some(0),
            callee: None,
            pc: 0,
        };
        let mut emits = [Selected::default(); 4];
        let Ok(taken) = Emitter::select(&machine, asked, &mut emits) else {
            continue;
        };
        selects += 1;
        let mut bytes = vec![0_u8; SELECTION_BYTES];
        if Emitter::finish(&machine, &emits[..taken], &mut bytes).is_ok() {
            writes += 1;
        }
    }

    assert!(
        writes >= WRITES_AT_LEAST,
        "this machine writes {writes} of the registry's {rows} rows and \
         {selects} pass selection; the floor is {WRITES_AT_LEAST}, so a row \
         the floor counts as spelled draws a refusal"
    );
}

/// A record reaches only the records that closed ahead of it.
///
/// The assertion `ptxas` makes and reading the text does not. PTX resolves a
/// callee by the name declared above the call, and this machine writes one
/// function for each record as the record closes. A call of a record that
/// closes later names a symbol that stands nowhere yet, and the assembler
/// answers `Unknown symbol` and `requires call prototype` for the same text
/// it accepts with the two records the other way round.
///
/// Both halves are asserted. The backward call is emitted, assembled and has
/// to pass, or the refusal below is refusing a thing that works; the forward
/// call has to be refused before any text is written.
#[test]
fn a_record_reaches_only_the_records_that_closed_ahead_of_it() {
    let mut object = vec![0_u8; OBJECT_BYTES];
    let mut machine =
        GpuMachine::<REGISTERS, RECORDS>::new(&mut object, options())
            .expect("the machine takes the buffer");
    Emitter::open(&mut machine, 0).expect("the first record opens");
    Emitter::emit_const(&mut machine, tag(Opcode::Xconst64), 1, 7)
        .expect("a constant");
    Emitter::emit_return(&mut machine).expect("a return");
    Emitter::close(&mut machine).expect("the first record closes");

    Emitter::open(&mut machine, 1).expect("the second record opens");
    assert!(
        Emitter::emit_call(&mut machine, 1, &[]).is_err(),
        "a record calling itself needs a per-thread ABI stack the launch \
         states no size for, and the assembler answers a warning where a \
         refusal belongs"
    );
    assert!(
        Emitter::emit_call(&mut machine, 2, &[]).is_err(),
        "record two has no function above this call, so the symbol the call \
         names stands nowhere"
    );
    Emitter::emit_call(&mut machine, 0, &[])
        .expect("record zero closed ahead of this one");
    Emitter::emit_return(&mut machine).expect("a return");
    Emitter::close(&mut machine).expect("the second record closes");
    machine.emit_entry().expect("the entry is written");

    let text = written(&machine);
    let answer = assembled(&text, &options().target, "gpu-backward-call");
    assert!(
        answer.status.success(),
        "{ASSEMBLER} refused a module whose call reaches a record that \
         closed ahead of it, so the refusal beside this assertion refuses \
         something that works:\n{text}\n{}",
        String::from_utf8_lossy(&answer.stderr)
    );
}

/// A landing stands where a transfer names one and never where a resolved
/// address happens to number a step.
///
/// `Xpcadd` carries `BrIf`'s own operand schema, which `polyasm-format`'s
/// `place::placement` names as the reason a constant can live in the field a
/// branch spends on a landing: what that field holds for `Xpcadd` is an
/// address the linker resolved. A walk that read the field alone would call
/// that address a landing and write a label wherever it happened to number
/// one of this record's own steps, and the label would stand mid-body with
/// nothing reaching it.
///
/// Two selections that differ in one thing, the row carrying the target. The
/// one that transfers lands and the one that resolved an address does not, so
/// this fails for a `landed` that asks the field and not the registry.
#[test]
fn a_resolved_address_that_numbers_a_step_is_no_landing() {
    let transfers = Selected {
        operation: tag(Opcode::Jump),
        target: Some(1),
        ..Selected::default()
    };
    let resolved = Selected {
        operation: tag(Opcode::Xpcadd),
        target: Some(1),
        ..Selected::default()
    };

    assert!(
        landed(&[transfers], 1),
        "a jump naming step one wrote no landing there, so this machine \
         spells a transfer that reaches nothing",
    );
    assert!(
        !landed(&[resolved], 1),
        "an address a relocation resolved was read as a transfer, so a label \
         stands at step one that nothing reaches",
    );
}

/// A frame that preserves a bank reserves the extent and not the packed word.
///
/// `PushFrameSave` declares one unsigned word carrying two numbers, the frame
/// extent in its low half and the callee-saved bank above it, and
/// [`::polyasm_format::saved::carried`] is what packs them. A machine that
/// hands the whole word to its stack pointer subtracts a register mask from
/// it and reserves a frame tens of thousands of bytes wider than the body
/// asked for, and nothing about the emitted text looks wrong: it is one
/// `sub.s64` of a number, and only the number is different.
///
/// This machine halved the word itself, by taking the first two bytes of the
/// four a little-endian `u32` is written in. That answer agrees with
/// [`::polyasm_format::saved::extent`] on this host and says so nowhere; it
/// is a second statement of a packing the format owns, in a machine that has
/// no business stating a byte order at all, and the four other machines in
/// this tree that once carried the same private halving each call the format
/// now. This one was missed and nothing here could tell, because every
/// fixture beside this one opens a frame that preserves nothing, where the
/// bank is empty and both readings answer the extent.
///
/// So the word is packed by the format's own writer and the two halves are
/// made as far apart as they go: every register a body may preserve, above a
/// small extent. The extent has to reach the text and the word must not.
#[test]
fn a_frame_that_preserves_a_bank_reserves_the_extent_and_not_the_packed_word()
{
    const EXTENT: u32 = 64;

    let word =
        ::polyasm_format::saved::carried(::polyasm_format::saved::FrameSave {
            extent_bytes: EXTENT,
            preserved_mask: ::polyasm_format::saved::every(),
        })
        .expect("the extent and the bank each fit their half");
    assert_ne!(
        word, EXTENT,
        "the bank this fixture packs is empty, so the two readings it is \
         here to tell apart answer the same number",
    );

    let mut object = vec![0_u8; OBJECT_BYTES];
    let machine = GpuMachine::<REGISTERS, RECORDS>::new(&mut object, options())
        .expect("the machine takes the buffer");
    let steps = [Step {
        opcode: Opcode::PushFrameSave,
        registers: ::polyasm_format::register::named([0; STEP_REGISTERS]),
        immediate: 0,
        auxiliary: word,
        mask: 0,
        target: None,
        callee: None,
        pc: 0,
    }];
    let emits = selected(&machine, &steps);
    let mut bytes = vec![0_u8; SELECTION_BYTES];
    let written = Emitter::finish(&machine, &emits, &mut bytes)
        .expect("the selection is written");
    bytes.truncate(written);
    let body = String::from_utf8(bytes).expect("it is text");

    assert!(
        body.contains(&format!(", {EXTENT};")),
        "the frame this machine cut is not the extent the row names: {body}"
    );
    assert!(
        !body.contains(&format!(", {word};")),
        "this machine subtracted the packed word from its stack pointer, so \
         the frame it reserved holds the callee-saved bank as bytes: {body}"
    );
}
