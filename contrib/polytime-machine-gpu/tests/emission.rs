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
};
use polytime_core::{
    capability::{Arch, Ground, Instructions, Ordering},
    environment::Environment,
    placement::Placed,
};
use polytime_machine_gpu::{Emitter, GpuMachine, GpuMachineOptions, Selected};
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

#[test]
fn what_a_placement_reads_keeps_this_machine_from_being_offered_too_much() {
    use polytime_core::placement::{
        Demands, FirstFit, Needs, Placed, Placement,
    };

    let mut object = vec![0_u8; OBJECT_BYTES];
    let machine = GpuMachine::<REGISTERS, RECORDS>::new(&mut object, options())
        .expect("the machine takes the buffer");
    let offers = [machine.capabilities()];

    let floating = Demands {
        needs: Needs::FLOATING,
        ..Demands::NONE
    };
    assert!(
        floating.met_by(&offers[0]),
        "a float is spelled here, so nothing keeps such a record out"
    );

    let vector = Demands {
        needs: Needs::VECTOR,
        ..Demands::NONE
    };
    assert_eq!(
        FirstFit.machine_for(&(), NO_RECORD, &vector, &offers, FROM_HOST),
        Placed::Interpreted,
        "a vector step is refused before a record is walked"
    );

    let reaching = Demands {
        needs: Needs::HOST_CALL,
        ..Demands::NONE
    };
    assert_eq!(
        FirstFit.machine_for(&(), NO_RECORD, &reaching, &offers, FROM_HOST),
        Placed::Interpreted,
        "a record that reaches the host is kept out before it is walked, \
         because a body on bare ground has no launcher to ask"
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
fn assembled(text: &str, target: &str) -> std::process::Output {
    use std::process::Command;

    let path = std::env::temp_dir().join(format!("{target}-selection.ptx"));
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
    let answer = assembled(&module, &options().target);
    assert!(
        answer.status.success(),
        "the PTX assembler refused this module:\n{module}\n{}",
        String::from_utf8_lossy(&answer.stderr)
    );
}

#[test]
fn refuses_a_floating_point_step_rather_than_writing_it_to_the_general_file() {
    let mut object = vec![0_u8; OBJECT_BYTES];
    let machine = GpuMachine::<REGISTERS, RECORDS>::new(&mut object, options())
        .expect("the machine takes the buffer");
    let mut emits = [Selected::default(); 1];

    for opcode in [Opcode::FConst64, Opcode::Fmov, Opcode::Vconst128] {
        let refusal = Emitter::select(
            &machine,
            step(opcode, [1, 2, 0, 0, 0, 0], 0),
            &mut emits,
        );
        assert!(
            refusal.is_err(),
            "{opcode:?} names a register file this machine writes none of, \
             and a machine that selected it would spell it as mov.u64"
        );
        assert_eq!(
            emits[0],
            Selected::default(),
            "{opcode:?} is refused and a directive is still written into \
             the selection, which is the mov.u64 this test is named for"
        );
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
/// rather than skipping it.
fn machine_code(text: &str, target: &str) -> String {
    use std::process::Command;

    let source = std::env::temp_dir().join(format!("polytime-{target}.ptx"));
    let binary = std::env::temp_dir().join(format!("polytime-{target}.cubin"));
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
    let sass = machine_code(&one_module(), &options().target);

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
