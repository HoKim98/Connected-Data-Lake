//! What the GPU machine writes, and what it refuses.
//!
//! Two kinds of assertion live here. One is that the PTX written is the PTX
//! each directive asks for, read off the text rather than off a length. The
//! other is that every refusal is the refusal this target genuinely owes:
//! a host call, an indirect call and a vector step are named one by one, so
//! that a change turning any of them into silence fails here. No assertion
//! reads a clock.

use polyasm_format::executable::Opcode;
use polytime_core::{
    capability::{Arch, Ground, Ordering},
    environment::Environment,
    placement::Placed,
};
use polytime_machine_gpu::{GpuMachine, GpuMachineOptions, Machine};
use wasm_direct_core::primitive::Primitive;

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
    machine.open(0).expect("the record opens");
    machine.emit_const(1, 42).expect("a constant");
    machine.emit_return().expect("a return");
    machine.close().expect("the record closes");
    machine.emit_entry().expect("the entry is written");
    let text = written(&machine);
    assert!(text.starts_with(".version 8.0\n.target sm_70\n"));
    assert!(text.contains(".visible .func (.param .b64 polytime_r0_answer)"));
    assert!(text.contains(".local .align 8 .b8 polytime_r0_frame[4096];"));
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
    machine.open(0).expect("the record opens");
    machine.emit_label(0).expect("a landing");
    machine
        .emit_branch(tag(Opcode::BrIfXult64), 1, 2, 0, 0)
        .expect("a branch");
    machine
        .emit_branch(tag(Opcode::BrIfXeq64I32), 3, 0, 7, 0)
        .expect("a branch against a constant");
    machine.emit_jump(0).expect("a jump");
    machine.close().expect("the record closes");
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
        !machine.capabilities().instructions.fused_branch,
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
    machine.open(0).expect("the record opens");
    machine.emit_label(0).expect("a landing");
    machine
        .emit_branch(tag(Opcode::BrIfXult64), 1, 2, 0, 0)
        .expect("a branch");
    machine.close().expect("the record closes");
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
    machine.open(0).expect("the record opens");
    machine
        .emit_load(tag(Opcode::XLoad64LeO32), 1, 2, 8)
        .expect("a wide load");
    machine
        .emit_load(tag(Opcode::XLoad8S32O32), 3, 2, 0)
        .expect("a signed byte");
    machine
        .emit_store(tag(Opcode::XStore16LeO32), 1, 2, -4)
        .expect("a halfword store");
    machine.close().expect("the record closes");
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
    machine.open(0).expect("the record opens");
    machine
        .emit_binary(tag(Opcode::Xult64), 1, 1, 2)
        .expect("a comparison");
    machine
        .emit_binary(tag(Opcode::Xshl64), 3, 4, 5)
        .expect("a shift");
    machine
        .emit_binary_constant(tag(Opcode::Xadd64U32), 6, 6, 4096)
        .expect("a folded sum");
    machine.close().expect("the record closes");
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
    machine.open(0).expect("the record opens");
    assert!(
        machine.emit_host_call(1).is_err(),
        "a running kernel cannot reach its launcher"
    );
    assert!(
        machine.emit_call_indirect(1).is_err(),
        "PTX calls indirectly only through a prototype"
    );
    assert!(
        machine.emit_vector(tag(Opcode::Xadd64), 1, 2, 3).is_err(),
        "the width here is the lanes and not the lane"
    );
    assert!(
        machine.emit_memory(0, 1, 2, 8).is_err(),
        "a bulk move is a launch geometry rather than an instruction"
    );
    assert!(
        !machine
            .emit_memory_constant(0, 1, 2, 8)
            .expect("it answers"),
        "the constant form is declined rather than refused"
    );
    assert!(
        machine.emit_call_foreign(1, Placed::Machine(0)).is_err(),
        "a record placed elsewhere is reached by a launch this machine has \
         no way to spell from inside a kernel"
    );
    assert!(
        machine.emit_frame_open(1 << 20).is_err(),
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
    assert!(capabilities.instructions.floating);
    assert!(capabilities.instructions.integer_divide);
    assert!(
        !capabilities.instructions.vector128,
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
    use polytime_core::placement::{Demands, FirstFit, Placed, Placement};

    let mut object = vec![0_u8; OBJECT_BYTES];
    let machine = GpuMachine::<REGISTERS, RECORDS>::new(&mut object, options())
        .expect("the machine takes the buffer");
    let offers = [machine.capabilities()];

    let floating = Demands {
        floating: true,
        ..Demands::NONE
    };
    assert!(
        floating.met_by(&offers[0]),
        "a float is spelled here, so nothing keeps such a record out"
    );

    let vector = Demands {
        vector: true,
        ..Demands::NONE
    };
    assert_eq!(
        FirstFit.machine_for(&vector, &offers),
        Placed::Interpreted,
        "a vector step is refused before a record is walked"
    );

    let reaching = Demands {
        host_call: true,
        ..Demands::NONE
    };
    assert_eq!(
        FirstFit.machine_for(&reaching, &offers),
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
        machine.open(0).expect("the record opens");
        machine.emit_frame_open(64).expect("a frame opening");
        machine.emit_frame_pointer(1).expect("a frame pointer");
        machine
            .emit_binary(tag(Opcode::Xadd64), 2, 1, 1)
            .expect("a sum");
        machine
            .emit_unary(tag(Opcode::Zext8), 3, 2)
            .expect("an extension");
        machine
            .emit_atomic(tag(Opcode::AtomicAddI64Little), 4, 1, 2)
            .expect("an atomic");
        machine.emit_trap(3, 7).expect("a guard");
        machine.emit_frame_close(64).expect("a frame closing");
        machine.emit_return().expect("a return");
        machine.close().expect("the record closes");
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
    assert!(text.contains("st.param.b64 [polytime_r0_answer], %r0;"));
}
