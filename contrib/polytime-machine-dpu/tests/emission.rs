//! What the data-path machine writes, and what it refuses.
//!
//! Two kinds of assertion live here. One is that the assembly written is the
//! assembly each directive asks for, read off the text rather than off a
//! length. The other is that every refusal is one this device genuinely owes,
//! named one by one so that a change turning any of them into silence fails
//! here. No assertion reads a clock.

use polyasm_format::{
    executable::Opcode,
    ir::{STEP_REGISTERS, Step},
    register::named,
};
use polytime_core::{
    capability::{Arch, Ground, Instructions, Ordering},
    environment::Environment,
    placement::Placed,
};
use polytime_machine_dpu::{DpuMachine, DpuMachineOptions, Emitter, Selected};
use wasm_direct_core::primitive::Primitive;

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

fn options() -> DpuMachineOptions {
    DpuMachineOptions {
        frame_bytes: 4096,
        module_prefix: "polytime".into(),
        registered_window: true,
    }
}

/// Answers the text one emission wrote.
fn written(machine: &DpuMachine<'_, REGISTERS, RECORDS>) -> String {
    String::from_utf8(machine.emitted().to_vec()).expect("it is text")
}

#[test]
fn a_record_becomes_a_procedure_with_a_frame_and_a_return() {
    let mut object = vec![0_u8; OBJECT_BYTES];
    let mut machine =
        DpuMachine::<REGISTERS, RECORDS>::new(&mut object, options())
            .expect("the machine takes the buffer");
    Emitter::open(&mut machine, 0).expect("the record opens");
    Emitter::emit_const(&mut machine, tag(Opcode::Xconst64), 1, 42)
        .expect("a narrow constant");
    Emitter::emit_const(
        &mut machine,
        tag(Opcode::Xconst64),
        2,
        0x1234_5678_9abc_def0,
    )
    .expect("a wide constant");
    Emitter::emit_frame_open(&mut machine, 64, SAVES_NOTHING)
        .expect("a frame opening");
    Emitter::emit_frame_pointer(&mut machine, 3).expect("a frame pointer");
    Emitter::emit_frame_close(&mut machine, 64, SAVES_NOTHING)
        .expect("a frame closing");
    Emitter::emit_return(&mut machine).expect("a return");
    Emitter::close(&mut machine).expect("the record closes");
    machine.emit_table().expect("the table is written");
    let text = written(&machine);
    assert!(text.starts_with(".text\n.balign 4\n"));
    assert!(text.contains(".globl polytime_r0"));
    assert!(text.contains("stp x29, x30, [sp, #-16]!"));
    assert!(text.contains("movz x1, #42"));
    assert!(text.contains("movz x2, #57072"));
    assert!(text.contains("movk x2, #39612, lsl #16"));
    assert!(text.contains("sub sp, sp, #64"));
    assert!(text.contains("mov x3, x29"));
    assert!(text.contains("add sp, sp, #64"));
    assert!(text.contains("ldp x29, x30, [sp], #16"));
    assert!(text.contains("polytime_records:"));
    assert!(text.contains(".quad polytime_r0"));
    assert_eq!(machine.records(), &[0]);
}

#[test]
fn a_branch_is_a_compare_and_a_conditional_transfer() {
    let mut object = vec![0_u8; OBJECT_BYTES];
    let mut machine =
        DpuMachine::<REGISTERS, RECORDS>::new(&mut object, options())
            .expect("the machine takes the buffer");
    Emitter::open(&mut machine, 0).expect("the record opens");
    Emitter::emit_label(&mut machine, 0).expect("a landing");
    Emitter::emit_branch(&mut machine, tag(Opcode::BrIfXult64), 1, 2, 0, 0)
        .expect("a wide unsigned branch");
    Emitter::emit_branch(&mut machine, tag(Opcode::BrIfXslt32), 3, 4, 0, 0)
        .expect("a narrow signed branch");
    Emitter::emit_branch(&mut machine, tag(Opcode::BrIfXeq64I32), 5, 0, 7, 0)
        .expect("a branch against a small constant");
    Emitter::emit_branch(
        &mut machine,
        tag(Opcode::BrIfXeq64I32),
        5,
        0,
        1 << 20,
        0,
    )
    .expect("a branch against a constant no immediate holds");
    Emitter::emit_jump(&mut machine, 0).expect("a jump");
    Emitter::close(&mut machine).expect("the record closes");
    let text = written(&machine);
    assert!(text.contains(".Lpolytime_0:"));
    assert!(text.contains("cmp x1, x2"));
    assert!(text.contains("b.lo .Lpolytime_0"));
    assert!(text.contains("cmp w3, w4"));
    assert!(text.contains("b.lt .Lpolytime_0"));
    assert!(text.contains("cmp x5, #7"));
    assert!(
        text.contains("movk x21, #16, lsl #16"),
        "a constant no immediate holds is materialised and compared"
    );
    assert!(text.contains("cmp x5, x21"));
    assert!(text.contains("b .Lpolytime_0"));
    assert!(
        !machine
            .capabilities()
            .instructions
            .contains(Instructions::FUSED_BRANCH),
        "a compare and a branch are two instructions here"
    );
}

#[test]
fn an_access_adds_the_window_this_unit_was_handed() {
    let mut object = vec![0_u8; OBJECT_BYTES];
    let mut machine =
        DpuMachine::<REGISTERS, RECORDS>::new(&mut object, options())
            .expect("the machine takes the buffer");
    Emitter::open(&mut machine, 0).expect("the record opens");
    Emitter::emit_load(&mut machine, tag(Opcode::XLoad64LeO32), 1, 2, 8)
        .expect("a wide load");
    Emitter::emit_load(&mut machine, tag(Opcode::XLoad8S32O32), 3, 2, 0)
        .expect("a signed byte");
    Emitter::emit_store(&mut machine, tag(Opcode::XStore16LeO32), 1, 2, -4)
        .expect("a halfword store");
    assert!(
        Emitter::emit_load(&mut machine, tag(Opcode::XLoad64LeG32), 1, 2, 0)
            .is_err(),
        "a guarded access carries a bound this convention checks nowhere"
    );
    assert!(
        Emitter::emit_store(&mut machine, tag(Opcode::XLoad64LeO32), 1, 2, 0)
            .is_err(),
        "a load tag is no store"
    );
    Emitter::close(&mut machine).expect("the record closes");
    let text = written(&machine);
    assert!(text.contains("add x20, x19, x2"));
    assert!(text.contains("ldr x1, [x20, #8]"));
    assert!(text.contains("ldrsb x3, [x20]"));
    assert!(text.contains("strh w1, [x20, #-4]"));
}

/// Every access this convention spells, checked against the assembler.
///
/// `ldrb` and `ldrh` name a `w` register and have no `x` spelling at all, so
/// an emitter that decides the letter from the access width alone writes text
/// no AArch64 assembler takes. It did: every narrow load whose mnemonic is
/// not the literal `"ldr"` is handed an `x` register, and the two unsigned
/// narrow loads are the ones that reaches. Nothing here reads a length; the
/// assembler is what answers.
#[test]
fn every_narrow_access_names_the_register_its_instruction_has() {
    let mut object = vec![0_u8; OBJECT_BYTES];
    let mut machine =
        DpuMachine::<REGISTERS, RECORDS>::new(&mut object, options())
            .expect("the machine takes the buffer");
    Emitter::open(&mut machine, 0).expect("the record opens");
    for (opcode, expected) in [
        (Opcode::XLoad8U32O32, "ldrb w1, [x20]"),
        (Opcode::XLoad8S32O32, "ldrsb x1, [x20]"),
        (Opcode::XLoad16LeU32O32, "ldrh w1, [x20]"),
        (Opcode::XLoad16LeS32O32, "ldrsh x1, [x20]"),
        (Opcode::XLoad32LeO32, "ldr w1, [x20]"),
        (Opcode::XLoad64LeO32, "ldr x1, [x20]"),
    ] {
        let before = written(&machine).len();
        Emitter::emit_load(&mut machine, tag(opcode), 1, 2, 0)
            .unwrap_or_else(|error| panic!("{opcode:?} is an access: {error}"));
        let text = written(&machine);
        assert!(
            text.get(before..)
                .is_some_and(|last| last.contains(expected)),
            "{opcode:?} is written as {:?} and not as {expected:?}",
            text.get(before..)
        );
    }
    for (opcode, expected) in [
        (Opcode::XStore8O32, "strb w1, [x20]"),
        (Opcode::XStore16LeO32, "strh w1, [x20]"),
        (Opcode::XStore32LeO32, "str w1, [x20]"),
        (Opcode::XStore64LeO32, "str x1, [x20]"),
    ] {
        let before = written(&machine).len();
        Emitter::emit_store(&mut machine, tag(opcode), 1, 2, 0)
            .unwrap_or_else(|error| panic!("{opcode:?} is an access: {error}"));
        let text = written(&machine);
        assert!(
            text.get(before..)
                .is_some_and(|last| last.contains(expected)),
            "{opcode:?} is written as {:?} and not as {expected:?}",
            text.get(before..)
        );
    }
    Emitter::emit_return(&mut machine).expect("a return");
    Emitter::close(&mut machine).expect("the record closes");
    let text = written(&machine);
    let answer = assembled(&text);
    assert!(
        answer.status.success(),
        "the AArch64 assembler refused this body:\n{text}\n{}",
        String::from_utf8_lossy(&answer.stderr)
    );
}

/// The three things a branch compares its left operand against.
///
/// Two `bool`s carried this and made four states of three meanings. A branch
/// on a register's own truth compares against zero, a two-register branch
/// against the second register, and a constant-carrying branch against its
/// own immediate, which is materialised where no immediate field holds it.
/// All three are read off one enum now, so a fourth state cannot be built.
#[test]
fn a_branch_compares_against_a_register_an_immediate_or_zero() {
    let mut object = vec![0_u8; OBJECT_BYTES];
    let mut machine =
        DpuMachine::<REGISTERS, RECORDS>::new(&mut object, options())
            .expect("the machine takes the buffer");
    Emitter::open(&mut machine, 0).expect("the record opens");
    Emitter::emit_label(&mut machine, 0).expect("a landing");
    Emitter::emit_branch(&mut machine, tag(Opcode::BrIf), 1, 9, 77, 0)
        .expect("a branch on a register's own truth");
    Emitter::emit_branch(&mut machine, tag(Opcode::BrIfNot), 2, 9, 77, 0)
        .expect("a branch on a register being zero");
    Emitter::emit_branch(&mut machine, tag(Opcode::BrIfXugt64U8), 3, 9, 7, 0)
        .expect("a branch against a constant an immediate holds");
    Emitter::close(&mut machine).expect("the record closes");
    let text = written(&machine);
    assert!(
        text.contains("cmp x1, #0\n    b.ne .Lpolytime_0"),
        "a branch on a register's own truth reads no immediate and no \
         second register: {text}"
    );
    assert!(
        text.contains("cmp x2, #0\n    b.eq .Lpolytime_0"),
        "a branch on a register being zero is the same comparison read the \
         other way: {text}"
    );
    assert!(
        text.contains("cmp x3, #7\n    b.hi .Lpolytime_0"),
        "an unsigned greater-than against a small constant is `b.hi` against \
         the immediate itself: {text}"
    );
    assert!(
        !text.contains("x9"),
        "the register slot a branch against zero or a constant does not name \
         is written anyway: {text}"
    );
    let answer = assembled(&text);
    assert!(
        answer.status.success(),
        "the AArch64 assembler refused this body:\n{text}\n{}",
        String::from_utf8_lossy(&answer.stderr)
    );
}

#[test]
fn a_remainder_is_a_divide_and_a_multiply_subtract() {
    let mut object = vec![0_u8; OBJECT_BYTES];
    let mut machine =
        DpuMachine::<REGISTERS, RECORDS>::new(&mut object, options())
            .expect("the machine takes the buffer");
    Emitter::open(&mut machine, 0).expect("the record opens");
    Emitter::emit_binary(&mut machine, tag(Opcode::XRem64U), 1, 2, 3)
        .expect("a remainder");
    Emitter::emit_binary(&mut machine, tag(Opcode::XDiv64S), 4, 2, 3)
        .expect("a signed divide");
    Emitter::emit_binary(&mut machine, tag(Opcode::Xult64), 5, 2, 3)
        .expect("a comparison");
    Emitter::emit_binary_constant(
        &mut machine,
        tag(Opcode::Xadd64U32),
        6,
        6,
        16,
    )
    .expect("a folded sum");
    Emitter::emit_binary_constant(
        &mut machine,
        tag(Opcode::Xband64S32),
        7,
        7,
        255,
    )
    .expect("a folded mask no immediate holds");
    Emitter::close(&mut machine).expect("the record closes");
    let text = written(&machine);
    assert!(text.contains("udiv x20, x2, x3"));
    assert!(text.contains("msub x1, x20, x3, x2"));
    assert!(text.contains("sdiv x4, x2, x3"));
    assert!(text.contains("cmp x2, x3"));
    assert!(text.contains("cset x5, lo"));
    assert!(text.contains("add x6, x6, #16"));
    assert!(
        text.contains("movz x20, #255") && text.contains("and x7, x7, x20"),
        "an operation with no immediate field folds through the scratch pair"
    );
    assert!(
        machine
            .capabilities()
            .instructions
            .contains(Instructions::FOLD_IMMEDIATE),
        "folding costs an instruction here and never a refusal"
    );
}

#[test]
fn an_indirect_call_reads_the_table_this_machine_wrote() {
    let mut object = vec![0_u8; OBJECT_BYTES];
    let mut machine =
        DpuMachine::<REGISTERS, RECORDS>::new(&mut object, options())
            .expect("the machine takes the buffer");
    for record in 0..2 {
        Emitter::open(&mut machine, record).expect("the record opens");
        Emitter::emit_return(&mut machine).expect("a return");
        Emitter::close(&mut machine).expect("the record closes");
    }
    Emitter::open(&mut machine, 2).expect("the caller opens");
    Emitter::emit_call(&mut machine, 1).expect("a direct call");
    Emitter::emit_call_indirect(&mut machine, 4).expect("an indirect call");
    Emitter::emit_return(&mut machine).expect("a return");
    Emitter::close(&mut machine).expect("the caller closes");
    machine.emit_table().expect("the table is written");
    let text = written(&machine);
    assert!(text.contains("bl polytime_r1"));
    assert!(text.contains("adrp x20, polytime_records"));
    assert!(text.contains("add x20, x20, :lo12:polytime_records"));
    assert!(text.contains("ldr x21, [x20, x4, lsl #3]"));
    assert!(text.contains("blr x21"));
    assert_eq!(machine.records(), &[0, 1, 2]);
}

#[test]
fn a_record_that_must_reach_the_host_is_a_poll_rather_than_a_call() {
    let mut object = vec![0_u8; OBJECT_BYTES];
    let mut machine =
        DpuMachine::<REGISTERS, RECORDS>::new(&mut object, options())
            .expect("the machine takes the buffer");
    Emitter::open(&mut machine, 0).expect("the record opens");
    assert!(
        Emitter::emit_host_call(&mut machine, 9).is_err(),
        "a doorbell and a completion are not a call, and a record that ends \
         and resumes is already what the work lifecycle's poll is"
    );
    Emitter::emit_store(&mut machine, tag(Opcode::XStore64LeO32), 1, 2, 0)
        .expect("the request is parked with an ordinary store");
    Emitter::emit_return(&mut machine).expect("and the record returns");
    Emitter::close(&mut machine).expect("the record closes");
    let text = written(&machine);
    assert!(text.contains("str x1, [x20]"));
    assert!(text.contains("ret"));
    assert!(
        !text.contains("bl polytime_host"),
        "nothing here invents a symbol beside the seam the format fixed"
    );
    assert!(
        machine.call(9, &[], &mut []).is_err(),
        "the reach is the loader's to serve and not this machine's"
    );
}

#[test]
fn the_refusals_this_target_owes_are_each_refused_by_name() {
    let mut object = vec![0_u8; OBJECT_BYTES];
    let mut machine =
        DpuMachine::<REGISTERS, RECORDS>::new(&mut object, options())
            .expect("the machine takes the buffer");
    Emitter::open(&mut machine, 0).expect("the record opens");
    assert!(
        Emitter::emit_vector(&mut machine, tag(Opcode::Xadd64), 1, 2, 3)
            .is_err(),
        "this machine writes no vector step, and says so"
    );
    assert!(
        Emitter::emit_memory(&mut machine, 0, 1, 2, 8).is_err(),
        "a bulk move is a descriptor, and no instruction spells it"
    );
    assert!(
        !Emitter::emit_memory_constant(&mut machine, 0, 1, 2, 8)
            .expect("it answers"),
        "the constant form is declined rather than refused"
    );
    assert!(
        Emitter::emit_call_foreign(&mut machine, 1, Placed::Machine(0))
            .is_err(),
        "reaching a record placed elsewhere is the loader's arrangement"
    );
    assert!(
        Emitter::emit_const(
            &mut machine,
            tag(Opcode::Xconst64),
            u8::try_from_usize(REGISTERS).unwrap(),
            1
        )
        .is_err(),
        "a register past the file is refused"
    );
    assert!(
        Emitter::emit_const(&mut machine, tag(Opcode::Xconst64), 19, 1)
            .is_err(),
        "a register the convention reserved is refused"
    );
    assert!(
        Emitter::emit_frame_open(&mut machine, 1 << 20, SAVES_NOTHING).is_err(),
        "a frame larger than a thread's is refused"
    );
    assert!(
        machine.enter(0).is_err(),
        "a body here is triggered rather than entered"
    );
}

#[test]
fn a_file_wider_than_the_convention_is_refused_before_anything_is_written() {
    let mut object = vec![0_u8; OBJECT_BYTES];
    assert!(
        DpuMachine::<24, RECORDS>::new(&mut object, options()).is_err(),
        "the window, the scratch pair and the frame pointer are spoken for"
    );
}

#[test]
fn what_this_machine_offers_is_what_a_placement_reads() {
    let mut object = vec![0_u8; OBJECT_BYTES];
    let machine = DpuMachine::<REGISTERS, RECORDS>::new(&mut object, options())
        .expect("the machine takes the buffer");
    let capabilities = machine.capabilities();
    assert_eq!(capabilities.arch, Arch::Aarch64);
    assert_eq!(capabilities.ground, Ground::Bare);
    assert_eq!(capabilities.ordering, Ordering::Relaxed);
    assert!(capabilities.needs_atomics());
    assert!(capabilities.needs_fences());
    assert!(
        capabilities
            .instructions
            .contains(Instructions::INTEGER_DIVIDE)
    );
    assert!(
        !capabilities.instructions.contains(Instructions::FLOATING),
        "the part has a float unit and this machine writes none"
    );
    assert!(
        !capabilities.instructions.contains(Instructions::VECTOR128),
        "the part has a vector unit and this machine writes none"
    );
    assert_eq!(capabilities.vector_bytes(), 0);
    assert!(!capabilities.heap);
    assert_eq!(capabilities.windows.linear_bytes, 0);
    assert_eq!(capabilities.windows.stack_bytes, 4096);
    assert_eq!(
        capabilities.held_registers,
        u32::try_from_usize(REGISTERS).unwrap()
    );
    assert!(capabilities.checked().is_ok());
}

#[test]
fn nothing_capabilities_carries_says_the_window_was_registered() {
    let mut object = vec![0_u8; OBJECT_BYTES];
    let registered =
        DpuMachine::<REGISTERS, RECORDS>::new(&mut object, options())
            .expect("the machine takes the buffer")
            .capabilities();
    let mut other = vec![0_u8; OBJECT_BYTES];
    let unregistered = DpuMachine::<REGISTERS, RECORDS>::new(
        &mut other,
        DpuMachineOptions {
            registered_window: false,
            ..options()
        },
    )
    .expect("the machine takes the buffer")
    .capabilities();
    assert_eq!(
        registered, unregistered,
        "a window this unit can reach and one it cannot answer the same, \
         which is the field Windows is missing"
    );
}

#[test]
fn the_same_record_is_emitted_the_same_way_twice() {
    let mut first = Vec::new();
    let mut second = Vec::new();
    for kept in [&mut first, &mut second] {
        let mut object = vec![0_u8; OBJECT_BYTES];
        let mut machine =
            DpuMachine::<REGISTERS, RECORDS>::new(&mut object, options())
                .expect("the machine takes the buffer");
        Emitter::open(&mut machine, 0).expect("the record opens");
        Emitter::emit_unary(&mut machine, tag(Opcode::Sext8), 1, 2)
            .expect("an extension");
        Emitter::emit_unary(&mut machine, tag(Opcode::Zext16), 3, 2)
            .expect("a widening");
        Emitter::emit_atomic(
            &mut machine,
            tag(Opcode::AtomicAddI64Little),
            4,
            1,
            2,
        )
        .expect("an atomic");
        Emitter::emit_atomic(&mut machine, tag(Opcode::AtomicFence), 0, 0, 0)
            .expect("a fence");
        Emitter::emit_trap(&mut machine, 3, 7).expect("a guard");
        Emitter::emit_return(&mut machine).expect("a return");
        Emitter::close(&mut machine).expect("the record closes");
        machine.emit_table().expect("the table is written");
        kept.extend_from_slice(machine.emitted());
    }
    assert_eq!(first, second);
    let text = String::from_utf8(first).expect("it is text");
    assert!(text.contains("sxtb x1, w2"));
    assert!(text.contains("and x3, x2, #65535"));
    assert!(text.contains("ldaddal x2, x4, [x20]"));
    assert!(text.contains("dmb ish"));
    assert!(text.contains("brk #3"));
}

/// The assembler this crate's emitted text is checked against.
///
/// `llvm-mc` reading the AArch64 triple, because a claim that this machine
/// emits AArch64 is a claim about what an AArch64 assembler accepts and
/// nothing weaker. A missing assembler fails the assertion rather than
/// skipping it: an unmade check reported as a pass is the exact trap these
/// tests exist to avoid.
const ASSEMBLER: &str = "llvm-mc";

/// The triple the assembler is pointed at.
const TRIPLE: &str = "-triple=aarch64";

/// How wide a buffer one selection is written into.
const SELECTION_BYTES: usize = 1 << 14;

/// Answers what the AArch64 assembler said about one body of text.
///
/// The text is handed over on standard input and assembled to nothing, so the
/// assertion is exactly "this assembles" and never "this links".
fn assembled(text: &str) -> std::process::Output {
    use std::{
        io::Write,
        process::{Command, Stdio},
    };

    let mut child = Command::new(ASSEMBLER)
        .arg(TRIPLE)
        .arg("-filetype=obj")
        .arg("-o")
        .arg("/dev/null")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|error| {
            panic!(
                "this assertion needs {ASSEMBLER} for {TRIPLE} and it is not \
                 on this machine ({error}); the claim that this text is \
                 AArch64 cannot be checked without it"
            )
        });
    child
        .stdin
        .take()
        .expect("the assembler reads standard input")
        .write_all(text.as_bytes())
        .expect("the text reaches the assembler");
    child.wait_with_output().expect("the assembler answers")
}

/// Answers the selection one run of steps becomes.
fn selected(
    machine: &DpuMachine<'_, REGISTERS, RECORDS>,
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
        registers: named(registers),
        immediate: 0,
        auxiliary: 0,
        target: None,
        callee: None,
        pc,
    }
}

#[test]
fn a_selection_becomes_assembly_the_aarch64_assembler_accepts() {
    let mut object = vec![0_u8; OBJECT_BYTES];
    let machine = DpuMachine::<REGISTERS, RECORDS>::new(&mut object, options())
        .expect("the machine takes the buffer");
    let steps = [
        Step {
            opcode: Opcode::Xconst64,
            registers: named([1, 0, 0, 0, 0, 0]),
            immediate: 42,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        },
        step(Opcode::Xadd64, [3, 1, 2, 0, 0, 0], 1),
        Step {
            opcode: Opcode::BrIfXeq64,
            registers: named([3, 2, 0, 0, 0, 0]),
            immediate: 0,
            auxiliary: 0,
            target: Some(0),
            callee: None,
            pc: 2,
        },
        step(Opcode::Ret, [0; STEP_REGISTERS], 3),
    ];

    let emits = selected(&machine, &steps);
    assert_eq!(emits.len(), steps.len(), "one emit names one step");
    let mut bytes = vec![0_u8; SELECTION_BYTES];
    let written = Emitter::finish(&machine, &emits, &mut bytes)
        .expect("the selection is written");
    bytes.truncate(written);
    let text = String::from_utf8(bytes).expect("it is text");

    assert!(
        text.contains(".Lpolytime_0:"),
        "the step a transfer reaches is where the landing is written: {text}"
    );
    assert!(
        text.contains("b.eq .Lpolytime_0"),
        "the transfer reaches that landing by the name it is written \
         under: {text}"
    );
    let answer = assembled(&text);
    assert!(
        answer.status.success(),
        "the AArch64 assembler refused this body:\n{text}\n{}",
        String::from_utf8_lossy(&answer.stderr)
    );
}

#[test]
fn refuses_a_floating_point_step_rather_than_writing_it_to_the_integer_file() {
    let mut object = vec![0_u8; OBJECT_BYTES];
    let machine = DpuMachine::<REGISTERS, RECORDS>::new(&mut object, options())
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
            "{opcode:?} names a register file this unit has none of, and a \
             machine that selected it would spell it as an integer step"
        );
        assert_eq!(
            emits[0],
            Selected::default(),
            "{opcode:?} is refused and a directive is still written into \
             the selection, which is the integer step this test is named for"
        );
    }
}

#[test]
fn refuses_a_direct_call_because_a_step_does_not_carry_the_record_it_enters() {
    let mut object = vec![0_u8; OBJECT_BYTES];
    let machine = DpuMachine::<REGISTERS, RECORDS>::new(&mut object, options())
        .expect("the machine takes the buffer");
    let mut emits = [Selected::default(); 1];
    let refusal = Emitter::select(
        &machine,
        step(Opcode::Call, [0; STEP_REGISTERS], 0),
        &mut emits,
    );

    assert!(
        refusal.is_err(),
        "what a call enters is `Program::callee`'s answer, so a selection \
         holding one step has no name to write after `bl`"
    );
}
