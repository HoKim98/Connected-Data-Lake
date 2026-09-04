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
    width::{Width, condition, operand_precision, precision},
};
use polytime_core::{
    capability::{Arch, Ground, Instructions, Ordering},
    environment::Environment,
    placement::Placed,
};
use polytime_machine_dpu::{
    DpuMachine, DpuMachineOptions, Emitter, Selected, select::landed,
};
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

fn options() -> DpuMachineOptions {
    DpuMachineOptions {
        frame_bytes: 4096,
        module_prefix: "polytime".into(),
        registered_window: true,
        vector_registers: None,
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
    Emitter::emit_call(&mut machine, 1, &[]).expect("a direct call");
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
        capabilities.instructions.contains(Instructions::FLOATING),
        "the scalar floating file this convention views as `s` and `d` is \
         written, and the capability is the promise about that set"
    );
    assert!(
        !capabilities.instructions.contains(Instructions::VECTOR128),
        "the part has a vector unit and this machine writes none of it; the \
         reason it writes none is stated in `float::refuse` and is that a \
         packed step needs a lane layout no directive carries"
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
            ATOMIC_OFFSET,
            2,
        )
        .expect("an atomic");
        Emitter::emit_atomic(
            &mut machine,
            tag(Opcode::AtomicFence),
            0,
            0,
            0,
            0,
        )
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
    assert!(text.contains(&format!("add x20, x20, #{ATOMIC_OFFSET}")));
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
        mask: 0,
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
            mask: 0,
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
            mask: 0,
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

/// The eight conversions the format ends a record on, which this unit refuses.
///
/// AArch64's only float-to-integer conversion saturates, so these have no
/// spelling here and the eight `*Sat` rows beside them have an exact one.
const TRAPPING_ROWS: &[Opcode] = &[
    Opcode::X32FromF32S,
    Opcode::X32FromF32U,
    Opcode::X32FromF64S,
    Opcode::X32FromF64U,
    Opcode::X64FromF32S,
    Opcode::X64FromF32U,
    Opcode::X64FromF64S,
    Opcode::X64FromF64U,
];

/// The bit pattern of the `f32` nearest to pi.
///
/// A constant whose decimal spelling and whose bit pattern share no digits,
/// which is what makes it able to tell a machine that placed the pattern from
/// one that placed a number.
const PI_SINGLE: u32 = 0x4049_0FDB;

/// Answers the body one run of steps is written as.
fn body(steps: &[Step]) -> String {
    let mut object = vec![0_u8; OBJECT_BYTES];
    let machine = DpuMachine::<REGISTERS, RECORDS>::new(&mut object, options())
        .expect("the machine takes the buffer");
    let emits = selected(&machine, steps);
    assert_eq!(emits.len(), steps.len(), "one emit names one step");
    let mut bytes = vec![0_u8; SELECTION_BYTES];
    let written = Emitter::finish(&machine, &emits, &mut bytes)
        .expect("the selection is written");
    bytes.truncate(written);
    String::from_utf8(bytes).expect("it is text")
}

/// A float select compares its condition at the width the format states, and
/// never at one this machine picked.
///
/// `llvm-mc` cannot answer this: `cmp w2, #0` and `cmp x2, #0` are both
/// AArch64 it assembles, and the test below that assembles every float row
/// stayed green the whole time this machine compared a condition the format
/// reads whole against its low word alone. So the assertion is on which view
/// of the register reaches the compare.
///
/// The expected view is **written out here** and read from the format
/// separately, and the two are asserted against each other. A first draft
/// took the expectation from [`::polyasm_format::width::condition`] alone and
/// stayed green through a mutation that narrowed both the format and this
/// machine together, because an expectation derived from the rule under test
/// follows that rule wherever it goes. Written out, the number parts from
/// whichever of the two moves.
#[test]
fn a_float_select_compares_its_condition_at_the_width_the_format_states() {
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
        let wanted = match at {
            Width::Low => "cmp w2, #0",
            Width::Whole => "cmp x2, #0",
        };
        let refused = match at {
            Width::Low => "cmp x2, #0",
            Width::Whole => "cmp w2, #0",
        };
        assert!(
            text.contains(wanted),
            "{opcode:?} reads its condition at {at:?}, so the compare is \
             `{wanted}`, and this machine wrote:\n{text}"
        );
        assert!(
            !text.contains(refused),
            "{opcode:?} reads its condition at {at:?} and this machine also \
             wrote `{refused}`:\n{text}"
        );
    }
}

/// A float select answers at the precision the format states, and never at
/// one this machine picked.
///
/// The condition test above is about which of two values travels. This is
/// about the rest of the answer: `fcsel s1, s3, s4, ne` writes the low word of
/// the destination and clears everything above it, and `fcsel d1, d3, d4, ne`
/// writes sixty-four bits, so which of the two is written decides what the
/// half above a single-precision answer holds.
/// [`::polyasm_format::width::Width::answered`] states that half is zeroes in
/// every bank, and [`::polyasm_format::width::precision`] says which rows are
/// narrow enough to have one. `llvm-mc` assembles both spellings and the test
/// below that assembles every float row cannot tell them apart.
///
/// This machine held its own table of the two views, read off the opcode's
/// name, as four others did; `polytime-machine-host` held none at all and
/// blended whole slots at both spellings, which a judge running it against
/// the interpreter reads back as `0xaaaa_bbbb` sitting above the answer.
///
/// The view each spelling is expected at is **written out here** and read
/// from the format separately, for the reason the condition test gives: an
/// expectation taken from the rule under test cannot see that rule move.
#[test]
fn a_float_select_answers_at_the_precision_the_format_states() {
    for (opcode, answered, letter) in [
        (Opcode::FSelect32, Width::Low, "s"),
        (Opcode::FSelect64, Width::Whole, "d"),
    ] {
        assert_eq!(
            precision(opcode),
            Some(answered),
            "the format and this fixture state different precisions for \
             {opcode:?}, and one of the two has moved"
        );
        let text = body(&[step(opcode, [1, 2, 3, 4, 0, 0], 0)]);
        let wanted = format!("fcsel {letter}1, {letter}3, {letter}4, ne");
        assert!(
            text.contains(&wanted),
            "{opcode:?} answers at {answered:?}, so the select is `{wanted}`, \
             and this machine wrote:\n{text}"
        );
        let other = match answered {
            Width::Low => "fcsel d1, d3, d4, ne",
            Width::Whole => "fcsel s1, s3, s4, ne",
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
/// The crossing the wasm machine carries, over this machine's own table. Two
/// tables state each float row's widths and they were never held together:
/// [`::polyasm_format::width::precision`] and
/// [`::polyasm_format::width::operand_precision`] over there, and
/// `float::shape`'s `Width::Single` against `Width::Double` here, written out
/// row by row for the AArch64 register letter. The select above reads one
/// pair of rows against the format; this reads every one of them.
///
/// What it catches is the mutation neither the assembler nor the list beside
/// it can see. `Fadd32` and `Fadd64` assemble equally well as `fadd s1, s2,
/// s3` and `fadd d1, d2, d3`, and [`FLOAT_ROWS`] names both rows whichever
/// view each got, so two rows written at each other's view leave every other
/// fixture in this file green. Here they are two disagreements with the
/// registry.
///
/// The move is the one row that states no view of its own. That is the
/// registry's own sentence — `crate::place::moves` says the row carries a
/// slot's bits and computes no value — so what is asserted for it is that
/// the format calls it whole on both sides and this machine spells it without
/// a view.
#[test]
fn every_float_shape_names_the_two_widths_the_registry_states() {
    use polytime_machine_dpu::float::{Shape, Width as View, shape};

    fn tested(view: View) -> Width {
        match view {
            View::Single => Width::Low,
            View::Double => Width::Whole,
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
            Shape::Convert { into, from } => (Some(from), Some(into)),
            Shape::FromInteger { into, .. } => (None, Some(into)),
            Shape::ToInteger { from, .. } => (Some(from), None),
            Shape::Move => {
                assert_eq!(
                    (operand_precision(opcode), precision(opcode)),
                    (Some(Width::Whole), Some(Width::Whole)),
                    "{opcode:?} is spelled here without a view because it \
                     carries a slot's bits, and the registry states \
                     something narrower on one of its two sides"
                );
                continue;
            }
        };
        assert_eq!(
            reads.map(tested),
            operand_precision(opcode),
            "{opcode:?} is written reading a view the registry does not \
             state it reads at"
        );
        assert_eq!(
            writes.map(tested),
            precision(opcode),
            "{opcode:?} is written answering a view the registry does not \
             state it answers at"
        );
    }
    let mut accessed = 0_usize;
    for opcode in (0..=u16::MAX).filter_map(Opcode::from_tag) {
        let Some(width) = polytime_machine_dpu::float::accessed(opcode) else {
            continue;
        };
        accessed += 1;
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
            tested(width),
            stated,
            "{opcode:?} is written at a view the registry does not state for \
             the side of it that names a register"
        );
    }

    let unread: Vec<String> = FLOAT_ROWS
        .iter()
        .filter(|(opcode, _)| {
            shape(*opcode).is_none()
                && polytime_machine_dpu::float::accessed(*opcode).is_none()
        })
        .map(|(opcode, _)| format!("{opcode:?}"))
        .collect();
    assert!(
        unread.is_empty(),
        "these rows stand in the list beside this machine's tables and \
         neither table shapes them: {unread:#?}"
    );
    assert_eq!(
        (crossed, accessed),
        (61, 16),
        "the two tables this machine shapes float rows with are not the size \
         this crossing covers"
    );
}

/// Every float row this machine claims assembles for AArch64.
///
/// The capability [`Instructions::FLOATING`] is a promise about this set, and
/// this crate answered `false` and refused the whole file before it. What is
/// asserted is not that the text looks like assembly but that `llvm-mc`
/// takes it for the AArch64 triple.
#[test]
fn every_float_row_this_machine_claims_becomes_assembly_llvm_mc_accepts() {
    let steps: Vec<Step> = FLOAT_ROWS
        .iter()
        .enumerate()
        .map(|(at, (opcode, registers))| {
            let pc = u32::try_from(at).expect("a fixture is short");
            step(*opcode, *registers, pc)
        })
        .collect();
    let text = body(&steps);
    let answer = assembled(&text);
    assert!(
        answer.status.success(),
        "the AArch64 assembler refused a body holding every float row:\n\
         {text}\n{}",
        String::from_utf8_lossy(&answer.stderr)
    );
}

/// The conversions that end a record are refused, not spelled as saturating.
///
/// `fcvtzs` answers `2147483647` for `1e30` and zero for a NaN, which was
/// measured on this machine and not assumed. That makes it exactly the
/// `*Sat` row and exactly not the row beside it, which the format defines as
/// ending the body. An assembler accepts either spelling, so this assertion
/// is the only thing that keeps the two apart: the saturating row is written
/// and the trapping row is refused.
#[test]
fn a_conversion_that_ends_the_record_is_refused_and_its_saturating_twin_is_not()
{
    let mut object = vec![0_u8; OBJECT_BYTES];
    let machine = DpuMachine::<REGISTERS, RECORDS>::new(&mut object, options())
        .expect("the machine takes the buffer");
    let mut emits = [Selected::default(); 4];

    for opcode in TRAPPING_ROWS {
        let refusal = Emitter::select(
            &machine,
            step(*opcode, [1, 2, 0, 0, 0, 0], 0),
            &mut emits,
        );
        assert!(
            refusal.is_err(),
            "{opcode:?} ends the record when the value does not fit and \
             `fcvtzs` answers the nearest representable number, so writing \
             it as `fcvtzs` answers a number where the format ends the body"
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
                "{opcode:?} is the saturating row `fcvtzs` exactly is, \
                     and it was refused: {error:?}"
            )
        });
    }
}

/// A float comparison reads the condition NaN answers the format's way.
///
/// The obvious conditions are the wrong ones. `fcmp` leaves the unordered
/// flags `0011`, which satisfies `lt` and `le`, so both answer **true** for a
/// NaN while [`Opcode::Flt32`] and [`Opcode::Flteq32`] answer false. `mi` and
/// `ls` are the ordered forms. An assembler takes all four alike, so nothing
/// outside this assertion tells them apart.
#[test]
fn a_float_comparison_reads_the_condition_that_answers_false_for_a_nan() {
    let text = body(&[
        step(Opcode::Flt32, [1, 2, 3, 0, 0, 0], 0),
        step(Opcode::Flteq64, [4, 5, 6, 0, 0, 0], 1),
        step(Opcode::Fneq32, [7, 8, 9, 0, 0, 0], 2),
        step(Opcode::Feq32, [10, 11, 12, 0, 0, 0], 3),
    ]);

    assert!(
        text.contains("fcmp s2, s3\n    cset x1, mi"),
        "an ordered less-than is `mi`; `lt` answers true for a NaN: {text}"
    );
    assert!(
        text.contains("fcmp d5, d6\n    cset x4, ls"),
        "an ordered less-or-equal is `ls`; `le` answers true for a \
         NaN: {text}"
    );
    assert!(
        text.contains("cset x7, ne"),
        "the format's not-equal answers true for a NaN, which is what the \
         unordered `ne` does: {text}"
    );
    assert!(
        text.contains("cset x10, eq"),
        "the format's equal answers false for a NaN, which `eq` does: {text}"
    );
    assert!(
        !text.contains(", lt\n") && !text.contains(", le\n"),
        "an integer condition reached a float comparison, and the two \
         differ only on a NaN: {text}"
    );
}

/// A float constant is the bit pattern, placed into the floating file.
///
/// AArch64 has no move that carries an arbitrary pattern into a floating
/// register, so the pattern is built in the scratch general register and
/// moved across. What is asserted is the destination file and the pattern:
/// a machine that stopped at the general register has placed an integer.
#[test]
fn a_float_constant_is_the_bit_pattern_moved_into_the_floating_file() {
    let single = Step {
        opcode: Opcode::FConst32,
        registers: named([1, 0, 0, 0, 0, 0]),
        immediate: 0,
        auxiliary: PI_SINGLE,
        mask: 0,
        target: None,
        callee: None,
        pc: 0,
    };
    let text = body(&[single]);

    assert!(
        text.contains("fmov s1, w20"),
        "the pattern has to reach the floating file, and a body that stops \
         at the scratch register has placed an integer: {text}"
    );
    assert!(
        text.contains("movz x20, #4059") && text.contains("movk x20, #16457"),
        "the halves of the `f32` nearest pi are 4059 and 16457, and a body \
         holding neither did not carry the constant: {text}"
    );
    let answer = assembled(&text);
    assert!(
        answer.status.success(),
        "the assembler refused this constant:\n{text}\n{}",
        String::from_utf8_lossy(&answer.stderr)
    );
}

/// A width-less float move is one instruction here and two on the GPU.
///
/// AArch64 views one register as `s` and `d`, so moving the wide view moves
/// the narrow one with it and [`Opcode::Fmov`] needs no guess about which
/// width it carried. PTX has no such register and the machine beside this one
/// has to write both. Asserting the single instruction is what keeps somebody
/// from copying that machine's answer into this one.
#[test]
fn a_width_less_float_move_is_one_instruction_because_the_views_are_one() {
    let text = body(&[step(Opcode::Fmov, [1, 2, 0, 0, 0, 0], 0)]);
    assert!(
        text.contains("fmov d1, d2"),
        "the wide view carries the narrow one, so the move is the wide \
         one: {text}"
    );
    assert_eq!(
        text.matches("fmov").count(),
        1,
        "one register with two views needs one move, not one per view: {text}"
    );
}

/// A vector step is still refused, and now by its own name.
///
/// Floating point arriving does not give this unit a packed file. The refusal
/// that used to cover the whole float bank now covers exactly the vector
/// rows, and the test asserts the boundary rather than the refusal: a scalar
/// float row is selected and a vector row is not.
#[test]
fn a_vector_step_is_refused_while_the_scalar_float_beside_it_is_selected() {
    let mut object = vec![0_u8; OBJECT_BYTES];
    let machine = DpuMachine::<REGISTERS, RECORDS>::new(&mut object, options())
        .expect("the machine takes the buffer");
    let mut emits = [Selected::default(); 4];

    for opcode in [Opcode::Vconst128, Opcode::VAddF32x4, Opcode::Vmov] {
        let refusal = Emitter::select(
            &machine,
            step(opcode, [1, 2, 3, 0, 0, 0], 0),
            &mut emits,
        );
        assert!(
            refusal.is_err(),
            "{opcode:?} names a packed file this machine writes none of"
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
                     and it was refused: {error:?}"
                )
            });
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

/// What this machine demands of a chain is what its emission cannot state.
///
/// Both roles are read off the emitted text and not off an intention.
/// `bounds`, because an access here is an offset added to the base register a
/// body was handed and the bus checks nothing, and the guarded family (the
/// one bound the format spells inside an instruction) is refused; `loops`,
/// because every host call is refused, so nothing outside a body can end it
/// and a body that does not end holds its execution unit.
///
/// The context is `None` and it is the unit's own answer rather than a
/// default: a data-path accelerator keeps no context to switch to, so there
/// is nothing for a scheduler above it to take a body away into.
#[test]
fn what_this_machine_demands_of_a_chain_is_what_its_emission_cannot_state() {
    use polyasm_format::plugin::Role;
    use polytime_core::capability::Context;

    let mut object = vec![0_u8; OBJECT_BYTES];
    let machine = DpuMachine::<REGISTERS, RECORDS>::new(&mut object, options())
        .expect("the machine takes the buffer");
    let capabilities = machine.capabilities();

    assert!(
        capabilities.requires.contains(&Role::Bounds),
        "no access this unit makes is checked and the guarded family is \
         refused, so a chain with no bounds plugin places records here that \
         reach whatever the bus can reach"
    );
    assert!(
        capabilities.requires.contains(&Role::Loops),
        "every host call is refused, so nothing outside a body can end it"
    );
    assert_eq!(
        capabilities.context,
        Context::None,
        "a data-path accelerator keeps no context to switch to"
    );

    let mut object = vec![0_u8; OBJECT_BYTES];
    let mut machine =
        DpuMachine::<REGISTERS, RECORDS>::new(&mut object, options())
            .expect("the machine takes the buffer");
    Emitter::open(&mut machine, 0).expect("the record opens");
    assert!(
        Emitter::emit_host_call(&mut machine, 0).is_err(),
        "the refusal `loops` is required for has to still be a refusal, or \
         the demand above is a demand for nothing"
    );
    assert!(
        Emitter::emit_load(
            &mut machine,
            u32::from(Opcode::XLoad32LeG32.tag()),
            1,
            2,
            0
        )
        .is_err(),
        "the guarded access `bounds` is required for has to still be \
         refused, or the bound is spelled after all"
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
/// the opcode alone, so an access whose operands this machine cannot form
/// passes it; emission weighs the operands, and that is where it is refused.
#[test]
fn the_registry_rows_this_machine_writes_are_counted_so_a_loss_is_visible() {
    /// The rows that survived both selection and emission when this floor was
    /// last measured.
    ///
    /// Written down rather than computed, because a floor computed from the
    /// machine is a tautology. It moves only when somebody moves it.
    const WRITES_AT_LEAST: usize = 279;

    let mut object = vec![0_u8; OBJECT_BYTES];
    let machine = DpuMachine::<REGISTERS, RECORDS>::new(&mut object, options())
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
            registers: named([1, 2, 3, 4, 1, 2]),
            immediate: 8,
            auxiliary: 8,
            mask: 0,
            target: Some(0),
            callee: None,
            pc: 0,
        };
        let mut emits = [Selected::default(); 8];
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
         {selects} pass selection; the floor is {WRITES_AT_LEAST}, so \
         something that used to be spelled is now refused"
    );
}

/// The cross compiler the emitted assembly is taken to a binary by.
///
/// A claim that this text is AArch64 that *runs* is a claim no assembler can
/// check: `llvm-mc` accepts `cset x1, lt` and `cset x1, mi` alike and the two
/// differ only on a NaN. A missing compiler fails the assertion rather than
/// skipping it.
const CROSS_COMPILER: &str = "aarch64-linux-gnu-gcc";

/// The emulator the built binary is run under.
const EMULATOR: &str = "qemu-aarch64";

/// The shim that hands a record the window base this convention reserves.
///
/// It saves three registers and not one, and which three is the finding.
/// `x19` holds the window a body reads, `x20` is the address scratch every
/// access forms into, and `x21` is where a constant no immediate holds is
/// materialised. All three are **callee-saved** in the AArch64 procedure call
/// standard and this convention writes two of them without saving them, so a
/// C caller that kept anything in `x20` across a call finds it gone.
///
/// It did. The first shim saved `x19` alone and the run answered a stack
/// address where a comparison belonged, because the compiler had parked a
/// `printf` argument in `x20`. That is a property of the seam and not of the
/// emission: a record placed here is entered from a loader that knows this
/// convention, and this shim is that loader.
const SHIM: &str = "\
.text
.globl run
run:
    stp x29, x30, [sp, #-48]!
    mov x29, sp
    stp x19, x20, [x29, #16]
    str x21, [x29, #32]
    mov x19, x1
    mov x2, x0
    cmp x2, #0
    b.ne 1f
    bl polytime_r0
    b 9f
1:  cmp x2, #1
    b.ne 2f
    bl polytime_r1
    b 9f
2:  cmp x2, #2
    b.ne 3f
    bl polytime_r2
    b 9f
3:  bl polytime_r3
9:  ldp x19, x20, [x29, #16]
    ldr x21, [x29, #32]
    ldp x29, x30, [sp], #48
    ret
";

/// The driver that fills the window and prints what each record answered.
const DRIVER: &str = "\
#include <stdio.h>
#include <string.h>
extern long run(long which, float *window);
int main(void) {
    float window[2];
    float nan = __builtin_nanf(\"\");
    float one = 1.0f, two = 2.0f;
    window[0] = nan; window[1] = one;
    printf(\"nan %ld %ld %ld %ld\\n\", run(0, window), run(1, window),
           run(2, window), run(3, window));
    window[0] = one; window[1] = two;
    printf(\"ordered %ld %ld %ld %ld\\n\", run(0, window), run(1, window),
           run(2, window), run(3, window));
    return 0;
}
";

/// Answers the four comparison records one window is read by.
///
/// Each record loads two `f32` out of the window it is handed and writes one
/// comparison into the register a return answers from. They are written
/// through the directive road rather than through a selection, so what runs
/// is what [`Emitter`]'s own methods produced.
fn comparison_records() -> String {
    let mut object = vec![0_u8; OBJECT_BYTES];
    let mut machine =
        DpuMachine::<REGISTERS, RECORDS>::new(&mut object, options())
            .expect("the machine takes the buffer");
    for (record, opcode) in [
        Opcode::Fneq32,
        Opcode::Flt32,
        Opcode::Flteq32,
        Opcode::Feq32,
    ]
    .into_iter()
    .enumerate()
    {
        let record = u32::try_from(record).expect("four records are few");
        Emitter::open(&mut machine, record).expect("the record opens");
        Emitter::emit_const(&mut machine, tag(Opcode::Xzero), 1, 0)
            .expect("the offset register is cleared");
        Emitter::emit_load(&mut machine, tag(Opcode::Fload32LeO32), 2, 1, 0)
            .expect("the first operand is loaded");
        Emitter::emit_load(&mut machine, tag(Opcode::Fload32LeO32), 3, 1, 4)
            .expect("the second operand is loaded");
        Emitter::emit_binary(&mut machine, tag(opcode), 0, 2, 3)
            .expect("the comparison is written");
        Emitter::emit_return(&mut machine).expect("the record returns");
        Emitter::close(&mut machine).expect("the record closes");
    }
    String::from_utf8(machine.emitted().to_vec()).expect("it is text")
}

/// What the emitted comparisons answer when one operand is a NaN.
///
/// This is the assertion no assembler and no disassembler can make. `mi` and
/// `lt` are both AArch64 conditions, both assemble, both disassemble, and
/// they differ on exactly one input: a NaN. The format says
/// [`Opcode::Flt32`] answers false there and `lt` answers true, so the only
/// thing that can tell the right instruction from the wrong one is running
/// it.
///
/// Two windows are read so the test fails for a machine that answered a
/// constant. The ordered pair `1 < 2` has to answer the way the unordered
/// pair does not.
#[test]
fn what_the_emitted_comparisons_answer_for_a_nan_is_what_the_format_says() {
    use std::process::Command;

    let directory = std::env::temp_dir().join("polytime-dpu-float-run");
    std::fs::create_dir_all(&directory).expect("a directory for the fixture");
    let body = directory.join("body.s");
    let shim = directory.join("shim.s");
    let driver = directory.join("driver.c");
    let binary = directory.join("run");
    std::fs::write(&body, comparison_records()).expect("the body is written");
    std::fs::write(&shim, SHIM).expect("the shim is written");
    std::fs::write(&driver, DRIVER).expect("the driver is written");

    let built = Command::new(CROSS_COMPILER)
        .arg("-static")
        .arg("-o")
        .arg(&binary)
        .arg(&driver)
        .arg(&shim)
        .arg(&body)
        .output()
        .unwrap_or_else(|error| {
            panic!(
                "this assertion needs {CROSS_COMPILER} and it is not on this \
                 machine ({error}); what the emitted comparisons answer for \
                 a NaN cannot be checked without running them"
            )
        });
    assert!(
        built.status.success(),
        "{CROSS_COMPILER} refused the emitted body:\n{}\n{}",
        comparison_records(),
        String::from_utf8_lossy(&built.stderr)
    );

    let ran =
        Command::new(EMULATOR)
            .arg(&binary)
            .output()
            .unwrap_or_else(|error| {
                panic!(
                    "this assertion needs {EMULATOR} and it is not on this \
                 machine ({error}); the emitted comparisons cannot be run \
                 without it"
                )
            });
    assert!(
        ran.status.success(),
        "the emitted body did not run: {}",
        String::from_utf8_lossy(&ran.stderr)
    );
    let answered = String::from_utf8_lossy(&ran.stdout).into_owned();

    assert!(
        answered.contains("nan 1 0 0 0"),
        "with a NaN against 1.0 the format answers not-equal true and \
         less-than, less-or-equal and equal all false. `lt` and `le` answer \
         true here and assemble exactly as well as `mi` and `ls` do, so this \
         line is the only thing that tells them apart. It said: {answered}"
    );
    assert!(
        answered.contains("ordered 1 1 1 0"),
        "with 1.0 against 2.0 the ordered comparisons have to answer true, \
         or the line above is passing because the body answers a constant. \
         It said: {answered}"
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
