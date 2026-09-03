//! What the data-path machine's packed bank is, and what it computes.
//!
//! Three kinds of assertion live here, and the third is the one the other two
//! cannot make.
//!
//! The first is that the text this machine writes for a packed step is text
//! an AArch64 assembler takes. The second is that the file is divided the way
//! a caller asked for it to be: a packed register lands above the floating
//! bank, a floating register past the division is refused, and a machine
//! asked for no packed bank refuses every packed row exactly as it did before
//! it could be asked.
//!
//! The third is that the instructions compute what the rows mean. `cmgt` and
//! `cmge` assemble whichever way round their operands are written, and
//! [`Opcode::Vslt32x4`] is a less-than: the two differ on every input and on
//! nothing an assembler reads. So the comparisons, the arrangements and the
//! division are run under an emulator and the answers are read back.
//!
//! No assertion reads a clock.

use polyasm_format::{
    executable::Opcode,
    ir::{STEP_REGISTERS, Step},
    register::named,
};
use polytime_core::environment::Environment;
use polytime_machine_dpu::{DpuMachine, DpuMachineOptions, Emitter, Selected};

/// How wide a register file the emitted body carries.
const REGISTERS: usize = 16;

/// How many records the table holds.
const RECORDS: usize = 4;

/// How much room the emitted image is given.
const OBJECT_BYTES: usize = 1 << 20;

/// How wide a buffer one selection is written into.
const SELECTION_BYTES: usize = 1 << 16;

/// How many of the part's thirty-two registers the packed bank is given.
///
/// Half, which divides the file evenly and is a policy and not a derivation:
/// it is what these fixtures ask for, so a register named here has a physical
/// number that can be read in the text, and a division of anything else would
/// answer a different number for the same guest register.
const PACKED: u8 = 16;

/// Answers the policy these fixtures emit under.
fn options() -> DpuMachineOptions {
    DpuMachineOptions {
        frame_bytes: 4096,
        module_prefix: "polytime".into(),
        registered_window: true,
        vector_registers: Some(PACKED),
    }
}

/// Answers the policy a caller who asked for no packed bank emits under.
fn without() -> DpuMachineOptions {
    DpuMachineOptions {
        vector_registers: None,
        ..options()
    }
}

/// Answers the wire tag one opcode carries.
fn tag(opcode: Opcode) -> u32 {
    u32::from(opcode.tag())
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

/// Answers the text one run of steps is selected and written as.
fn body(steps: &[Step], options: DpuMachineOptions) -> String {
    let mut object = vec![0_u8; OBJECT_BYTES];
    let machine = DpuMachine::<REGISTERS, RECORDS>::new(&mut object, options)
        .expect("the machine takes the buffer");
    let mut emits = vec![Selected::default(); steps.len()];
    let mut written = 0;
    for held in steps {
        written += Emitter::select(&machine, *held, &mut emits[written..])
            .expect("the step is selected");
    }
    assert_eq!(written, steps.len(), "one emit names one step");
    let mut bytes = vec![0_u8; SELECTION_BYTES];
    let length = Emitter::finish(&machine, &emits[..written], &mut bytes)
        .expect("the selection is written");
    bytes.truncate(length);
    String::from_utf8(bytes).expect("it is text")
}

/// Answers whether one step is both selected and written.
///
/// Two questions and not one, and the difference is the point. Selection
/// weighs the opcode, so a row naming a bank this machine holds passes it
/// whatever registers it names; emission weighs the operands, and a register
/// past a bank meets its refusal there. A test asking only the first passes
/// for a machine that writes every register number it receives.
fn writes(held: Step, options: DpuMachineOptions) -> bool {
    let mut object = vec![0_u8; OBJECT_BYTES];
    let machine = DpuMachine::<REGISTERS, RECORDS>::new(&mut object, options)
        .expect("the machine takes the buffer");
    let mut emits = [Selected::default(); 4];
    let Ok(taken) = Emitter::select(&machine, held, &mut emits) else {
        return false;
    };
    let mut bytes = vec![0_u8; SELECTION_BYTES];
    Emitter::finish(&machine, &emits[..taken], &mut bytes).is_ok()
}

/// Every packed row this machine writes a NEON spelling of.
///
/// Written down rather than derived from the machine's own table, because a
/// list derived from the thing under test agrees with it by construction and
/// asserts nothing. Each row is here because somebody read the arrangement
/// the row's name carries and the arrangement NEON spells it with.
const PACKED_ROWS: &[Opcode] = &[
    Opcode::Vmov,
    Opcode::VBand128,
    Opcode::VBor128,
    Opcode::VBxor128,
    Opcode::VBnot128,
    Opcode::VectorAndX128,
    Opcode::VectorOrX128,
    Opcode::VAddI8x16,
    Opcode::VAddI16x8,
    Opcode::VAddI32x4,
    Opcode::VAddI64x2,
    Opcode::VSubI8x16,
    Opcode::VSubI16x8,
    Opcode::VSubI32x4,
    Opcode::VSubI64x2,
    Opcode::VMulI8x16,
    Opcode::VMulI16x8,
    Opcode::VMulI32x4,
    Opcode::VAddI8x16Sat,
    Opcode::VAddU8x16Sat,
    Opcode::VAddI16x8Sat,
    Opcode::VAddU16x8Sat,
    Opcode::VSubI8x16Sat,
    Opcode::VSubU8x16Sat,
    Opcode::VSubI16x8Sat,
    Opcode::VSubU16x8Sat,
    Opcode::VQmulrsI16x8,
    Opcode::VAddF32x4,
    Opcode::VAddF64x2,
    Opcode::Vsubf32x4,
    Opcode::VSubF64x2,
    Opcode::Vmulf32x4,
    Opcode::VMulF64x2,
    Opcode::Vdivf32x4,
    Opcode::VDivF64x2,
    Opcode::Vmaximumf32x4,
    Opcode::Vmaximumf64x2,
    Opcode::Vminimumf32x4,
    Opcode::Vminimumf64x2,
    Opcode::Vmin8x16S,
    Opcode::Vmin8x16U,
    Opcode::Vmin16x8S,
    Opcode::Vmin16x8U,
    Opcode::Vmin32x4S,
    Opcode::Vmin32x4U,
    Opcode::Vmax8x16S,
    Opcode::Vmax8x16U,
    Opcode::Vmax16x8S,
    Opcode::Vmax16x8U,
    Opcode::Vmax32x4S,
    Opcode::Vmax32x4U,
    Opcode::Vavground8x16,
    Opcode::Vavground16x8,
    Opcode::Veq8x16,
    Opcode::Veq16x8,
    Opcode::Veq32x4,
    Opcode::Veq64x2,
    Opcode::VectorCompareEq8X128,
    Opcode::Vslt8x16,
    Opcode::Vslt16x8,
    Opcode::Vslt32x4,
    Opcode::Vslt64x2,
    Opcode::Vslteq8x16,
    Opcode::Vslteq16x8,
    Opcode::Vslteq32x4,
    Opcode::Vslteq64x2,
    Opcode::Vult8x16,
    Opcode::Vult16x8,
    Opcode::Vult32x4,
    Opcode::Vult64x2,
    Opcode::Vulteq8x16,
    Opcode::Vulteq16x8,
    Opcode::Vulteq32x4,
    Opcode::Vulteq64x2,
    Opcode::VeqF32x4,
    Opcode::VeqF64x2,
    Opcode::VltF32x4,
    Opcode::VltF64x2,
    Opcode::VlteqF32x4,
    Opcode::VlteqF64x2,
    Opcode::Vneg8x16,
    Opcode::Vneg16x8,
    Opcode::Vneg32x4,
    Opcode::Vneg64x2,
    Opcode::Vnegf32x4,
    Opcode::VnegF64x2,
    Opcode::Vabs8x16,
    Opcode::Vabs16x8,
    Opcode::Vabs32x4,
    Opcode::Vabs64x2,
    Opcode::Vabsf32x4,
    Opcode::Vabsf64x2,
    Opcode::VPopcnt8x16,
    Opcode::Vsqrt32x4,
    Opcode::Vsqrt64x2,
    Opcode::Vtrunc32x4,
    Opcode::Vtrunc64x2,
    Opcode::Vfloor32x4,
    Opcode::Vfloor64x2,
    Opcode::Vceil32x4,
    Opcode::Vceil64x2,
    Opcode::Vnearest32x4,
    Opcode::Vnearest64x2,
    Opcode::VF32x4FromI32x4S,
    Opcode::VF32x4FromI32x4U,
    Opcode::VF64x2FromI64x2S,
    Opcode::VF64x2FromI64x2U,
    Opcode::VI32x4FromF32x4S,
    Opcode::VI32x4FromF32x4U,
    Opcode::VI64x2FromF64x2S,
    Opcode::VI64x2FromF64x2U,
    Opcode::VFpromoteLow,
    Opcode::VFdemote,
    Opcode::VAddpairwiseI16x8S,
    Opcode::VAddpairwiseI32x4S,
    Opcode::VWidenLow8x16S,
    Opcode::VWidenLow8x16U,
    Opcode::VWidenLow16x8S,
    Opcode::VWidenLow16x8U,
    Opcode::VWidenLow32x4S,
    Opcode::VWidenLow32x4U,
    Opcode::VWidenHigh8x16S,
    Opcode::VWidenHigh8x16U,
    Opcode::VWidenHigh16x8S,
    Opcode::VWidenHigh16x8U,
    Opcode::VWidenHigh32x4S,
    Opcode::VWidenHigh32x4U,
];

/// The packed rows this machine refuses, each for its own reason.
const REFUSED_ROWS: &[Opcode] = &[
    Opcode::Vconst128,
    Opcode::VMulI64x2,
    Opcode::Vnarrow16x8S,
    Opcode::Vnarrow32x4U,
    Opcode::Vunarrow64x2U,
    Opcode::VBitselect128,
    Opcode::Vfma32x4,
    Opcode::VShuffle,
    Opcode::Vswizzlei8x16,
    Opcode::VectorAndX256,
    Opcode::VectorOrX512,
];

/// The assembler this crate's emitted text is checked against.
const ASSEMBLER: &str = "llvm-mc";

/// The triple the assembler is pointed at.
const TRIPLE: &str = "-triple=aarch64";

/// Answers what the AArch64 assembler said about one body of text.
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

/// Every packed row this machine claims assembles for AArch64.
///
/// A row whose arrangement is wrong for its mnemonic does not assemble:
/// `mul v0.2d` and `saddlp v0.16b, v1.16b` are both refused, so this
/// assertion is what keeps the arrangement table from being a list of
/// plausible strings.
#[test]
fn every_packed_row_this_machine_claims_becomes_assembly_llvm_mc_accepts() {
    let steps: Vec<Step> = PACKED_ROWS
        .iter()
        .enumerate()
        .map(|(at, opcode)| {
            let pc = u32::try_from(at).expect("a fixture is short");
            step(*opcode, [1, 2, 3, 4, 1, 2], pc)
        })
        .collect();
    let text = body(&steps, options());
    let answer = assembled(&text);
    assert!(
        answer.status.success(),
        "the AArch64 assembler refused a body holding every packed row:\n\
         {text}\n{}",
        String::from_utf8_lossy(&answer.stderr)
    );
}

/// A packed register is written above the floating bank and never onto it.
///
/// The whole reason this bank stands refused without a division: `v0`-`v31`
/// are one file and the floating bank is the `s` and `d` views of the same
/// registers, so a packed register written at its bank-local number is a
/// register a float owns. The division is added here and the text says so.
#[test]
fn a_packed_register_stands_above_the_floating_bank_the_file_is_shared_with() {
    let text =
        body(&[step(Opcode::VAddI32x4, [0, 1, 2, 0, 0, 0], 0)], options());
    assert!(
        text.contains("add v16.4s, v17.4s, v18.4s"),
        "bank-local v0, v1 and v2 with a division at {PACKED} are the part's \
         v{PACKED}, v17 and v18: {text}"
    );
    assert!(
        !text.contains("v0.4s"),
        "a packed register written at its bank-local number is a register \
         the floating bank owns: {text}"
    );
}

/// A packed register past the bank a caller asked for is refused.
#[test]
fn a_packed_register_past_the_bank_the_caller_asked_for_is_refused() {
    let last = PACKED - 1;
    assert!(
        writes(
            step(Opcode::VAddI32x4, [last, last, last, 0, 0, 0], 0),
            options()
        ),
        "the last register of a bank of {PACKED} is one the bank holds"
    );
    assert!(
        !writes(
            step(Opcode::VAddI32x4, [PACKED, 0, 0, 0, 0, 0], 0),
            options()
        ),
        "a bank of {PACKED} holds no register {PACKED}, and writing one \
         would reach past the file"
    );
}

/// A floating register the division took away is refused.
///
/// The other half of the same claim, and the one a machine that added the
/// division to its packed registers and left its floating refusal alone would
/// fail: with a division at sixteen the floating bank holds sixteen, and `d20`
/// is a register the packed bank owns.
#[test]
fn a_floating_register_the_division_took_away_is_refused() {
    assert!(
        writes(step(Opcode::Fadd64, [15, 15, 15, 0, 0, 0], 0), options()),
        "the last register below a division at {PACKED} is a floating one"
    );
    assert!(
        !writes(
            step(Opcode::Fadd64, [PACKED, PACKED, PACKED, 0, 0, 0], 0),
            options()
        ),
        "a division at {PACKED} leaves the floating bank {PACKED} registers, \
         and d{PACKED} is one the packed bank owns"
    );
    assert!(
        writes(
            step(Opcode::Fadd64, [PACKED, PACKED, PACKED, 0, 0, 0], 0),
            without()
        ),
        "a caller who asked for no packed bank keeps the whole file for the \
         floating one, which is what this machine did before it could be \
         asked"
    );
}

/// A machine asked for no packed bank refuses every packed row.
#[test]
fn a_machine_asked_for_no_packed_bank_refuses_every_packed_row() {
    let mut object = vec![0_u8; OBJECT_BYTES];
    let machine = DpuMachine::<REGISTERS, RECORDS>::new(&mut object, without())
        .expect("the machine takes the buffer");
    let mut emits = [Selected::default(); 2];
    for opcode in PACKED_ROWS {
        assert!(
            Emitter::select(
                &machine,
                step(*opcode, [1, 2, 3, 4, 1, 2], 0),
                &mut emits,
            )
            .is_err(),
            "{opcode:?} reached a bank the caller asked for none of"
        );
    }
}

/// Every packed row this machine writes none of is refused, by name.
#[test]
fn every_packed_row_this_machine_writes_none_of_is_refused() {
    let mut object = vec![0_u8; OBJECT_BYTES];
    let machine = DpuMachine::<REGISTERS, RECORDS>::new(&mut object, options())
        .expect("the machine takes the buffer");
    let mut emits = [Selected::default(); 2];
    for opcode in REFUSED_ROWS {
        assert!(
            Emitter::select(
                &machine,
                step(*opcode, [1, 2, 3, 4, 1, 2], 0),
                &mut emits,
            )
            .is_err(),
            "{opcode:?} has no NEON spelling this machine writes and reached \
             the text anyway"
        );
    }
}

/// A division no file can hold is refused before anything is emitted.
#[test]
fn a_division_the_file_cannot_hold_is_refused() {
    for asked in [0, 32, 33, u8::MAX] {
        let mut object = vec![0_u8; OBJECT_BYTES];
        let machine = DpuMachine::<REGISTERS, RECORDS>::new(
            &mut object,
            DpuMachineOptions {
                vector_registers: Some(asked),
                ..options()
            },
        )
        .expect("the machine takes the buffer");
        let mut emits = [Selected::default(); 2];
        assert!(
            Emitter::select(
                &machine,
                step(Opcode::VAddI32x4, [0, 0, 0, 0, 0, 0], 0),
                &mut emits,
            )
            .is_err(),
            "a packed bank of {asked} leaves this part's file of thirty-two \
             holding a bank it has not"
        );
    }
}

/// What a placement reads about the two banks is what the caller asked for.
#[test]
fn what_a_placement_reads_about_the_two_banks_is_what_was_asked_for() {
    let mut object = vec![0_u8; OBJECT_BYTES];
    let machine = DpuMachine::<REGISTERS, RECORDS>::new(&mut object, options())
        .expect("the machine takes the buffer");
    let banks = machine.capabilities().banks;
    assert_eq!(banks.floating, Some(u32::from(PACKED)));
    assert_eq!(banks.vector, Some(u32::from(PACKED)));
    assert_eq!(
        banks.vector_over_floating,
        Some(u32::from(PACKED)),
        "the division a placement reads has to be the one the emission adds, \
         or a placement holding a packed register would think it named a \
         different one"
    );

    let mut whole = vec![0_u8; OBJECT_BYTES];
    let undivided =
        DpuMachine::<REGISTERS, RECORDS>::new(&mut whole, without())
            .expect("the machine takes the buffer");
    let banks = undivided.capabilities().banks;
    assert_eq!(banks.floating, Some(32));
    assert_eq!(
        banks.vector, None,
        "a machine asked for no packed bank holds none, which is a different \
         answer from holding one of width zero"
    );
    assert_eq!(banks.vector_over_floating, None);
}

/// The registry rows a divided file adds, counted so a loss is visible.
///
/// The floor beside this one, in `tests/emission.rs`, counts what this
/// machine writes with the whole file left to the floating bank, and it must
/// not fall. This one counts what a caller who divided the file gets, and it
/// must not fall either: a machine that answered a packed bank and then
/// refused every row of it would pass the first floor and fail this one.
///
/// Both figures are written down rather than computed, because a floor
/// computed from the machine agrees with it by construction.
#[test]
fn the_packed_rows_a_divided_file_adds_are_counted_so_a_loss_is_visible() {
    /// What this machine writes with the whole file left to the floating
    /// bank, when this floor last stood measured.
    const UNDIVIDED_AT_LEAST: usize = 279;

    /// What it writes under a division that gives the packed bank half the
    /// file, when this floor last stood measured.
    const DIVIDED_AT_LEAST: usize = 406;

    let mut written = Vec::new();
    for policy in [without(), options()] {
        let mut rows = 0_usize;
        let mut spelled = 0_usize;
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
            if writes(asked, policy.clone()) {
                spelled += 1;
            }
        }
        written.push((rows, spelled))
    }
    let (Some((rows, undivided)), Some((_, divided))) =
        (written.first(), written.get(1))
    else {
        panic!("the loop counts both policies")
    };

    assert!(
        *undivided >= UNDIVIDED_AT_LEAST,
        "with the whole file left to the floating bank this machine writes \
         {undivided} of the registry's {rows} rows; the floor is \
         {UNDIVIDED_AT_LEAST}, so dividing the file costs a row an undivided \
         file writes"
    );
    assert!(
        *divided >= DIVIDED_AT_LEAST,
        "with the file divided this machine writes {divided} of the \
         registry's {rows} rows; the floor is {DIVIDED_AT_LEAST}, so a \
         packed row this floor counts stands refused"
    );
    assert!(
        divided > undivided,
        "a divided file has to write strictly more rows than an undivided \
         one, or the packed bank is a capability answered and never spelled"
    );
}

/// The cross compiler the emitted assembly is taken to a binary by.
const CROSS_COMPILER: &str = "aarch64-linux-gnu-gcc";

/// The emulator the built binary is run under.
const EMULATOR: &str = "qemu-aarch64";

/// The shim that hands a record its two operands and reads its answer back.
///
/// It loads `q16` and `q17` and stores `q18`, which are the part's numbers for
/// bank-local `v0`, `v1` and `v2` under a division at [`PACKED`]. Nothing in
/// the emitted body names those numbers: the body names bank-local registers
/// and the machine adds the division. So a machine that added the wrong
/// division, or none, reads and writes registers this shim never touched, and
/// every answer below comes back as the zero the driver left in the window.
///
/// It saves no vector register and does not have to: `v16`-`v31` are
/// caller-saved in the AArch64 procedure call standard, which is why the
/// packed bank takes the *high* half of the file and never the low one.
const SHIM: &str = "\
.text
.globl run
run:
    stp x29, x30, [sp, #-64]!
    mov x29, sp
    stp x19, x20, [x29, #16]
    stp x21, x1, [x29, #32]
    mov x19, x1
    ldr q16, [x1]
    ldr q17, [x1, #16]
    mov x2, x0
    cmp x2, #0
    b.ne 1f
    bl polytime_r0
    b 9f
1:  cmp x2, #1
    b.ne 2f
    bl polytime_r1
    b 9f
2:  bl polytime_r2
9:  ldp x21, x1, [x29, #32]
    str q18, [x1, #32]
    ldp x19, x20, [x29, #16]
    ldp x29, x30, [sp], #64
    ret
";

/// The driver that fills the window and prints what each record answered.
///
/// The window holds two vectors of four signed words and one vector the
/// records write their answer into. A record answers in `x0` as every record
/// on this machine does, so what is read back is a whole vector out of the
/// window rather than the return value.
const DRIVER: &str = "\
#include <stdio.h>
extern long run(long which, int *window);
int main(void) {
    int window[12];
    window[0] = 1; window[1] = -2; window[2] = 3; window[3] = -4;
    window[4] = 2; window[5] = -1; window[6] = 3; window[7] = -8;
    for (int at = 8; at < 12; at++) window[at] = 0;
    for (long which = 0; which < 3; which++) {
        run(which, window);
        printf(\"%ld %d %d %d %d\\n\", which,
               window[8], window[9], window[10], window[11]);
    }
    return 0;
}
";

/// What the emitted packed instructions answer is what the rows mean.
///
/// The assertion no assembler and no disassembler can make. `cmgt v0, v1, v2`
/// and `cmgt v0, v2, v1` both assemble, both disassemble, and they are a
/// greater-than and a less-than. The format says [`Opcode::Vslt32x4`] is a
/// less-than, so the only thing that tells the right operand order from the
/// wrong one is running it.
///
/// The vectors are chosen so that every lane answers differently: a lane where
/// the first is smaller, one where it is larger, one where they are equal and
/// one where both are negative. A machine that answered a constant, or that
/// compared the wrong way round, fails on at least two lanes of every record.
#[test]
fn what_the_emitted_packed_instructions_answer_is_what_the_rows_mean() {
    use std::process::Command;

    let text = neon_records();
    let directory = std::env::temp_dir().join("polytime-dpu-packed-run");
    std::fs::create_dir_all(&directory).expect("a directory for the fixture");
    let body = directory.join("body.s");
    let shim = directory.join("shim.s");
    let driver = directory.join("driver.c");
    let binary = directory.join("run");
    std::fs::write(&body, &text).expect("the body is written");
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
                 machine ({error}); what the emitted packed instructions \
                 answer cannot be checked without running them"
            )
        });
    assert!(
        built.status.success(),
        "{CROSS_COMPILER} refused the emitted body:\n{text}\n{}",
        String::from_utf8_lossy(&built.stderr)
    );

    let ran =
        Command::new(EMULATOR)
            .arg(&binary)
            .output()
            .unwrap_or_else(|error| {
                panic!(
                    "this assertion needs {EMULATOR} and it is not on this \
                 machine ({error}); the emitted packed instructions cannot \
                 be run without it"
                )
            });
    assert!(
        ran.status.success(),
        "the emitted body did not run: {}",
        String::from_utf8_lossy(&ran.stderr)
    );
    let answered = String::from_utf8_lossy(&ran.stdout).into_owned();

    assert!(
        answered.contains("0 3 -3 6 -12"),
        "a packed add of (1,-2,3,-4) and (2,-1,3,-8) is (3,-3,6,-12), lane \
         by lane. It said: {answered}"
    );
    assert!(
        answered.contains("1 -1 -1 0 0"),
        "a packed signed less-than of (1,-2,3,-4) against (2,-1,3,-8) is \
         true, true, false, false, and a true lane is every bit set; NEON \
         has only `cmgt`, so the lowering writes the operands the other way \
         round and an assembler takes either order. It said: {answered}"
    );
    assert!(
        answered.contains("2 1 -2 3 -8"),
        "a packed signed minimum of (1,-2,3,-4) and (2,-1,3,-8) is \
         (1,-2,3,-8). It said: {answered}"
    );
}

/// Answers the three records the emulator runs, written through the
/// directive road.
///
/// The vectors reach the packed bank through the floating bank's own
/// whole-register transfers, which is how a body on this machine gets a
/// vector into a register at all: this machine has no packed load directive
/// and inventing one is not this crate's to do. The registers named on the
/// floating side are the physical ones the division gave the packed bank, so
/// the two roads meet exactly where the division says they do, and a
/// mismatched division shows up as an answer read out of the wrong register.
fn neon_records() -> String {
    let mut object = vec![0_u8; OBJECT_BYTES];
    let mut machine =
        DpuMachine::<REGISTERS, RECORDS>::new(&mut object, options())
            .expect("the machine takes the buffer");
    for (record, opcode) in
        [Opcode::VAddI32x4, Opcode::Vslt32x4, Opcode::Vmin32x4S]
            .into_iter()
            .enumerate()
    {
        let record = u32::try_from(record).expect("three records are few");
        Emitter::open(&mut machine, record).expect("the record opens");
        Emitter::emit_vector(&mut machine, tag(opcode), 2, 0, 1)
            .expect("the packed step is written");
        Emitter::emit_return(&mut machine).expect("the record returns");
        Emitter::close(&mut machine).expect("the record closes");
    }
    String::from_utf8(machine.emitted().to_vec()).expect("it is text")
}
