//! What a counted run over memory is spelled as.
//!
//! Five names reach this frontend meaning "walk a run of bytes": the three
//! LLVM states as intrinsics — `llvm.memcpy`, `llvm.memmove`, `llvm.memset` —
//! and the two it states as library calls, `memcmp` and `bcmp`. Each of the
//! five is a row the ISA names, so each of the five is to leave exactly one
//! instruction behind.
//!
//! # What this judges and why it is not a step count
//!
//! `steps.rs` beside this one records how long a body is, and a length says
//! nothing about what the body is made of: a lowering that expanded a copy
//! into a helper call would be four steps and would pass any ceiling. What is
//! being judged here is composition, and it has three parts.
//!
//! The row is present exactly once. Not at least once, because a lowering
//! that emitted the row *and* fell through to a call would satisfy "at least",
//! and not at most, because a lowering that emitted nothing at all would
//! satisfy "at most" and every other clause here.
//!
//! No step in the body calls. A call is what a helper is, whatever it is
//! named — a record in the image, a record reached through a register, or a
//! host syscall — so this is what says the run is the machine's own work and
//! not a library body the image carries.
//!
//! No step in the body transfers. A loop is a transfer taken backwards, and a
//! body holding no transfer at all holds no loop, forwards or backwards. That
//! is a stronger reading than measuring a displacement's sign, and it is the
//! one that stays true when a schema changes how a distance is spelled.
//!
//! # Why the two are asked by layout and not by name
//!
//! [`::polyasm_format::executable::Opcode`] names ten rows that call or
//! transfer, and a list of ten names written here would be a copy of the
//! registry that stops being one the day the registry grows an eleventh. The
//! layout is what the registry itself says the row is: a row carrying a record
//! is a call and a row carrying a target is a transfer, and a new row of
//! either kind arrives already judged.
//!
//! # Why the counts are variable and not constants
//!
//! A constant count is a run LLVM may expand itself, into loads and stores it
//! writes before this frontend sees the module — which would leave nothing for
//! the judgment to find and the test passing on an empty question. A count
//! held in a register cannot be expanded by anyone but the machine, so the
//! intrinsic is still standing when the lowering reaches it.

use ::polyasm_format::{
    decode_container, decode_sections,
    executable::{self, Opcode, OperandLayout},
    ir::Program,
};
use ::polytime_frontend_llvm::{
    Frontend, LlvmFrontend, names_memory_compare, names_memory_move,
    names_memory_set, options::LlvmFrontendOptions,
};

/// The five counted runs, each asked once with a count no pass can fold.
const MEMORY_RUNS: &str = include_str!("fixtures/memory-runs.ll");

/// One call, and the single row this frontend is to answer it with.
struct Run {
    /// The body the call stands in, which is where the lowering is entered.
    body: &'static str,
    /// The one row that call is to become.
    row: Opcode,
}

/// Every name that means a counted run, under both of its spellings.
///
/// The three intrinsics are also reachable under their library names, because
/// a module that was compiled without them still calls `memcpy` by name, and
/// the frontend answers both readings with the same row. Both spellings are
/// asked here so that neither can be lost on its own.
const RUNS: &[Run] = &[
    Run {
        body: "a_run_is_copied",
        row: Opcode::MemoryCopy,
    },
    Run {
        body: "a_run_is_moved",
        row: Opcode::MemoryMove,
    },
    Run {
        body: "a_run_is_filled",
        row: Opcode::MemorySet,
    },
    Run {
        body: "a_run_is_ordered",
        row: Opcode::MemoryCompare,
    },
    Run {
        body: "a_run_is_equal",
        row: Opcode::MemoryCompare,
    },
    Run {
        body: "a_named_run_is_copied",
        row: Opcode::MemoryCopy,
    },
    Run {
        body: "a_named_run_is_moved",
        row: Opcode::MemoryMove,
    },
    Run {
        body: "a_named_run_is_filled",
        row: Opcode::MemorySet,
    },
];

/// Whether one row hands its work to a body somewhere else.
///
/// The three readings are the three things a helper can be: a record named in
/// this image, a record reached through a register, and a call out to the
/// host. A run answered by any of them is a run this machine did not perform.
fn calls(opcode: Opcode) -> bool {
    matches!(
        opcode.operand_layout(),
        OperandLayout::Record
            | OperandLayout::OneRegisterRecord
            | OperandLayout::TwoRegistersRecord
            | OperandLayout::ThreeRegistersRecord
            | OperandLayout::FourRegistersRecord
            | OperandLayout::RegisterIndirect
            | OperandLayout::SyscallId
    )
}

/// Whether one row moves the program counter somewhere it did not fall.
///
/// A loop needs one of these; a body holding none holds no loop.
fn transfers(opcode: Opcode) -> bool {
    matches!(
        opcode.operand_layout(),
        OperandLayout::Target | OperandLayout::RegisterTarget
    )
}

/// Answers every row one named body of the lowered module is spelled as.
///
/// Read out of the emitted image's own instruction stream, which is where a
/// machine reads it from, so what is judged is what would run and not what an
/// intermediate form said on the way.
fn rows(entry: &str, body: &str) -> (Vec<Opcode>, String) {
    let mut options = LlvmFrontendOptions::default();
    options.entry = entry.into();
    options.opt_level = 0;
    let program = LlvmFrontend::new(options)
        .translate(MEMORY_RUNS.as_bytes())
        .unwrap_or_else(|error| panic!("{entry} lowers: {error}"));
    let bytes = Program::encoded(&program)
        .expect("the program carries its own encoding")
        .to_vec();
    let view = decode_container(&bytes).expect("the container decodes");
    let sections =
        decode_sections(view.payload()).expect("the section table decodes");
    let mut spelled = Vec::new();
    let mut held = String::new();
    for section in sections {
        let Ok(image) = executable::decode(&section) else {
            continue;
        };
        for function in image.functions() {
            if function.name() != body {
                continue;
            }
            for instruction in function.instructions() {
                spelled.push(instruction.opcode());
                held.push_str(&format!("  {:?}", instruction.opcode()));
                for operand in instruction.operands() {
                    held.push_str(&format!(" {operand:02x}"));
                }
                held.push('\n');
            }
        }
    }
    (spelled, held)
}

/// Each of the five counted runs is one row, and the body around it calls
/// nothing and transfers nowhere.
#[test]
fn each_counted_run_is_one_row_and_nothing_else() {
    let mut apart = Vec::new();
    let mut lengths = Vec::new();
    for run in RUNS {
        let (spelled, held) = rows(run.body, run.body);
        let named = spelled.iter().filter(|row| **row == run.row).count();
        let calling = spelled.iter().filter(|row| calls(**row)).count();
        let transferring =
            spelled.iter().filter(|row| transfers(**row)).count();
        lengths.push(format!(
            "{}\t{} steps\t{named} {:?}\t{calling} calling\t{transferring} \
             transferring",
            run.body,
            spelled.len(),
            run.row
        ));
        if named != 1 {
            apart.push(format!(
                "{} carries {named} {:?} where it is to carry one:\n{held}",
                run.body, run.row
            ));
        }
        if calling != 0 {
            apart.push(format!(
                "{} hands its run to {calling} call(s), so the run is a \
                 helper's and not the machine's:\n{held}",
                run.body
            ));
        }
        if transferring != 0 {
            apart.push(format!(
                "{} spells {transferring} transfer(s), so the run may be a \
                 loop:\n{held}",
                run.body
            ));
        }
    }
    assert!(
        apart.is_empty(),
        "{} of {} counted runs are not spelled as one row:\n{}\n\nwhat each \
         body is spelled as:\n{}",
        apart.len(),
        RUNS.len(),
        apart.join("\n"),
        lengths.join("\n")
    );
}

#[test]
fn rust_core_memory_intrinsics_are_counted_runs() {
    assert!(names_memory_move(
        "_RNvNtNtCscC7baP7HoXh_4core7polyasm6memory11memory_move"
    ));
    assert!(names_memory_set(
        "_RNvNtNtCscC7baP7HoXh_4core7polyasm6memory10memory_set"
    ));
    assert!(names_memory_compare(
        "_RNvNtNtCscC7baP7HoXh_4core7polyasm6memory14memory_compare"
    ));
}
