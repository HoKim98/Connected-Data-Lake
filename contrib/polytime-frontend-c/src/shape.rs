//! What one lowering is, read without running anything.
//!
//! A test that only asserted a program runs correctly would pass on a
//! lowering that took a frame for a leaf, spilled a register that is never
//! live, or turned a `switch` into a chain a thousand comparisons long.
//! These counts are what makes those assertions writable: they are read
//! straight off [`::polyasm_format::ir::Program`], so they say what a
//! machine will be handed rather than what this crate believes it built.

use ::polyasm_format::{
    executable::Opcode,
    ir::{Program, Site},
    operands::OpCode,
};

/// What one record, or one whole program, is.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Shape {
    /// How many steps are emitted.
    pub steps: u32,

    /// How many of them do nothing.
    ///
    /// A prologue step that is unnecessary is one of these, so
    /// a test that insists a leaf takes no frame reads this rather than
    /// guessing at an absence.
    pub nops: u32,

    /// How many read guest memory.
    pub loads: u32,

    /// How many write guest memory.
    pub stores: u32,

    /// How many transfer control within the record.
    pub transfers: u32,

    /// How many reach another record or a host operation.
    pub calls: u32,

    /// How many host-owned ePipe commands are launched directly.
    pub epipe_run_host: u32,

    /// How many times the current runtime work identifier is read.
    pub runtime_work_reads: u32,

    /// How many runtime work identifiers are aborted.
    pub runtime_work_aborts: u32,

    /// How many named runtime work identifiers are woken.
    pub runtime_work_wakes: u32,

    /// How many times the current runtime work is woken.
    pub runtime_work_wakes_current: u32,

    /// How many carry a jump table.
    pub tables: u32,

    /// How many bytes of frame the record allocates.
    pub frame: u32,
}

impl Shape {
    /// Reads what one record is.
    ///
    /// The program arrives by `impl Program` rather than behind a `dyn`, so
    /// a caller reading the shape of a program it built pays no vtable and
    /// the whole read monomorphises into that program's own accessors.
    #[must_use]
    pub fn of(program: &impl Program, record: u32) -> Self {
        let mut shape = Self::default();
        let steps = program.length(record);
        shape.steps = steps;
        for index in 0..steps {
            let Some(step) = program.at(Site { record, index }) else {
                continue;
            };
            let opcode = step.opcode();
            match opcode {
                Opcode::Nop => shape.nops += 1,
                Opcode::StackAlloc32 => {
                    if let OpCode::StackAlloc32(operands) = step {
                        shape.frame = operands.word;
                    }
                }
                Opcode::Call
                | Opcode::Call1
                | Opcode::Call2
                | Opcode::Call3
                | Opcode::Call4
                | ::polyasm_format::operator_rows!()
                | Opcode::CallIndirect
                | Opcode::CallIndirectHost => shape.calls += 1,
                Opcode::EpipeRunHost => shape.epipe_run_host += 1,
                Opcode::RuntimeWorkRead => shape.runtime_work_reads += 1,
                Opcode::RuntimeWorkAbort => shape.runtime_work_aborts += 1,
                Opcode::RuntimeWorkWake => shape.runtime_work_wakes += 1,
                Opcode::RuntimeWorkWakeCurrent => {
                    shape.runtime_work_wakes_current += 1;
                }
                _ => {}
            }
            if ::polyasm_format::transfer::branches(opcode)
                || ::polyasm_format::transfer::steps_and_branches(opcode)
                || matches!(opcode, Opcode::Jump | Opcode::BrTable32)
            {
                shape.transfers += 1;
            }
            if matches!(step, OpCode::BrTable32(operands) if !operands.arms.is_empty())
            {
                shape.tables += 1;
            }
            if reads(opcode) {
                shape.loads += 1;
            }
            if writes(opcode) {
                shape.stores += 1;
            }
        }
        shape
    }

    /// Reads what a whole program is.
    ///
    /// The frame is the widest any one record takes, because a sum of frames
    /// is a figure no run ever occupies.
    #[must_use]
    pub fn total(program: &impl Program) -> Self {
        let mut total = Self::default();
        for record in 0..program.records() {
            let shape = Self::of(program, record);
            total.steps += shape.steps;
            total.nops += shape.nops;
            total.loads += shape.loads;
            total.stores += shape.stores;
            total.transfers += shape.transfers;
            total.calls += shape.calls;
            total.epipe_run_host += shape.epipe_run_host;
            total.runtime_work_reads += shape.runtime_work_reads;
            total.runtime_work_aborts += shape.runtime_work_aborts;
            total.runtime_work_wakes += shape.runtime_work_wakes;
            total.runtime_work_wakes_current +=
                shape.runtime_work_wakes_current;
            total.tables += shape.tables;
            total.frame = total.frame.max(shape.frame);
        }
        total
    }
}

/// Answers whether one opcode reads guest memory.
#[must_use]
pub const fn reads(opcode: Opcode) -> bool {
    matches!(
        opcode,
        Opcode::XLoad8U32O32
            | Opcode::XLoad8S32O32
            | Opcode::XLoad16LeU32O32
            | Opcode::XLoad16LeS32O32
            | Opcode::XLoad32LeO32
            | Opcode::XLoad64LeO32
            | Opcode::Fload32LeO32
            | Opcode::Fload64LeO32
    )
}

/// Answers whether one opcode writes guest memory.
#[must_use]
pub const fn writes(opcode: Opcode) -> bool {
    matches!(
        opcode,
        Opcode::XStore8O32
            | Opcode::XStore16LeO32
            | Opcode::XStore32LeO32
            | Opcode::XStore64LeO32
            | Opcode::Fstore32LeO32
            | Opcode::Fstore64LeO32
    )
}
