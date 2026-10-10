//! What the emitted PolyASM is.
//!
//! A reader that wants to know whether an optimization happened has two poor
//! choices and one good one. It times the code, which measures the machine
//! rather than the compiler; it reads the mid-end's own logs, which
//! measures the mid-end rather than what survived into the image; or it
//! reads the instructions that are actually emitted. This module is the third
//! one. Every count here is taken from the framed bytes of a record that is
//! already encoded, so everything it reports holds of the image itself.

use ::polyasm_format::executable::{Function, Image, Opcode};
use ::polytime_core::Result;
use ::wasm_direct_core::error::bail;

/// The properties one emitted record shows.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Shape {
    /// Branches whose target lies behind them, so one per loop kept a loop.
    pub back_edges: usize,
    /// Calls that name their record, needing zero addresses in a register.
    pub calls_direct: usize,
    /// Calls that jump through a register, which is what a trampoline is.
    pub calls_indirect: usize,
    /// Host-owned ePipe commands selected as their dedicated instruction.
    pub epipe_run_host: usize,
    /// Integer materializations.
    pub constants: usize,
    /// Branches whose target lies ahead of them.
    pub forward_branches: usize,
    /// Instructions that take, release or spill to a frame.
    pub frame_instructions: usize,
    /// Every instruction emitted.
    pub instructions: usize,
    /// Reads of guest memory.
    pub loads: usize,
    /// Register-to-register moves.
    pub moves: usize,
    /// Record-to-record references the image resolves.
    pub relocations: usize,
    /// Aborts of one named runtime work item.
    pub runtime_work_aborts: usize,
    /// Reads of the current runtime work identifier.
    pub runtime_work_reads: usize,
    /// Wakes of one named runtime work item.
    pub runtime_work_wakes: usize,
    /// Wakes of the current runtime work item.
    pub runtime_work_wakes_current: usize,
    /// Writes to guest memory.
    pub stores: usize,
    /// The record's virtual length.
    pub virtual_size: u32,
}

impl Shape {
    /// Reads two shapes as one, so a unit answers what its records did.
    pub fn merge(self, other: Self) -> Self {
        Self {
            back_edges: self.back_edges + other.back_edges,
            calls_direct: self.calls_direct + other.calls_direct,
            calls_indirect: self.calls_indirect + other.calls_indirect,
            epipe_run_host: self.epipe_run_host + other.epipe_run_host,
            constants: self.constants + other.constants,
            forward_branches: self.forward_branches + other.forward_branches,
            frame_instructions: self.frame_instructions
                + other.frame_instructions,
            instructions: self.instructions + other.instructions,
            loads: self.loads + other.loads,
            moves: self.moves + other.moves,
            relocations: self.relocations + other.relocations,
            runtime_work_aborts: self.runtime_work_aborts
                + other.runtime_work_aborts,
            runtime_work_reads: self.runtime_work_reads
                + other.runtime_work_reads,
            runtime_work_wakes: self.runtime_work_wakes
                + other.runtime_work_wakes,
            runtime_work_wakes_current: self.runtime_work_wakes_current
                + other.runtime_work_wakes_current,
            stores: self.stores + other.stores,
            virtual_size: self.virtual_size.saturating_add(other.virtual_size),
        }
    }

    /// Whether this record ever named the stack pointer.
    ///
    /// A frontend that raised every local into SSA leaves it unnamed, so this
    /// is the property that says a local stays out of every frame cell.
    #[inline]
    pub const fn takes_a_frame(&self) -> bool {
        self.frame_instructions != 0
    }

    /// Whether every call this record makes names the record it reaches.
    ///
    /// An indirect call is what a trampoline looks like once it is emitted:
    /// an address in a register and a jump through it.
    #[inline]
    pub const fn calls_are_direct(&self) -> bool {
        self.calls_indirect == 0
    }
}

const fn is_load(opcode: Opcode) -> bool {
    match ::polyasm_format::access::access(opcode) {
        Some(access) => matches!(
            access.direction,
            ::polyasm_format::access::Direction::Read
                | ::polyasm_format::access::Direction::ReadModifyWrite
        ),
        None => false,
    }
}

const fn is_store(opcode: Opcode) -> bool {
    match ::polyasm_format::access::access(opcode) {
        Some(access) => matches!(
            access.direction,
            ::polyasm_format::access::Direction::Write
                | ::polyasm_format::access::Direction::ReadModifyWrite
        ),
        None => false,
    }
}

const fn is_frame(opcode: Opcode) -> bool {
    matches!(
        opcode,
        Opcode::PushFrame
            | Opcode::PopFrame
            | Opcode::PushFrameSave
            | Opcode::PopFrameRestore
            | Opcode::StackAlloc32
            | Opcode::StackFree32
    )
}

const fn is_constant(opcode: Opcode) -> bool {
    matches!(
        opcode,
        Opcode::Xzero
            | Opcode::Xone
            | Opcode::Xconst8
            | Opcode::Xconst16
            | Opcode::Xconst32
            | Opcode::Xconst64
    )
}

const fn is_direct_call(opcode: Opcode) -> bool {
    matches!(
        opcode,
        Opcode::Call
            | Opcode::Call1
            | Opcode::Call2
            | Opcode::Call3
            | Opcode::Call4
            | ::polyasm_format::operator_rows!()
    )
}

const fn is_indirect_call(opcode: Opcode) -> bool {
    matches!(opcode, Opcode::CallIndirect | Opcode::CallIndirectHost)
}

const fn target_field(opcode: Opcode) -> Option<usize> {
    match opcode {
        Opcode::Jump | Opcode::Call => Some(0),
        Opcode::BrIf
        | Opcode::BrIfNot
        | Opcode::Call1
        | ::polyasm_format::operator_rows!() => Some(1),
        Opcode::Call2 => Some(2),
        Opcode::Call3 => Some(3),
        Opcode::Call4 => Some(4),
        _ => None,
    }
}

const fn is_branch(opcode: Opcode) -> bool {
    matches!(opcode, Opcode::Jump | Opcode::BrIf | Opcode::BrIfNot)
}

/// Reads what one emitted record is.
pub fn of(function: &Function) -> Result<Shape> {
    let mut shape = Shape {
        relocations: function.relocations().len(),
        virtual_size: function.code_size(),
        ..Shape::default()
    };
    for instruction in function.instructions() {
        let opcode = instruction.opcode();
        shape.instructions += 1;
        shape.loads += usize::from(is_load(opcode));
        shape.stores += usize::from(is_store(opcode));
        shape.frame_instructions += usize::from(is_frame(opcode));
        shape.constants += usize::from(is_constant(opcode));
        shape.calls_direct += usize::from(is_direct_call(opcode));
        shape.calls_indirect += usize::from(is_indirect_call(opcode));
        shape.epipe_run_host += usize::from(opcode == Opcode::EpipeRunHost);
        shape.runtime_work_reads +=
            usize::from(opcode == Opcode::RuntimeWorkRead);
        shape.runtime_work_aborts +=
            usize::from(opcode == Opcode::RuntimeWorkAbort);
        shape.runtime_work_wakes +=
            usize::from(opcode == Opcode::RuntimeWorkWake);
        shape.runtime_work_wakes_current +=
            usize::from(opcode == Opcode::RuntimeWorkWakeCurrent);
        shape.moves += usize::from(opcode == Opcode::Xmov);
        if is_branch(opcode)
            && let Some(field) = target_field(opcode)
        {
            let bytes = match instruction.operands().get(field..field + 4) {
                Some(bytes) => bytes,
                None => bail!(
                    InvalidData,
                    "a branch carries zero targets where its schema says one is"
                ),
            };
            let displacement = i32::from_le_bytes(match bytes.try_into() {
                Ok(bytes) => bytes,
                Err(_) => {
                    bail!(
                        InvalidData,
                        "a branch target spans other than four bytes"
                    )
                }
            });
            if displacement < 0 {
                shape.back_edges += 1;
            } else {
                shape.forward_branches += 1;
            }
        }
    }
    Ok(shape)
}

/// Reads what every record in one image is.
///
/// The answers are written into `shapes` in record order and the count
/// returned, so a caller with a fixed array asks with zero allocations.
#[::wasm_direct_core::tracing::instrument(
    name = "clif_read_shapes",
    level = Level::INFO,
    skip(image, shapes),
    err(Display),
)]
pub fn read(image: &Image, shapes: &mut [Shape]) -> Result<usize> {
    let functions = image.functions();
    if shapes.len() < functions.len() {
        bail!(
            InvalidInput,
            "the answer buffer holds fewer records than the image"
        )
    }
    for (slot, function) in shapes.iter_mut().zip(functions) {
        *slot = of(function)?;
    }
    Ok(functions.len())
}

/// Reads what a whole image is.
#[::wasm_direct_core::tracing::instrument(
    name = "clif_total_shape",
    level = Level::INFO,
    skip(image),
    err(Display),
)]
pub fn total(image: &Image) -> Result<Shape> {
    let mut shape = Shape::default();
    for function in image.functions() {
        shape = shape.merge(of(function)?);
    }
    Ok(shape)
}
