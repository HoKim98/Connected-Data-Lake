//! What a record becomes on the machine this host is.
//!
//! This host runs PolyASM by interpreting it, so what a lowering directive
//! becomes here is one entry of the flat step table an interpreting machine
//! fetches from. `polytime-portable` builds that table on a heap; this one
//! writes it into the caller's slice, sixteen bytes at a time, because a
//! machine may be hardware and hardware has no heap.
//!
//! The encoding is this machine's own and nothing else reads it as
//! authority: the PolyASM a record came from stays the only wire format,
//! and every constant of that format is imported rather than restated.

use ::polytime_core::Result;
use ::wasm_direct_core::error::{bail, error};

pub use crate::consts::STEP_BYTES;

/// Which step one entry of the table is.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum StepKind {
    /// A constant was placed in a register.
    Const = 1,
    /// One register's value was placed in another.
    Move = 2,
    /// An arithmetic or logical step, `aux` naming the PolyASM opcode.
    Binary = 3,
    /// A load, `aux` naming the PolyASM opcode it came from.
    Load = 4,
    /// A store, `aux` naming the PolyASM opcode it came from.
    Store = 5,
    /// An unconditional transfer to `immediate`.
    Jump = 6,
    /// A transfer to `immediate` taken when the comparison `aux` names
    /// holds of `left` and `right`.
    Branch = 7,
    /// A call of the record `immediate` names.
    Call = 8,
    /// A call of whatever record `left` names.
    CallIndirect = 9,
    /// A host call of the ordinal `aux` names.
    HostCall = 10,
    /// The frame opened by `immediate` bytes.
    FrameOpen = 11,
    /// The frame closed by `immediate` bytes.
    FrameClose = 12,
    /// A return from the record.
    Return = 13,
    /// A unary step, `aux` naming the PolyASM opcode.
    Unary = 14,
    /// A bulk memory step, `aux` naming the helper.
    Memory = 15,
    /// A vector step, `aux` naming the PolyASM opcode.
    Vector = 16,
    /// An atomic step, `aux` naming the PolyASM opcode.
    Atomic = 17,
    /// The refusal a guard decided on, `aux` naming its kind.
    Trap = 18,
    /// The frame pointer was placed in a register.
    FramePointer = 19,
    /// An arithmetic step whose right operand is the `immediate`, `aux`
    /// naming the PolyASM opcode.
    BinaryConstant = 20,
}

impl StepKind {
    /// Reads one step kind.
    pub const fn from_byte(value: u8) -> Option<Self> {
        Some(match value {
            1 => Self::Const,
            2 => Self::Move,
            3 => Self::Binary,
            4 => Self::Load,
            5 => Self::Store,
            6 => Self::Jump,
            7 => Self::Branch,
            8 => Self::Call,
            9 => Self::CallIndirect,
            10 => Self::HostCall,
            11 => Self::FrameOpen,
            12 => Self::FrameClose,
            13 => Self::Return,
            14 => Self::Unary,
            15 => Self::Memory,
            16 => Self::Vector,
            17 => Self::Atomic,
            18 => Self::Trap,
            19 => Self::FramePointer,
            20 => Self::BinaryConstant,
            _ => return None,
        })
    }
}

/// One entry of the emitted step table.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Step {
    /// The width, opcode or ordinal the step carries, by kind.
    pub aux: u32,
    /// The value, target or byte count the step carries, by kind.
    pub immediate: u64,
    /// The register a step answers into.
    pub into: u8,
    /// The kind of step this is.
    pub kind: StepKind,
    /// The first register a step reads.
    pub left: u8,
    /// The second register a step reads.
    pub right: u8,
}

impl Step {
    /// Names one step.
    #[inline]
    pub const fn new(
        kind: StepKind,
        into: u8,
        left: u8,
        right: u8,
        aux: u32,
        immediate: u64,
    ) -> Self {
        Self {
            aux,
            immediate,
            into,
            kind,
            left,
            right,
        }
    }

    /// Writes this step into `code` and answers what it took.
    pub fn write(&self, code: &mut [u8]) -> Result<usize> {
        let cell = code.get_mut(..STEP_BYTES).ok_or_else(|| {
            error!(StorageFull, "the code buffer holds no further step")
        })?;
        cell[0] = self.kind as u8;
        cell[1] = self.into;
        cell[2] = self.left;
        cell[3] = self.right;
        cell[4..8].copy_from_slice(&self.aux.to_le_bytes());
        cell[8..STEP_BYTES].copy_from_slice(&self.immediate.to_le_bytes());
        Ok(STEP_BYTES)
    }

    /// Reads the step one table entry carries.
    pub fn read(code: &[u8]) -> Result<Self> {
        let cell = code.get(..STEP_BYTES).ok_or_else(|| {
            error!(InvalidData, "the table ends inside a step")
        })?;
        let Some(kind) = StepKind::from_byte(cell[0]) else {
            bail!(InvalidData, "no step is spelled {}", cell[0])
        };
        let Ok(aux) = <[u8; 4]>::try_from(&cell[4..8]) else {
            bail!(InvalidData, "a step carries no width")
        };
        let Ok(immediate) = <[u8; 8]>::try_from(&cell[8..STEP_BYTES]) else {
            bail!(InvalidData, "a step carries no immediate")
        };
        Ok(Self {
            aux: u32::from_le_bytes(aux),
            immediate: u64::from_le_bytes(immediate),
            into: cell[1],
            kind,
            left: cell[2],
            right: cell[3],
        })
    }

    /// Answers the step one table entry holds, counting from the first.
    pub fn at(code: &[u8], index: usize) -> Result<Self> {
        let start = index.checked_mul(STEP_BYTES).ok_or_else(|| {
            error!(InvalidInput, "the table has no step {index}")
        })?;
        let rest = code.get(start..).ok_or_else(|| {
            error!(InvalidInput, "the table has no step {index}")
        })?;
        Self::read(rest)
    }
}
