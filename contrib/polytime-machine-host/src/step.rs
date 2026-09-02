//! What a record becomes on the machine this host is.
//!
//! This host runs PolyASM by interpreting it, so what a lowering directive
//! becomes here is one entry of the flat step table an interpreting machine
//! fetches from. `polytime-portable` builds that table on a heap; this one
//! writes it into the caller's slice, sixteen bytes at a time, because a
//! machine can be hardware and hardware has no heap.
//!
//! The encoding is this machine's own and nothing else reads it as
//! authority: the PolyASM a record came from stays the only wire format,
//! and every constant of that format is imported rather than restated.

use ::polytime_core::Result;
use ::wasm_direct_core::error::{bail, error};

pub use crate::consts::STEP_BYTES;

/// Which step one entry of the table is.
///
/// `#[repr(u8)]` because a step kind is written into the table's first byte,
/// and the two ways across come from `num_enum` rather than from matches
/// written here: [`Into`] leaves the enum and [`TryFrom`] enters it, answering
/// the byte that names no step. Two hand-written tables stood beside these
/// twenty discriminants and said the same thing three times over, so a step
/// added to one of them would be missing from the others without a
/// word.
#[derive(
    Copy,
    Clone,
    Debug,
    PartialEq,
    Eq,
    ::num_enum::IntoPrimitive,
    ::num_enum::TryFromPrimitive,
)]
#[repr(u8)]
pub enum StepKind {
    /// A constant is placed in a register.
    Const = 1,
    /// One register's value is placed in another.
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
    /// The frame pointer is placed in a register.
    FramePointer = 19,
    /// An arithmetic step whose right operand is the `immediate`, `aux`
    /// naming the PolyASM opcode.
    BinaryConstant = 20,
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
    ///
    /// The entry is built as one fixed-width array and copied whole, so the
    /// arity of the spelling and [`STEP_BYTES`] are checked against each other
    /// by the compiler rather than by a bound test at each field.
    pub fn write(&self, code: &mut [u8]) -> Result<usize> {
        let [aux_0, aux_1, aux_2, aux_3] = self.aux.to_le_bytes();
        let [
            immediate_0,
            immediate_1,
            immediate_2,
            immediate_3,
            immediate_4,
            immediate_5,
            immediate_6,
            immediate_7,
        ] = self.immediate.to_le_bytes();
        let entry: [u8; STEP_BYTES] = [
            self.kind.into(),
            self.into,
            self.left,
            self.right,
            aux_0,
            aux_1,
            aux_2,
            aux_3,
            immediate_0,
            immediate_1,
            immediate_2,
            immediate_3,
            immediate_4,
            immediate_5,
            immediate_6,
            immediate_7,
        ];
        let cell = code.get_mut(..STEP_BYTES).ok_or_else(|| {
            error!(StorageFull, "the code buffer holds no further step")
        })?;
        cell.copy_from_slice(&entry);
        Ok(STEP_BYTES)
    }

    /// Reads the step one table entry carries.
    pub fn read(code: &[u8]) -> Result<Self> {
        let entry: [u8; STEP_BYTES] = code
            .get(..STEP_BYTES)
            .and_then(|cell| <[u8; STEP_BYTES]>::try_from(cell).ok())
            .ok_or_else(|| {
                error!(InvalidData, "the table ends inside a step")
            })?;
        let [
            spelling,
            into,
            left,
            right,
            aux_0,
            aux_1,
            aux_2,
            aux_3,
            immediate_0,
            immediate_1,
            immediate_2,
            immediate_3,
            immediate_4,
            immediate_5,
            immediate_6,
            immediate_7,
        ] = entry;
        let Ok(kind) = StepKind::try_from(spelling) else {
            bail!(InvalidData, "no step is spelled {spelling}")
        };
        Ok(Self {
            aux: u32::from_le_bytes([aux_0, aux_1, aux_2, aux_3]),
            immediate: u64::from_le_bytes([
                immediate_0,
                immediate_1,
                immediate_2,
                immediate_3,
                immediate_4,
                immediate_5,
                immediate_6,
                immediate_7,
            ]),
            into,
            kind,
            left,
            right,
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
