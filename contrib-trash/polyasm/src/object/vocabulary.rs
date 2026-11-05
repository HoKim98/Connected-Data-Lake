//! The interchange opcode bytes and the PolyASM opcodes they are.
//!
//! The compiler lowers through Pulley, and every Pulley opcode is a PolyASM
//! opcode at a fixed distance: the one-byte space starts at
//! [`OPCODE_BASE`](crate::consts::object::OPCODE_BASE) and the escaped
//! space continues it. The compiler assembles a closed atomic helper from
//! these bytes and the reframe takes them apart again, so both read this one
//! mapping.

use alloc::{format, string::String, vec::Vec};
use polyasm_format::executable::{AtomicOperation, AtomicSpelling, Opcode};

pub use crate::consts::object::ESCAPE as INTERCHANGE_ESCAPE;
use crate::consts::object::{
    ESCAPE_BASE, OPCODE_BASE,
    atomic::{
        ARGUMENTS, FENCE_SUFFIX, OPERATION_NAMES, PREFIX, SPELLING_NAMES,
    },
};

/// Names the PolyASM opcode one unescaped interchange opcode byte is.
pub fn interchange_opcode(byte: u8) -> Option<Opcode> {
    Opcode::from_tag(OPCODE_BASE + u16::from(byte))
}

/// Names the unescaped interchange opcode byte one PolyASM opcode is emitted
/// as.
///
/// The exact inverse of [`interchange_opcode`] over the one-byte space,
/// which ends where the escaped space begins: an opcode from the escape byte
/// on answers `None`.
pub fn interchange_byte(opcode: Opcode) -> Option<u8> {
    u8::try_from(opcode.tag().checked_sub(OPCODE_BASE)?)
        .ok()
        .filter(|byte| *byte < INTERCHANGE_ESCAPE)
}

/// Names the PolyASM opcode one interchange escape payload is.
pub fn interchange_escaped_opcode(payload: u16) -> Option<Opcode> {
    Opcode::from_tag(ESCAPE_BASE.checked_add(payload)?)
}

/// Names the interchange escape payload one PolyASM opcode is emitted as.
///
/// The exact inverse of [`interchange_escaped_opcode`], so an opcode the
/// compiler assembles for itself decodes back to the same opcode.
pub fn interchange_escape_payload(opcode: Opcode) -> Option<u16> {
    opcode.tag().checked_sub(ESCAPE_BASE)
}

/// One closed helper whose whole body is a single PolyASM atomic instruction.
///
/// The compiler's Cranelift lane selects zero atomic instructions, so the
/// compiler rewrites every atomic of a function into a call of one of these
/// helpers and defines each helper from [`ClosedAtomic::body`]. The reserved
/// symbol [`ClosedAtomic::name`] spells and [`ClosedAtomic::named`] reads is
/// the one statement of which helper a call reaches, and the opcode of each
/// operation-and-spelling pair is the row `polyasm-format` declares for it.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ClosedAtomic {
    /// One atomic memory access.
    Access(AtomicOperation, AtomicSpelling),
    /// The atomic fence.
    Fence,
}

impl ClosedAtomic {
    /// Answers the reserved symbol this helper is defined under.
    pub fn name(self) -> String {
        match self {
            Self::Access(operation, spelling) => format!(
                "{PREFIX}{}_{}",
                operation_name(operation),
                spelling_name(spelling)
            ),
            Self::Fence => format!("{PREFIX}{FENCE_SUFFIX}"),
        }
    }

    /// Answers the helper one reserved symbol names, or `None` for a symbol
    /// outside the namespace.
    pub fn named(name: &str) -> Option<Self> {
        let suffix = name.strip_prefix(PREFIX)?;
        if suffix == FENCE_SUFFIX {
            return Some(Self::Fence);
        }
        let (operation, spelling) = suffix.rsplit_once('_')?;
        Some(Self::Access(
            named_operation(operation)?,
            named_spelling(spelling)?,
        ))
    }

    /// Answers the PolyASM row this helper's one instruction is.
    ///
    /// # Errors
    ///
    /// Answers `Err` where the registry declares zero rows for the pair.
    pub fn opcode(self) -> Result<Opcode, String> {
        let (operation, spelling) = match self {
            Self::Access(operation, spelling) => (operation, spelling),
            Self::Fence => return Ok(Opcode::AtomicFence),
        };
        Opcode::EVERY
            .into_iter()
            .find(|opcode| {
                AtomicOperation::from_opcode(*opcode) == Some(operation)
                    && AtomicSpelling::from_opcode(*opcode) == Some(spelling)
            })
            .ok_or_else(|| {
                format!(
                    "the PolyASM registry declares zero atomic rows for {operation:?} at {spelling:?}"
                )
            })
    }

    /// Assembles this helper's whole body as interchange instruction bytes.
    ///
    /// The body is one PolyASM atomic and a return, and every Cranelift
    /// graph lacks a spelling for the first of those, so the compiler emits
    /// the bytes themselves, in the input ISA's escape encoding: the body
    /// reaches the image through the same buffer every Cranelift-compiled
    /// function does, and the reframe takes it apart with the same walk.
    ///
    /// # Errors
    ///
    /// Answers `Err` where the registry declares zero rows for the pair.
    pub fn body(self) -> Result<Vec<u8>, String> {
        let opcode = self.opcode()?;
        let operands = match self {
            Self::Fence => Vec::new(),
            Self::Access(operation, _) => access_operands(operation),
        };
        let payload = interchange_escape_payload(opcode).ok_or_else(|| {
            format!("{opcode:?} lies outside the interchange's escaped space")
        })?;
        let ret = interchange_byte(Opcode::Ret).ok_or_else(|| {
            String::from("`ret` lies outside the interchange's one-byte space")
        })?;
        let mut code = Vec::with_capacity(4 + operands.len());
        code.push(INTERCHANGE_ESCAPE);
        code.extend_from_slice(&payload.to_le_bytes());
        code.extend_from_slice(&operands);
        code.push(ret);
        Ok(code)
    }
}

fn operation_name(operation: AtomicOperation) -> &'static str {
    OPERATION_NAMES
        .iter()
        .find_map(|(named, name)| (*named == operation).then_some(*name))
        .unwrap_or_default()
}

fn named_operation(name: &str) -> Option<AtomicOperation> {
    OPERATION_NAMES
        .iter()
        .find_map(|(operation, named)| (*named == name).then_some(*operation))
}

fn spelling_name(spelling: AtomicSpelling) -> &'static str {
    SPELLING_NAMES
        .iter()
        .find_map(|(named, name)| (*named == spelling).then_some(*name))
        .unwrap_or_default()
}

fn named_spelling(name: &str) -> Option<AtomicSpelling> {
    SPELLING_NAMES
        .iter()
        .find_map(|(spelling, named)| (*named == name).then_some(*spelling))
}

/// Spells one atomic access's operands in the order the executable ISA
/// reads.
///
/// A destination register where the operation names one, then the base
/// register and a signed thirty-two-bit displacement, then a source register
/// where the operation names one. The operation itself answers whether each
/// of the two optional registers is present, so the emitted length is the
/// one the decoder computes from the same two answers.
fn access_operands(operation: AtomicOperation) -> Vec<u8> {
    // A compare-and-swap takes its expected value first, because that operand
    // is also its destination, so its address arrives one register later and
    // its replacement value one later still. Every other shape is handed its
    // address first.
    let (base, source) = match operation {
        AtomicOperation::CompareAndSwap => (ARGUMENTS[1], ARGUMENTS[2]),
        _ => (ARGUMENTS[0], ARGUMENTS[1]),
    };
    let mut operands = Vec::with_capacity(7);
    if operation != AtomicOperation::Store {
        operands.push(ARGUMENTS[0]);
    }
    operands.push(base);
    // A helper accesses exactly the address it was handed, so it displaces by
    // zero; the displacement is still spelled because the operand schema
    // carries it whatever its value.
    operands.extend_from_slice(&0_i32.to_le_bytes());
    if operation != AtomicOperation::Load {
        operands.push(source);
    }
    operands
}
