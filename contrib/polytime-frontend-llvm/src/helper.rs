//! The memory helpers an image has to carry itself.
//!
//! LLVM spells a bulk move as an intrinsic and never gives it a body, so a
//! module that copies memory arrives naming an operation nothing defines. The
//! loader knows these four by name and may run them faster than their text,
//! but it will only do so for a record that exists, so the record is built
//! here rather than imported from a host that does not offer it.

use ::polyasm_format::executable::Opcode;
use ::polytime_core::Result;
use ::polytime_machine_polyasm::Body;
use ::wasm_direct_core::error::bail;

use crate::options::LlvmFrontendOptions;

/// The four bulk memory operations a PolyASM image may define for itself.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Helper {
    /// A forward copy of non-overlapping bytes.
    Copy,
    /// A copy that is correct when the two ranges overlap.
    Move,
    /// A comparison answering the first difference's sign.
    Compare,
    /// A fill with one repeated byte.
    Set,
}

impl Helper {
    /// Every helper an image may define, so neither list can be the short one.
    #[inline]
    pub const fn all() -> [Self; 4] {
        [Self::Copy, Self::Move, Self::Compare, Self::Set]
    }

    /// Answers the helper one record name is, when it is one.
    ///
    /// Derived from [`Helper::symbol`] rather than written out again, so the
    /// two directions cannot disagree about what a helper is called.
    #[inline]
    pub fn named(name: &str) -> Option<Self> {
        Self::all().into_iter().find(|held| held.symbol() == name)
    }

    /// Answers the record name this helper is reached by.
    pub const fn symbol(self) -> &'static str {
        match self {
            Self::Copy => "__polyasm_internal_memcpy",
            Self::Move => "__polyasm_internal_memmove",
            Self::Compare => "__polyasm_internal_memcmp",
            Self::Set => "__polyasm_internal_memset",
        }
    }

    /// Whether this helper answers a value.
    #[inline]
    pub const fn returns(self) -> bool {
        matches!(self, Self::Compare)
    }
}

/// Three registers above the argument window that a helper may work in.
fn scratch(options: &LlvmFrontendOptions) -> Result<[u8; 3]> {
    let mut taken = [0_u8; 3];
    let mut filled = 0;
    let mut register = options.first_allocatable();
    while filled < taken.len() && register < options.registers {
        if usize::from(register) != STACK_POINTER {
            let Some(slot) = taken.get_mut(filled) else {
                break;
            };
            *slot = register;
            filled += 1;
        }
        register += 1;
    }
    if filled != taken.len() {
        bail!(OutOfMemory, "a memory helper has no registers to work in");
    }
    Ok(taken)
}

use ::polytime_core::portable::abi::STACK_POINTER;

/// Builds one helper's body.
///
/// Every helper takes its arguments in the leading registers the calling
/// convention names, walks one byte at a time, and touches no frame, so none
/// of them can call anything or outlive their own registers.
pub fn body(helper: Helper, options: &LlvmFrontendOptions) -> Result<Body> {
    let [flag, byte, other] = scratch(options)?;
    let mut body = Body::new(options.operand_offset);
    let zero = other;
    body.constant32(zero, 0)?;
    match helper {
        Helper::Copy => walk(&mut body, flag, byte, zero, Step::Copy)?,
        Helper::Set => walk(&mut body, flag, byte, zero, Step::Set)?,
        Helper::Compare => walk(&mut body, flag, byte, zero, Step::Compare)?,
        Helper::Move => overlapping(&mut body, flag, byte, zero)?,
    }
    Ok(body)
}

/// What one pass of the byte loop does.
#[derive(Copy, Clone, PartialEq, Eq)]
enum Step {
    Compare,
    Copy,
    Set,
}

/// Emits a forward byte loop over `length` in register two.
fn walk(
    body: &mut Body,
    flag: u8,
    byte: u8,
    zero: u8,
    step: Step,
) -> Result<()> {
    let again = body.label();
    let done = body.label();
    let differs = body.label();
    body.bind(again)?;
    body.packed(Opcode::Xeq64, flag, 2, zero)?;
    body.branch(Opcode::BrIf, flag, done)?;
    match step {
        Step::Copy => {
            body.load(Opcode::XLoad8U32O32, byte, 1, 0)?;
            body.store(Opcode::XStore8O32, 0, 0, byte)?;
            body.binary_byte(Opcode::Xadd64U8, 1, 1, 1)?;
        }
        Step::Set => {
            body.store(Opcode::XStore8O32, 0, 0, 1)?;
        }
        Step::Compare => {
            body.load(Opcode::XLoad8U32O32, byte, 0, 0)?;
            body.load(Opcode::XLoad8U32O32, flag, 1, 0)?;
            body.packed(Opcode::Xneq32, flag, byte, flag)?;
            body.branch(Opcode::BrIf, flag, differs)?;
            body.binary_byte(Opcode::Xadd64U8, 1, 1, 1)?;
        }
    }
    body.binary_byte(Opcode::Xadd64U8, 0, 0, 1)?;
    body.binary_byte(Opcode::Xsub64U8, 2, 2, 1)?;
    body.jump(Opcode::Jump, again)?;
    body.bind(differs)?;
    if step == Step::Compare {
        body.load(Opcode::XLoad8U32O32, byte, 0, 0)?;
        body.load(Opcode::XLoad8U32O32, flag, 1, 0)?;
        body.packed(Opcode::Xsub32, 0, byte, flag)?;
        body.nullary(Opcode::Ret)?;
    }
    body.bind(done)?;
    if step == Step::Compare {
        body.binary(Opcode::Xmov, 0, zero)?;
    }
    body.nullary(Opcode::Ret)
}

/// Emits a copy that stays correct when the two ranges overlap.
///
/// Walking forward is only safe when the destination starts below the source;
/// otherwise the copy would read bytes it has already written, so the other
/// direction gets a loop of its own.
fn overlapping(body: &mut Body, flag: u8, byte: u8, zero: u8) -> Result<()> {
    let backward = body.label();
    let ascending = body.label();
    let descending = body.label();
    let done = body.label();
    body.packed(Opcode::Xult64, flag, 0, 1)?;
    body.branch(Opcode::BrIf, flag, ascending)?;
    body.jump(Opcode::Jump, backward)?;

    body.bind(ascending)?;
    body.packed(Opcode::Xeq64, flag, 2, zero)?;
    body.branch(Opcode::BrIf, flag, done)?;
    body.load(Opcode::XLoad8U32O32, byte, 1, 0)?;
    body.store(Opcode::XStore8O32, 0, 0, byte)?;
    body.binary_byte(Opcode::Xadd64U8, 0, 0, 1)?;
    body.binary_byte(Opcode::Xadd64U8, 1, 1, 1)?;
    body.binary_byte(Opcode::Xsub64U8, 2, 2, 1)?;
    body.jump(Opcode::Jump, ascending)?;

    body.bind(backward)?;
    body.packed(Opcode::Xadd64, 0, 0, 2)?;
    body.packed(Opcode::Xadd64, 1, 1, 2)?;
    body.bind(descending)?;
    body.packed(Opcode::Xeq64, flag, 2, zero)?;
    body.branch(Opcode::BrIf, flag, done)?;
    body.binary_byte(Opcode::Xsub64U8, 0, 0, 1)?;
    body.binary_byte(Opcode::Xsub64U8, 1, 1, 1)?;
    body.binary_byte(Opcode::Xsub64U8, 2, 2, 1)?;
    body.load(Opcode::XLoad8U32O32, byte, 1, 0)?;
    body.store(Opcode::XStore8O32, 0, 0, byte)?;
    body.jump(Opcode::Jump, descending)?;

    body.bind(done)?;
    body.nullary(Opcode::Ret)
}
