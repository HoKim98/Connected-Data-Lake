//! Which registers a frame save preserves, and which bit of a mask names each.
//!
//! `PushFrameSave` and `PopFrameRestore` each carry one word of bits beside
//! the frame extent [`crate::frame`] answers for. That word is a register-file
//! question: it names a bank of the integer file, one bit per register, and a
//! body that sets a bit is promising every caller that the register the bit
//! names holds on entry whatever it held on return.
//!
//! Two sides read the word and they have to read it the same way. A frontend
//! decides which registers it keeps a value in across a call and sets those
//! bits; a machine reads the bits back and writes the stores and the loads.
//! Both read one shared answer about where the bank begins and how
//! wide it is, so the answer is here, beside the frame directives that carry
//! the word, and is asked for rather than restated.
//!
//! # Who collects the promise
//!
//! The body that carries the word serves another body: its caller. A caller
//! seats a value in the bank because a call stands between the seating and
//! the reading; the callee's word is what makes that seat hold. So whether a
//! body makes a call of its own leaves what it owes as it stands: the
//! register file is one region every body of the image reads and writes, and
//! a bank register a body wrote is a bank register its caller lost unless the
//! word names it.
//!
//! A body that calls zero bodies is still somebody's callee. Reading the bank
//! as volatile there — on the ground that a register such a body holds survives
//! everything — answers the wrong question: it survives everything *for that
//! body*, and that body is what destroys it for the one above. A leaf wide
//! enough to reach the bank owes exactly what a body that calls owes, and
//! [`naming`] answers for both and asks zero questions about which it is.
//!
//! The only body that owes zero registers is the body that wrote zero bank
//! registers, and that is a fact about which registers it wrote rather than a
//! fact about which bodies it entered.
//!
//! # Why the bank is the upper half
//!
//! The low registers are where a call places its arguments
//! ([`INTEGER_ARGUMENT_REGISTERS`] of them) and where a lowering that
//! allocates upward reaches first. A bank carved out of those would collide
//! with argument placement in every body that makes a wide call. The upper
//! half stays clear of both, and it is exactly as wide as the mask a
//! `u32` operand carries, so the bank and the word that names it are the
//! same size and every bit of the word is spoken for.
//!
//! # Why the stack pointer stays out of it
//!
//! [`STACK_POINTER`] falls inside the upper half by number, but a body that
//! preserved it would restore the frame's own base out from under the release
//! that follows, so every body leaves it unnamed and [`naming`] answers
//! an absent bit for it.
//! That is the one hole in the bank, and it is a hole here rather than a rule
//! each frontend remembers.
//!
//! [`INTEGER_ARGUMENT_REGISTERS`]: crate::consts::INTEGER_ARGUMENT_REGISTERS

use crate::{
    consts::{STACK_POINTER, STACK_SLOT_BYTES},
    register::{Register, RegisterSet},
};

/// The first register of the bank a frame save preserves.
///
/// Half the file up, so the bank is the upper half and the argument registers
/// and the low working registers are the lower half. It is a **name** rather
/// than a number, taken out of [`Register::EVERY`] at the file's own half, so
/// the two readings below compare registers to registers rather than a
/// register to a count. A file with zero registers at its half answers an
/// absent bit, which leaves the bank empty and every bit of a mask idle.
#[inline]
const fn base() -> Option<Register> {
    let half = Register::WIDTH.wrapping_div(2);
    let mut at = 0_usize;
    while at < Register::WIDTH {
        if at == half {
            return Some(Register::EVERY[at]);
        }
        at = at.wrapping_add(1);
    }
    None
}

/// Answers which register one bit of a frame-save mask names.
///
/// The reading a machine does: it holds the word a step carried and asks, bit
/// by bit, which register the bit stands for. A bit outside the bank and the
/// bit that would fall on [`STACK_POINTER`] both answer an absent register, so
/// a machine that walks every bit of the word writes an access for exactly the
/// registers a body is allowed to have promised.
///
/// The answer is a [`Register`] rather than an index. A machine that reads a
/// bit out of the word is on its way to writing a store, and what a store names
/// is a register; a number would put the trip back through [`Register::named`]
/// in every machine, and this crate keeps that check at its one boundary.
#[inline]
#[must_use]
pub const fn named(bit: u32) -> Option<Register> {
    let Some(first) = base() else {
        return None;
    };
    let Ok(step) = u8::try_from(bit) else {
        return None;
    };
    let Some(number) = first.number().checked_add(step) else {
        return None;
    };
    let Some(register) = Register::named(number) else {
        return None;
    };
    if matches!(register, STACK_POINTER) {
        return None;
    }
    Some(register)
}

/// Answers which bit of a frame-save mask names one register.
///
/// The reading a frontend does: it has chosen a register to keep a value in
/// across a call and needs the bit that promises it. The answer is the bit's
/// value rather than its index, so a mask is built by combining answers
/// rather than by shifting a number the caller wrote down.
///
/// A register outside the bank's reach answers an absent bit, and that absence
/// is the whole of the statement "every body keeps its values across a call
/// elsewhere": zero bits stand for such a register, so a frontend
/// that asks before it seats a value seats it only where a call leaves it.
///
/// It takes a [`Register`], which is a register the format declares, so the
/// two ways to answer an absent bit are the bank's floor and [`STACK_POINTER`],
/// which are the two this module is about.
#[inline]
#[must_use]
pub const fn naming(register: Register) -> Option<u32> {
    let Some(first) = base() else {
        return None;
    };
    if register.number() < first.number() || matches!(register, STACK_POINTER) {
        return None;
    }
    let step = register.number().wrapping_sub(first.number());
    1_u32.checked_shl(u32::from(step))
}

/// Answers the mask that names every register a body is allowed to preserve.
///
/// What a body saves when it skips working out which of the bank it actually
/// used. Every bit [`naming`] answers for some register, and those bits alone,
/// so a machine reading it writes one access per register of the bank and keeps
/// clear of the stack pointer and of everything outside the file.
#[inline]
#[must_use]
pub const fn every() -> u32 {
    let mut mask = 0_u32;
    let mut at = 0_usize;
    while at < Register::WIDTH {
        if let Some(bit) = naming(Register::EVERY[at]) {
            mask |= bit;
        }
        at = at.wrapping_add(1);
    }
    mask
}

/// Answers which registers of the file one frame-save mask names, and
/// an absent answer for a mask naming a register outside the preservable bank.
///
/// **A mask differs from a register file word.** Bit zero of a mask names the
/// lowest register a body is allowed to preserve, and bit zero of a
/// [`RegisterSet`] names `R0`; the two are the
/// same thirty-two bits meaning two different things, and a reader that
/// hands one where the other is expected names fifteen registers it left
/// unmeant and stays silent. That is a swap every type misses while the mask
/// travels as a `u32`, so this is the one crossing between them.
///
/// It is what a stage above asks when it needs the registers themselves
/// rather than the bits: a walk that prices a frame reads [`counted`], a
/// walk that writes the accesses reads [`named`] bit by bit, and a walk that
/// has to know **which registers a frame row reads and writes while its
/// operands leave them unnamed** reads this. `PushFrameSave` and
/// `PopFrameRestore` declare zero register slots — [`crate::bank::banks`]
/// answers an empty list for both — so a reader deriving their register traffic
/// from the operand schema alone derives an empty set, and every register the
/// pair touches is invisible to it.
///
/// The absence is [`preservable`]'s: a mask with a bit standing outside the
/// registers is a mask every machine leaves idle, and answering the registers
/// it does name would hand a caller a set short by the bit it left unspelled.
#[inline]
#[must_use]
pub const fn banked(mask: u32) -> Option<RegisterSet> {
    if !preservable(mask) {
        return None;
    }
    let mut set = RegisterSet::EMPTY;
    let mut bit = 0_u32;
    while bit < u32::BITS {
        let Some(flag) = 1_u32.checked_shl(bit) else {
            return None;
        };
        if mask & flag == flag {
            let Some(register) = named(bit) else {
                return None;
            };
            set = set.with(register);
        }
        bit = bit.wrapping_add(1);
    }
    Some(set)
}

/// Answers whether one mask names only registers a body is allowed to
/// preserve.
///
/// A mask with a bit [`named`] answers an absent register for is a mask every
/// machine leaves idle: the bit stands outside the registers, so the machine
/// has zero values to store and zero to load, and a machine that skipped it
/// silently would let a frontend's mistake through. This is what a reader asks
/// before it acts.
#[inline]
#[must_use]
pub const fn preservable(mask: u32) -> bool {
    mask & !every() == 0
}

/// Answers the operand word one frame-save row carries, and an absent word for
/// a frame or a bank too wide for the word.
///
/// `PushFrameSave` and `PopFrameRestore` declare one unsigned word and read it
/// as two halves: the low half is the frame extent the row reserves or
/// releases, and the high half is the bank it preserves. Every other row under
/// that schema declares an extent alone and reads the whole word as one
/// number, which is why the halving is stated here, beside the bank, rather
/// than where the schema is declared.
///
/// A frontend that wrote the mask into the word itself put the bank where the
/// extent is read and reserved forty-nine thousand bytes of frame it left
/// unrequested, which every machine then subtracted from the stack pointer
/// in silence. So the word is asked for rather than assembled, and an
/// extent too wide for its half answers an absent word rather than folding into
/// the bank above it.
#[inline]
#[must_use]
pub const fn carried(save: FrameSave) -> Option<u32> {
    let FrameSave {
        extent_bytes,
        preserved_mask,
    } = save;
    if !preservable(preserved_mask) {
        return None;
    }
    let half = u32::BITS.wrapping_div(2);
    let Some(ceiling) = 1_u32.checked_shl(half) else {
        return None;
    };
    if extent_bytes >= ceiling {
        return None;
    }
    let Some(bank) = preserved_mask.checked_shl(half) else {
        return None;
    };
    Some(extent_bytes | bank)
}

/// The two halves one frame-save row's word carries.
///
/// Two named halves instead of two `u32` in a row, so the bank and the extent
/// stay in their places: the compiler reads the names instead of the
/// order.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FrameSave {
    /// How many bytes of frame the row reserves or releases.
    pub extent_bytes: u32,

    /// Which callee-saved registers the row preserves.
    pub preserved_mask: u32,
}

/// Answers the frame extent one frame-save row's word carries.
///
/// # Which word is halved
///
/// The registry states two schemas, `U32` for the whole extent and `TwoU16`
/// for the halved word, so a reader that holds a step knows which it has:
/// `TwoU16` **is** the answer, and this and [`preserved`] are what to do with
/// it.
///
/// The reading half of [`carried`], so every machine, the container decoder
/// and every walk read the extent through the one halving [`carried`]
/// performs.
///
/// Total rather than an [`Option`], because every word has a low half and the
/// half is a byte count whatever wrote it. A word [`carried`] left unproduced
/// is still read here as the extent it spells, and what stops such a word is
/// [`preservable`] over [`preserved`], which is the question that has an
/// absent answer.
#[inline]
#[must_use]
pub const fn extent(word: u32) -> u32 {
    let half = u32::BITS.wrapping_div(2);
    let Some(ceiling) = 1_u32.checked_shl(half) else {
        return word;
    };
    word.wrapping_rem(ceiling)
}

/// Answers the bank one frame-save row's word carries.
///
/// The other half of the same reading, so a machine that acts on the word
/// asks twice and halves zero values. The answer is a mask in the shape
/// [`named`] and [`naming`] speak, so a reader walks its bits straight into
/// registers and shifts it back down zero times first.
#[inline]
#[must_use]
pub const fn preserved(word: u32) -> u32 {
    word.wrapping_shr(u32::BITS.wrapping_div(2))
}

/// Answers where the `ordinal`th register a frame save preserves is written,
/// as a displacement from the frame base.
///
/// Descending, one [`STACK_SLOT_BYTES`] apart, in the bit order [`named`]
/// walks. The base is the stack pointer as it stood *before* the extent was
/// reserved, so every slot this answers is inside the frame the same row
/// opened and a save and the restore that answers it read one layout.
///
/// It is here rather than in each machine because a save written by one
/// lowering is read by the restore another emits: a body compiled through the
/// host machine and stepped through the interpreter has to find its preserved
/// registers in the same words, and two descending layouts that disagree by
/// one slot lose the first register saved and answer with whatever the caller
/// left there.
///
/// An absent answer for an ordinal whose slot lies past every displacement,
/// which is a frame saving more registers than a displacement reaches rather
/// than a slot at zero: zero is the frame base itself and is a real address.
#[inline]
#[must_use]
pub const fn slot(ordinal: u32) -> Option<i64> {
    let Ok(stride) = i64::try_from(STACK_SLOT_BYTES) else {
        return None;
    };
    let Some(step) = i64::from(ordinal).checked_add(1) else {
        return None;
    };
    let Some(below) = step.checked_mul(stride) else {
        return None;
    };
    below.checked_neg()
}

/// Answers how many registers one mask names.
///
/// A count rather than a set: what it is for is pricing a frame, which needs
/// the number of accesses the save and the restore each write rather than
/// which registers they touch.
#[inline]
#[must_use]
pub const fn counted(mask: u32) -> u32 {
    (mask & every()).count_ones()
}
