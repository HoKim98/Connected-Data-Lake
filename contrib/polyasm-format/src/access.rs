//! What one memory opcode touches, read off the instruction registry.
//!
//! Which opcodes read the guest's linear memory, how wide each one is and
//! whether a load fills the register with the sign it read are facts about
//! the instruction set, so they are answered here and nowhere else. Every
//! stage that has to know -- a pass that proves an access in range, a
//! selection that has to spell a load, a machine that has to pick an
//! addressing mode -- reads the same answer, and an opcode added to the
//! registry changes this file rather than each of them.
//!
//! The classification is arithmetic on the tag rather than a table, because
//! the registry lays the access family out in a repeating run: ten spellings
//! per family, six loads then four stores, in ascending width. A table would
//! be a second statement of that layout and the two would drift the first
//! time a family was added.

pub use crate::consts::{ACCESS_FAMILY_WIDTH, ACCESS_LOADS_PER_FAMILY};
use crate::executable::Opcode;

/// One access to the linear memory the guest addresses.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Access {
    /// Which addressing family the access names.
    ///
    /// The families differ in how the address is formed -- a register and an
    /// offset, a guarded immediate -- and not in what is touched, so a reader
    /// that only wants the width ignores this.
    pub family: u8,

    /// Whether the access reads.
    ///
    /// A load and a store are the same width and the same family, and only
    /// this tells them apart, so it is the first thing every reader asks.
    pub load: bool,

    /// Whether a load fills the register with the sign it read.
    ///
    /// Carried because an eight-bit signed load and an eight-bit unsigned one
    /// are both one byte wide and are not the same instruction, so a machine
    /// that read only the width would spell one of them wrongly.
    pub signed: bool,

    /// How many bytes the access touches.
    pub width: u8,

    /// Whether the value a load answers is the whole register.
    ///
    /// A narrow load leaves the rest of the register defined by the opcode
    /// rather than by the memory, so a machine that must clear or extend the
    /// remainder reads this instead of comparing the width to the word size.
    pub whole: bool,
}

/// Answers the access one opcode performs, or `None` where it performs none.
///
/// `None` is the ordinary answer for every arithmetic, transfer and control
/// opcode, so this is written as an `Option` rather than a refusal: an opcode
/// that touches no memory is not an error anywhere that asks.
#[inline]
pub const fn access(opcode: Opcode) -> Option<Access> {
    let tag = opcode.tag();
    let first = Opcode::XLoad8U32O32.tag();
    let last = Opcode::XLoad8U32G32.tag();
    if tag < first || tag >= last {
        return None;
    }
    let ordinal = tag - first;
    let local = ordinal % ACCESS_FAMILY_WIDTH;
    let width = match local {
        0 | 1 | 6 => 1,
        2 | 3 | 7 => 2,
        4 | 8 => 4,
        _ => 8,
    };
    Some(Access {
        family: (ordinal / ACCESS_FAMILY_WIDTH) as u8,
        load: local < ACCESS_LOADS_PER_FAMILY,
        signed: local == 1 || local == 3,
        width,
        whole: local == 5 || local == 4 || local == 9 || local == 8,
    })
}
