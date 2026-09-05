//! Which registers a frame save preserves, and which bit of a mask names each.
//!
//! `PushFrameSave` and `PopFrameRestore` each carry one word of bits beside
//! the frame extent [`crate::frame`] answers for. That word is a register-file
//! question: it names a bank of the integer file, one bit per register, and a
//! body that sets a bit is promising every caller that the register the bit
//! names holds on entry whatever it held on return.
//!
//! Two sides read the word and they have to read it the same way. A frontend
//! decides which registers it may keep a value in across a call and sets those
//! bits; a machine reads the bits back and writes the stores and the loads.
//! Neither can hold an opinion of its own about where the bank begins or how
//! wide it is, so the answer is here, beside the frame directives that carry
//! the word, and is asked for rather than restated.
//!
//! # Who collects the promise
//!
//! The body that carries the word is not the body the word is for. A caller
//! seats a value in the bank because a call stands between the seating and
//! the reading; the callee's word is what makes that seat hold. So whether a
//! body makes a call of its own decides nothing about what it owes: the
//! register file is one region every body of the image reads and writes, and
//! a bank register a body wrote is a bank register its caller lost unless the
//! word names it.
//!
//! A body that calls nothing is still somebody's callee. Reading the bank as
//! volatile there — on the ground that nothing can destroy a register such a
//! body holds — answers the wrong question: nothing destroys it *for that
//! body*, and that body is what destroys it for the one above. A leaf wide
//! enough to reach the bank owes exactly what a body that calls owes, and
//! [`naming`] answers for both without being asked which it is.
//!
//! The only body that owes nothing is the body that wrote no bank register at
//! all, and that is a fact about which registers it wrote and never a fact
//! about which bodies it entered.
//!
//! # Why the bank is the upper half
//!
//! The low registers are where a call places its arguments
//! ([`INTEGER_ARGUMENT_REGISTERS`] of them) and where a lowering that
//! allocates upward reaches first. A bank carved out of those would collide
//! with argument placement in every body that makes a wide call. The upper
//! half collides with neither, and it is exactly as wide as the mask a
//! `u32` operand can carry, so the bank and the word that names it are the
//! same size and no bit of the word goes unspoken for.
//!
//! # Why the stack pointer is not in it
//!
//! [`STACK_POINTER`] falls inside the upper half by number, but a body that
//! preserved it would restore the frame's own base out from under the release
//! that follows, so no body may name it and [`naming`] answers nothing for it.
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
/// and the low working registers are the lower half. It is a **name** and not
/// a number, taken out of [`Register::EVERY`] at the file's own half, so the
/// two readings below compare registers to registers and never a register to
/// a count. A file with no register at its half answers nothing, which leaves
/// the bank empty and every bit of a mask naming nothing.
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
/// bit that would fall on [`STACK_POINTER`] both answer nothing, so a machine
/// that walks every bit of the word writes an access for exactly the registers
/// a body is allowed to have promised.
///
/// The answer is a [`Register`] and not an index. A machine that reads a bit
/// out of the word is on its way to writing a store, and what a store names is
/// a register; handing it a number would put the trip back through
/// [`Register::named`] in every machine, which is the refusal this crate keeps
/// moving to its one boundary.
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
/// value and not its index, so a mask is built by combining answers and never
/// by shifting a number the caller wrote down.
///
/// A register the bank does not reach answers nothing, and that absence is the
/// whole of the statement "no body may keep a value here across a call": there
/// is no bit that stands for such a register, so a frontend that asks before it
/// seats a value cannot seat one where a call would destroy it.
///
/// It takes a [`Register`] and so it no longer asks whether the register is in
/// the file at all. A number could name nothing and that refusal stood here as
/// a third arm; a name is a register the format declares, so the only two ways
/// to answer nothing left are the bank's floor and [`STACK_POINTER`], which are
/// the two this module is about.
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

/// Answers the mask that names every register a body may preserve.
///
/// What a body saves when it has not worked out which of the bank it actually
/// used. Every bit [`naming`] answers for some register, and no other bit, so
/// a machine reading it writes one access per register of the bank and touches
/// neither the stack pointer nor anything outside the file.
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
/// nothing for a mask naming a register no body may preserve.
///
/// **A mask is not a register file word.** Bit zero of a mask names the
/// lowest register a body may preserve, and bit zero of a [`RegisterSet`]
/// names `R0`; the two are the
/// same thirty-two bits meaning two different things, and a reader that
/// hands one where the other is expected names fifteen registers it did not
/// mean and says nothing. That is a swap no type catches while the mask
/// travels as a `u32`, so this is the one crossing between them.
///
/// It is what a stage above asks when it needs the registers themselves
/// rather than the bits: a walk that prices a frame reads [`counted`], a
/// walk that writes the accesses reads [`named`] bit by bit, and a walk that
/// has to know **which registers a frame row reads and writes without naming
/// them in an operand** reads this. `PushFrameSave` and `PopFrameRestore`
/// declare no register slot at all — [`crate::bank::banks`] answers an empty
/// list for both — so a reader deriving their register traffic from the
/// operand schema alone derives nothing, and every register the pair touches
/// is invisible to it.
///
/// The absence is [`preservable`]'s: a mask with a bit standing for no
/// register is a mask nothing can act on, and answering the registers it
/// does name would hand a caller a set short by the bit it could not spell.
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

/// Answers whether one mask names only registers a body may preserve.
///
/// A mask with a bit [`named`] answers nothing for is a mask a machine cannot
/// act on: the bit stands for no register, so there is nothing to store and
/// nothing to load, and a machine that skipped it silently would let a
/// frontend's mistake through. This is what a reader asks before it acts.
#[inline]
#[must_use]
pub const fn preservable(mask: u32) -> bool {
    mask & !every() == 0
}

/// Answers the operand word one frame-save row carries, and nothing for a
/// frame or a bank the word cannot hold.
///
/// `PushFrameSave` and `PopFrameRestore` declare one unsigned word and read it
/// as two halves: the low half is the frame extent the row reserves or
/// releases, and the high half is the bank it preserves. Every other row under
/// that schema declares an extent alone and reads the whole word as one
/// number, which is why the halving is stated here, beside the bank, and not
/// where the schema is declared.
///
/// A frontend that wrote the mask into the word itself put the bank where the
/// extent is read and reserved forty-nine thousand bytes of frame it never
/// asked for, which every machine then subtracted from the stack pointer
/// without a word. So the word is asked for rather than assembled, and an
/// extent too wide for its half answers nothing rather than folding into the
/// bank above it.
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
/// Two `u32` handed over in a row is the shape the doc above describes going
/// wrong: a frontend that put the bank where the extent belonged reserved
/// forty-nine thousand bytes of frame and nothing refused it. The names are
/// what the compiler now reads instead of the order.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FrameSave {
    /// How many bytes of frame the row reserves or releases.
    pub extent_bytes: u32,

    /// Which callee-saved registers the row preserves.
    pub preserved_mask: u32,
}

/// Answers the frame extent one frame-save row's word carries.
///
/// # The question this module no longer answers
///
/// `halves` stood beside this and answered whether one row reads its unsigned
/// word as two. Four rows declared a bare unsigned word, two of them an
/// extent alone and two an extent with a bank packed by [`carried`], and the
/// schema said nothing either way — so it named the pair, and every reader
/// asked it before touching the word.
///
/// Naming a pair is the defect it was written to remove one copy of. The
/// registry states two schemas now, `U32` for the whole extent and `TwoU16`
/// for the halved word, and a reader that holds a step already knows which it
/// has: `TwoU16` **is** the answer, and this and [`preserved`] are what to do
/// with it.
///
/// The reading half of [`carried`], and the reason it is here. Six readers of
/// that word were written before this existed and each halved it itself: four
/// machines took the low sixteen bits of the step's unsigned immediate, the
/// container decoder named the two rows by a number nothing else spells, and
/// one walk read the extent out of the *signed* immediate. Every one of them
/// is a second statement of the halving [`carried`] performs, and a reader
/// short by one half subtracts a register mask from the stack pointer.
///
/// Total rather than an [`Option`], because every word has a low half and the
/// half is a byte count whatever wrote it. A word no [`carried`] produced is
/// still read here as the extent it spells, and what refuses such a word is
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
/// asks twice and halves nothing. The answer is a mask in the shape [`named`]
/// and [`naming`] speak, so a reader walks its bits straight into registers
/// without shifting it back down first.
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
/// It is here and not in each machine because a save written by one lowering
/// is read by the restore another emits: a body compiled through the host
/// machine and stepped through the interpreter has to find its preserved
/// registers in the same words, and two descending layouts that disagree by
/// one slot lose the first register saved and answer with whatever the caller
/// left there.
///
/// Nothing for an ordinal whose slot cannot be spelled, which is a frame
/// saving more registers than a displacement reaches rather than a slot at
/// zero: zero is the frame base itself and is a real address.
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
/// A count and never a set: what it is for is pricing a frame, which needs the
/// number of accesses the save and the restore each write and not which
/// registers they touch.
#[inline]
#[must_use]
pub const fn counted(mask: u32) -> u32 {
    (mask & every()).count_ones()
}

#[cfg(test)]
mod tests {
    extern crate alloc;

    use alloc::vec::Vec;

    use super::*;
    use crate::executable::{Opcode, OperandLayout};

    /// The bank is the upper half of the named file, less the stack pointer.
    ///
    /// Both sides are counted over the whole file, so the denominator is
    /// every register the format declares and neither answer can be right by
    /// being empty: a bank that named nothing would fail here by refusing the
    /// registers the upper half holds, and one that named the stack pointer
    /// or reached below the half would fail by holding them.
    ///
    /// The round trip is held at the same time. [`naming`] answers a bit and
    /// [`named`] answers the register a bit stands for, and the two are the
    /// same statement read from opposite ends; a floor that moved in one and
    /// not the other would seat a value one register away from the slot the
    /// restore reads.
    #[test]
    fn the_bank_is_the_upper_half_of_the_file_without_the_stack_pointer() {
        let floor = Register::WIDTH.wrapping_div(2);
        let mut held = 0_usize;
        let mut refused = 0_usize;

        for register in Register::EVERY {
            let banked = usize::from(register.number()) >= floor
                && register != STACK_POINTER;
            match naming(register) {
                Some(bit) => {
                    held += 1;
                    assert!(
                        banked,
                        "{register:?} is promised by bit {bit:#x} and is not \
                         a register a body may preserve",
                    );
                    assert_eq!(
                        named(bit.trailing_zeros()),
                        Some(register),
                        "the bit {register:?} names does not name it back",
                    );
                    assert_eq!(
                        every() & bit,
                        bit,
                        "the whole bank leaves out {register:?}",
                    );
                }
                None => {
                    refused += 1;
                    assert!(
                        !banked,
                        "{register:?} is in the bank and no bit promises it",
                    );
                }
            }
        }

        assert_eq!(
            (held, refused, held + refused),
            (
                floor.wrapping_sub(1),
                Register::WIDTH.wrapping_sub(floor).wrapping_add(1),
                Register::WIDTH,
            ),
            "the bank is not the upper half of the file with one hole in it",
        );
        assert_eq!(
            usize::try_from(counted(every())).unwrap_or_default(),
            held,
            "the whole bank counts a different number than the file names",
        );
        assert_eq!(
            naming(STACK_POINTER),
            None,
            "a body may promise the stack pointer",
        );
    }

    /// What the writer packs the readers take back out.
    ///
    /// The one statement this module makes about the word, read from both
    /// ends. A halving that moved in [`carried`] and not in [`extent`] would
    /// hand every machine a frame extent with a register mask folded into it,
    /// and the only thing that would notice is a body large enough for the
    /// difference to run off the stack.
    #[test]
    fn what_the_word_carries_is_what_the_halves_answer() {
        for bytes in [0_u32, 8, 16, 4096, 0xffff] {
            for mask in [0_u32, 1, 1 << 3, every()] {
                let word = carried(FrameSave {
                    extent_bytes: bytes,
                    preserved_mask: mask,
                })
                .expect("the extent and the bank each fit their half");
                assert_eq!(
                    extent(word),
                    bytes,
                    "the extent {bytes} came back as {} out of {word:#x}",
                    extent(word),
                );
                assert_eq!(
                    preserved(word),
                    mask,
                    "the bank {mask:#x} came back as {:#x} out of {word:#x}",
                    preserved(word),
                );
            }
        }
    }

    /// Every bit the bank half answers is a bit the register reading names.
    ///
    /// What makes [`preserved`] a mask and not a shifted number: a machine
    /// walks it straight into [`named`] without moving it back down, so a
    /// half read at the wrong shift names the wrong registers here rather
    /// than in the machine that stored them.
    #[test]
    fn the_bank_half_is_a_mask_the_register_reading_speaks() {
        let word = carried(FrameSave {
            extent_bytes: 16,
            preserved_mask: every(),
        })
        .expect("the whole bank fits its half");
        assert!(
            preservable(preserved(word)),
            "the bank half {:#x} names a register no body may preserve",
            preserved(word),
        );
        assert_eq!(
            counted(preserved(word)),
            counted(every()),
            "the bank half names a different count of registers than the \
             bank it was written from",
        );
    }

    /// The registers a mask names are the registers its bits name, and a
    /// mask is not a register file word.
    ///
    /// Both halves are held because either alone passes on the wrong answer.
    /// The first walks the whole file and holds the set against [`named`],
    /// so a set short by one register or holding one the bank never reached
    /// is red; on its own it would still pass for a reading that treated the
    /// mask as a file word, since both readings answer *some* set of fifteen
    /// registers.
    ///
    /// The second is that reading, written out: [`RegisterSet::from_word`]
    /// of the whole bank holds `R0` and not [`base`], which is the fifteen
    /// registers a frame preserves shifted down onto the fifteen a caller
    /// passes arguments in. The two sets share no register at all, so a
    /// consumer handed one where the other belongs names an entirely
    /// different file half and nothing below it can tell.
    #[test]
    fn a_mask_names_the_bank_and_never_the_low_registers() {
        let set = banked(every()).expect("the whole bank names registers");
        let mut held = 0_usize;
        for register in Register::EVERY {
            let promised = naming(register).is_some();
            assert_eq!(
                set.contains(register),
                promised,
                "{register:?} is held by the bank's set and no bit promises \
                 it, or is promised and the set leaves it out",
            );
            held += usize::from(promised);
        }
        assert_eq!(
            usize::try_from(counted(every())).unwrap_or_default(),
            held,
            "the set the whole bank names counts a different number than \
             the bits do",
        );

        let word = RegisterSet::from_word(every());
        assert_ne!(
            word, set,
            "a mask read as a register file word names the same registers \
             the bank does, so the two readings cannot be told apart",
        );
        for register in Register::EVERY {
            assert!(
                !(word.contains(register) && set.contains(register)),
                "{register:?} is named by both readings of one mask",
            );
        }
        assert!(
            word.contains(Register::R0),
            "the whole bank read as a file word does not reach the low \
             registers, so the swap this refuses is not the swap it names",
        );
    }

    /// A mask naming a register no body may preserve names no set at all.
    ///
    /// The negative canary, and it is asked of both ways a mask goes wrong:
    /// the one hole inside the bank, which is [`STACK_POINTER`], and a bit
    /// standing above every register the bank reaches. A reading that
    /// skipped either would answer a set of the registers it *could* spell
    /// and leave a machine writing fourteen accesses where a body promised
    /// fifteen.
    ///
    /// The empty mask is the other end: it names no register and that is a
    /// set, not an absence, so a body preserving nothing is answered rather
    /// than refused.
    #[test]
    fn a_mask_naming_no_register_names_no_set() {
        let hole = naming(
            Register::named(STACK_POINTER.number()).expect("a named pointer"),
        );
        assert_eq!(hole, None, "the stack pointer carries a bit of its own");

        let floor = base().expect("a bank with a floor");
        let pointer = 1_u32
            .checked_shl(u32::from(
                STACK_POINTER.number().wrapping_sub(floor.number()),
            ))
            .expect("the pointer's would-be bit");
        assert_eq!(
            banked(pointer),
            None,
            "a mask promising the stack pointer names a set",
        );
        assert_eq!(
            banked(every() | pointer),
            None,
            "the whole bank with the stack pointer added names a set",
        );

        let above = 1_u32
            .checked_shl(u32::BITS.wrapping_sub(1))
            .expect("the highest bit of a word");
        assert_eq!(
            banked(above),
            None,
            "a mask promising a bit above the bank names a set",
        );
        assert_eq!(
            banked(0),
            Some(RegisterSet::EMPTY),
            "a body preserving nothing is refused rather than answered",
        );
    }

    /// The two rows that carry a bank name no register operand.
    ///
    /// The gap this crossing exists for, stated as the value it is. A
    /// consumer reading a step's register traffic off
    /// [`crate::bank::banks`] — which is every consumer that has only the
    /// operand schema — sees `PushFrameSave` read nothing and
    /// `PopFrameRestore` write nothing, while the word each carries names
    /// fifteen registers the first reads and the second writes.
    ///
    /// Both numbers are asserted, so this stays a statement about a
    /// disagreement and never becomes true by the bank emptying.
    #[test]
    fn the_rows_carrying_a_bank_name_no_register_operand() {
        let word = carried(FrameSave {
            extent_bytes: 128,
            preserved_mask: every(),
        })
        .expect("a frame the format packs");
        let set = banked(preserved(word)).expect("a bank the word names");
        let mut walked = 0;
        for opcode in [Opcode::PushFrameSave, Opcode::PopFrameRestore] {
            walked += 1;
            assert_eq!(
                crate::bank::banks(opcode).named(),
                0,
                "{opcode:?} names a register operand, so its register \
                 traffic is not invisible to a reader of the schema",
            );
        }
        assert_eq!(walked, 2, "the rows that carry a bank are not two");
        assert_eq!(
            set.count(),
            counted(every()),
            "the word the pair carries names a different count of registers \
             than the bank it was packed from",
        );
        assert_ne!(
            set.count(),
            0,
            "the bank a frame row reads and writes is empty, so there is no \
             disagreement for this to be about",
        );
    }

    /// The rows that halve their word are the rows a bank is packed into.
    ///
    /// Held over the whole registry rather than named twice: a row that
    /// halves its word and carries no frame is a row a machine would subtract
    /// a register mask from a stack pointer for, and a frame row whose word
    /// holds a bank and is read whole is the same fault from the other side.
    ///
    /// The halving is read off the schema and no longer off a pair of names,
    /// so the set this walks is the registry's own answer and not a second
    /// spelling of it.
    #[test]
    fn the_rows_that_halve_their_word_are_frame_rows_carrying_a_bank() {
        let halved: Vec<Opcode> = (u16::MIN..=u16::MAX)
            .filter_map(Opcode::from_tag)
            .filter(|opcode| {
                matches!(opcode.operand_layout(), OperandLayout::TwoU16)
            })
            .collect();

        assert_eq!(
            halved,
            [Opcode::PushFrameSave, Opcode::PopFrameRestore],
            "the rows that read their word as two halves are not the pair \
             the packing is written for",
        );
        for opcode in halved {
            assert!(
                crate::frame::frame(opcode).is_some(),
                "{opcode:?} halves its word and moves no frame",
            );
            assert!(
                crate::frame::frames_by_schema(opcode),
                "{opcode:?} halves a word its schema does not carry",
            );
        }
    }

    /// The slots descend, one stack stride apart, and none of them is the
    /// frame base.
    ///
    /// A save that wrote at the base would overwrite the caller's own word,
    /// and two slots the same distance apart in one direction and not the
    /// other is a restore reading the register beside the one it saved.
    #[test]
    fn every_saved_slot_is_one_stride_below_the_one_before_it() {
        let stride = i64::try_from(STACK_SLOT_BYTES)
            .expect("a stack stride fits a displacement");
        let mut previous = 0_i64;
        for ordinal in 0..counted(every()) {
            let slot = slot(ordinal).expect("the bank's slots are spellable");
            assert_eq!(
                slot,
                previous - stride,
                "slot {ordinal} does not stand one stride below the last",
            );
            assert!(slot < 0, "slot {ordinal} is not below the frame base");
            previous = slot;
        }
    }
}
