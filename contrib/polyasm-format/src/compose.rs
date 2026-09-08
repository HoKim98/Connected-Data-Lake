//! One row's work written as other rows'.
//!
//! Three relations live here, and they are the same hole seen three times:
//! **the registry says what a row *is* and never that another row does the
//! same work.** Every stage that rewrites a program needs that, so every
//! stage wrote it down.
//!
//! # A constant folded back into a register
//!
//! `Xadd32U8` adds a byte-wide constant and `Xadd32` adds a register. A pass
//! that has put the constant in a register wants the second row, and a pass
//! that has proved a register holds a constant wants the first. Neither
//! direction is stated anywhere, so `polytime-backend-jit` carried
//! `widened()` — **forty-eight opcode names**, thirty sources paired with
//! eighteen destinations, written by hand beside a registry that knows every
//! one of them.
//!
//! The cost of a hand table is not that it is long. It is that nothing holds
//! it to the thing it describes: a row added at one width and not the other
//! leaves the table short, and the pass simply stops folding for that row
//! with nothing said.
//!
//! # A fused row written as the two it fuses
//!
//! `Xmadd32` multiplies and adds. A machine with no fused multiply-add has to
//! write `XMul32` and then `Xadd32`, and **which two rows those are was
//! stated nowhere** — so the machine that needed them held a struct of its
//! own to carry the pair. That struct's fields had to be named for a reason
//! worth repeating: both are `Opcode`, so writing the multiply where the add
//! goes is a swap the compiler cannot see.
//!
//! Stating the relation here removes the struct and the swap together.
//!
//! # A comparison written with its two sources exchanged
//!
//! `Xslt32` reads its first source into a register and compares the second
//! against it where it lies, because that is the shape the metal compares in.
//! Which of the two ends up in the register is the row's operand order, and a
//! machine that already holds one of the two cells can only spend it on the
//! source the order puts there. Nothing said that `Xsgt32` is the same test
//! with the sources exchanged — the registry did not spell `Xsgt32` at all —
//! so the order was a thing consumers turned around by hand, and
//! [`crate::transfer::inverse`] carried a `swapped: bool` to say when they
//! had to.
//!
//! # Why this is not the schema's job
//!
//! `Xadd32U8` and `Xband32S8` carry one schema, one bank list and one width
//! between them, and they fold to different rows. The relation is not a
//! property of the shape a row is decoded in; it is a property of what the
//! row *does*, which is why it is declared row by row and judged against
//! everything the registry already states about both ends.

use crate::executable::Opcode;

/// The two rows one fused row does the work of.
///
/// **Both fields are an [`Opcode`]**, so the names are the whole of what
/// keeps them apart: a consumer that wrote the multiply into the accumulate
/// slot would build a program that compiles, runs, and answers a different
/// number. That is the shape [`crate::operands`] exists to remove from
/// emission, and it is removed here for the same reason.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Fused {
    /// The row that computes the product.
    pub computes: Opcode,

    /// The row that adds the product to what was already there.
    pub accumulates: Opcode,
}

/// States which immediate-carrying rows fold to which register-carrying ones.
///
/// Written once per pair, and both readings come out of it, so a relation
/// that held one way and not the other cannot be spelled. The judges beside
/// this hold every pair to what the registry already says about both ends.
macro_rules! folds {
    ($($immediate:ident => $register:ident;)+) => {
        /// Answers the row that does this row's work with a register where
        /// this one carries a constant, and nothing for a row that carries
        /// no constant or has no such twin.
        ///
        /// Thirty rows answer. The `_ => None` closes a match over five
        /// hundred and twenty-nine variants that cannot be spelled out; what
        /// makes the absence a statement is
        /// [`every_folding_row_reads_at_the_width_its_twin_does`], which
        /// walks the whole tag space and holds the set against the
        /// declarations both ends carry.
        ///
        /// [`every_folding_row_reads_at_the_width_its_twin_does`]:
        ///     #method.every_folding_row_reads_at_the_width_its_twin_does
        #[inline]
        #[must_use]
        pub const fn register_form(opcode: Opcode) -> Option<Opcode> {
            match opcode {
                $(Opcode::$immediate => Some(Opcode::$register),)+
                _ => None,
            }
        }
    };
}

folds! {
    Xadd32U8 => Xadd32;
    Xadd32U32 => Xadd32;
    Xadd64U8 => Xadd64;
    Xadd64U32 => Xadd64;

    Xsub32U8 => Xsub32;
    Xsub32U32 => Xsub32;
    Xsub64U8 => Xsub64;
    Xsub64U32 => Xsub64;

    Xmul32S8 => XMul32;
    Xmul32S32 => XMul32;
    Xmul64S8 => XMul64;
    Xmul64S32 => XMul64;

    Xband32S8 => XBand32;
    Xband32S32 => XBand32;
    Xband64S8 => XBand64;
    Xband64S32 => XBand64;

    Xbor32S8 => XBor32;
    Xbor32S32 => XBor32;
    Xbor64S8 => XBor64;
    Xbor64S32 => XBor64;

    Xbxor32S8 => XBxor32;
    Xbxor32S32 => XBxor32;
    Xbxor64S8 => XBxor64;
    Xbxor64S32 => XBxor64;

    Xshl32U6 => Xshl32;
    Xshr32SU6 => Xshr32S;
    Xshr32UU6 => Xshr32U;
    Xshl64U6 => Xshl64;
    Xshr64SU6 => Xshr64S;
    Xshr64UU6 => Xshr64U;
}

/// States which two-register rows have a one-register row that accumulates
/// into the cell they read, once, so the relation is declared and not guessed.
macro_rules! accumulates {
    ($($spread:ident => $gathered:ident;)+) => {
        /// Answers the row that does this row's work where what it writes is
        /// what it reads, and nothing for a row with no such twin.
        ///
        /// # What the two ends differ in
        ///
        /// [`register_form`] answers a row at another *operand* shape and
        /// both ends compute the same value into the same place, so a
        /// consumer may take either whenever it holds the operands. This one
        /// is narrower: the answer names **one** register where the row named
        /// two, so it is only the same work while those two are the same
        /// cell. A consumer that takes it for a row writing somewhere other
        /// than where it reads has dropped the destination and built a
        /// program that runs and answers a different number.
        ///
        /// So the caller owes the equality. This knows no program and no
        /// step, exactly as [`reversed_form`] knows none: what the format
        /// states is that the narrow row exists and which one it is.
        ///
        /// # The chain this exists to remove
        ///
        /// A cell that is not seated is read out of the register file, worked
        /// on, and written straight back — a load, the work, and a store,
        /// where a processor with an arithmetic instruction against memory
        /// spells one. The census that named this counted **51,770** round
        /// trips of a cell in one lowered image, **23,000** of them with
        /// exactly one instruction standing between the load and the store,
        /// which is this shape.
        ///
        /// # Where the two ends may read their constant differently
        ///
        /// At a row reading the low word and nowhere else. A thirty-two bit
        /// constant *is* the value such a row combines, so nothing is filled
        /// above it and the signedness column has nothing to decide;
        /// `Xband32S32` and `Xand32U32` are the same instruction over the same
        /// thirty-two bits under either reading.
        ///
        /// At the whole width they are two different instructions.
        /// `Xband64S32` fills the half above its constant from the constant's
        /// top bit and `Xand64U32` fills it from a zero, so a mask of
        /// `0xffff_ffff` clears the upper half under one and leaves it under
        /// the other. That pair is **not** declared here, and the judge beside
        /// this is what refuses it: the signedness may part only where the row
        /// reads at [`crate::width::Width::Low`].
        ///
        /// Three rows answer. The byte-wide twins are absent because no row
        /// answers them, not because the shape does not arise: a row added
        /// here with no registry twin is a name that does not compile.
        #[inline]
        #[must_use]
        pub const fn accumulate_form(opcode: Opcode) -> Option<Opcode> {
            match opcode {
                $(Opcode::$spread => Some(Opcode::$gathered),)+
                _ => None,
            }
        }
    };
}

accumulates! {
    Xadd32U32 => Xacc32U32;
    Xadd64U32 => Xacc64U32;

    Xband32S32 => Xand32U32;
}

/// States the two-register comparison family, once, and both relations over
/// it come out of the one statement.
///
/// Each line names one test: the row that computes it, the row that computes
/// the same test with its two sources exchanged, and the two branch rows that
/// take a landing on the same pair. Four names, and every reading below is
/// derived from them, so a relation that held one way and not the other, or
/// that held for the comparison and not for the branch, cannot be spelled
/// here.
///
/// The tests split in two because the registry's own shape splits them. A
/// test whose sources can be exchanged without changing the answer is written
/// once and reverses to itself; a test whose sources cannot is written beside
/// the row that answers it backwards. Equality is the first and every
/// ordering is the second, and that is the whole of the difference.
macro_rules! compares {
    (
        exchanged {
            $($ordered:ident = $turned:ident,
              $ordered_branch:ident = $turned_branch:ident;)+
        }
        unchanged {
            $($equal:ident, $equal_branch:ident;)+
        }
    ) => {
        /// Answers the row that branches on what this row computes, and
        /// nothing for a row that computes no comparison a branch takes.
        ///
        /// # The chain this exists to remove
        ///
        /// A comparison writes a register and a conditional branch reads
        /// one, so a producer that has both writes the comparison, keeps its
        /// answer, and tests it. On x86 that is `setcc`, a zero-extension, a
        /// store into the register file, a load back out of it, a `test` and
        /// a `jcc` — **eight instructions, and three of them exist only to
        /// carry a bit between two rows that stand next to each other.**
        /// Written as the branch row this names, the same two rows are a
        /// compare and a `jcc`: three.
        ///
        /// The count is not a guess. Every `setcc` in one shipped image —
        /// **171 of them, which is all of them** — stood at the head of that
        /// chain.
        ///
        /// # What this is not
        ///
        /// It is not [`register_form`]. That one answers a row's twin at
        /// another operand shape, and both ends compute the same value into
        /// the same place. Here the two ends do **different** things: the
        /// comparison names three registers and writes one, and the branch
        /// names two and writes none, reaching a landing instead. So a
        /// consumer cannot rewrite one into the other by moving operands
        /// across — it drops the destination, takes the landing from the
        /// step behind, and answers to [`crate::transfer`] where the
        /// comparison answered to nothing.
        ///
        /// That is why the answer is the branch row and never a pair: the
        /// rewrite is two steps becoming one, and what a consumer needs from
        /// the format is the name of the one. Whether the two steps are
        /// adjacent, whether anything else reads the comparison's answer, and
        /// which landing the branch takes are the consumer's questions about
        /// its own program, and this knows nothing about any program.
        ///
        /// Twenty rows answer. The `_ => None` closes a match over five
        /// hundred and seventy-four variants that cannot be spelled out; what
        /// makes the absence a statement is
        /// [`every_comparison_is_branched_at_the_width_it_reads`], which
        /// walks the whole tag space and holds the set against the
        /// declarations both ends carry.
        ///
        /// [`every_comparison_is_branched_at_the_width_it_reads`]:
        ///     #method.every_comparison_is_branched_at_the_width_it_reads
        #[inline]
        #[must_use]
        pub const fn branch_form(opcode: Opcode) -> Option<Opcode> {
            match opcode {
                $(
                    Opcode::$ordered => Some(Opcode::$ordered_branch),
                    Opcode::$turned => Some(Opcode::$turned_branch),
                )+
                $(Opcode::$equal => Some(Opcode::$equal_branch),)+
                _ => None,
            }
        }

        /// Answers the row that computes what this row computes with its two
        /// sources exchanged, and nothing for a row whose sources cannot
        /// change places.
        ///
        /// # The chain this exists to remove
        ///
        /// A comparison between two registers reads one of its sources out of
        /// the guest register file into a host register and leaves the other
        /// in the file, because that is the shape the metal compares in: on
        /// x86 the whole family is `mov cell,%reg` and then `cmp cell,%reg`,
        /// **two reads of the file for one test.**
        ///
        /// A machine that holds the value the step before it computed can
        /// close the first of those — the value is already in a host register
        /// and the load is a reload of it. It can only close it for the
        /// source that ends up in the register, and *which source that is* is
        /// the row's operand order and nothing else. When the held cell is
        /// the other one, the load is emitted first, it takes the machine's
        /// one permission with it, and it overwrites the very register the
        /// value was standing in.
        ///
        /// The count is not a guess. In one shipped image **61,703** of the
        /// comparisons read the file that way, **50,326** of them stand one
        /// line after a load out of the file into the register they compare —
        /// and 46,351 of those are answered by a `setcc` and 15,018 by a
        /// `jcc`, which is why both halves of the family are named on every
        /// line of the statement above.
        ///
        /// # Why this is a row and not a field
        ///
        /// The order could have been a flag the row carries, and it was one
        /// once: [`crate::transfer::inverse`] answered a row **and a
        /// `swapped: bool`**, because the registry spelled `<` and `<=`
        /// between two registers and spelled `>` and `>=` by having the
        /// consumer read the operands backwards. A consumer that took the row
        /// and dropped the flag branched on the wrong operand at eight rows
        /// of the family, and nothing refused it.
        ///
        /// A row that answered "compare these two, in this order" would put
        /// the same flag back one level down, in the one place it cannot be
        /// checked: an emission would have to read it and spell one of two
        /// instructions, which is a branch inside a body that is otherwise
        /// exactly its instruction. So the order is the row's identity —
        /// `Xsgt32` **is** `Xslt32` with the sources exchanged — and this
        /// states the exchange.
        ///
        /// # What this is not
        ///
        /// It is not [`crate::transfer::inverse`]. That one answers the row
        /// that branches exactly where this row does not, and it changes the
        /// test; this one keeps the test and changes which source is read
        /// first. `BrIfXslt32` negates to `BrIfXsgteq32` and reverses to
        /// `BrIfXsgt32`, and the two are different rows.
        ///
        /// # What the caller still owes
        ///
        /// The operands. This knows no program and no step: a consumer that
        /// takes the answer writes the row's two sources in the other order,
        /// and a consumer that writes them in the same order has built a
        /// program that runs and answers a different number. The destination
        /// and the landing are unmoved.
        ///
        /// Forty rows answer, and eight of them answer themselves. The
        /// `_ => None` closes a match over five hundred and seventy-four
        /// variants that cannot be spelled out; what makes the absence a
        /// statement is [`every_reversed_row_reads_what_its_twin_does`],
        /// which walks the whole tag space and holds the set against the
        /// declarations both ends carry.
        ///
        /// [`every_reversed_row_reads_what_its_twin_does`]:
        ///     #method.every_reversed_row_reads_what_its_twin_does
        #[inline]
        #[must_use]
        pub const fn reversed_form(opcode: Opcode) -> Option<Opcode> {
            match opcode {
                $(
                    Opcode::$ordered => Some(Opcode::$turned),
                    Opcode::$turned => Some(Opcode::$ordered),
                    Opcode::$ordered_branch => Some(Opcode::$turned_branch),
                    Opcode::$turned_branch => Some(Opcode::$ordered_branch),
                )+
                $(
                    Opcode::$equal => Some(Opcode::$equal),
                    Opcode::$equal_branch => Some(Opcode::$equal_branch),
                )+
                _ => None,
            }
        }
    };
}

compares! {
    exchanged {
        Xslt32 = Xsgt32, BrIfXslt32 = BrIfXsgt32;
        Xslteq32 = Xsgteq32, BrIfXslteq32 = BrIfXsgteq32;
        Xult32 = Xugt32, BrIfXult32 = BrIfXugt32;
        Xulteq32 = Xugteq32, BrIfXulteq32 = BrIfXugteq32;

        Xslt64 = Xsgt64, BrIfXslt64 = BrIfXsgt64;
        Xslteq64 = Xsgteq64, BrIfXslteq64 = BrIfXsgteq64;
        Xult64 = Xugt64, BrIfXult64 = BrIfXugt64;
        Xulteq64 = Xugteq64, BrIfXulteq64 = BrIfXugteq64;
    }

    unchanged {
        Xeq32, BrIfXeq32;
        Xneq32, BrIfXneq32;

        Xeq64, BrIfXeq64;
        Xneq64, BrIfXneq64;
    }
}

/// The two rows a stepped branch does the work of, and the constants they
/// carry.
///
/// **The constants travel with the rows and are not the caller's to convert.**
/// That is the whole reason this is not a pair of [`Opcode`]s the way
/// [`Fused`] is. The stepped row spells one step and one comparand where the
/// two rows spell one each, and neither crosses unchanged:
///
/// - The stepping row reads its constant **unsigned** — that is what
///   [`Opcode::immediate`] declares for every `Xadd`/`Xsub` immediate row — and
///   the stepped row reads its step **signed**. At thirty-two bits the two are
///   the same bits and every constant crosses; at sixty-four they are not, and
///   a constant above `i32::MAX` names a step the fused row cannot carry.
/// - A subtracting row crosses as a negated step, because the fused row only
///   adds.
/// - The branch reads its comparand **signed at its own width** — one byte for
///   the `I8` spellings — and the fused row reads four. A caller that copied
///   the byte across would compare against `255` where the guest wrote `-1`.
///
/// Each of those is a value a caller would have had to derive, and a caller
/// that derived one of the three wrongly writes a guest that runs and answers
/// a different number. So they cross here, and a constant that does not reach
/// is [`None`] rather than a wrapped value.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Stepping {
    /// The row that adds a constant to the register the branch tests, or
    /// takes one from it, writing what it becomes back into that register.
    pub steps: Opcode,

    /// The constant that row carries, read the way that row declares it.
    pub carries: i64,

    /// The row that takes the branch on what the register became.
    pub branches: Opcode,

    /// The constant that row compares against, read the way that row declares
    /// it.
    pub against: i64,
}

/// One stepped branch, spelled out.
///
/// The two constants are named for the fields the row declares, so a caller
/// that filled the comparand from the step would not type-check either — they
/// are two different types for the two readings the row states.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Stepped {
    /// The row that steps and branches.
    pub opcode: Opcode,

    /// What the row's `by` field carries, which the row reads signed.
    pub by: i32,

    /// What the row's `rhs` field carries, which the row reads at the same
    /// signedness its branch half did.
    pub rhs: u32,
}

/// States which stepping row and which branch row one stepped row does the
/// work of.
///
/// One statement per pair, the shape [`folds`] and [`branches`] are written
/// in. The judges beside this hold every pair to what the registry already
/// says about all three rows.
macro_rules! steppings {
    ($($steps:ident, $branches:ident => $fused:ident, $negated:literal;)+) => {
        /// Answers the one row that adds a constant into a register and
        /// branches on what it became, for the two rows that do the same
        /// work, and nothing for a pair no row fuses.
        ///
        /// # The chain this exists to remove
        ///
        /// A counted loop ends in an increment, a comparison against the
        /// bound and a branch. Written as the rows that spell each piece
        /// that is a load of the counter, an add, a store, a second load, a
        /// compare and a `jcc`; and the register file is memory, so the
        /// store and the load are a round trip through it that the counter
        /// pays on every turn. `XaddBrIfXneq32I32` is the whole of it in one
        /// row.
        ///
        /// The row has been in the registry, every machine spells it, and
        /// **no producer has ever emitted one** — because nothing said which
        /// two rows it stands for, and the three constant readings that part
        /// them are the kind of thing a producer gets wrong once and never
        /// finds. [`Stepping`] says which two and crosses all three.
        ///
        /// # What the caller still owes
        ///
        /// This knows no program. Three facts about one are the caller's and
        /// are not asked here, exactly as they are not asked by
        /// [`branch_form`]:
        ///
        /// - The stepping row writes the register it reads — the fused row
        ///   spells one register where the stepping row spells two.
        /// - That register is the one the branch tests, and it is what the
        ///   branch tests against a constant rather than against a second
        ///   register.
        /// - Nothing between the two steps reads or writes that register,
        ///   and the branch is the step directly after.
        ///
        /// The landing is the branch's own and crosses unchanged, so it is
        /// not carried here either.
        ///
        /// # What makes the absence a statement
        ///
        /// The `_ => None` closes a match over pairs of five hundred and
        /// twenty-nine variants that cannot be spelled out.
        /// [`every_stepped_row_is_reached_and_no_other_row_is`] walks the
        /// whole tag space and holds the set this can answer against the set
        /// the registry declares under `SteppedTarget`.
        ///
        /// [`every_stepped_row_is_reached_and_no_other_row_is`]:
        ///     #method.every_stepped_row_is_reached_and_no_other_row_is
        #[inline]
        #[must_use]
        pub fn stepped_form(stepping: Stepping) -> Option<Stepped> {
            let Stepping {
                steps,
                carries,
                branches,
                against,
            } = stepping;

            let (opcode, negated) = match (steps, branches) {
                $((Opcode::$steps, Opcode::$branches) => {
                    (Opcode::$fused, $negated)
                })+
                _ => return None,
            };

            let stepped = match negated {
                true => carries.checked_neg()?,
                false => carries,
            };
            let by = match crate::width::width(opcode)? {
                crate::width::Width::Sixteen => return None,
                crate::width::Width::Low => {
                    let wrapped = u32::try_from(stepped & 0xFFFF_FFFF).ok()?;
                    i32::from_ne_bytes(wrapped.to_ne_bytes())
                }
                crate::width::Width::Whole => i32::try_from(stepped).ok()?,
            };
            let rhs = i32::try_from(against).ok()?;

            Some(Stepped {
                opcode,
                by,
                rhs: u32::from_ne_bytes(rhs.to_ne_bytes()),
            })
        }

        /// Every row a fused stepped row absorbs, as this list declares
        /// them.
        ///
        /// An array and not a match, because a row is declared once per
        /// branch it pairs with and a match written from the same list
        /// would carry the same arm twice. The duplicate arm is
        /// unreachable, the compiler says so, and a silenced warning
        /// beside a generated match is the shape this crate refuses.
        const ABSORBED_STEPS: &[Opcode] = &[$(Opcode::$steps),+];

        /// Answers whether some fused stepped row absorbs this row.
        ///
        /// Read off the same list [`stepped_form`] is written from, so a
        /// pair added there is answered here without anything being added
        /// by hand. The tags are compared and not the variants, because
        /// [`Opcode`] equality is not a `const` operation and this is one.
        #[inline]
        #[must_use]
        pub const fn steps_into_a_fused_row(opcode: Opcode) -> bool {
            let mut at = 0;
            while at < ABSORBED_STEPS.len() {
                if let Some(row) = ABSORBED_STEPS.get(at)
                    && row.tag() == opcode.tag()
                {
                    return true;
                }
                at += 1;
            }
            false
        }
    };
}

steppings! {
    Xadd32U8, BrIfXneq32I8 => XaddBrIfXneq32I32, false;
    Xadd32U8, BrIfXneq32I32 => XaddBrIfXneq32I32, false;
    Xadd32U32, BrIfXneq32I8 => XaddBrIfXneq32I32, false;
    Xadd32U32, BrIfXneq32I32 => XaddBrIfXneq32I32, false;
    Xsub32U8, BrIfXneq32I8 => XaddBrIfXneq32I32, true;
    Xsub32U8, BrIfXneq32I32 => XaddBrIfXneq32I32, true;
    Xsub32U32, BrIfXneq32I8 => XaddBrIfXneq32I32, true;
    Xsub32U32, BrIfXneq32I32 => XaddBrIfXneq32I32, true;

    Xadd64U8, BrIfXneq64I8 => XaddBrIfXneq64I32, false;
    Xadd64U8, BrIfXneq64I32 => XaddBrIfXneq64I32, false;
    Xadd64U32, BrIfXneq64I8 => XaddBrIfXneq64I32, false;
    Xadd64U32, BrIfXneq64I32 => XaddBrIfXneq64I32, false;
    Xsub64U8, BrIfXneq64I8 => XaddBrIfXneq64I32, true;
    Xsub64U8, BrIfXneq64I32 => XaddBrIfXneq64I32, true;
    Xsub64U32, BrIfXneq64I8 => XaddBrIfXneq64I32, true;
    Xsub64U32, BrIfXneq64I32 => XaddBrIfXneq64I32, true;
}

/// Answers the two rows one fused row does the work of, and nothing for a row
/// that fuses none.
///
/// Two rows answer. A machine with a fused multiply-add of its own ignores
/// this and writes the one instruction; a machine without one writes both,
/// in the order the fields name.
#[inline]
#[must_use]
pub const fn fused(opcode: Opcode) -> Option<Fused> {
    match opcode {
        Opcode::Xmadd32 => Some(Fused {
            computes: Opcode::XMul32,
            accumulates: Opcode::Xadd32,
        }),
        Opcode::Xmadd64 => Some(Fused {
            computes: Opcode::XMul64,
            accumulates: Opcode::Xadd64,
        }),
        _ => None,
    }
}

/// Where the operands one row reads stand to be read.
///
/// # The mismatch this exists to catch
///
/// A frontend's plan folds a comparison whose only reader is the branch after
/// it into that branch, and the branch is a row of its own with its own site.
/// The comparison's operands are then read **at the branch's site** and at no
/// other, because the comparison is not there any more.
///
/// A census of that program wrote the reads at the comparison's sites — 657,
/// 658 and 661 — while the row that reads them stood at 665. Both readings
/// are of one image, both are internally consistent, and nothing could say
/// which was right: this format named the fold ([`branch_form`]) and said
/// nothing at all about which site reads the folded row's operands, so every
/// consumer wrote a site of its own choosing. The lifetime of a value read at
/// 661 and the lifetime of the same value read at 665 differ by four steps,
/// and four steps is the whole of what a liveness reading is.
///
/// # What this can and cannot say
///
/// It says where reads stand once a consumer has folded, and it does not say
/// whether the consumer folds. Whether the comparison has another reader,
/// whether the two rows are adjacent, and whether anything between them
/// writes the register are questions about a program, and this crate knows no
/// program. That is exactly the division [`branch_form`] and [`stepped_form`]
/// already document; what was missing is that a consumer which *does* fold
/// had nothing to place the read against.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Reading {
    /// At the site this row stands at, and at no other site of any program.
    ///
    /// The answer for every row no fold of this module absorbs, which is the
    /// ordinary case.
    Own,

    /// At the site of the row named here, wherever a consumer folded the two
    /// into it, and at this row's own site wherever it did not.
    ///
    /// The row named is the one [`branch_form`] answers, so the name a
    /// consumer places the read against and the name it rewrites the pair to
    /// are one statement and cannot part.
    Absorbed(Opcode),

    /// At the site of whichever row a consumer fused this one into.
    ///
    /// The absorbing row is not named because it is not determined by this
    /// row: a stepping row fuses with the branch that follows it, and which
    /// fused row the pair becomes depends on both. [`stepped_form`] is handed
    /// the pair and names it, and a consumer holding a pair has that answer
    /// already.
    Paired,
}

/// Answers where one row's operands are read.
///
/// Total, and that is the whole point: [`branch_form`] answers an [`Option`]
/// and a consumer that ignored its `None` wrote nothing and carried on
/// placing reads at the row's own site — which is right for most of the
/// registry and wrong for every row this answers otherwise. A closed answer
/// makes a consumer that places reads state what it does with each case, and
/// the compiler names it if it leaves one out.
#[inline]
#[must_use]
pub const fn reading(opcode: Opcode) -> Reading {
    match (branch_form(opcode), steps_into_a_fused_row(opcode)) {
        (Some(branch), _) => Reading::Absorbed(branch),
        (None, true) => Reading::Paired,
        (None, false) => Reading::Own,
    }
}

#[cfg(test)]
mod tests {
    extern crate alloc;

    use alloc::vec::Vec;

    use super::*;
    use crate::width::width;

    /// Every opcode the registry names, in tag order.
    fn every_opcode() -> Vec<Opcode> {
        (0..=u16::MAX).filter_map(Opcode::from_tag).collect()
    }

    /// A folding row and its twin read their operands at one width.
    ///
    /// The check that catches the way a hand-written pair goes wrong: a
    /// width slipping. `Xadd32U8` folded to `Xadd64` is a relation every
    /// count still accepts and every program it rewrites answers differently
    /// above bit thirty-one.
    ///
    /// Held alongside the two halves of the fold itself — the row that
    /// carries the constant declares an immediate and the row it folds to
    /// declares none — so a pair written the wrong way round fails as well.
    #[test]
    fn every_folding_row_reads_at_the_width_its_twin_does() {
        let mut walked = 0;
        for opcode in every_opcode() {
            let Some(register) = register_form(opcode) else {
                continue;
            };
            walked += 1;

            assert_eq!(
                width(opcode),
                width(register),
                "{opcode:?} folds to a row reading another width",
            );
            assert!(
                opcode.immediate().is_some(),
                "{opcode:?} folds to a register form and carries no constant",
            );
            assert_eq!(
                register.immediate(),
                None,
                "{opcode:?} folds to {register:?}, which carries a constant \
                 of its own",
            );
            assert_eq!(
                register_form(register),
                None,
                "{register:?} is a register form and folds again",
            );
        }

        assert_eq!(
            walked, 30,
            "the rows that fold are not the thirty the hand table held",
        );
    }

    /// The rows folded to are eighteen, and each is reached by more than one.
    ///
    /// The other half of the hand table's shape: thirty sources and eighteen
    /// destinations. Counted from the relation rather than written down, so
    /// a family that gained a third constant width moves this number instead
    /// of going unnoticed.
    #[test]
    fn the_rows_folded_to_are_eighteen() {
        let mut destinations: Vec<Opcode> = every_opcode()
            .into_iter()
            .filter_map(register_form)
            .collect();
        destinations.sort_unstable();
        destinations.dedup();

        assert_eq!(
            destinations.len(),
            18,
            "the rows folded to are not the eighteen the hand table held",
        );
    }

    /// A row and the row that accumulates into its own operand read one
    /// width, carry one constant, and part on exactly one register slot.
    ///
    /// The width check is [`register_form`]'s, for the same reason: a
    /// thirty-two-bit add gathered into a sixty-four-bit accumulate answers
    /// differently above bit thirty-one and every count still accepts it.
    ///
    /// The slot check is this relation's own. What makes the answer the same
    /// work is that the wide row names a destination and a source where the
    /// narrow one names one cell that is both, so the narrow row must name
    /// exactly one register fewer. A pair that named the same number of
    /// registers would be a rename and not a gathering, and a consumer taking
    /// it would write into a slot the answer does not carry.
    #[test]
    fn every_accumulating_row_gathers_one_slot_of_its_twin() {
        let mut walked = 0;
        for opcode in every_opcode() {
            let Some(gathered) = accumulate_form(opcode) else {
                continue;
            };
            walked += 1;

            assert_eq!(
                width(opcode),
                width(gathered),
                "{opcode:?} gathers into a row reading another width",
            );
            assert!(
                opcode.immediate() == gathered.immediate()
                    || width(opcode) == Some(crate::width::Width::Low),
                "{opcode:?} and {gathered:?} read their constants at \
                 different signedness at a width where the reading shows",
            );
            assert_eq!(
                crate::bank::banks(gathered)
                    .slots()
                    .iter()
                    .flatten()
                    .count(),
                crate::bank::banks(opcode)
                    .slots()
                    .iter()
                    .flatten()
                    .count()
                    .saturating_sub(1),
                "{opcode:?} gathers into {gathered:?}, which names a slot \
                 count that is not one fewer",
            );
            assert_eq!(
                accumulate_form(gathered),
                None,
                "{gathered:?} is a gathered row and gathers again",
            );
        }

        assert_eq!(
            walked, 3,
            "the rows that gather into their own operand are not the three \
             the registry declares an accumulating twin for",
        );
    }

    /// A fused row and the two it fuses read one width.
    ///
    /// The same check as the fold's, for the same reason: both fields are an
    /// `Opcode`, and a sixty-four-bit multiply written under a thirty-two-bit
    /// row is a silent wrong answer.
    #[test]
    fn a_fused_row_and_the_rows_it_fuses_read_one_width() {
        let mut walked = 0;
        for opcode in every_opcode() {
            let Some(pair) = fused(opcode) else {
                continue;
            };
            walked += 1;

            assert_eq!(width(opcode), width(pair.computes), "{opcode:?}");
            assert_eq!(width(opcode), width(pair.accumulates), "{opcode:?}");
            assert_ne!(
                pair.computes, pair.accumulates,
                "{opcode:?} fuses one row with itself",
            );
            assert_eq!(
                fused(pair.computes),
                None,
                "{opcode:?} fuses a row that is itself fused",
            );
        }

        assert_eq!(walked, 2, "the fused rows are not the two");
    }

    /// A comparison and the branch that tests it read one width, and the two
    /// ends are the two different rows they have to be.
    ///
    /// The width check is the fold's, for the fold's reason: `Xeq32` branched
    /// as `BrIfXeq64` is a relation every count still accepts and every
    /// program it rewrites answers differently above bit thirty-one.
    ///
    /// The rest is what parts this relation from [`register_form`]'s, and it
    /// is held from the registry's own declarations rather than from the
    /// names. A comparison names three integer registers, reaches nowhere and
    /// writes its answer; a branch names two, reaches a landing and writes
    /// nothing. A pair written the wrong way round satisfies neither half,
    /// and a comparison paired with a row that is not a branch at all fails
    /// on [`crate::transfer::branches`] before any width is compared.
    #[test]
    fn every_comparison_is_branched_at_the_width_it_reads() {
        let mut walked = 0;
        for opcode in every_opcode() {
            let Some(branch) = branch_form(opcode) else {
                continue;
            };
            walked += 1;

            assert_eq!(
                width(opcode),
                width(branch),
                "{opcode:?} is branched by a row reading another width",
            );
            assert!(
                !crate::transfer::branches(opcode),
                "{opcode:?} computes a comparison and already branches",
            );
            assert!(
                crate::transfer::branches(branch),
                "{opcode:?} names {branch:?}, which reaches no landing",
            );
            assert_eq!(
                crate::bank::banks(opcode).named(),
                3,
                "{opcode:?} does not name a destination and two sources",
            );
            assert_eq!(
                crate::bank::banks(branch).named(),
                2,
                "{branch:?} does not name the two sources it compares",
            );
            assert_eq!(
                opcode.immediate(),
                None,
                "{opcode:?} compares against a constant and not a register",
            );
            assert_eq!(
                branch.immediate(),
                None,
                "{branch:?} compares against a constant and not a register",
            );
            assert_eq!(
                branch_form(branch),
                None,
                "{branch:?} is a branch form and is branched again",
            );
        }

        assert_eq!(
            walked, 20,
            "the comparisons a branch tests are not the twenty the registry \
             declares",
        );
    }

    /// Each comparison is branched by a row of its own.
    ///
    /// The other half of the relation's shape, and the one place it differs
    /// from the fold's: thirty rows fold onto eighteen, and twenty
    /// comparisons are branched by twenty branches. Two comparisons sharing
    /// one branch would be a rewrite that answered the wrong test for one of
    /// them, and it would pass every check above.
    #[test]
    fn the_rows_branched_to_are_twenty() {
        let mut destinations: Vec<Opcode> =
            every_opcode().into_iter().filter_map(branch_form).collect();
        let named = destinations.len();
        destinations.sort_unstable();
        destinations.dedup();

        assert_eq!(
            (named, destinations.len()),
            (20, 20),
            "the rows branched to are not twenty distinct rows",
        );
    }

    /// A reversed row reads everything its twin reads, and reads it the same
    /// way.
    ///
    /// The check that catches the way a hand-written pair goes wrong, and
    /// here it catches two ways at once. A width slipping is the fold's
    /// failure and it is this one's: `Xslt32` reversed to `Xsgt64` is a
    /// relation every count still accepts and every program it rewrites
    /// answers differently above bit thirty-one. A family slipping is the
    /// one this relation adds: a comparison reversed to a *branch* would be a
    /// rewrite that dropped the destination and invented a landing, and every
    /// count would still accept it.
    ///
    /// So all four of the things the registry states about the pair are held
    /// — the operand schema, the register files, the width, and the immediate
    /// reading — because exchanging two sources changes which source is read
    /// first and nothing else.
    #[test]
    fn every_reversed_row_reads_what_its_twin_does() {
        let mut walked = 0;
        for opcode in every_opcode() {
            let Some(turned) = reversed_form(opcode) else {
                continue;
            };
            walked += 1;

            assert_eq!(
                opcode.operand_layout(),
                turned.operand_layout(),
                "{opcode:?} reverses to a row decoded by another schema",
            );
            assert_eq!(
                crate::bank::banks(opcode),
                crate::bank::banks(turned),
                "{opcode:?} reverses to a row reading another register file",
            );
            assert_eq!(
                width(opcode),
                width(turned),
                "{opcode:?} reverses to a row comparing at another width",
            );
            assert_eq!(
                opcode.immediate(),
                turned.immediate(),
                "{opcode:?} reverses to a row reading its immediate the \
                 other way",
            );
            assert_eq!(
                crate::transfer::branches(opcode),
                crate::transfer::branches(turned),
                "{opcode:?} reverses to a row of the other half of the \
                 family",
            );
            assert_eq!(
                reversed_form(turned),
                Some(opcode),
                "{opcode:?} reverses to a row that does not reverse back to \
                 it",
            );
        }

        assert_eq!(
            walked, 40,
            "the rows that reverse are not the twenty comparisons and the \
             twenty branches the registry declares",
        );
    }

    /// The rows that are their own reversal are the eight equality tests.
    ///
    /// The half of the statement that has no second row, and the reason it
    /// has none: exchanging the two sources of an equality does not change
    /// what it answers, so a consumer that needs the other order writes the
    /// same row with its operands turned around. Every ordering has a second
    /// row because exchanging its sources answers a different test.
    ///
    /// Written as the whole set because a ninth row appearing here is a test
    /// somebody declared symmetric that is not, and the rewrite that reads it
    /// then answers the wrong number with every count beside it green.
    #[test]
    fn the_rows_that_are_their_own_reversal_are_the_eight_equalities() {
        let held: Vec<Opcode> = every_opcode()
            .into_iter()
            .filter(|opcode| reversed_form(*opcode) == Some(*opcode))
            .collect();

        assert_eq!(
            held,
            [
                Opcode::BrIfXeq32,
                Opcode::BrIfXneq32,
                Opcode::BrIfXeq64,
                Opcode::BrIfXneq64,
                Opcode::Xeq64,
                Opcode::Xneq64,
                Opcode::Xeq32,
                Opcode::Xneq32,
            ],
            "the rows that reverse to themselves are not the equality tests",
        );
    }

    /// Reversing is not negating.
    ///
    /// The canary the branch half needs most, because the two relations name
    /// the same twenty rows and answer different ones. `BrIfXslt32` negates
    /// to `BrIfXsgteq32` and reverses to `BrIfXsgt32`; a statement that
    /// wrote one where the other belonged would compile, would satisfy every
    /// width and schema check above, and would turn a loop's exit test into
    /// its entry test.
    #[test]
    fn reversing_a_branch_is_not_negating_it() {
        let mut walked = 0;
        for opcode in every_opcode() {
            let Some(turned) = reversed_form(opcode) else {
                continue;
            };
            let Some(negated) = crate::transfer::inverse(opcode) else {
                continue;
            };
            walked += 1;

            assert_ne!(
                turned, negated,
                "{opcode:?} reverses to the row it negates to",
            );
        }

        assert_eq!(
            walked, 20,
            "the rows that both reverse and negate are not the twenty \
             branches",
        );
    }

    /// The rows both the branch relation and the reversal name are exactly
    /// the comparisons.
    ///
    /// [`no_row_answers_two_relations`] holds the three rewriting relations
    /// apart, and this one is deliberately outside it: reversal is not a
    /// rewrite into other work, so a comparison answering it *and*
    /// [`branch_form`] is not a row a pass could rewrite two ways with
    /// nothing saying which — it is one row that can be turned around and
    /// then fused, in either order, to the same program.
    ///
    /// That is a claim, so it is judged rather than written down: the overlap
    /// is the twenty comparisons, every one of them, and no branch row and no
    /// other row is in it.
    ///
    /// [`no_row_answers_two_relations`]:
    ///     #method.no_row_answers_two_relations
    #[test]
    fn the_overlap_of_the_two_comparison_relations_is_the_comparisons() {
        let apart: Vec<Opcode> = every_opcode()
            .into_iter()
            .filter(|opcode| {
                branch_form(*opcode).is_some()
                    != (reversed_form(*opcode).is_some()
                        && !crate::transfer::branches(*opcode))
            })
            .collect();

        assert!(
            apart.is_empty(),
            "{} rows are named by one comparison relation and not the other: \
             {apart:?}",
            apart.len(),
        );
        assert_eq!(
            every_opcode()
                .into_iter()
                .filter(|opcode| branch_form(*opcode).is_some())
                .count(),
            20,
            "the overlap is not the twenty comparisons",
        );
    }

    /// The reversal answers the rows a machine acts on, and nothing else.
    ///
    /// The positive and negative canaries side by side, each one a value a
    /// consumer reads and acts on rather than a count.
    ///
    /// The positives are the two shapes the statement spells: an ordering
    /// answers its turned twin in both halves of the family, and an equality
    /// answers itself. The negatives are the three ways a row looks like a
    /// comparison and has no reversal — an immediate cannot move to the left
    /// of the operator, `BrIf` tests one register against nothing, and the
    /// stepped row writes the register it tests, so exchanging its sources
    /// would exchange what it steps.
    #[test]
    fn the_reversal_answers_the_two_shapes_and_refuses_the_three() {
        assert_eq!(reversed_form(Opcode::Xslt32), Some(Opcode::Xsgt32));
        assert_eq!(reversed_form(Opcode::Xugteq64), Some(Opcode::Xulteq64));
        assert_eq!(reversed_form(Opcode::BrIfXult64), Some(Opcode::BrIfXugt64));
        assert_eq!(reversed_form(Opcode::Xeq32), Some(Opcode::Xeq32));
        assert_eq!(reversed_form(Opcode::BrIfXneq64), Some(Opcode::BrIfXneq64));

        assert_eq!(
            reversed_form(Opcode::BrIfXslt32I8),
            None,
            "a row comparing against a constant reversed, and a constant has \
             no side to move to",
        );
        assert_eq!(
            reversed_form(Opcode::BrIf),
            None,
            "a row testing one register reversed the source it has none to \
             exchange with",
        );
        assert_eq!(
            reversed_form(Opcode::XaddBrIfXneq32I32),
            None,
            "the stepped row reversed, and exchanging its sources exchanges \
             what it steps",
        );
        assert_eq!(
            reversed_form(Opcode::Xadd32),
            None,
            "a row that computes no comparison reversed",
        );
    }

    /// The three relations name different rows.
    ///
    /// A row answering two of them would be one a pass could rewrite two ways
    /// with nothing saying which, and the answer would be whichever the pass
    /// asked first.
    ///
    /// Every pairing is walked, so a relation added later is caught against
    /// both of the others rather than against whichever this was written
    /// beside.
    #[test]
    fn no_row_answers_two_relations() {
        let mut held = 0;
        for opcode in every_opcode() {
            let answers = usize::from(register_form(opcode).is_some())
                + usize::from(fused(opcode).is_some())
                + usize::from(branch_form(opcode).is_some());
            held += answers;
            assert!(
                answers < 2,
                "{opcode:?} answers to {answers} relations at once",
            );
        }

        assert_eq!(
            held, 52,
            "the rows the three relations name are not the thirty that fold, \
             the two that fuse and the twenty that branch",
        );
    }

    /// Every pair that answers reaches a row the registry declares as a
    /// stepped branch, and every such row is reached.
    ///
    /// What makes the `_ => None` a statement. Walked over the whole tag
    /// space in both directions: a pair naming a row that is not a stepped
    /// branch fails, and a stepped branch added to the registry with no pair
    /// naming it fails too — which is the direction a hand-written table
    /// drifts in, and the direction that leaves a producer with a row it
    /// cannot choose.
    #[test]
    fn every_stepped_row_is_reached_and_no_other_row_is() {
        let declared: Vec<Opcode> = every_opcode()
            .into_iter()
            .filter(|opcode| crate::transfer::steps_and_branches(*opcode))
            .collect();

        let rows = every_opcode();
        let mut reached: Vec<Opcode> = Vec::new();
        for steps in &rows {
            for branches in &rows {
                let Some(answer) = stepped_form(Stepping {
                    steps: *steps,
                    carries: 0,
                    branches: *branches,
                    against: 0,
                }) else {
                    continue;
                };
                if !reached.contains(&answer.opcode) {
                    reached.push(answer.opcode);
                }
            }
        }

        assert_eq!(
            reached, declared,
            "the rows the crossing reaches are not the rows the registry \
             declares under the stepped schema",
        );
        assert_eq!(
            declared.len(),
            2,
            "the registry holds a number of stepped branches this judge was \
             not written against",
        );
    }

    /// A stepped row, the rows it fuses and the branch it ends in all read at
    /// one width and one bank.
    ///
    /// The way a hand-written triple goes wrong is a width slipping, and the
    /// program it rewrites then answers differently above bit thirty-one with
    /// every count beside it green. Held against the three things the
    /// registry already states about all three rows.
    #[test]
    fn every_stepped_pair_reads_at_the_width_the_fused_row_does() {
        let rows = every_opcode();
        let mut walked = 0;
        for steps in &rows {
            for branches in &rows {
                let (steps, branches) = (*steps, *branches);
                let Some(answer) = stepped_form(Stepping {
                    steps,
                    carries: 0,
                    branches,
                    against: 0,
                }) else {
                    continue;
                };
                walked += 1;

                assert_eq!(
                    width(steps),
                    width(answer.opcode),
                    "{steps:?} steps a row that reads at another width",
                );
                assert_eq!(
                    width(branches),
                    width(answer.opcode),
                    "{branches:?} ends a row that reads at another width",
                );
                assert_eq!(
                    crate::bank::banks(steps).slots()[0],
                    crate::bank::banks(answer.opcode).slots()[0],
                    "{steps:?} steps a register of another file",
                );
                assert_eq!(
                    crate::bank::banks(branches).slots()[0],
                    crate::bank::banks(answer.opcode).slots()[0],
                    "{branches:?} tests a register of another file",
                );
                assert!(
                    crate::transfer::branches(branches),
                    "{branches:?} ends a stepped row and takes no branch",
                );
                assert!(
                    !crate::transfer::branches(steps),
                    "{steps:?} steps a stepped row and takes a branch of its \
                     own",
                );
            }
        }

        assert_eq!(
            walked, 16,
            "the crossing does not name the four stepping rows against the \
             two branch spellings at both widths",
        );
    }

    /// The three constants cross by the readings their own rows declare.
    ///
    /// Each assertion here is one of the three ways a producer deriving the
    /// fused row by hand writes a guest that runs and answers a different
    /// number, and none of the three shows up as a refusal.
    #[test]
    fn the_constants_cross_by_the_readings_their_rows_declare() {
        let stepped = stepped_form(Stepping {
            steps: Opcode::Xadd32U8,
            carries: 1,
            branches: Opcode::BrIfXneq32I8,
            against: -1,
        })
        .expect("an increment against a byte-wide bound crosses");
        assert_eq!(stepped.opcode, Opcode::XaddBrIfXneq32I32);
        assert_eq!(stepped.by, 1);
        assert_eq!(
            stepped.rhs,
            u32::from_ne_bytes((-1_i32).to_ne_bytes()),
            "the branch's comparand crossed as the byte it was spelled in \
             rather than as the number that byte reads as",
        );

        let subtracting = stepped_form(Stepping {
            steps: Opcode::Xsub32U8,
            carries: 1,
            branches: Opcode::BrIfXneq32I32,
            against: 0,
        })
        .expect("a decrement against a word-wide bound crosses");
        assert_eq!(
            subtracting.by, -1,
            "a row that takes one from the counter crossed as a row that \
             adds one to it",
        );

        let wrapped = stepped_form(Stepping {
            steps: Opcode::Xadd32U32,
            carries: 0x8000_0000,
            branches: Opcode::BrIfXneq32I32,
            against: 0,
        })
        .expect("every constant reaches a step at thirty-two bits");
        assert_eq!(
            wrapped.by,
            i32::MIN,
            "a constant the low half reads as its own bits crossed as \
             something else",
        );
    }

    /// A constant that does not reach the fused row's field answers nothing.
    ///
    /// The negative canary the three above need. The same constant crosses at
    /// thirty-two bits and does not at sixty-four, because the step is one
    /// signed word wide and the whole width sign-extends it: a producer
    /// handed a wrapped value there would step the counter by a negative
    /// number where the guest asked for four thousand million.
    #[test]
    fn a_constant_the_step_cannot_carry_answers_nothing() {
        assert!(
            stepped_form(Stepping {
                steps: Opcode::Xadd64U32,
                carries: 0x8000_0000,
                branches: Opcode::BrIfXneq64I32,
                against: 0,
            })
            .is_none(),
            "a constant past the step's own reading crossed as a wrapped \
             value at the whole width",
        );
        assert!(
            stepped_form(Stepping {
                steps: Opcode::Xadd32U32,
                carries: 0,
                branches: Opcode::BrIfXslt32I32,
                against: 0,
            })
            .is_none(),
            "a branch the stepped row does not spell was fused into it",
        );
        assert!(
            stepped_form(Stepping {
                steps: Opcode::Xadd32U32,
                carries: 0,
                branches: Opcode::BrIfXneq64I32,
                against: 0,
            })
            .is_none(),
            "a step at one width was fused with a branch at the other",
        );
        assert!(
            stepped_form(Stepping {
                steps: Opcode::Xmul32S8,
                carries: 1,
                branches: Opcode::BrIfXneq32I8,
                against: 0,
            })
            .is_none(),
            "a row that is no step crossed as one",
        );
    }

    /// Every row a branch absorbs reads at that branch, and no other row
    /// answers so.
    ///
    /// Both directions, over the whole tag space: an `Absorbed` answer for a
    /// row [`branch_form`] names nothing would be a read placed at a site no
    /// fold reaches, and an `Own` answer for a row it does name is the exact
    /// silence this contract was written to end.
    #[test]
    fn every_absorbed_row_reads_at_the_branch_that_absorbs_it() {
        let mut absorbed = 0;
        for opcode in every_opcode() {
            match (reading(opcode), branch_form(opcode)) {
                (Reading::Absorbed(named), Some(branch)) => {
                    assert_eq!(
                        named, branch,
                        "{opcode:?} is read at a row that is not its branch",
                    );
                    absorbed += 1;
                }
                (Reading::Absorbed(named), None) => {
                    unreachable!(
                        "{opcode:?} reads at {named:?} and folds to no branch"
                    )
                }
                (Reading::Own | Reading::Paired, Some(branch)) => {
                    unreachable!(
                        "{opcode:?} folds to {branch:?} and reads elsewhere"
                    )
                }
                (Reading::Own | Reading::Paired, None) => {}
            }
        }
        assert_eq!(absorbed, 20);
    }

    /// Every row a fused stepped row absorbs answers `Paired`, and no other
    /// row does.
    ///
    /// The second absorbing fold this module names, and the reason the
    /// reading is a closed set of three rather than an `Option`: a stepping
    /// row's reads move as surely as a comparison's, and the row they move to
    /// is not determined by the stepping row alone.
    #[test]
    fn every_stepping_row_reads_where_the_pair_was_fused() {
        let mut paired = 0;
        for opcode in every_opcode() {
            assert_eq!(
                matches!(reading(opcode), Reading::Paired),
                steps_into_a_fused_row(opcode),
                "{opcode:?} disagrees with the stepped list about its reads",
            );
            paired += usize::from(steps_into_a_fused_row(opcode));
        }
        assert_eq!(paired, 8);
    }

    /// No row is both absorbed by a branch and fused into a stepped row.
    ///
    /// [`reading`] answers the branch first, so a row in both sets would
    /// answer `Absorbed` and its stepped fold would be a reading nothing
    /// states. The match order is what would hide it, so the disjointness is
    /// held here rather than being read off that order.
    #[test]
    fn no_row_is_absorbed_by_a_branch_and_fused_into_a_step_alike() {
        for opcode in every_opcode() {
            assert!(
                !(branch_form(opcode).is_some()
                    && steps_into_a_fused_row(opcode)),
                "{opcode:?} stands in both absorbing folds",
            );
        }
    }

    /// Every row neither fold reaches reads at its own site.
    ///
    /// The denominator of the two counts above: without it a contract that
    /// had started answering `Own` for everything would still pass both, and
    /// a consumer reading it would place every read where it always did.
    #[test]
    fn every_other_row_reads_at_its_own_site() {
        let rows = every_opcode();
        let own = rows
            .iter()
            .filter(|opcode| matches!(reading(**opcode), Reading::Own))
            .count();
        assert_eq!(own, rows.len() - 28);
    }
}
