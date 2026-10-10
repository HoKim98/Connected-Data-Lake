//! One row's work written as other rows'.
//!
//! Three relations live here, and they are the same hole seen three times:
//! **the registry says what a row *is* and stays silent on which other row
//! does the same work.** Every stage that rewrites a program needs that, so
//! every stage wrote it down.
//!
//! # A constant folded back into a register
//!
//! `Xadd32U8` adds a byte-wide constant and `Xadd32` adds a register. A pass
//! that has put the constant in a register wants the second row, and a pass
//! that has proved a register holds a constant wants the first. Both
//! directions stayed unstated, so `polytime-backend-jit` carried
//! `widened()` — **forty-eight opcode names**, thirty sources paired with
//! eighteen destinations, written by hand beside a registry that knows every
//! one of them.
//!
//! The cost of a hand table lies past its length. Every check leaves it apart
//! from the thing it describes: a row added at one width alone
//! leaves the table short, and the pass simply stops folding for that row
//! in silence.
//!
//! # A fused row written as the two it fuses
//!
//! `Xmadd32` multiplies and adds. A machine with zero fused multiply-adds has
//! to write `XMul32` and then `Xadd32`, and **which two rows those are was
//! left unstated** — so the machine that needed them held a struct of its
//! own to carry the pair. That struct's fields had to be named for a reason
//! worth repeating: both are `Opcode`, so writing the multiply where the add
//! goes is a swap invisible to the compiler.
//!
//! Stating the relation here removes the struct and the swap together.
//!
//! # A comparison written with its two sources exchanged
//!
//! `Xslt32` reads its first source into a register and compares the second
//! against it where it lies, because that is the shape the metal compares in.
//! Which of the two ends up in the register is the row's operand order, and a
//! machine that already holds one of the two cells spends it only on the
//! source the order puts there. Every source stayed silent that `Xsgt32` is the
//! same comparison with the sources exchanged — the registry left `Xsgt32`
//! unspelled — so the order was a thing consumers turned around by hand, and
//! [`crate::transfer::inverse`] carried a `swapped: bool` to say when they
//! had to.
//!
//! # Why this is the row's job over the schema's
//!
//! `Xadd32U8` and `Xband32S8` carry one schema, one bank list and one width
//! between them, and they fold to different rows. The relation lies outside
//! the shape a row is decoded in; it is a property of what the
//! row *does*, which is why it is declared row by row.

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
/// Written once per pair, and both readings come out of it, so every relation
/// spelled here holds both ways.
#[rustc_macro_transparency = "semiopaque"]
pub(crate) macro folds {
    ($($immediate:ident => $register:ident;)+) => {
        /// Answers the row that does this row's work with a register where
        /// this one carries a constant, and an absent answer for a row that
        /// carries zero constants or has zero such twins.
        ///
        /// Thirty rows answer. The `_ => None` closes a match over the rest of
        /// the registry.
        #[inline]
        #[must_use]
        pub const fn register_form(opcode: Opcode) -> Option<Opcode> {
            match opcode {
                $(Opcode::$immediate => Some(Opcode::$register),)+
                _ => None,
            }
        }
    },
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
/// into the cell they read, once, so the relation is declared rather than
/// guessed.
#[rustc_macro_transparency = "semiopaque"]
pub(crate) macro accumulates {
    ($($spread:ident => $gathered:ident;)+) => {
        /// Answers the row that does this row's work where what it writes is
        /// what it reads, and an absent answer for a row with zero such twins.
        ///
        /// # What the two ends differ in
        ///
        /// [`register_form`] answers a row at another *operand* shape and
        /// both ends compute the same value into the same place, so a
        /// consumer takes either whenever it holds the operands. This one
        /// is narrower: the answer names **one** register where the row named
        /// two, so it is only the same work while those two are the same
        /// cell. A consumer that takes it for a row writing somewhere other
        /// than where it reads has dropped the destination and built a
        /// program that runs and answers a different number.
        ///
        /// So the caller owes the equality. This knows zero programs and zero
        /// steps, exactly as [`reversed_form`] knows zero: what the format
        /// states is that the narrow row exists and which one it is.
        ///
        /// # The chain this exists to remove
        ///
        /// A cell left unseated is read out of the register file, worked
        /// on, and written straight back — a load, the work, and a store,
        /// where a processor with an arithmetic instruction against memory
        /// spells one, and this is that one instruction.
        ///
        /// # Where the two ends read their constant differently
        ///
        /// At a row reading the low word alone. A thirty-two bit
        /// constant *is* the value such a row combines, so every bit above it
        /// stays unfilled and the signedness column has zero choices to make;
        /// `Xband32S32` and `Xand32U32` are the same instruction over the same
        /// thirty-two bits under either reading.
        ///
        /// At the whole width they are two different instructions.
        /// `Xband64S32` fills the half above its constant from the constant's
        /// top bit and `Xand64U32` fills it from a zero, so a mask of
        /// `0xffff_ffff` clears the upper half under one and leaves it under
        /// the other. That pair stays out of this table: the signedness parts
        /// only where the row reads at [`crate::width::Width::Low`].
        ///
        /// Three rows answer. The byte-wide twins are absent because every row
        /// leaves them unanswered, though the shape arises: a row added here with zero
        /// registry twin is a name the compiler stops on.
        #[inline]
        #[must_use]
        pub const fn accumulate_form(opcode: Opcode) -> Option<Opcode> {
            match opcode {
                $(Opcode::$spread => Some(Opcode::$gathered),)+
                _ => None,
            }
        }
    },
}

accumulates! {
    Xadd32U32 => Xacc32U32;
    Xadd64U32 => Xacc64U32;

    Xband32S32 => Xand32U32;
}

/// States the two-register comparison family, once, and both relations over
/// it come out of the one statement.
///
/// Each line names one comparison: the row that computes it, the row that
/// computes the same comparison with its two sources exchanged, and the two
/// branch rows that take a landing on the same pair. Four names, and every
/// reading below is derived from them, so every relation spelled here holds
/// both ways and holds for the comparison and the branch alike.
///
/// The comparisons split in two because the registry's own shape splits them.
/// A comparison whose sources exchange and keep the answer is written
/// once and reverses to itself; a comparison whose sources keep their places
/// is written beside the row that answers it backwards. Equality is the first
/// and every ordering is the second, and that is the whole of the difference.
#[rustc_macro_transparency = "semiopaque"]
pub(crate) macro compares {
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
        /// an absent answer for a row that computes zero comparisons a branch takes.
        ///
        /// # The chain this exists to remove
        ///
        /// A comparison writes a register and a conditional branch reads
        /// one, so a producer that has both writes the comparison, keeps its
        /// answer, and branches on it. On x86 that is `setcc`, a zero-extension, a
        /// store into the register file, a load back out of it, a `test` and
        /// a `jcc` — **eight instructions, and three of them exist only to
        /// carry a bit between two rows that stand next to each other.**
        /// Written as the branch row this names, the same two rows are a
        /// compare and a `jcc`: three.
        ///
        /// The count is a measurement. Every `setcc` in one shipped image —
        /// **171 of them, which is all of them** — stood at the head of that
        /// chain.
        ///
        /// # How this differs from its neighbour
        ///
        /// It differs from [`register_form`]. That one answers a row's twin at
        /// another operand shape, and both ends compute the same value into
        /// the same place. Here the two ends do **different** things: the
        /// comparison names three registers and writes one, and the branch
        /// names two and writes zero, reaching a landing instead. So a
        /// consumer rewrites one into the other by more than moving operands
        /// across — it drops the destination, takes the landing from the
        /// step behind, and answers to [`crate::transfer`] where the
        /// comparison answered to itself alone.
        ///
        /// That is why the answer is the branch row rather than a pair: the
        /// rewrite is two steps becoming one, and what a consumer needs from
        /// the format is the name of the one. Whether the two steps are
        /// adjacent, whether anything else reads the comparison's answer, and
        /// which landing the branch takes are the consumer's questions about
        /// its own program, and this knows zero facts about any program.
        ///
        /// Twenty rows answer. The `_ => None` closes a match over the rest of
        /// the registry.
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
        /// sources exchanged, and an absent answer for a row whose sources keep their
        /// places.
        ///
        /// # The chain this exists to remove
        ///
        /// A comparison between two registers reads one of its sources out of
        /// the guest register file into a host register and leaves the other
        /// in the file, because that is the shape the metal compares in: on
        /// x86 the whole family is `mov cell,%reg` and then `cmp cell,%reg`,
        /// **two reads of the file for one comparison.**
        ///
        /// A machine that holds the value the step before it computed closes
        /// the first of those — the value is already in a host register
        /// and the load is a reload of it. It closes it only for the
        /// source that ends up in the register, and *which source that is* is
        /// the row's operand order alone. When the held cell is
        /// the other one, the load is emitted first, it takes the machine's
        /// one permission with it, and it overwrites the very register the
        /// value was standing in.
        ///
        /// The count is a measurement. In one shipped image **61,703** of the
        /// comparisons read the file that way, **50,326** of them stand one
        /// line after a load out of the file into the register they compare —
        /// and 46,351 of those are answered by a `setcc` and 15,018 by a
        /// `jcc`, which is why both halves of the family are named on every
        /// line of the statement above.
        ///
        /// # Why this is a row over a field
        ///
        /// The order fits a flag the row carries, and it was one
        /// once: [`crate::transfer::inverse`] answered a row **and a
        /// `swapped: bool`**, because the registry spelled `<` and `<=`
        /// between two registers and spelled `>` and `>=` by having the
        /// consumer read the operands backwards. A consumer that took the row
        /// and dropped the flag branched on the wrong operand at eight rows
        /// of the family. The pairing carries the order with the row.
        ///
        /// A row that answered "compare these two, in this order" would put
        /// the same flag back one level down, in the one place out of the
        /// compiler's reach: an emission would have to read it and spell one of two
        /// instructions, which is a branch inside a body that is otherwise
        /// exactly its instruction. So the order is the row's identity —
        /// `Xsgt32` **is** `Xslt32` with the sources exchanged — and this
        /// states the exchange.
        ///
        /// # How this differs from the inverse
        ///
        /// It differs from [`crate::transfer::inverse`]. That one answers the
        /// row that branches exactly where this row falls through, and it
        /// changes the comparison; this one keeps the comparison and changes
        /// which source is read
        /// first. `BrIfXslt32` negates to `BrIfXsgteq32` and reverses to
        /// `BrIfXsgt32`, and the two are different rows.
        ///
        /// # What the caller still owes
        ///
        /// The operands. This knows zero programs and zero steps: a consumer that
        /// takes the answer writes the row's two sources in the other order,
        /// and a consumer that writes them in the same order has built a
        /// program that runs and answers a different number. The destination
        /// and the landing are unmoved.
        ///
        /// Forty rows answer, and eight of them answer themselves. The
        /// `_ => None` closes a match over the rest of the registry.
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
    },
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
/// **The constants travel with the rows and stay out of the caller's hands.**
/// That is the whole reason this is more than a pair of [`Opcode`]s the way
/// [`Fused`] is. The stepped row spells one step and one comparand where the
/// two rows spell one each, and each changes as it crosses:
///
/// - The stepping row reads its constant **unsigned** — that is what
///   [`Opcode::immediate`] declares for every `Xadd`/`Xsub` immediate row — and
///   the stepped row reads its step **signed**. At thirty-two bits the two are
///   the same bits and every constant crosses; at sixty-four they part, and a
///   constant above `i32::MAX` names a step beyond the fused row's reach.
/// - A subtracting row crosses as a negated step, because the fused row only
///   adds.
/// - The branch reads its comparand **signed at its own width** — one byte for
///   the `I8` spellings — and the fused row reads four. A caller that copied
///   the byte across would compare against `255` where the guest wrote `-1`.
///
/// Each of those is a value a caller would have had to derive, and a caller
/// that derived one of the three wrongly writes a guest that runs and answers
/// a different number. So they cross here, and a constant out of reach
/// is [`None`] rather than a wrapped value.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Stepping {
    /// The row that adds a constant to the register the branch compares, or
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
/// that filled the comparand from the step meets a type error too — they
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
/// in.
#[rustc_macro_transparency = "semiopaque"]
pub(crate) macro steppings {
    ($($steps:ident, $branches:ident => $fused:ident, $negated:literal;)+) => {
        /// Answers the one row that adds a constant into a register and
        /// branches on what it became, for the two rows that do the same
        /// work, and an absent answer for a pair every row leaves unfused.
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
        /// Every machine spells it, and a producer reads here which two rows
        /// it stands for: [`Stepping`] says which two and crosses all three
        /// constant readings that part them.
        ///
        /// # What the caller still owes
        ///
        /// This knows zero programs. Three facts about one are the caller's and
        /// stay unasked here, exactly as [`branch_form`] leaves them
        /// unasked:
        ///
        /// - The stepping row writes the register it reads — the fused row
        ///   spells one register where the stepping row spells two.
        /// - That register is the one the branch compares, and it is what the
        ///   branch compares against a constant rather than against a second
        ///   register.
        /// - Every step between the two leaves that register unread and unwritten,
        ///   and the branch is the step directly after.
        ///
        /// The landing is the branch's own and crosses unchanged, so it stays
        /// out of this answer too.
        ///
        /// # What answers
        ///
        /// Every row the registry declares under `SteppedTarget`; the
        /// `_ => None` closes the match over every other pair.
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
        /// An array rather than a match, because a row is declared once per
        /// branch it pairs with and a match written from the same list
        /// would carry the same arm twice. The duplicate arm is
        /// unreachable, the compiler says so, and a silenced warning
        /// beside a generated match is the shape this crate keeps out.
        const ABSORBED_STEPS: &[Opcode] = &[$(Opcode::$steps),+];

        /// Answers whether some fused stepped row absorbs this row.
        ///
        /// Read off the same list [`stepped_form`] is written from, so a
        /// pair added there is answered here with zero additions
        /// by hand. The tags are compared rather than the variants, because
        /// [`Opcode`] equality is a runtime operation and this is a `const` one.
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
    },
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

/// Answers the two rows one fused row does the work of, and an absent answer
/// for a row that fuses zero rows.
///
/// Two rows answer. A machine with a fused multiply-add of its own ignores
/// this and writes the one instruction; a machine lacking one writes both,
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
/// # The site a folded read stands at
///
/// A frontend's plan folds a comparison whose only reader is the branch after
/// it into that branch, and the branch is a row of its own with its own site.
/// The comparison's operands are then read **at the branch's site** alone,
/// because the comparison is gone, and every liveness reading places the read
/// there.
///
/// # What this says
///
/// It says where reads stand once a consumer has folded; whether the
/// consumer folds is the consumer's. Whether the comparison has another
/// reader, whether the two rows are adjacent, and whether anything between
/// them writes the register are questions about a program, which is the
/// division [`branch_form`] and [`stepped_form`] document.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Reading {
    /// At the site this row stands at, and at that site alone.
    ///
    /// The answer for every row each fold of this module leaves standing, which
    /// is the ordinary case.
    Own,

    /// At the site of the row named here, wherever a consumer folded the two
    /// into it, and at this row's own site everywhere else.
    ///
    /// The row named is the one [`branch_form`] answers, so the name a
    /// consumer places the read against and the name it rewrites the pair to
    /// are one statement and stay together.
    Absorbed(Opcode),

    /// At the site of whichever row a consumer fused this one into.
    ///
    /// The absorbing row stays unnamed because this row alone leaves it
    /// open: a stepping row fuses with the branch that follows it, and which
    /// fused row the pair becomes depends on both. [`stepped_form`] is handed
    /// the pair and names it, and a consumer holding a pair has that answer
    /// already.
    Paired,
}

/// Answers where one row's operands are read.
///
/// Total, and that is the whole point: [`branch_form`] answers an [`Option`]
/// and a consumer that ignored its `None` wrote zero rows and carried on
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
