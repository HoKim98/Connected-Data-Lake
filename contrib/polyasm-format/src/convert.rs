//! What one conversion between the integer file and the floating one means.
//!
//! Sixteen rows read a float and write a whole number, and sixteen more read
//! a whole number and write a float. Which of the two files each side names
//! is [`crate::bank`]'s answer and how wide each side is is in the row's own
//! spelling, and the question this module answers is the one that decides
//! what a program computes: **what does a conversion answer for a value its
//! destination does not hold?**
//!
//! The registry carries two answers. `X32FromF64S` stops on such a value and
//! `X32FromF64SSat` clamps it to the nearest end, answering zero for a value
//! that is not a number. Those two rows share everything else — the same
//! files, the same widths, the same rounding — so a machine tells them apart
//! through [`converted`], and answers `0x7fff_ffff` exactly where the
//! format says so.
//!
//! # Beside the registry
//!
//! The meaning stands here, as calls: the four destination ranges, the three
//! exceptional readings of a float, and which rows clamp. A machine reads the
//! row and gets the answer, and every machine combines the same bounds.
//!
//! # Left to the machine
//!
//! Every one of these rows truncates toward zero, which is the one direction
//! PolyASM spells, so a row declares no rounding. Which host instruction
//! reaches the answer is the machine's choice.

use crate::{executable::Opcode, width::Width};

/// What a conversion out of the floating file answers for a value its
/// destination does not hold.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum OutOfRange {
    /// The nearest end of the destination, and zero for a value that is not a
    /// number.
    ///
    /// Both halves are the claim. A machine that clamped and left a value
    /// that is not a number at whichever end its silicon answers would be
    /// right about every number and wrong about the one input a caller
    /// reaches this row for.
    Clamps,

    /// The step stops instead of answering a number.
    ///
    /// A stop instead of a value, because every value the destination holds
    /// is a value some program means, so each one stays free of the meaning
    /// "it did not fit".
    Stops,
}

/// One conversion between the two scalar files.
///
/// Two shapes and not one with an absent field, because the two questions are
/// different: a float that becomes a whole number can fail to fit and a whole
/// number that becomes a float cannot. A single shape carrying an `Option`
/// would let a reader ask the wrong one of the two and get `None` back as
/// though it were an answer.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Conversion {
    /// A number becomes a whole one, toward zero.
    ToInteger {
        /// How wide the float being read is.
        source: Width,
        /// How wide the whole number being written is.
        destination: Width,
        /// Whether that whole number reads as signed.
        signed: bool,
        /// What a value the destination does not hold answers.
        out_of_range: OutOfRange,
    },

    /// A whole number becomes one that is not.
    ///
    /// # What a whole number the destination does not hold exactly answers
    ///
    /// The float nearest it, and the one whose significand is even where two
    /// are equally near. There is no second reading to choose from and no
    /// row that spells another, which is why this carries no `out_of_range`
    /// of its own: every whole number lies inside the range of both
    /// precisions, so the only question a conversion into the floating file
    /// can be asked is which of two neighbours a value between them takes,
    /// and IEEE-754 answers it.
    ///
    /// It is said here because two machines have to agree about it and a
    /// machine reaching its host's own conversion is reaching for whatever
    /// that host rounds by. [`Conversion::significand_bits`] is how far a
    /// machine that assembles the answer itself reads before it rounds.
    ToFloat {
        /// How wide the whole number being read is.
        source: Width,
        /// Whether it reads as signed.
        signed: bool,
        /// How wide the float being written is.
        destination: Width,
    },
}

impl Conversion {
    /// Answers the lowest and highest whole number this conversion's
    /// destination holds, or nothing where it writes a float.
    ///
    /// The four bounds are the destination types' own and are reached through
    /// them rather than written out: the range of an `i32` is what `i32` says
    /// it is, and a second spelling of it here would be a second answer to
    /// the same question.
    #[inline]
    pub fn range(self) -> Option<(i128, i128)> {
        let Self::ToInteger {
            destination,
            signed,
            ..
        } = self
        else {
            return None;
        };
        Some(match (destination, signed) {
            (Width::Sixteen, true) => {
                (i128::from(i16::MIN), i128::from(i16::MAX))
            }
            (Width::Sixteen, false) => {
                (i128::from(u16::MIN), i128::from(u16::MAX))
            }
            (Width::Low, true) => (i128::from(i32::MIN), i128::from(i32::MAX)),
            (Width::Low, false) => (i128::from(u32::MIN), i128::from(u32::MAX)),
            (Width::Whole, true) => {
                (i128::from(i64::MIN), i128::from(i64::MAX))
            }
            (Width::Whole, false) => {
                (i128::from(u64::MIN), i128::from(u64::MAX))
            }
        })
    }

    /// Answers the first whole number **above** everything this conversion's
    /// destination holds.
    ///
    /// One past the high end, which is the number a machine compares a float
    /// against rather than the high end itself. The two are not
    /// interchangeable and the difference is the whole of why this is a call:
    /// `i32::MAX` is not exactly representable at single precision and
    /// `2^31` is, at both precisions and at every width here, so a machine
    /// clamping against the high end would compare against a bound its own
    /// silicon rounded to something else.
    ///
    /// Nothing where the conversion writes a float, for the reason
    /// [`Conversion::range`] answers nothing there.
    #[inline]
    pub fn above(self) -> Option<i128> {
        self.range().and_then(|(_low, high)| high.checked_add(1))
    }

    /// Answers how many bits of significand the float this conversion writes
    /// carries, or nothing where it writes a whole number.
    ///
    /// The count is the destination type's own and includes the bit no
    /// encoding stores, because that is the bit a value is rounded at: a
    /// machine that read the stored width would round one place too low and
    /// answer a neighbour of the right answer at every value it had to round
    /// at all.
    ///
    /// This is what a machine with no conversion of its own reads. A host
    /// that spells the instruction reaches for it and needs none of this;
    /// one that has to assemble the answer out of a whole number's bits — an
    /// interpreter with no rounding in the library it is written against, a
    /// design in hardware — has to know where to cut, and a number of its own
    /// there is a second statement of what the destination is.
    ///
    /// Nothing where the conversion writes a whole number, for the reason
    /// [`Conversion::range`] answers nothing at a float destination: the
    /// question is not the one that row is asked.
    #[inline]
    pub fn significand_bits(self) -> Option<u32> {
        let Self::ToFloat { destination, .. } = self else {
            return None;
        };
        Some(match destination {
            Width::Sixteen => return None,
            Width::Low => f32::MANTISSA_DIGITS,
            Width::Whole => f64::MANTISSA_DIGITS,
        })
    }
}

/// Answers the conversion one opcode names, or nothing where it names none.
///
/// The whole set, so a reader that asks about a row and gets nothing knows
/// the row converts nothing, and never that this module was not told about
/// it.
#[inline]
pub fn converted(opcode: Opcode) -> Option<Conversion> {
    let to_integer =
        |source, destination, signed, out_of_range| Conversion::ToInteger {
            source,
            destination,
            signed,
            out_of_range,
        };
    Some(match opcode {
        Opcode::X32FromF32S => {
            to_integer(Width::Low, Width::Low, true, OutOfRange::Stops)
        }
        Opcode::X32FromF32U => {
            to_integer(Width::Low, Width::Low, false, OutOfRange::Stops)
        }
        Opcode::X32FromF64S => {
            to_integer(Width::Whole, Width::Low, true, OutOfRange::Stops)
        }
        Opcode::X32FromF64U => {
            to_integer(Width::Whole, Width::Low, false, OutOfRange::Stops)
        }
        Opcode::X64FromF32S => {
            to_integer(Width::Low, Width::Whole, true, OutOfRange::Stops)
        }
        Opcode::X64FromF32U => {
            to_integer(Width::Low, Width::Whole, false, OutOfRange::Stops)
        }
        Opcode::X64FromF64S => {
            to_integer(Width::Whole, Width::Whole, true, OutOfRange::Stops)
        }
        Opcode::X64FromF64U => {
            to_integer(Width::Whole, Width::Whole, false, OutOfRange::Stops)
        }
        Opcode::X32FromF32SSat => {
            to_integer(Width::Low, Width::Low, true, OutOfRange::Clamps)
        }
        Opcode::X32FromF32USat => {
            to_integer(Width::Low, Width::Low, false, OutOfRange::Clamps)
        }
        Opcode::X32FromF64SSat => {
            to_integer(Width::Whole, Width::Low, true, OutOfRange::Clamps)
        }
        Opcode::X32FromF64USat => {
            to_integer(Width::Whole, Width::Low, false, OutOfRange::Clamps)
        }
        Opcode::X64FromF32SSat => {
            to_integer(Width::Low, Width::Whole, true, OutOfRange::Clamps)
        }
        Opcode::X64FromF32USat => {
            to_integer(Width::Low, Width::Whole, false, OutOfRange::Clamps)
        }
        Opcode::X64FromF64SSat => {
            to_integer(Width::Whole, Width::Whole, true, OutOfRange::Clamps)
        }
        Opcode::X64FromF64USat => {
            to_integer(Width::Whole, Width::Whole, false, OutOfRange::Clamps)
        }
        Opcode::F32FromX32S => Conversion::ToFloat {
            source: Width::Low,
            signed: true,
            destination: Width::Low,
        },
        Opcode::F32FromX32U => Conversion::ToFloat {
            source: Width::Low,
            signed: false,
            destination: Width::Low,
        },
        Opcode::F32FromX64S => Conversion::ToFloat {
            source: Width::Whole,
            signed: true,
            destination: Width::Low,
        },
        Opcode::F32FromX64U => Conversion::ToFloat {
            source: Width::Whole,
            signed: false,
            destination: Width::Low,
        },
        Opcode::F64FromX32S => Conversion::ToFloat {
            source: Width::Low,
            signed: true,
            destination: Width::Whole,
        },
        Opcode::F64FromX32U => Conversion::ToFloat {
            source: Width::Low,
            signed: false,
            destination: Width::Whole,
        },
        Opcode::F64FromX64S => Conversion::ToFloat {
            source: Width::Whole,
            signed: true,
            destination: Width::Whole,
        },
        Opcode::F64FromX64U => Conversion::ToFloat {
            source: Width::Whole,
            signed: false,
            destination: Width::Whole,
        },
        _ => return None,
    })
}
