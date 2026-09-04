//! What one conversion between the integer file and the floating one means.
//!
//! Sixteen rows read a float and write a whole number, and sixteen more read
//! a whole number and write a float. Which of the two files each side names
//! is [`crate::bank`]'s answer and how wide each side is is in the row's own
//! spelling, but the question those two cannot reach is the one that decides
//! what a program computes: **what does a conversion answer for a value its
//! destination does not hold?**
//!
//! There are two answers and the registry carries both. `X32FromF64S` refuses
//! such a value and `X32FromF64SSat` clamps it to the nearest end, answering
//! zero for a value that is not a number. Those two rows differ by nothing
//! else at all — the same files, the same widths, the same rounding — so a
//! machine reading the opcode's spelling to tell them apart is reading a name,
//! and a machine that treats them alike answers `0x8000_0000` where the
//! format says `0x7fff_ffff`.
//!
//! # Why this is beside the registry and not in each machine
//!
//! It was in each machine, and only one of them had written it down.
//! `polytime-backend-interpret` carries the whole of it — the four
//! destination ranges, the three exceptional readings of a float, and which
//! rows clamp — and no other reader of this registry carries any of it.
//! `polytime-machine-host` refused all sixteen saturating rows outright and
//! the eleven bodies of `compiler_builtins::math` that reach one refused with
//! them.
//!
//! So the meaning stands here, as calls. A machine reads the row and gets the
//! answer, and no machine holds a bound of its own to combine.
//!
//! # What is not settled here
//!
//! The rounding is not a question: every one of these truncates toward zero,
//! which is the one direction PolyASM spells, so there is nothing for a row
//! to declare. Which host instruction reaches the answer is the machine's,
//! and so is whether the machine can reach it at all.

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

    /// Nothing at all: the step refuses rather than answering a number.
    ///
    /// A refusal and never a value, because every value the destination holds
    /// is a value some program means, so there is none left to stand for "it
    /// did not fit".
    Refuses,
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
            (Width::Low, true) => {
                (i128::from(i32::MIN), i128::from(i32::MAX))
            }
            (Width::Low, false) => {
                (i128::from(u32::MIN), i128::from(u32::MAX))
            }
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
        self.range()
            .and_then(|(_low, high)| high.checked_add(1))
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
    let to_integer = |source, destination, signed, out_of_range| {
        Conversion::ToInteger {
            source,
            destination,
            signed,
            out_of_range,
        }
    };
    Some(match opcode {
        Opcode::X32FromF32S => to_integer(
            Width::Low,
            Width::Low,
            true,
            OutOfRange::Refuses,
        ),
        Opcode::X32FromF32U => to_integer(
            Width::Low,
            Width::Low,
            false,
            OutOfRange::Refuses,
        ),
        Opcode::X32FromF64S => to_integer(
            Width::Whole,
            Width::Low,
            true,
            OutOfRange::Refuses,
        ),
        Opcode::X32FromF64U => to_integer(
            Width::Whole,
            Width::Low,
            false,
            OutOfRange::Refuses,
        ),
        Opcode::X64FromF32S => to_integer(
            Width::Low,
            Width::Whole,
            true,
            OutOfRange::Refuses,
        ),
        Opcode::X64FromF32U => to_integer(
            Width::Low,
            Width::Whole,
            false,
            OutOfRange::Refuses,
        ),
        Opcode::X64FromF64S => to_integer(
            Width::Whole,
            Width::Whole,
            true,
            OutOfRange::Refuses,
        ),
        Opcode::X64FromF64U => to_integer(
            Width::Whole,
            Width::Whole,
            false,
            OutOfRange::Refuses,
        ),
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

#[cfg(test)]
mod tests {
    extern crate alloc;

    use alloc::vec::Vec;

    use super::*;

    /// Every opcode the registry names, in tag order.
    fn every_opcode() -> Vec<Opcode> {
        (0..=u16::MAX).filter_map(Opcode::from_tag).collect()
    }

    /// Exactly the rows that convert between the two scalar files answer
    /// here, and there are twenty-four of them.
    ///
    /// The count is the claim. A row added to the registry that converts and
    /// is not answered here lands in a machine that has to decide privately
    /// what it means, which is the state this module exists to end.
    #[test]
    fn the_rows_that_convert_between_the_two_files_are_these() {
        let converting: Vec<Opcode> = every_opcode()
            .into_iter()
            .filter(|opcode| converted(*opcode).is_some())
            .collect();

        assert_eq!(converting.len(), 24);
        for opcode in converting {
            let banks = opcode.banks();
            let slots = banks.slots();

            assert_eq!(
                slots.iter().flatten().count(),
                2,
                "{opcode:?} converts and names other than two registers"
            );
        }
    }

    /// Exactly eight rows clamp, and every one of them is a spelling of a row
    /// that refuses.
    ///
    /// The pairing is what makes the declaration mean anything: a saturating
    /// row and its refusing twin read the same files at the same widths, so a
    /// machine that told them apart by anything but this would be telling
    /// them apart by their names.
    #[test]
    fn every_row_that_clamps_is_a_twin_of_one_that_refuses() {
        let clamping: Vec<Opcode> = every_opcode()
            .into_iter()
            .filter(|opcode| {
                matches!(
                    converted(*opcode),
                    Some(Conversion::ToInteger {
                        out_of_range: OutOfRange::Clamps,
                        ..
                    })
                )
            })
            .collect();

        assert_eq!(clamping.len(), 8);
        for opcode in clamping {
            let Some(Conversion::ToInteger {
                source,
                destination,
                signed,
                ..
            }) = converted(opcode)
            else {
                panic!("{opcode:?} was counted as a clamping conversion")
            };
            let twins: Vec<Opcode> = every_opcode()
                .into_iter()
                .filter(|other| {
                    converted(*other)
                        == Some(Conversion::ToInteger {
                            source,
                            destination,
                            signed,
                            out_of_range: OutOfRange::Refuses,
                        })
                })
                .collect();

            assert_eq!(
                twins.len(),
                1,
                "{opcode:?} clamps and the registry holds {} rows that refuse \
                 the same conversion",
                twins.len()
            );
        }
    }

    /// The ends a conversion clamps to are its destination's own.
    ///
    /// Written out here against the four destination types, which is the one
    /// place a second spelling is what a judge is for: the accessor reaches
    /// through `i32::MIN` and this says which number that is.
    #[test]
    fn the_ends_are_the_destinations_own() {
        assert_eq!(
            converted(Opcode::X32FromF64SSat).and_then(Conversion::range),
            Some((-2_147_483_648, 2_147_483_647))
        );
        assert_eq!(
            converted(Opcode::X32FromF64USat).and_then(Conversion::range),
            Some((0, 4_294_967_295))
        );
        assert_eq!(
            converted(Opcode::X64FromF64SSat).and_then(Conversion::range),
            Some((-9_223_372_036_854_775_808, 9_223_372_036_854_775_807))
        );
        assert_eq!(
            converted(Opcode::X64FromF64USat).and_then(Conversion::range),
            Some((0, 18_446_744_073_709_551_615))
        );
    }

    /// The bound a machine compares against is one past the high end, and it
    /// is a power of two at every one of the four destinations.
    ///
    /// That is the whole reason [`Conversion::above`] exists rather than a
    /// machine reading [`Conversion::range`] and clamping against the end
    /// itself. `i32::MAX` is not a single-precision float and `2^31` is, so a
    /// comparison against the end would be a comparison against whatever the
    /// silicon rounded it to, which is `2^31` — one too far in exactly the
    /// case the comparison exists for.
    #[test]
    fn the_bound_a_comparison_reads_is_a_power_of_two() {
        for opcode in every_opcode() {
            let Some(above) = converted(opcode).and_then(Conversion::above)
            else {
                continue;
            };

            let counted = u128::try_from(above)
                .expect("a bound above zero at every destination");

            assert!(
                counted.is_power_of_two(),
                "{opcode:?} is bounded above by {above}, which no float holds \
                 exactly"
            );
        }
    }

    /// A conversion into the floating file states no range at all.
    ///
    /// Every whole number is a float, rounded where it is not exact, so there
    /// is no value that does not fit and no end to clamp to. A shape that
    /// answered one would be answering a question the instruction does not
    /// ask.
    #[test]
    fn a_conversion_into_the_floating_file_states_no_range() {
        for opcode in every_opcode() {
            let Some(conversion) = converted(opcode) else {
                continue;
            };
            if matches!(conversion, Conversion::ToInteger { .. }) {
                continue;
            }

            assert_eq!(conversion.range(), None, "{opcode:?}");
            assert_eq!(conversion.above(), None, "{opcode:?}");
        }
    }

    /// A conversion into the floating file states how far it reads before it
    /// rounds, and one out of it states nothing.
    ///
    /// The two numbers are written out here against the two precisions, for
    /// the reason [`Conversion::range`]'s ends are: the accessor reaches
    /// through the destination type's own count and this says which count
    /// that is. Both are one more than the encoding stores, which is the
    /// whole of what the accessor's doc claims and the half a machine gets
    /// wrong.
    #[test]
    fn the_significand_a_conversion_writes_is_the_destinations_own() {
        assert_eq!(
            converted(Opcode::F32FromX64U)
                .and_then(Conversion::significand_bits),
            Some(24)
        );
        assert_eq!(
            converted(Opcode::F64FromX64U)
                .and_then(Conversion::significand_bits),
            Some(53)
        );

        let mut writing = 0_usize;
        for opcode in every_opcode() {
            let Some(conversion) = converted(opcode) else {
                continue;
            };
            let Conversion::ToFloat { destination, .. } = conversion else {
                assert_eq!(
                    conversion.significand_bits(),
                    None,
                    "{opcode:?} writes a whole number and states a \
                     significand"
                );
                continue;
            };
            writing += 1;
            let Some(bits) = conversion.significand_bits() else {
                panic!("{opcode:?} writes a float and states no significand")
            };
            assert!(
                bits < destination.bits(),
                "{opcode:?} states a significand no slot of its width holds"
            );
        }
        assert_eq!(writing, 8);
    }
}
