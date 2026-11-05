//! The extremum intrinsics over one float register.
//!
//! LLVM names six of them. `maximum` and `minimum` are IEEE 754-2019's
//! operations of those names: a NaN operand answers NaN, and negative zero
//! orders below positive zero. `Fmaximum` and `Fminimum` are those two rows,
//! so each lowers to its row alone.
//!
//! `maxnum`, `minnum`, `maximumnum` and `minimumnum` answer the number where
//! one operand is a NaN, and a NaN only where both are. The row answers every
//! pair of numbers, so the lowering takes the row's answer and then puts each
//! operand in its place where the other one is a NaN: a float equals itself
//! exactly where it is a number, and that comparison picks between the row's
//! answer and the other operand. The two selections stand in the body, so a
//! machine whose row avoids NaN and one whose row carries it answer alike.

use super::*;

/// Which of the two extremum rows one intrinsic stem reads.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Extremum {
    /// The greater operand.
    Greater,
    /// The lesser operand.
    Lesser,
}

/// Answers the extremum one stem names and whether it answers the number
/// over a NaN, or an absent answer for any other stem.
fn extremum(stem: &str) -> Option<(Extremum, bool)> {
    match stem {
        "maximum" => Some((Extremum::Greater, false)),
        "minimum" => Some((Extremum::Lesser, false)),
        "maxnum" | "maximumnum" => Some((Extremum::Greater, true)),
        "minnum" | "minimumnum" => Some((Extremum::Lesser, true)),
        _ => None,
    }
}

impl<'a, 'ctx> Lowering<'a, 'ctx> {
    /// Lowers one extremum intrinsic over a single or double float, and
    /// answers `false` for every other stem and every other operand type.
    pub(super) fn float_extremum(
        &mut self,
        instruction: InstructionValue<'ctx>,
        order: usize,
        stem: &str,
    ) -> Result<bool> {
        let Some((side, numbered)) = extremum(stem) else {
            return Ok(false);
        };
        let answering = BasicTypeEnum::try_from(instruction.get_type()).ok();
        if !matches!(answering, Some(BasicTypeEnum::FloatType(_)))
            || self.is_narrow(answering)
            || self.is_wide(answering)
        {
            return Ok(false);
        }
        let double = self.width(answering)? > 32;
        let mut temporary = Vec::new();
        let left = self.operand(instruction, 0, &mut temporary)?;
        let right = self.operand(instruction, 1, &mut temporary)?;
        if !numbered {
            let into = self.define(instruction, order)?;
            self.extremum_row(Extremal {
                side,
                double,
                into,
                left,
                right,
            })?;
            self.discard(temporary);
            return Ok(true);
        }
        let owed = self.holding(&[left, right]);
        let extreme = self.take()?;
        self.registers.filed(Filing {
            register: extreme,
            bank: Bank::Float,
        });
        self.extremum_row(Extremal {
            side,
            double,
            into: extreme,
            left,
            right,
        })?;
        let ordered = self.take()?;
        self.registers.filed(Filing {
            register: ordered,
            bank: Bank::Integer,
        });
        self.self_equal(double, ordered, left)?;
        let picked = self.take()?;
        self.registers.filed(Filing {
            register: picked,
            bank: Bank::Float,
        });
        let select = if double {
            Opcode::FSelect64
        } else {
            Opcode::FSelect32
        };
        self.choose(select, picked, ordered, extreme, right)?;
        self.self_equal(double, ordered, right)?;
        self.unhold(owed);
        let into = self.define(instruction, order)?;
        self.choose(select, into, ordered, picked, left)?;
        self.registers.release(extreme);
        self.registers.release(ordered);
        self.registers.release(picked);
        self.discard(temporary);
        Ok(true)
    }

    /// Writes one extremum row.
    fn extremum_row(&mut self, extremal: Extremal) -> Result<()> {
        let Extremal {
            side,
            double,
            into,
            left,
            right,
        } = extremal;
        let into = Banked {
            register: into,
            file: FloatFile,
        };
        let lhs = Banked {
            register: left,
            file: FloatFile,
        };
        let rhs = Banked {
            register: right,
            file: FloatFile,
        };
        match (side, double) {
            (Extremum::Greater, false) => Emitter::emit(
                &mut self.body,
                &OpCode::Fmaximum32(operands::Fmaximum32 { into, lhs, rhs }),
            ),
            (Extremum::Greater, true) => Emitter::emit(
                &mut self.body,
                &OpCode::Fmaximum64(operands::Fmaximum64 { into, lhs, rhs }),
            ),
            (Extremum::Lesser, false) => Emitter::emit(
                &mut self.body,
                &OpCode::Fminimum32(operands::Fminimum32 { into, lhs, rhs }),
            ),
            (Extremum::Lesser, true) => Emitter::emit(
                &mut self.body,
                &OpCode::Fminimum64(operands::Fminimum64 { into, lhs, rhs }),
            ),
        }
    }

    /// Writes into one integer register whether one float equals itself,
    /// which holds exactly where the float is a number.
    fn self_equal(
        &mut self,
        double: bool,
        into: Register,
        value: Register,
    ) -> Result<()> {
        let into = Banked {
            register: into,
            file: IntegerFile,
        };
        let lhs = Banked {
            register: value,
            file: FloatFile,
        };
        let rhs = lhs;
        match double {
            false => Emitter::emit(
                &mut self.body,
                &OpCode::Feq32(operands::Feq32 { into, lhs, rhs }),
            ),
            true => Emitter::emit(
                &mut self.body,
                &OpCode::Feq64(operands::Feq64 { into, lhs, rhs }),
            ),
        }
    }
}

/// One extremum row's operands.
#[derive(Copy, Clone, Debug)]
struct Extremal {
    /// Which extremum the row answers.
    side: Extremum,
    /// Whether the operands are double floats.
    double: bool,
    /// The register the answer is written into.
    into: Register,
    /// The first operand.
    left: Register,
    /// The second operand.
    right: Register,
}
