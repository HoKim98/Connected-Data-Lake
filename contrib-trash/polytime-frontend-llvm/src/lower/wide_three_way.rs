//! A three-way comparison whose operands are pairs of halves.
//!
//! `llvm.ucmp` and `llvm.scmp` answer `-1`, `0` or `1` for an ordering of two
//! integers. Over a hundred and twenty-eight bits each operand stands in two
//! registers, so the ordering is the high halves' ordering, and where the high
//! halves are equal it is the low halves' unsigned ordering: a low half
//! carries zero sign whatever the whole value's is. The answer is the "above"
//! flag minus the "below" flag, which is the same subtraction the narrow
//! comparison writes.

use super::*;

impl<'a, 'ctx> Lowering<'a, 'ctx> {
    /// Selects one three-way comparison over two pairs.
    pub(super) fn wide_three_way(
        &mut self,
        instruction: InstructionValue<'ctx>,
        order: usize,
        signed: bool,
    ) -> Result<()> {
        let (Some(first), Some(second)) = (
            instruction.basic_operand(0).and_then(|held| held.value()),
            instruction.basic_operand(1).and_then(|held| held.value()),
        ) else {
            bail!(Unsupported, "a three-way comparison names one operand");
        };
        let answered = self.width(instruction.get_type().try_into().ok())? > 32;
        let mut temporary = Vec::new();
        let left = self.spread_value(first, &mut temporary)?;
        let right = self.spread_value(second, &mut temporary)?;
        let (&[left_low, left_high], &[right_low, right_high]) =
            (left.as_slice(), right.as_slice())
        else {
            bail!(Unsupported, "a wide value lacks its two halves");
        };
        let owed = self.holding(&[left_low, left_high, right_low, right_high]);
        let high = if signed {
            Opcode::Xslt64
        } else {
            Opcode::Xult64
        };
        let below = self.take()?;
        self.integer_row(high, below, left_high, right_high)?;
        let above = self.take()?;
        self.integer_row(high, above, right_high, left_high)?;
        let equal = self.take()?;
        self.integer_row(Opcode::Xeq64, equal, left_high, right_high)?;
        let low = self.take()?;
        self.integer_row(Opcode::Xult64, low, left_low, right_low)?;
        self.integer_row(Opcode::XBand32, low, low, equal)?;
        self.integer_row(Opcode::XBor32, below, below, low)?;
        self.integer_row(Opcode::Xult64, low, right_low, left_low)?;
        self.integer_row(Opcode::XBand32, low, low, equal)?;
        self.integer_row(Opcode::XBor32, above, above, low)?;
        self.unhold(owed);
        let into = self.define(instruction, order)?;
        let subtract = if answered {
            Opcode::Xsub64
        } else {
            Opcode::Xsub32
        };
        self.integer_row(subtract, into, above, below)?;
        self.registers.release(below);
        self.registers.release(above);
        self.registers.release(equal);
        self.registers.release(low);
        self.discard(temporary);
        Ok(())
    }

    /// Writes one three-register integer row of the six this module reads.
    fn integer_row(
        &mut self,
        opcode: Opcode,
        into: Register,
        lhs: Register,
        rhs: Register,
    ) -> Result<()> {
        let into = Banked {
            register: into,
            file: IntegerFile,
        };
        let lhs = Banked {
            register: lhs,
            file: IntegerFile,
        };
        let rhs = Banked {
            register: rhs,
            file: IntegerFile,
        };
        match opcode {
            Opcode::Xult64 => Emitter::emit(
                &mut self.body,
                &OpCode::Xult64(operands::Xult64 { into, lhs, rhs }),
            ),
            Opcode::Xslt64 => Emitter::emit(
                &mut self.body,
                &OpCode::Xslt64(operands::Xslt64 { into, lhs, rhs }),
            ),
            Opcode::Xeq64 => Emitter::emit(
                &mut self.body,
                &OpCode::Xeq64(operands::Xeq64 { into, lhs, rhs }),
            ),
            Opcode::XBand32 => Emitter::emit(
                &mut self.body,
                &OpCode::XBand32(operands::XBand32 { into, lhs, rhs }),
            ),
            Opcode::XBor32 => Emitter::emit(
                &mut self.body,
                &OpCode::XBor32(operands::XBor32 { into, lhs, rhs }),
            ),
            Opcode::Xsub32 => Emitter::emit(
                &mut self.body,
                &OpCode::Xsub32(operands::Xsub32 { into, lhs, rhs }),
            ),
            Opcode::Xsub64 => Emitter::emit(
                &mut self.body,
                &OpCode::Xsub64(operands::Xsub64 { into, lhs, rhs }),
            ),
            other => bail!(
                InvalidData,
                "zero typed PolyASM emission rows match {other:?}"
            ),
        }
    }
}
