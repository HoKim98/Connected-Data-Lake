//! Comparisons that read authoritative native operands without copying them.

use super::*;

impl Assembler<'_> {
    pub(super) fn integer_compare(
        &mut self,
        lhs: Slot,
        rhs: Slot,
        size: OperandSize,
    ) -> Result<bool> {
        let lhs = slot(lhs)?;
        let rhs = slot(rhs)?;
        let Some(left) = self.integer_source(lhs) else {
            return Ok(false);
        };
        if !self.integer_readable(rhs) {
            return Ok(false);
        }
        self.integer_operand(left, rhs, size, Primary::CompareWithRegister)?;
        self.prefixed = None;
        self.held = None;
        self.loaded = None;
        self.preceding = None;
        self.clearings = Clearings::joined();
        Ok(true)
    }
}
