//! Reuse a retired left operand and keep the arithmetic operand order.

use super::*;

impl Registers {
    /// A preference changes only free-list order. The normal allocation
    /// doors still enforce guarded operands and preservation across calls.
    /// In particular, a live or pinned operand stays out of the free list
    /// here.
    pub(super) fn prefer_free(&mut self, preferred: Option<Register>) {
        let Some(preferred) = preferred else {
            return;
        };
        let Some(position) =
            self.free.iter().position(|register| *register == preferred)
        else {
            return;
        };
        let register = self.free.remove(position);
        self.free.push(register);
    }
}

impl<'a, 'ctx> Lowering<'a, 'ctx> {
    /// Ordinary definitions retain their existing allocation order. Scalar
    /// floating arithmetic alone supplies its left operand as a preference.
    pub(super) fn define(
        &mut self,
        instruction: InstructionValue<'ctx>,
        order: usize,
    ) -> Result<Register> {
        self.define_preferring(instruction, order, None)
    }
}
