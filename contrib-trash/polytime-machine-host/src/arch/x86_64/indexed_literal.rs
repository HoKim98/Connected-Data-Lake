//! A just-written linked address serves as the displacement of an indexed load.

use super::*;

#[derive(Copy, Clone, Debug)]
pub(crate) struct DataLiteral {
    memory: Memory,
    address: u64,
    ended: usize,
    stepped: usize,
}

impl Assembler<'_> {
    /// Record only after the real DataAddress write, which remains visible
    /// to every later integer reader even when the load uses a displacement.
    pub(super) fn remember_data_address(
        &mut self,
        into: Slot,
        address: u64,
    ) -> Result<()> {
        self.data_literal = Some(DataLiteral {
            memory: slot(into)?,
            address,
            ended: self.written,
            stepped: self.stepped,
        });
        Ok(())
    }

    /// A load consumes only the immediately preceding address. A label
    /// clears the record even though it writes no bytes; step and byte checks
    /// reject other intervening work. Taking the record also prevents reuse
    /// by a later access after an unsupported or mismatched first reader.
    pub(super) fn take_data_displacement(
        &mut self,
        base: Memory,
        displacement: i32,
    ) -> Option<i32> {
        let literal = self.data_literal.take()?;
        let adjacent = self.stepped == literal.stepped
            || literal.stepped.checked_add(one_step()) == Some(self.stepped);
        if literal.memory != base || literal.ended != self.written || !adjacent
        {
            return None;
        }
        let displacement = i128::from(literal.address)
            .checked_add(i128::from(displacement))?;
        // A positive signed disp32 has the same value in the native SIB
        // address as the original zero-extended linked base plus offset.
        i32::try_from(displacement).ok().filter(|value| *value >= 0)
    }
}
