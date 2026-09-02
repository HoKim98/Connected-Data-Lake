use super::{
    ErrorKind, FixedMemory, Instruction, PortableHost, Result,
    state::{Machine, failure},
};

impl<M, H> Machine<'_, M, H>
where
    M: FixedMemory,
    H: PortableHost,
{
    /// Performs the integer width and sign conversions.
    ///
    /// Every arm casts down to the named width and then back up, which is what
    /// makes the zero-extending and sign-extending forms differ: `value as u8
    /// as i8 as i64` is not the same as `value as u8 as u64`, and the
    /// encoding has a separate opcode for each.
    ///
    /// The two absolute-value arms wrap rather than trap, so `abs` of the most
    /// negative integer answers itself -- the value has no positive
    /// counterpart, and wrapping is what the guest's semantics call for.
    ///
    /// The ordinal arrives from the dispatch that bounded it rather than being
    /// recovered here, so the final arm is dead on every path this crate has;
    /// it answers a refusal all the same, because a comment claiming an arm
    /// cannot be reached is not something a reader can check.
    pub(super) fn convert(
        &mut self,
        opcode: u32,
        instruction: &Instruction,
        function: u32,
    ) -> Result<()> {
        let value = self.get64(instruction.regs[1]);
        let output = match opcode {
            174 => u64::from(value as u8),
            175 => u64::from(value as u16),
            176 => u64::from(value as u32),
            177 => (value as u8 as i8 as i64) as u64,
            178 => (value as u16 as i16 as i64) as u64,
            179 => (value as u32 as i32 as i64) as u64,
            180 => (value as i32).wrapping_abs() as u32 as u64,
            181 => (value as i64).wrapping_abs() as u64,
            _ => {
                return Err(failure(
                    ErrorKind::UnsupportedInstruction,
                    function,
                    instruction.pc,
                ));
            }
        };
        self.set64(instruction.regs[0], output);
        Ok(())
    }
}
