use crate::portable::machine::{
    FixedMemory, Instruction, PortableHost, state::Machine,
};

impl<M, H> Machine<'_, M, H>
where
    M: FixedMemory,
    H: PortableHost,
{
    pub(super) fn convert(&mut self, instruction: &Instruction) {
        let value = self.get64(instruction.regs[1]);
        let output = match super::primary_index(instruction.opcode).unwrap() {
            174 => u64::from(value as u8),
            175 => u64::from(value as u16),
            176 => u64::from(value as u32),
            177 => (value as u8 as i8 as i64) as u64,
            178 => (value as u16 as i16 as i64) as u64,
            179 => (value as u32 as i32 as i64) as u64,
            180 => (value as i32).wrapping_abs() as u32 as u64,
            181 => (value as i64).wrapping_abs() as u64,
            _ => unreachable!(),
        };
        self.set64(instruction.regs[0], output);
    }
}
