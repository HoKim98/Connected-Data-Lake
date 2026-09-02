use crate::{
    ebpf::ebpf_machine::model::{Machine, NUM_REGISTERS},
    error::{Error, ErrorKind, Result},
};

impl<'code, 'context> Machine<'code, 'context> {
    #[inline]
    pub(super) fn error(&self, kind: ErrorKind, pc: usize) -> Error {
        Error::new(kind, u32::MAX, pc as u32)
    }

    #[inline]
    pub(super) fn read(&self, register: u8, pc: usize) -> Result<u64> {
        let register = usize::from(register);
        if register >= NUM_REGISTERS || !self.initialized[register] {
            return Err(self.error(ErrorKind::InvalidArgument, pc));
        }
        Ok(self.registers[register])
    }

    pub(super) fn write(
        &mut self,
        register: u8,
        value: u64,
        pc: usize,
    ) -> Result<()> {
        let register = usize::from(register);
        if register >= 10 {
            return Err(self.error(ErrorKind::InvalidArgument, pc));
        }
        self.registers[register] = value;
        self.initialized[register] = true;
        Ok(())
    }
}
