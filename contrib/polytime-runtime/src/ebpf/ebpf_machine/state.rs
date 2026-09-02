use crate::{
    ebpf::ebpf_machine::model::{Machine, NUM_REGISTERS},
    error::{Error, ErrorKind, Result},
};

impl<'code, 'context> Machine<'code, 'context> {
    /// Returns a fault at one program counter without borrowing the machine.
    ///
    /// The borrowing form, [`Self::error`], cannot be reached from inside a
    /// closure that already holds the machine mutably, which is exactly where
    /// a bounds answer is produced.
    #[inline]
    pub(super) fn fault(kind: ErrorKind, pc: usize) -> Error {
        Error::new(kind, crate::consts::NO_LOCATION, pc as u32)
    }

    /// Returns a fault at one program counter.
    #[inline]
    pub(super) fn error(&self, kind: ErrorKind, pc: usize) -> Error {
        Self::fault(kind, pc)
    }

    /// Returns what one register holds, refusing one never written.
    #[inline]
    pub(super) fn read(&self, register: u8, pc: usize) -> Result<u64> {
        let register = usize::from(register);
        if register >= NUM_REGISTERS
            || !self
                .initialized
                .get(register)
                .copied()
                .unwrap_or_default()
        {
            return Err(self.error(ErrorKind::InvalidArgument, pc));
        }
        self.registers
            .get(register)
            .copied()
            .ok_or_else(|| self.error(ErrorKind::InvalidArgument, pc))
    }

    /// Writes one register and marks it readable.
    ///
    /// `r10` is the read-only frame pointer, so the writable range stops
    /// below it and a write naming it is refused rather than applied.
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
        let Some(slot) = self.registers.get_mut(register) else {
            return Err(Self::fault(ErrorKind::InvalidArgument, pc));
        };
        *slot = value;
        let Some(slot) = self.initialized.get_mut(register) else {
            return Err(Self::fault(ErrorKind::InvalidArgument, pc));
        };
        *slot = true;
        Ok(())
    }
}
