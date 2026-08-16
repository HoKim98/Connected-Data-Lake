use super::{
    AbiType, ErrorKind, FixedMemory, Id, Instruction, PortableHost, Result,
    state::{Machine, failure},
    syscall,
};

impl<'a, M, H> Machine<'a, M, H>
where
    M: FixedMemory,
    H: PortableHost,
{
    pub(super) fn host_call(
        &mut self,
        instruction: &Instruction,
        function: u32,
    ) -> Result<()> {
        let id = Id::from_byte(instruction.aux as u8).ok_or_else(|| {
            failure(ErrorKind::UnsupportedSyscall, function, instruction.pc)
        })?;
        if !self.host.supports(id) {
            return Err(failure(
                ErrorKind::UnsupportedSyscall,
                function,
                instruction.pc,
            ));
        }
        let descriptor = syscall::by_id(id as u8).ok_or_else(|| {
            failure(ErrorKind::UnsupportedSyscall, function, instruction.pc)
        })?;
        if descriptor.params().len() > 8 || descriptor.returns().len() > 1 {
            return Err(failure(
                ErrorKind::InvalidModule,
                function,
                instruction.pc,
            ));
        }
        let mut args = [0; 8];
        let count = descriptor.params().len();
        args[..count].copy_from_slice(&self.registers[..count]);
        let result = self.host.call(
            id,
            &args[..count],
            self.memory,
            function,
            instruction.pc,
        )?;
        self.memory.check_identity(function, instruction.pc)?;
        if let Some(result_type) = descriptor.returns().first() {
            match result_type.ty() {
                AbiType::I8 | AbiType::I16 | AbiType::I32 => {
                    self.set32(0, result as u32)
                }
                AbiType::I64 => self.set64(0, result),
                _ => {
                    return Err(failure(
                        ErrorKind::InvalidModule,
                        function,
                        instruction.pc,
                    ));
                }
            }
        }
        Ok(())
    }
}
