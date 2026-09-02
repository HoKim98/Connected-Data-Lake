use ::polytime_portable::portable::abi::canonical_argument;

use super::{
    AbiType, ErrorKind, FixedMemory, Id, Instruction, PortableHost, Result,
    state::{Machine, failure},
    syscall,
};
use crate::consts::{
    EPIPE_ARGUMENTS, HOST_CALL_ARGUMENTS, RESULT_REGISTER,
};

impl<'a, M, H> Machine<'a, M, H>
where
    M: FixedMemory,
    H: PortableHost,
{
    /// Performs a host call on the guest's behalf.
    ///
    /// Two refusals before anything is marshalled: an identifier no syscall
    /// claims, and one this host does not serve. They report the same kind
    /// because from the guest's side they are the same thing -- the call it
    /// asked for is not available here -- and telling them apart would let
    /// a guest probe which syscalls a host implements.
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
        if matches!(id, Id::EpipeReceive | Id::EpipeSend) {
            let args = *self
                .registers
                .first_chunk::<EPIPE_ARGUMENTS>()
                .ok_or_else(|| {
                    failure(
                        ErrorKind::InvalidModule,
                        function,
                        instruction.pc,
                    )
                })?;
            let result = self.host.call(
                id,
                &args,
                self.memory,
                function,
                instruction.pc,
            )?;
            self.memory.check_identity(function, instruction.pc)?;
            self.set64(RESULT_REGISTER, result);
            return Ok(());
        }
        let descriptor = syscall::by_id(id as u8).ok_or_else(|| {
            failure(ErrorKind::UnsupportedSyscall, function, instruction.pc)
        })?;
        if descriptor.params().len() > HOST_CALL_ARGUMENTS
            || descriptor.returns().len() > 1
        {
            return Err(failure(
                ErrorKind::InvalidModule,
                function,
                instruction.pc,
            ));
        }
        let mut args = [0; HOST_CALL_ARGUMENTS];
        let count = descriptor.params().len();
        for (index, param) in descriptor.params().iter().enumerate() {
            let ty = match param.ty() {
                ty @ (AbiType::I8
                | AbiType::I16
                | AbiType::I32
                | AbiType::I64) => ty,
                _ => {
                    return Err(failure(
                        ErrorKind::InvalidModule,
                        function,
                        instruction.pc,
                    ));
                }
            };
            let register =
                self.registers.get(index).copied().ok_or_else(|| {
                    failure(
                        ErrorKind::InvalidModule,
                        function,
                        instruction.pc,
                    )
                })?;
            let slot = args.get_mut(index).ok_or_else(|| {
                failure(ErrorKind::InvalidModule, function, instruction.pc)
            })?;
            *slot = canonical_argument(ty, register).ok_or_else(|| {
                failure(ErrorKind::InvalidModule, function, instruction.pc)
            })?;
        }
        let passed = args.get(..count).ok_or_else(|| {
            failure(ErrorKind::InvalidModule, function, instruction.pc)
        })?;
        let result = self.host.call(
            id,
            passed,
            self.memory,
            function,
            instruction.pc,
        )?;
        self.memory.check_identity(function, instruction.pc)?;
        if let Some(result_type) = descriptor.returns().first() {
            match result_type.ty() {
                AbiType::I8 | AbiType::I16 | AbiType::I32 => {
                    let value = canonical_argument(result_type.ty(), result)
                        .ok_or_else(|| {
                            failure(
                                ErrorKind::InvalidModule,
                                function,
                                instruction.pc,
                            )
                        })?;
                    self.set32(RESULT_REGISTER, value as u32);
                }
                AbiType::I64 => self.set64(RESULT_REGISTER, result),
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
