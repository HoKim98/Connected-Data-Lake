mod arithmetic;
mod control;
mod convert;
mod float;
mod host;
mod memory;
mod stack;
mod state;
#[cfg(test)]
mod tests;

use polyasm_format::{
    executable::{AbiParam, Purpose as AbiPurpose, ScalarType as AbiType},
    syscall::{self, Id},
};

use ::polytime_portable::{
    error::{Error, ErrorKind, Result},
    fixed::FixedMemory,
    limits::Limits,
};

use ::polytime_portable::portable::{
    decode::{Instruction, NO_INDEX, Program, primary_index, secondary_index},
    hostcall::PortableHost,
    memory::{Memory, PORTABLE_STACK_BASE, PORTABLE_STACK_BYTES},
};

use self::state::Machine;
#[cfg(test)]
use crate::portable::abi::{
    FLOAT_ARGUMENT_REGISTERS, INTEGER_ARGUMENT_REGISTERS,
};

pub fn invoke<M, H>(
    program: &Program,
    memory: &mut Memory<M>,
    host: &mut H,
    entry: u32,
    args: &[u64],
    limits: Limits,
) -> Result<u64>
where
    M: FixedMemory,
    H: PortableHost,
{
    invoke_remaining(program, memory, host, entry, args, limits)
        .map(|(value, _)| value)
}

pub fn invoke_remaining<M, H>(
    program: &Program,
    memory: &mut Memory<M>,
    host: &mut H,
    entry: u32,
    args: &[u64],
    limits: Limits,
) -> Result<(u64, u64)>
where
    M: FixedMemory,
    H: PortableHost,
{
    Machine::new(program, memory, host, entry, args, limits)?.run()
}
