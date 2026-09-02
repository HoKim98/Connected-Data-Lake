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

#[cfg(test)]
use ::polytime_portable::portable::abi::{
    FLOAT_ARGUMENT_REGISTERS, INTEGER_ARGUMENT_REGISTERS,
};
use ::polytime_portable::{
    error::{ErrorKind, Result},
    fixed::FixedMemory,
    limits::Limits,
    portable::{
        decode::{Instruction, Program, primary_index, secondary_index},
        hostcall::PortableHost,
        memory::{Memory, PORTABLE_STACK_BASE, PORTABLE_STACK_BYTES},
    },
};
use polyasm_format::{
    executable::ScalarType as AbiType,
    syscall::{self, Id},
};

use self::state::Machine;

/// Runs one guest entry to completion and answers its result.
///
/// The convenience half of [`invoke_remaining`]: a caller that does not meter
/// has no use for the fuel left over, and threading a value it will discard
/// through every call site is how the two get confused.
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

/// Runs one guest entry and answers its result together with the fuel left.
///
/// The remainder is returned rather than written back through `limits`, because
/// `Limits` is taken by value and is the caller's statement of a budget, not a
/// running total. A caller that meters across several invocations feeds this
/// answer into the next `Limits` itself, which keeps the budget in one place
/// instead of split between a parameter and a field.
pub fn invoke_remaining<M, H>(
    program: &Program,
    memory: &mut Memory<M>,
    host: &mut H,
    entry: u32,
    args: &[u64],
    limits: Limits,
) -> Result<(u64, Option<u64>)>
where
    M: FixedMemory,
    H: PortableHost,
{
    Machine::new(program, memory, host, entry, args, limits)?.run()
}
