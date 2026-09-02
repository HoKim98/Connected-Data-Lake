extern crate alloc;

use alloc::{vec, vec::Vec};

use polyasm::{ByteOrder, Syscall};
use polytime_compiler::{
    AnalysisHints, Capability, CraneliftBridge, FunctionAnalyzer,
    graph::{Immediate, Instruction, MemoryAddress, Terminator},
    lower_module,
};

use crate::{
    Error, ErrorKind, GuestMemory, Host, Result, SyscallBuffer, SyscallRequest,
    Value,
};

/// A guard-free AOT plan for a constant-address eDMA/ePipe function.
///
/// Compilation accepts only a no-argument, no-result, straight-line entry for
/// which the compiler proves `Always<StaticMemoryUpper>`. Constants and
/// explicit-endian stores are resolved once. Invocation then forwards the
/// original fixed-memory slices directly to the canonical host ABI without a
/// Wasm import lookup or an instruction interpreter.
#[derive(Clone, Debug)]
pub struct StaticTransferArtifact {
    function: u32,
    memory_bytes: usize,
    steps: Vec<Step>,
}

/// One resolved action in the plan: a store whose bytes are already laid out,
/// or a transfer whose request is already built.
///
/// Everything that could be decided at compile time has been. A `Store` keeps
/// its bytes in the order they will land in, so invocation is a
/// `copy_from_slice` and the endianness decision is not repeated per call; a
/// `Transfer` keeps a whole `SyscallRequest` rather than the registers it came
/// from, so invocation never touches the register file. That is what makes this
/// lane guard-free -- there is nothing left at run time that could fail a
/// check.
#[derive(Clone, Debug)]
enum Step {
    Store {
        address: usize,
        bytes: [u8; 8],
        width: usize,
    },
    Transfer {
        pc: u32,
        request: SyscallRequest,
    },
}

impl StaticTransferArtifact {
    /// Resolves one statically safe eDMA/ePipe entry into a direct AOT plan.
    pub fn compile(module: &::polyasm::Module) -> Result<Self> {
        #[cfg(feature = "guard-verify")]
        ::polyasm::verify(module).map_err(|_| invalid())?;
        let graph = lower_module(module).map_err(|_| invalid())?;
        let function_index = graph.entry.ok_or_else(invalid)?;
        let function = graph
            .functions
            .get(function_index as usize)
            .ok_or_else(invalid)?;
        CraneliftBridge
            .legalize_aot(function, graph.memory_pages)
            .map_err(|_| invalid())?;
        if !function.signature.params.is_empty()
            || !function.signature.returns.is_empty()
            || function.blocks.len() != 1
            || function.entry != 0
            || !matches!(
                function.blocks[0].terminator,
                Terminator::Return(ref values) if values.is_empty()
            )
        {
            return Err(unsupported(function_index, 0));
        }
        let report = FunctionAnalyzer
            .analyze_with_memory(
                function,
                AnalysisHints::default(),
                module.memory_pages(),
            )
            .map_err(|_| unsupported(function_index, 0))?;
        if !report.proves(Capability::StaticMemoryUpper) {
            return Err(unsupported(function_index, 0));
        }
        let memory_bytes = usize::try_from(module.memory_pages())
            .ok()
            .and_then(|pages| pages.checked_mul(::polyasm::PAGE_SIZE))
            .ok_or_else(invalid)?;
        let mut registers = vec![None; function.registers.len()];
        let mut steps = Vec::new();
        for (pc, instruction) in
            function.blocks[0].instructions.iter().enumerate()
        {
            let pc = u32::try_from(pc)
                .map_err(|_| unsupported(function_index, u32::MAX))?;
            match instruction {
                Instruction::Nop => {}
                Instruction::Const { dst, value } => {
                    registers[*dst as usize] = Some(value_from(*value));
                }
                Instruction::Move { dst, src } => {
                    registers[*dst as usize] = Some(
                        registers[*src as usize]
                            .ok_or_else(|| unsupported(function_index, pc))?,
                    );
                }
                Instruction::Store {
                    order,
                    width,
                    address: MemoryAddress::Fixed(address),
                    src,
                } => {
                    let value = registers[*src as usize]
                        .ok_or_else(|| unsupported(function_index, pc))?;
                    let width = usize::from(width.bytes());
                    let address = *address as usize;
                    if address
                        .checked_add(width)
                        .is_none_or(|end| end > memory_bytes)
                    {
                        return Err(unsupported(function_index, pc));
                    }
                    let mut bytes = value.bits().to_le_bytes();
                    if *order == ByteOrder::Big {
                        bytes[..width].reverse();
                    }
                    steps.push(Step::Store {
                        address,
                        bytes,
                        width,
                    });
                }
                Instruction::Syscall {
                    number,
                    args,
                    results,
                } => {
                    let syscall = Syscall::from_number(*number)
                        .ok_or_else(|| unsupported(function_index, pc))?;
                    let values = args
                        .iter()
                        .map(|register| {
                            registers[*register as usize]
                                .ok_or_else(|| unsupported(function_index, pc))
                        })
                        .collect::<Result<Vec<_>>>()?;
                    let request = SyscallRequest::from_values(
                        syscall,
                        &values,
                        memory_bytes,
                        function_index,
                        pc,
                    )?;
                    steps.push(Step::Transfer { pc, request });
                    for result in results {
                        registers[*result as usize] = None;
                    }
                }
                Instruction::Atomic { .. }
                | Instruction::Binary { .. }
                | Instruction::Call { .. }
                | Instruction::Compare { .. }
                | Instruction::HeapAlloc { .. }
                | Instruction::Load { .. }
                | Instruction::MemoryGrow { .. }
                | Instruction::MemorySize { .. }
                | Instruction::Select { .. }
                | Instruction::Store { .. }
                | Instruction::Unary { .. } => {
                    return Err(unsupported(function_index, pc));
                }
            }
        }
        if !steps
            .iter()
            .any(|step| matches!(step, Step::Transfer { .. }))
        {
            return Err(unsupported(function_index, 0));
        }
        Ok(Self {
            function: function_index,
            memory_bytes,
            steps,
        })
    }

    /// Executes the pre-resolved transfers against the original fixed pages.
    pub fn invoke<M, H>(&self, memory: &mut M, host: &mut H) -> Result<()>
    where
        M: GuestMemory,
        H: Host,
    {
        if memory.as_slice().len() != self.memory_bytes {
            return Err(invalid());
        }
        for step in &self.steps {
            match step {
                Step::Store {
                    address,
                    bytes,
                    width,
                } => {
                    memory.as_mut_slice()[*address..*address + *width]
                        .copy_from_slice(&bytes[..*width]);
                }
                Step::Transfer { pc, request } => {
                    let range = request.memory();
                    let transferred = match request.operation() {
                        Syscall::EdmaWrite | Syscall::EpipeSend => host
                            .syscall(
                                request.clone(),
                                SyscallBuffer::GuestRead(
                                    &memory.as_slice()[range],
                                ),
                                self.function,
                                *pc,
                            )?,
                        Syscall::EdmaRead | Syscall::EpipeReceive => host
                            .syscall(
                                request.clone(),
                                SyscallBuffer::GuestWrite(
                                    &mut memory.as_mut_slice()[range],
                                ),
                                self.function,
                                *pc,
                            )?,
                    };
                    if transferred > request.len() as u64 {
                        return Err(Error::new(
                            ErrorKind::InvalidArgument,
                            self.function,
                            *pc,
                        ));
                    }
                }
            }
        }
        Ok(())
    }
}

/// Carries a compiler immediate across into a runtime value.
///
/// Written out arm by arm rather than through a bit reinterpretation because
/// the two enums are owned by different crates and may diverge; an exhaustive
/// match turns that divergence into a compile error here instead of a wrong
/// float somewhere downstream.
fn value_from(value: Immediate) -> Value {
    match value {
        Immediate::F32(value) => Value::f32(f32::from_bits(value)),
        Immediate::F64(value) => Value::f64(f64::from_bits(value)),
        Immediate::I32(value) => Value::i32(value),
        Immediate::I64(value) => Value::i64(value),
        Immediate::U32(value) => Value::u32(value),
        Immediate::U64(value) => Value::u64(value),
    }
}

/// The refusal for a module that could not be read at all, reported with
/// `u32::MAX` coordinates because there is no instruction to blame -- the
/// failure is about the module, not a point inside it.
#[inline]
const fn invalid() -> Error {
    Error::new(ErrorKind::InvalidModule, u32::MAX, u32::MAX)
}

/// The refusal for a module that was read but does not fit this lane, reported
/// at the instruction that did not fit.
///
/// Distinct from [`invalid`] because a caller falls back differently: an
/// unsupported entry is one another backend can still compile, an invalid
/// module is one nothing can.
#[inline]
const fn unsupported(function: u32, pc: u32) -> Error {
    Error::new(ErrorKind::UnsupportedInstruction, function, pc)
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::*;
    use crate::{LinearMemory, LoopbackHost};

    /// Eight bytes, so a single `U64` store carries the whole payload and the
    /// test needs no loop; the width also makes a byte-order mistake
    /// visible as reversed text rather than as a subtly wrong number.
    const MESSAGE: &[u8; 8] = b"transfer";

    /// Builds a function with every capability already asserted on it.
    ///
    /// Compilation here refuses anything the analyzer cannot prove, so a
    /// fixture that did not carry the partition would be rejected for the
    /// wrong reason and the test would pass while proving nothing.
    fn explicit_function(
        name: &str,
        params: Vec<::polyasm::ValueType>,
        result: Option<::polyasm::ValueType>,
        registers: Vec<::polyasm::ValueType>,
        code: Vec<::polyasm::Instruction>,
    ) -> ::polyasm::Function {
        let mut function =
            ::polyasm::Function::new(name, params, result, registers, code);
        assert!(
            function.push_always_partition(::polyasm::ALWAYS_CAPABILITY_MASK)
        );
        function
    }

    /// The canonical shape this lane exists for: store a payload, push it out
    /// over eDMA, read it back to a different address, then send it on the
    /// pipe.
    ///
    /// Reading back to offset 32 rather than to 0 is deliberate -- it makes the
    /// round trip observable in guest memory instead of being satisfied by the
    /// bytes that were already there.
    fn transfer_module() -> ::polyasm::Module {
        let mut module = ::polyasm::Module::new(1);
        module.push_function(explicit_function(
            "transfer",
            vec![],
            None,
            vec![::polyasm::ValueType::U64; 5],
            vec![
                ::polyasm::Instruction::constant(
                    ::polyasm::ValueType::U64,
                    0,
                    0,
                ),
                ::polyasm::Instruction::constant(
                    ::polyasm::ValueType::U64,
                    1,
                    u64::from_le_bytes(*MESSAGE) as i64,
                ),
                ::polyasm::Instruction::store(
                    ByteOrder::Little,
                    ::polyasm::ValueType::U64,
                    0,
                    1,
                    0,
                ),
                ::polyasm::Instruction::constant(
                    ::polyasm::ValueType::U64,
                    0,
                    1,
                ),
                ::polyasm::Instruction::constant(
                    ::polyasm::ValueType::U64,
                    1,
                    0,
                ),
                ::polyasm::Instruction::constant(
                    ::polyasm::ValueType::U64,
                    2,
                    0,
                ),
                ::polyasm::Instruction::constant(
                    ::polyasm::ValueType::U64,
                    3,
                    MESSAGE.len() as i64,
                ),
                ::polyasm::Instruction::syscall(4, 0, Syscall::EdmaWrite),
                ::polyasm::Instruction::constant(
                    ::polyasm::ValueType::U64,
                    0,
                    1,
                ),
                ::polyasm::Instruction::constant(
                    ::polyasm::ValueType::U64,
                    1,
                    0,
                ),
                ::polyasm::Instruction::constant(
                    ::polyasm::ValueType::U64,
                    2,
                    32,
                ),
                ::polyasm::Instruction::constant(
                    ::polyasm::ValueType::U64,
                    3,
                    MESSAGE.len() as i64,
                ),
                ::polyasm::Instruction::syscall(4, 0, Syscall::EdmaRead),
                ::polyasm::Instruction::constant(
                    ::polyasm::ValueType::U64,
                    0,
                    1,
                ),
                ::polyasm::Instruction::constant(
                    ::polyasm::ValueType::U64,
                    1,
                    32,
                ),
                ::polyasm::Instruction::constant(
                    ::polyasm::ValueType::U64,
                    2,
                    MESSAGE.len() as i64,
                ),
                ::polyasm::Instruction::syscall(3, 0, Syscall::EpipeSend),
                ::polyasm::Instruction::return_void(),
            ],
        ));
        module
    }

    /// Checks both ends of the plan: the pipe saw the payload and guest memory
    /// holds the read-back copy. Either alone would pass with half the
    /// steps resolved.
    #[test]
    fn executes_a_compiler_proven_transfer_without_interpretation() {
        let artifact =
            StaticTransferArtifact::compile(&transfer_module()).unwrap();
        let mut memory = LinearMemory::new(1).unwrap();
        let mut host = LoopbackHost::new(1, 1, 64).unwrap();

        artifact.invoke(&mut memory, &mut host).unwrap();

        assert_eq!(host.output(), MESSAGE);
        assert_eq!(&memory.as_slice()[32..32 + MESSAGE.len()], MESSAGE,);
    }

    /// The store order is folded into the plan at compile time, so a mistake
    /// there cannot be caught by anything at run time. Storing the same
    /// value in both orders and asserting the sixteen bytes are exact
    /// mirrors is what pins it.
    #[test]
    fn preserves_both_explicit_store_orders_in_the_aot_plan() {
        let mut module = ::polyasm::Module::new(1);
        module.push_function(explicit_function(
            "orders",
            vec![],
            None,
            vec![::polyasm::ValueType::U64; 4],
            vec![
                ::polyasm::Instruction::constant(
                    ::polyasm::ValueType::U64,
                    0,
                    0,
                ),
                ::polyasm::Instruction::constant(
                    ::polyasm::ValueType::U64,
                    1,
                    0x0102_0304_0506_0708,
                ),
                ::polyasm::Instruction::store(
                    ByteOrder::Little,
                    ::polyasm::ValueType::U64,
                    0,
                    1,
                    0,
                ),
                ::polyasm::Instruction::store(
                    ByteOrder::Big,
                    ::polyasm::ValueType::U64,
                    0,
                    1,
                    8,
                ),
                ::polyasm::Instruction::constant(
                    ::polyasm::ValueType::U64,
                    0,
                    1,
                ),
                ::polyasm::Instruction::constant(
                    ::polyasm::ValueType::U64,
                    1,
                    0,
                ),
                ::polyasm::Instruction::constant(
                    ::polyasm::ValueType::U64,
                    2,
                    16,
                ),
                ::polyasm::Instruction::syscall(3, 0, Syscall::EpipeSend),
                ::polyasm::Instruction::return_void(),
            ],
        ));
        ::polyasm::verify(&module).unwrap();
        let graph = lower_module(&module).unwrap();
        let function = &graph.functions[graph.entry.unwrap() as usize];
        CraneliftBridge
            .legalize_aot(function, graph.memory_pages)
            .unwrap();
        let artifact = StaticTransferArtifact::compile(&module).unwrap();
        let mut memory = LinearMemory::new(1).unwrap();
        let mut host = LoopbackHost::new(1, 1, 64).unwrap();

        artifact.invoke(&mut memory, &mut host).unwrap();

        assert_eq!(
            host.output(),
            &[8, 7, 6, 5, 4, 3, 2, 1, 1, 2, 3, 4, 5, 6, 7, 8,],
        );
    }
}
