extern crate alloc;

use alloc::vec::Vec;
use core::ptr;

use polyasm::ValueType;
use polytime_compiler::{
    graph::Instruction as GraphInstruction, lower_module,
    native::NativeAotCompiler, target::NativeArchitecture,
};
use wasm_direct_core::{
    buf::{Buf, BufMut},
    primitive::Primitive,
};

use crate::{
    error::{Error, ErrorKind, Result},
    value::Value,
    virtual_memory::{ExecutableMemory, VirtualMemory},
};

/// Calls a compiled body through the platform C ABI at one of the arities
/// this lane supports.
///
/// The arity is a run-time length, so the arm that no `$count` matches is a
/// real answer rather than an impossibility: an arity this lane has no
/// transmuted signature for is refused, not called with a signature that does
/// not describe it.
macro_rules! invoke {
    (
        $result:ty, $pointer:expr, $arity:expr, $values:expr;
        $( $count:literal => [ $( $index:tt ),* ] ),* $(,)?
    ) => {
        match $arity {
            $(
                $count => {
                    let function: unsafe extern "C" fn(
                        $(invoke!(@type $index)),*
                    ) -> $result = ::core::mem::transmute($pointer);
                    Ok(function($(($values)[$index]),*))
                }
            )*
            _ => Err(Error::new(
                ErrorKind::InvalidArgument,
                crate::consts::NO_LOCATION,
                crate::consts::NO_LOCATION,
            )),
        }
    };
    (@type $index:tt) => {
        u64
    };
}

/// Defines one arity-dispatching invoker for a compiled body's result type.
macro_rules! define_invoker {
    ($name:ident -> $result:ty) => {
        /// Calls a compiled body whose result is this invoker's result type.
        ///
        /// # Safety
        ///
        /// `pointer` names executable code compiled for exactly this result
        /// type and an all-`u64` parameter ABI, and stays mapped for the call.
        pub(crate) unsafe fn $name(
            pointer: *const u8,
            values: &[u64],
        ) -> Result<$result> {
            // SAFETY: the caller proves that `pointer` uses this exact result
            // and the matching all-u64 parameter ABI.
            unsafe {
                invoke!(
                    $result, pointer, values.len(), values;
                    0 => [],
                    1 => [0],
                    2 => [0, 1],
                    3 => [0, 1, 2],
                    4 => [0, 1, 2, 3],
                    5 => [0, 1, 2, 3, 4],
                    6 => [0, 1, 2, 3, 4, 5],
                    7 => [0, 1, 2, 3, 4, 5, 6],
                    8 => [0, 1, 2, 3, 4, 5, 6, 7],
                )
            }
        }
    };
}

define_invoker!(invoke_u64 -> u64);
define_invoker!(invoke_void -> ());

/// A relocation-free Cranelift function stored in write-xor-execute memory.
pub struct JitFunction {
    code: ExecutableMemory,
    params: Vec<ValueType>,
    result: ValueType,
}

impl JitFunction {
    /// Compiles one pure 64-bit-integer function for the current host.
    pub fn compile(module: &::polyasm::Module, function: u32) -> Result<Self> {
        let index = function
            .try_to_usize()
            .ok_or_else(|| Error::new(ErrorKind::InvalidModule, function, 0))?;
        let source = module
            .functions()
            .get(index)
            .ok_or_else(|| Error::new(ErrorKind::InvalidModule, function, 0))?;
        let Some(result) = source.result() else {
            return Err(Error::new(
                ErrorKind::UnsupportedInstruction,
                function,
                0,
            ));
        };
        if source.params().len() > 8
            || source
                .params()
                .iter()
                .any(|ty| !matches!(ty, ValueType::I64 | ValueType::U64))
            || !matches!(result, ValueType::I64 | ValueType::U64)
        {
            return Err(Error::new(
                ErrorKind::UnsupportedInstruction,
                function,
                0,
            ));
        }

        let graph = lower_module(module)
            .map_err(|_| Error::new(ErrorKind::InvalidModule, function, 0))?;
        let graph_function = graph
            .functions
            .get(index)
            .ok_or_else(|| Error::new(ErrorKind::InvalidModule, function, 0))?;
        if graph_function.blocks.iter().any(|block| {
            block.instructions.iter().any(|instruction| {
                matches!(
                    instruction,
                    GraphInstruction::Atomic { .. }
                        | GraphInstruction::Call { .. }
                        | GraphInstruction::HeapAlloc { .. }
                        | GraphInstruction::Load { .. }
                        | GraphInstruction::MemoryGrow { .. }
                        | GraphInstruction::Store { .. }
                        | GraphInstruction::Syscall { .. }
                )
            })
        }) {
            return Err(Error::new(
                ErrorKind::UnsupportedInstruction,
                function,
                0,
            ));
        }

        let artifact = NativeAotCompiler::new()
            .with_memory_pages(module.memory_pages())
            .compile(graph_function, host_architecture()?)
            .map_err(|_| {
                Error::new(ErrorKind::UnsupportedInstruction, function, 0)
            })?;
        let mut code = VirtualMemory::anonymous(artifact.code.len())
            .map_err(|_| Error::new(ErrorKind::Trap, function, 0))?;

        // SAFETY: `code` owns at least `artifact.code.len()` writable bytes and
        // the two regions cannot overlap.
        unsafe {
            ptr::copy_nonoverlapping(
                artifact.code.as_ptr(),
                code.as_mut_ptr().cast(),
                artifact.code.len(),
            )
        };
        let code = code
            .into_executable()
            .map_err(|_| Error::new(ErrorKind::Trap, function, 0))?;
        Ok(Self {
            code,
            params: source.params().to_vec(),
            result,
        })
    }

    /// Executes the compiled function using the platform C ABI.
    pub fn invoke(&self, args: &[Value]) -> Result<Value> {
        if args.len() != self.params.len()
            || args
                .iter()
                .zip(&self.params)
                .any(|(value, ty)| value.ty() != *ty)
        {
            return Err(Error::new(ErrorKind::InvalidArgument, u32::MAX, 0));
        }
        let mut values = [0_u64; 8];
        for (dst, value) in values.iter_mut().zip(args) {
            *dst = value.bits();
        }
        let ptr = self.code.as_ptr().cast::<u8>();
        let passed = values.get(..args.len()).ok_or_else(|| {
            Error::new(
                ErrorKind::InvalidArgument,
                crate::consts::NO_LOCATION,
                crate::consts::NO_LOCATION,
            )
        })?;

        // SAFETY: `compile` accepts only relocation-free functions with an
        // all-u64-compatible platform ABI and keeps executable code alive.
        let result = unsafe { invoke_u64(ptr, passed) }?;
        Ok(Value::from_bits(self.result, result))
    }
}

/// Returns the architecture this host compiles for.
///
/// A host the compiler has no architecture for is refused rather than
/// assumed: the answer decides which machine code is emitted, and emitting
/// for the wrong one is not a failure any later check catches.
fn host_architecture() -> Result<NativeArchitecture> {
    NativeArchitecture::current().ok_or_else(|| {
        Error::new(
            ErrorKind::UnsupportedInstruction,
            crate::consts::NO_LOCATION,
            crate::consts::NO_LOCATION,
        )
    })
}

#[cfg(test)]
mod tests {
    extern crate alloc;

    use alloc::{vec, vec::Vec};

    use polyasm::{
        ALWAYS_CAPABILITY_MASK, Function, Instruction, Module, Opcode,
    };

    use super::*;

    fn explicit_function(
        name: &str,
        params: Vec<ValueType>,
        result: Option<ValueType>,
        registers: Vec<ValueType>,
        code: Vec<Instruction>,
    ) -> Function {
        let mut function = Function::new(name, params, result, registers, code);
        assert!(function.push_always_partition(ALWAYS_CAPABILITY_MASK));
        function
    }

    #[test]
    fn executes_every_supported_arity() {
        for arity in 0_u16..=8 {
            let params = vec![ValueType::I64; arity as usize];
            let mut registers = params.clone();
            let mut code = Vec::new();
            let result = if arity == 0 {
                registers.push(ValueType::I64);
                code.push(Instruction::constant(ValueType::I64, 0, 41));
                0
            } else {
                let mut result = 0;
                for rhs in 1..arity {
                    result = registers.len() as u16;
                    registers.push(ValueType::I64);
                    code.push(Instruction::binary(
                        Opcode::Add,
                        ValueType::I64,
                        result,
                        if rhs == 1 { 0 } else { result - 1 },
                        rhs,
                    ));
                }
                result
            };
            code.push(Instruction::return_(ValueType::I64, result));

            let mut module = Module::new(1);
            module.push_function(explicit_function(
                "sum",
                params,
                Some(ValueType::I64),
                registers,
                code,
            ));
            let args = (1..=arity)
                .map(|value| Value::i64(value as i64))
                .collect::<Vec<_>>();
            let expected = if arity == 0 {
                41
            } else {
                i64::from(arity * (arity + 1) / 2)
            };
            let function = JitFunction::compile(&module, 0).unwrap();
            assert_eq!(function.invoke(&args), Ok(Value::i64(expected)));
        }
    }
}
