extern crate alloc;

use alloc::{vec, vec::Vec};
use core::mem;

use polyasm::{ByteOrder, Syscall};
use polytime_compiler::graph::AtomicOperator as WasmAtomicOperator;

use crate::{
    error::{Error, ErrorKind, Result},
    memory::{self, AtomicOperation, GuestMemory, MemoryLayout},
    syscall::{Host, SyscallBuffer, SyscallRequest},
    value::Value,
    wasm::{
        WasmExecutionProfile,
        model::{Instruction, MemoryGuard, Module, Scalar, ValueType},
        protection::{self, WasmExecutionState},
    },
};

pub fn invoke<H: Host + ?Sized>(
    module: &Module,
    function: u32,
    args: &[Scalar],
    memory: &mut impl GuestMemory,
    host: &mut H,
    state: WasmExecutionState<'_>,
) -> Result<Vec<Scalar>> {
    let (fuel, profile) = state.into_parts();
    let layout = MemoryLayout::capture(memory, module.memory_pages)
        .ok_or_else(|| error(ErrorKind::InvalidArgument, function))?;
    let result = Machine {
        fuel,
        host,
        memory,
        module,
        profile,
    }
    .call(function, args, 0);
    if !layout.matches(memory) {
        return Err(error(ErrorKind::MemoryUnavailable, function));
    }
    result
}

struct Machine<'module, 'state, M, H: ?Sized> {
    fuel: &'state mut u64,
    host: &'state mut H,
    memory: &'state mut M,
    module: &'module Module,
    profile: &'state mut WasmExecutionProfile,
}

impl<'module, M: GuestMemory, H: Host + ?Sized> Machine<'module, '_, M, H> {
    fn call(
        &mut self,
        function_index: u32,
        args: &[Scalar],
        depth: u32,
    ) -> Result<Vec<Scalar>> {
        if depth >= self.limits.call_depth {
            return Err(error(ErrorKind::CallDepthExceeded, function_index));
        }
        // The decoded module outlives this machine, so the callee's body,
        // local types and signature are borrowed out of it directly. The
        // per-call clone this replaces deep-copied the whole instruction
        // tree -- `Block` and `If` own nested `Vec<Instruction>` -- once for
        // every call, which a region-placed guest performs once per visited
        // basic block rather than once per guest function.
        let module: &'module Module = self.module;
        let function = module
            .functions
            .get(function_index as usize)
            .ok_or_else(|| error(ErrorKind::InvalidWasm, function_index))?;
        let signature = module
            .signatures
            .get(function.signature as usize)
            .ok_or_else(|| error(ErrorKind::InvalidWasm, function_index))?;
        if args.len() != signature.params.len()
            || args
                .iter()
                .zip(&signature.params)
                .any(|(value, ty)| value.ty() != *ty)
        {
            return Err(error(ErrorKind::InvalidArgument, function_index));
        }
        let mut locals = args.to_vec();
        locals.extend(function.locals.iter().copied().map(Scalar::zero));
        let mut frame = Frame {
            function: function_index,
            locals,
            returns: signature.returns.clone(),
            stack: Vec::new(),
        };
        match self.execute(&function.body, &mut frame, depth)? {
            Flow::Continue => frame.results(),
            Flow::Return(values) => Ok(values),
            Flow::Branch(_) => {
                Err(error(ErrorKind::InvalidWasm, function_index))
            }
        }
    }

    fn execute(
        &mut self,
        instructions: &[Instruction],
        frame: &mut Frame,
        depth: u32,
    ) -> Result<Flow> {
        for instruction in instructions {
            self.spend(frame.function)?;
            self.profile.instruction();
            match instruction {
                Instruction::Atomic {
                    offset,
                    operator,
                    width,
                    order,
                } => self.atomic(*operator, *width, *order, *offset, frame)?,
                Instruction::Block(body) => {
                    match self.execute(body, frame, depth)? {
                        Flow::Continue | Flow::Branch(0) => {}
                        Flow::Branch(label) => {
                            return Ok(Flow::Branch(label - 1));
                        }
                        flow @ Flow::Return(_) => return Ok(flow),
                    }
                }
                Instruction::Branch(label) => return Ok(Flow::Branch(*label)),
                Instruction::Call(function) => {
                    let signature = self.signature(*function)?;
                    let args = frame.pop_many(&signature.params)?;
                    let results = self.call(*function, &args, depth + 1)?;
                    frame.stack.extend(results);
                }
                Instruction::Const(value) => frame.stack.push(*value),
                Instruction::If {
                    when_false,
                    when_true,
                } => {
                    let condition = frame.pop_i32()?;
                    let branch = if condition == 0 {
                        when_false
                    } else {
                        when_true
                    };
                    match self.execute(branch, frame, depth)? {
                        Flow::Continue | Flow::Branch(0) => {}
                        Flow::Branch(label) => {
                            return Ok(Flow::Branch(label - 1));
                        }
                        flow @ Flow::Return(_) => return Ok(flow),
                    }
                }
                Instruction::Load {
                    align,
                    guard,
                    offset,
                    opcode,
                } => self.load(*opcode, *align, *offset, *guard, frame)?,
                Instruction::LocalGet(local) => {
                    let value = *frame.locals.get(*local as usize).ok_or_else(
                        || error(ErrorKind::InvalidWasm, frame.function),
                    )?;
                    frame.stack.push(value);
                }
                Instruction::LocalSet(local) => {
                    let value = frame.pop()?;
                    let target =
                        frame.locals.get_mut(*local as usize).ok_or_else(
                            || error(ErrorKind::InvalidWasm, frame.function),
                        )?;
                    if target.ty() != value.ty() {
                        return Err(error(
                            ErrorKind::InvalidWasm,
                            frame.function,
                        ));
                    }
                    *target = value;
                }
                Instruction::LocalTee(local) => {
                    let value = frame.pop()?;
                    let target =
                        frame.locals.get_mut(*local as usize).ok_or_else(
                            || error(ErrorKind::InvalidWasm, frame.function),
                        )?;
                    if target.ty() != value.ty() {
                        return Err(error(
                            ErrorKind::InvalidWasm,
                            frame.function,
                        ));
                    }
                    *target = value;
                    frame.stack.push(value);
                }
                Instruction::Loop(body) => loop {
                    match self.execute(body, frame, depth)? {
                        Flow::Branch(0) => continue,
                        Flow::Branch(label) => {
                            return Ok(Flow::Branch(label - 1));
                        }
                        Flow::Continue => break,
                        flow @ Flow::Return(_) => return Ok(flow),
                    }
                },
                Instruction::MemorySize => {
                    frame.stack.push(Scalar::I32(self.module.memory_pages));
                }
                Instruction::Nop => {}
                Instruction::Numeric(opcode) => numeric(*opcode, frame)?,
                Instruction::Return => {
                    return Ok(Flow::Return(frame.results()?));
                }
                Instruction::Select => {
                    let condition = frame.pop_i32()?;
                    let when_false = frame.pop()?;
                    let when_true = frame.pop()?;
                    if when_true.ty() != when_false.ty() {
                        return Err(error(
                            ErrorKind::InvalidWasm,
                            frame.function,
                        ));
                    }
                    frame.stack.push(if condition == 0 {
                        when_false
                    } else {
                        when_true
                    });
                }
                Instruction::Store {
                    align,
                    guard,
                    offset,
                    opcode,
                } => self.store(*opcode, *align, *offset, *guard, frame)?,
                Instruction::Syscall { offset, operation } => {
                    self.syscall(*operation, *offset, frame)?;
                }
                Instruction::Unreachable(_) => {
                    return Err(error(ErrorKind::Trap, frame.function));
                }
            }
        }
        Ok(Flow::Continue)
    }

    fn atomic(
        &mut self,
        operator: WasmAtomicOperator,
        width: u8,
        order: ByteOrder,
        offset: u32,
        frame: &mut Frame,
    ) -> Result<()> {
        let expected = if operator == WasmAtomicOperator::CompareExchange {
            Some(frame.pop_integer(width)?)
        } else {
            None
        };
        // The emitter pushes no value operand for an atomic load, so the
        // marked stack shape stays `(address, value?, expected?)`.
        let value = if operator.reads_source() {
            frame.pop_integer(width)?
        } else {
            0
        };
        let address = frame.pop_i32()?;
        let operation = match operator {
            WasmAtomicOperator::Add => AtomicOperation::Add,
            WasmAtomicOperator::And => AtomicOperation::And,
            WasmAtomicOperator::Or => AtomicOperation::Or,
            WasmAtomicOperator::Xor => AtomicOperation::Xor,
            WasmAtomicOperator::Exchange => AtomicOperation::Exchange,
            WasmAtomicOperator::CompareExchange => {
                AtomicOperation::CompareExchange {
                    expected: expected.ok_or_else(|| {
                        error(ErrorKind::InvalidWasm, frame.function)
                    })?,
                }
            }
            WasmAtomicOperator::Load => AtomicOperation::Load,
            WasmAtomicOperator::Store => AtomicOperation::Store,
        };
        let previous = memory::atomic(
            self.memory,
            u64::from(address),
            usize::from(width),
            value,
            operation,
            order,
            memory::AccessLocation::new(frame.function, offset),
        )?;
        let previous = match width {
            4 => Scalar::I32(previous as u32),
            8 => Scalar::I64(previous),
            _ => return Err(error(ErrorKind::InvalidWasm, frame.function)),
        };
        // An atomic store observes no previous value and leaves the operand
        // stack empty for the marked instruction.
        if operator.defines_destination() {
            frame.stack.push(previous);
        }
        Ok(())
    }

    fn syscall(
        &mut self,
        operation: Syscall,
        offset: u32,
        frame: &mut Frame,
    ) -> Result<()> {
        let mut arguments = vec![Value::u64(0); operation.parameters().len()];
        for argument in arguments.iter_mut().rev() {
            let Scalar::I64(value) = frame.pop()? else {
                return Err(error(ErrorKind::InvalidWasm, frame.function));
            };
            *argument = Value::u64(value);
        }
        let request = SyscallRequest::from_values(
            operation,
            &arguments,
            self.memory.len(),
            frame.function,
            offset,
        )?;
        let maximum = request.len() as u64;
        let range = request.memory();
        let memory = &mut self.memory.as_mut_slice()[range];
        let memory = match operation {
            Syscall::EdmaRead | Syscall::EpipeReceive => {
                SyscallBuffer::GuestWrite(memory)
            }
            Syscall::EdmaWrite | Syscall::EpipeSend => {
                SyscallBuffer::GuestRead(memory)
            }
        };
        let transferred =
            self.host.syscall(request, memory, frame.function, offset)?;
        if transferred > maximum {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                frame.function,
                offset,
            ));
        }
        frame.stack.push(Scalar::I64(transferred));
        Ok(())
    }

    fn load(
        &mut self,
        opcode: u8,
        align: u32,
        offset: u32,
        guard: MemoryGuard,
        frame: &mut Frame,
    ) -> Result<()> {
        let (length, natural) = match opcode {
            0x28 | 0x2a | 0x35 => (4, 2),
            0x29 | 0x2b => (8, 3),
            0x2d | 0x31 => (1, 0),
            0x2f | 0x33 => (2, 1),
            _ => return Err(error(ErrorKind::InvalidWasm, frame.function)),
        };
        if align > natural {
            return Err(error(ErrorKind::InvalidWasm, frame.function));
        }
        let address = frame.pop_i32()?;
        let bytes = match guard {
            MemoryGuard::Elided => {
                // SAFETY: This instruction variant is created only from a
                // compiler-issued `Always<StaticMemory, Wasm32>` proof.
                unsafe {
                    protection::read_elided(
                        self.memory,
                        address,
                        offset,
                        length,
                        self.profile,
                    )
                }
            }
            MemoryGuard::Guarded => protection::read_guarded(
                self.memory,
                address,
                offset,
                length,
                self.profile,
                frame.function,
            )?,
        };
        let bits = read_bits(bytes);
        frame.stack.push(match opcode {
            0x28 | 0x2d | 0x2f => Scalar::I32(bits as u32),
            0x29 | 0x31 | 0x33 | 0x35 => Scalar::I64(bits),
            0x2a => Scalar::F32(bits as u32),
            0x2b => Scalar::F64(bits),
            _ => {
                return Err(error(
                    ErrorKind::UnsupportedInstruction,
                    frame.function,
                ));
            }
        });
        Ok(())
    }

    /// Borrows a callee signature out of the decoded module.
    ///
    /// The returned reference is bound to the module rather than to this
    /// machine, so a caller may keep it while dispatching the call it
    /// describes instead of cloning both of its type vectors first.
    fn signature(
        &self,
        function: u32,
    ) -> Result<&'module crate::wasm::model::Signature> {
        let module: &'module Module = self.module;
        let function = module
            .functions
            .get(function as usize)
            .ok_or_else(|| error(ErrorKind::InvalidWasm, function))?;
        module
            .signatures
            .get(function.signature as usize)
            .ok_or_else(|| error(ErrorKind::InvalidWasm, u32::MAX))
    }

    #[inline]
    fn spend(&mut self, function: u32) -> Result<()> {
        if *self.fuel == 0 {
            return Err(error(ErrorKind::FuelExhausted, function));
        }
        *self.fuel -= 1;
        Ok(())
    }

    fn store(
        &mut self,
        opcode: u8,
        align: u32,
        offset: u32,
        guard: MemoryGuard,
        frame: &mut Frame,
    ) -> Result<()> {
        let value = frame.pop()?;
        let address = frame.pop_i32()?;
        let (expected, length, natural) = match opcode {
            0x36 => (ValueType::I32, 4, 2),
            0x37 => (ValueType::I64, 8, 3),
            0x38 => (ValueType::F32, 4, 2),
            0x39 => (ValueType::F64, 8, 3),
            0x3a => (ValueType::I32, 1, 0),
            0x3b => (ValueType::I32, 2, 1),
            0x3c => (ValueType::I64, 1, 0),
            0x3d => (ValueType::I64, 2, 1),
            0x3e => (ValueType::I64, 4, 2),
            _ => return Err(error(ErrorKind::InvalidWasm, frame.function)),
        };
        if value.ty() != expected || align > natural {
            return Err(error(ErrorKind::InvalidWasm, frame.function));
        }
        let bytes = match guard {
            MemoryGuard::Elided => {
                // SAFETY: See the corresponding proven load path.
                unsafe {
                    protection::write_elided(
                        self.memory,
                        address,
                        offset,
                        length,
                        self.profile,
                    )
                }
            }
            MemoryGuard::Guarded => protection::write_guarded(
                self.memory,
                address,
                offset,
                length,
                self.profile,
                frame.function,
            )?,
        };
        bytes.copy_from_slice(&scalar_bits(value).to_le_bytes()[..length]);
        Ok(())
    }
}

struct Frame {
    function: u32,
    locals: Vec<Scalar>,
    returns: Vec<ValueType>,
    stack: Vec<Scalar>,
}

impl Frame {
    #[inline]
    fn pop(&mut self) -> Result<Scalar> {
        self.stack
            .pop()
            .ok_or_else(|| error(ErrorKind::InvalidWasm, self.function))
    }

    #[inline]
    fn pop_i32(&mut self) -> Result<u32> {
        match self.pop()? {
            Scalar::I32(value) => Ok(value),
            _ => Err(error(ErrorKind::InvalidWasm, self.function)),
        }
    }

    #[inline]
    fn pop_integer(&mut self, width: u8) -> Result<u64> {
        match (width, self.pop()?) {
            (4, Scalar::I32(value)) => Ok(u64::from(value)),
            (8, Scalar::I64(value)) => Ok(value),
            _ => Err(error(ErrorKind::InvalidWasm, self.function)),
        }
    }

    fn pop_many(&mut self, types: &[ValueType]) -> Result<Vec<Scalar>> {
        let mut output = vec![Scalar::I32(0); types.len()];
        for (output, expected) in output.iter_mut().zip(types).rev() {
            let value = self.pop()?;
            if value.ty() != *expected {
                return Err(error(ErrorKind::InvalidWasm, self.function));
            }
            *output = value;
        }
        Ok(output)
    }

    fn results(&mut self) -> Result<Vec<Scalar>> {
        // The frame is consumed by its own return, so the declared result
        // types are moved out rather than copied into a second allocation.
        let returns = mem::take(&mut self.returns);
        let output = self.pop_many(&returns)?;
        if self.stack.is_empty() {
            Ok(output)
        } else {
            Err(error(ErrorKind::InvalidWasm, self.function))
        }
    }
}

enum Flow {
    Branch(u32),
    Continue,
    Return(Vec<Scalar>),
}

fn numeric(opcode: u8, frame: &mut Frame) -> Result<()> {
    macro_rules! binary {
        ($variant:ident, $lhs:ident, $rhs:ident, $body:expr) => {{
            let Scalar::$variant($rhs) = frame.pop()? else {
                return Err(error(ErrorKind::InvalidWasm, frame.function));
            };
            let Scalar::$variant($lhs) = frame.pop()? else {
                return Err(error(ErrorKind::InvalidWasm, frame.function));
            };
            frame.stack.push(Scalar::$variant($body));
        }};
    }
    macro_rules! compare {
        ($variant:ident, $lhs:ident, $rhs:ident, $body:expr) => {{
            let Scalar::$variant($rhs) = frame.pop()? else {
                return Err(error(ErrorKind::InvalidWasm, frame.function));
            };
            let Scalar::$variant($lhs) = frame.pop()? else {
                return Err(error(ErrorKind::InvalidWasm, frame.function));
            };
            frame.stack.push(Scalar::I32(u32::from($body)));
        }};
    }
    match opcode {
        0x46 => compare!(I32, lhs, rhs, lhs == rhs),
        0x47 => compare!(I32, lhs, rhs, lhs != rhs),
        0x48 => compare!(I32, lhs, rhs, (lhs as i32) < (rhs as i32)),
        0x49 => compare!(I32, lhs, rhs, lhs < rhs),
        0x4a => compare!(I32, lhs, rhs, (lhs as i32) > (rhs as i32)),
        0x4b => compare!(I32, lhs, rhs, lhs > rhs),
        0x4c => compare!(I32, lhs, rhs, (lhs as i32) <= (rhs as i32)),
        0x4d => compare!(I32, lhs, rhs, lhs <= rhs),
        0x4e => compare!(I32, lhs, rhs, (lhs as i32) >= (rhs as i32)),
        0x4f => compare!(I32, lhs, rhs, lhs >= rhs),
        0x51 => compare!(I64, lhs, rhs, lhs == rhs),
        0x52 => compare!(I64, lhs, rhs, lhs != rhs),
        0x53 => compare!(I64, lhs, rhs, (lhs as i64) < (rhs as i64)),
        0x54 => compare!(I64, lhs, rhs, lhs < rhs),
        0x55 => compare!(I64, lhs, rhs, (lhs as i64) > (rhs as i64)),
        0x56 => compare!(I64, lhs, rhs, lhs > rhs),
        0x57 => compare!(I64, lhs, rhs, (lhs as i64) <= (rhs as i64)),
        0x58 => compare!(I64, lhs, rhs, lhs <= rhs),
        0x59 => compare!(I64, lhs, rhs, (lhs as i64) >= (rhs as i64)),
        0x5a => compare!(I64, lhs, rhs, lhs >= rhs),
        0x5b => {
            compare!(F32, lhs, rhs, f32::from_bits(lhs) == f32::from_bits(rhs))
        }
        0x5c => {
            compare!(F32, lhs, rhs, f32::from_bits(lhs) != f32::from_bits(rhs))
        }
        0x5d => {
            compare!(F32, lhs, rhs, f32::from_bits(lhs) < f32::from_bits(rhs))
        }
        0x5e => {
            compare!(F32, lhs, rhs, f32::from_bits(lhs) > f32::from_bits(rhs))
        }
        0x5f => {
            compare!(F32, lhs, rhs, f32::from_bits(lhs) <= f32::from_bits(rhs))
        }
        0x60 => {
            compare!(F32, lhs, rhs, f32::from_bits(lhs) >= f32::from_bits(rhs))
        }
        0x61 => {
            compare!(F64, lhs, rhs, f64::from_bits(lhs) == f64::from_bits(rhs))
        }
        0x62 => {
            compare!(F64, lhs, rhs, f64::from_bits(lhs) != f64::from_bits(rhs))
        }
        0x63 => {
            compare!(F64, lhs, rhs, f64::from_bits(lhs) < f64::from_bits(rhs))
        }
        0x64 => {
            compare!(F64, lhs, rhs, f64::from_bits(lhs) > f64::from_bits(rhs))
        }
        0x65 => {
            compare!(F64, lhs, rhs, f64::from_bits(lhs) <= f64::from_bits(rhs))
        }
        0x66 => {
            compare!(F64, lhs, rhs, f64::from_bits(lhs) >= f64::from_bits(rhs))
        }
        0x6a => binary!(I32, lhs, rhs, lhs.wrapping_add(rhs)),
        0x6b => binary!(I32, lhs, rhs, lhs.wrapping_sub(rhs)),
        0x6c => binary!(I32, lhs, rhs, lhs.wrapping_mul(rhs)),
        0x6d => signed_div_i32(frame)?,
        0x6e => unsigned_div_i32(frame)?,
        0x6f => signed_rem_i32(frame)?,
        0x70 => unsigned_rem_i32(frame)?,
        0x71 => binary!(I32, lhs, rhs, lhs & rhs),
        0x72 => binary!(I32, lhs, rhs, lhs | rhs),
        0x73 => binary!(I32, lhs, rhs, lhs ^ rhs),
        0x74 => binary!(I32, lhs, rhs, lhs.wrapping_shl(rhs)),
        0x75 => binary!(I32, lhs, rhs, (lhs as i32).wrapping_shr(rhs) as u32),
        0x76 => binary!(I32, lhs, rhs, lhs.wrapping_shr(rhs)),
        0x7c => binary!(I64, lhs, rhs, lhs.wrapping_add(rhs)),
        0x7d => binary!(I64, lhs, rhs, lhs.wrapping_sub(rhs)),
        0x7e => binary!(I64, lhs, rhs, lhs.wrapping_mul(rhs)),
        0x7f => signed_div_i64(frame)?,
        0x80 => unsigned_div_i64(frame)?,
        0x81 => signed_rem_i64(frame)?,
        0x82 => unsigned_rem_i64(frame)?,
        0x83 => binary!(I64, lhs, rhs, lhs & rhs),
        0x84 => binary!(I64, lhs, rhs, lhs | rhs),
        0x85 => binary!(I64, lhs, rhs, lhs ^ rhs),
        0x86 => binary!(I64, lhs, rhs, lhs.wrapping_shl(rhs as u32)),
        0x87 => {
            binary!(I64, lhs, rhs, (lhs as i64).wrapping_shr(rhs as u32) as u64)
        }
        0x88 => binary!(I64, lhs, rhs, lhs.wrapping_shr(rhs as u32)),
        0x8c => unary_float(frame, ValueType::F32)?,
        0x92 => binary!(
            F32,
            lhs,
            rhs,
            (f32::from_bits(lhs) + f32::from_bits(rhs)).to_bits()
        ),
        0x93 => binary!(
            F32,
            lhs,
            rhs,
            (f32::from_bits(lhs) - f32::from_bits(rhs)).to_bits()
        ),
        0x94 => binary!(
            F32,
            lhs,
            rhs,
            (f32::from_bits(lhs) * f32::from_bits(rhs)).to_bits()
        ),
        0x95 => binary!(
            F32,
            lhs,
            rhs,
            (f32::from_bits(lhs) / f32::from_bits(rhs)).to_bits()
        ),
        0x9a => unary_float(frame, ValueType::F64)?,
        0xa0 => binary!(
            F64,
            lhs,
            rhs,
            (f64::from_bits(lhs) + f64::from_bits(rhs)).to_bits()
        ),
        0xa1 => binary!(
            F64,
            lhs,
            rhs,
            (f64::from_bits(lhs) - f64::from_bits(rhs)).to_bits()
        ),
        0xa2 => binary!(
            F64,
            lhs,
            rhs,
            (f64::from_bits(lhs) * f64::from_bits(rhs)).to_bits()
        ),
        0xa3 => binary!(
            F64,
            lhs,
            rhs,
            (f64::from_bits(lhs) / f64::from_bits(rhs)).to_bits()
        ),
        0xa7 => {
            let Scalar::I64(value) = frame.pop()? else {
                return Err(error(ErrorKind::InvalidWasm, frame.function));
            };
            frame.stack.push(Scalar::I32(value as u32));
        }
        0xad => {
            let Scalar::I32(value) = frame.pop()? else {
                return Err(error(ErrorKind::InvalidWasm, frame.function));
            };
            frame.stack.push(Scalar::I64(u64::from(value)));
        }
        0xbc => {
            let Scalar::F32(value) = frame.pop()? else {
                return Err(error(ErrorKind::InvalidWasm, frame.function));
            };
            frame.stack.push(Scalar::I32(value));
        }
        0xbd => {
            let Scalar::F64(value) = frame.pop()? else {
                return Err(error(ErrorKind::InvalidWasm, frame.function));
            };
            frame.stack.push(Scalar::I64(value));
        }
        0xbe => {
            let Scalar::I32(value) = frame.pop()? else {
                return Err(error(ErrorKind::InvalidWasm, frame.function));
            };
            frame.stack.push(Scalar::F32(value));
        }
        0xbf => {
            let Scalar::I64(value) = frame.pop()? else {
                return Err(error(ErrorKind::InvalidWasm, frame.function));
            };
            frame.stack.push(Scalar::F64(value));
        }
        _ => return Err(error(ErrorKind::InvalidWasm, frame.function)),
    }
    Ok(())
}

macro_rules! integer_division {
    ($name:ident, $variant:ident, $primitive:ty, $operation:ident) => {
        fn $name(frame: &mut Frame) -> Result<()> {
            let Scalar::$variant(rhs) = frame.pop()? else {
                return Err(error(ErrorKind::InvalidWasm, frame.function));
            };
            let Scalar::$variant(lhs) = frame.pop()? else {
                return Err(error(ErrorKind::InvalidWasm, frame.function));
            };
            if rhs == 0 {
                return Err(error(ErrorKind::DivisionByZero, frame.function));
            }
            frame.stack.push(Scalar::$variant(
                (lhs as $primitive).$operation(rhs as $primitive) as _,
            ));
            Ok(())
        }
    };
}

integer_division!(unsigned_div_i32, I32, u32, wrapping_div);
integer_division!(unsigned_div_i64, I64, u64, wrapping_div);
integer_division!(unsigned_rem_i32, I32, u32, wrapping_rem);
integer_division!(unsigned_rem_i64, I64, u64, wrapping_rem);

#[inline]
fn signed_div_i32(frame: &mut Frame) -> Result<()> {
    signed_division(frame, ValueType::I32, false)
}

#[inline]
fn signed_div_i64(frame: &mut Frame) -> Result<()> {
    signed_division(frame, ValueType::I64, false)
}

#[inline]
fn signed_rem_i32(frame: &mut Frame) -> Result<()> {
    signed_division(frame, ValueType::I32, true)
}

#[inline]
fn signed_rem_i64(frame: &mut Frame) -> Result<()> {
    signed_division(frame, ValueType::I64, true)
}

fn signed_division(
    frame: &mut Frame,
    ty: ValueType,
    remainder: bool,
) -> Result<()> {
    macro_rules! signed {
        ($variant:ident, $primitive:ty) => {{
            let Scalar::$variant(rhs) = frame.pop()? else {
                return Err(error(ErrorKind::InvalidWasm, frame.function));
            };
            let Scalar::$variant(lhs) = frame.pop()? else {
                return Err(error(ErrorKind::InvalidWasm, frame.function));
            };
            let (lhs, rhs) = (lhs as $primitive, rhs as $primitive);
            if rhs == 0 {
                return Err(error(ErrorKind::DivisionByZero, frame.function));
            }
            if !remainder && lhs == <$primitive>::MIN && rhs == -1 {
                return Err(error(ErrorKind::NumericOverflow, frame.function));
            }
            let value = if remainder {
                lhs.wrapping_rem(rhs)
            } else {
                lhs.wrapping_div(rhs)
            };
            frame.stack.push(Scalar::$variant(value as _));
        }};
    }
    match ty {
        ValueType::I32 => signed!(I32, i32),
        ValueType::I64 => signed!(I64, i64),
        _ => return Err(error(ErrorKind::InvalidWasm, frame.function)),
    }
    Ok(())
}

fn unary_float(frame: &mut Frame, ty: ValueType) -> Result<()> {
    match (ty, frame.pop()?) {
        (ValueType::F32, Scalar::F32(value)) => {
            frame.stack.push(Scalar::F32(value ^ (1 << 31)));
        }
        (ValueType::F64, Scalar::F64(value)) => {
            frame.stack.push(Scalar::F64(value ^ (1 << 63)));
        }
        _ => return Err(error(ErrorKind::InvalidWasm, frame.function)),
    }
    Ok(())
}

fn read_bits(bytes: &[u8]) -> u64 {
    let mut bits = [0_u8; mem::size_of::<u64>()];
    bits[..bytes.len()].copy_from_slice(bytes);
    u64::from_le_bytes(bits)
}

const fn scalar_bits(value: Scalar) -> u64 {
    match value {
        Scalar::I32(value) | Scalar::F32(value) => value as u64,
        Scalar::I64(value) | Scalar::F64(value) => value,
    }
}

#[inline]
const fn error(kind: ErrorKind, function: u32) -> Error {
    Error::new(kind, function, 0)
}
