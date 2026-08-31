extern crate alloc;

use alloc::vec::Vec;

use polyasm::{Module, Opcode, Syscall, UNUSED_REGISTER, ValueType, verify};

use crate::{
    error::{Error, ErrorKind, Result},
    limits::Limits,
    memory::{self, DefaultMemory, GuestMemory, MemoryLayout, PAGE_SIZE},
    portable::{DomainMemory, PortableArtifact, PortableLane},
    syscall::{Host, SyscallBuffer, SyscallRequest, UnsupportedHost},
    value::Value,
};

/// An internally implemented PolyASM interpreter with no external execution
/// runtime, process, or libc dependency.
pub struct Interpreter<'module, H = UnsupportedHost, M = DefaultMemory> {
    fuel: u64,
    host: H,
    limits: Limits,
    memory: DomainMemory<M>,
    module: &'module Module,
    portable: Option<PortableArtifact>,
    portable_host_validated: bool,
}

impl<'module> Interpreter<'module, UnsupportedHost, DefaultMemory> {
    /// Creates an interpreter with the platform's default fixed memory.
    pub fn new(module: &'module Module) -> Result<Self> {
        verify_module(module)?;
        let memory = memory::default_memory(module.memory_pages())?;
        Self::with_verified_parts(module, memory, UnsupportedHost)
    }
}

impl<'module, H, M> Interpreter<'module, H, M>
where
    H: Host,
    M: GuestMemory,
{
    /// Creates an interpreter from explicit memory and syscall providers.
    pub fn with_parts(
        module: &'module Module,
        memory: M,
        host: H,
    ) -> Result<Self> {
        verify_module(module)?;
        Self::with_verified_parts(module, memory, host)
    }

    fn with_verified_parts(
        module: &'module Module,
        memory: M,
        host: H,
    ) -> Result<Self> {
        let portable = PortableArtifact::for_domain(module)?;
        let memory = match &portable {
            Some(portable) => portable.attach_preserving(memory)?,
            None => DomainMemory::preserving(
                memory,
                module.memory_pages(),
                &[],
                &[],
                false,
            )?,
        };

        let limits = Limits::default();
        Ok(Self {
            fuel: limits.fuel,
            host,
            limits,
            memory,
            module,
            portable,
            portable_host_validated: false,
        })
    }

    /// Names the lane every PolyASM fallback of this module retires on.
    ///
    /// The artifact this interpreter derives from the module is a second
    /// artifact, so a lane named on the one an engine holds does not reach
    /// it and it would keep the default -- the switch loop, wherever both
    /// lanes are compiled. A fallback measured that way is measured on the
    /// other lane and reported under this one's name.
    pub fn set_portable_lane(&mut self, lane: PortableLane) -> Result<()> {
        let lane = lane.compiled()?;
        match self.portable.as_mut() {
            Some(portable) => portable.set_lane(lane),
            None => Ok(()),
        }
    }

    /// Returns the lane a PolyASM fallback of this module retires on.
    #[inline]
    pub fn portable_lane(&self) -> Option<PortableLane> {
        self.portable.as_ref().map(PortableArtifact::lane)
    }

    fn execute(
        &mut self,
        function_index: u32,
        args: &[Value],
        depth: u32,
    ) -> Result<Option<Value>> {
        if depth >= self.limits.call_depth {
            return Err(Error::new(
                ErrorKind::CallDepthExceeded,
                function_index,
                0,
            ));
        }
        let function = self
            .module
            .functions()
            .get(function_index as usize)
            .ok_or_else(|| {
                Error::new(ErrorKind::InvalidModule, function_index, 0)
            })?;
        if args.len() != function.params().len()
            || args
                .iter()
                .zip(function.params())
                .any(|(value, ty)| value.ty() != *ty)
        {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                function_index,
                0,
            ));
        }

        let mut registers = function
            .registers()
            .iter()
            .copied()
            .map(Value::zero)
            .collect::<Vec<_>>();
        registers[..args.len()].copy_from_slice(args);
        let mut pc = 0_u32;

        macro_rules! read_register {
            ($register:expr) => {
                get(&registers, $register, function_index, pc)?
            };
        }
        macro_rules! write_register {
            ($register:expr, $value:expr) => {
                set(&mut registers, $register, $value, function_index, pc)?
            };
        }
        macro_rules! write_result {
            ($register:expr, $result:expr) => {
                if $register != UNUSED_REGISTER {
                    let result = $result.ok_or_else(|| {
                        Error::new(ErrorKind::Trap, function_index, pc)
                    })?;
                    write_register!($register, result);
                }
            };
        }

        loop {
            if self.fuel == 0 {
                return Err(Error::new(
                    ErrorKind::FuelExhausted,
                    function_index,
                    pc,
                ));
            }
            self.fuel -= 1;

            let instruction = *self.module.functions()[function_index as usize]
                .code()
                .get(pc as usize)
                .ok_or_else(|| {
                    Error::new(ErrorKind::InvalidModule, function_index, pc)
                })?;
            let next = pc.checked_add(1).ok_or_else(|| {
                Error::new(ErrorKind::InvalidModule, function_index, pc)
            })?;

            match instruction.opcode {
                Opcode::Nop => {}
                Opcode::Const => {
                    write_register!(
                        instruction.dst,
                        Value::from_bits(
                            instruction.ty,
                            instruction.immediate as u64,
                        )
                    );
                }
                Opcode::Move => {
                    let value = read_register!(instruction.src0);
                    write_register!(instruction.dst, value);
                }
                Opcode::ReinterpretLittle | Opcode::ReinterpretBig => {
                    let value = read_register!(instruction.src0);
                    write_register!(
                        instruction.dst,
                        Value::from_bits(instruction.ty, value.bits())
                    );
                }
                Opcode::Neg | Opcode::Not => {
                    let value = read_register!(instruction.src0);
                    let value =
                        unary(instruction.opcode, value, function_index, pc)?;
                    write_register!(instruction.dst, value);
                }
                Opcode::Add
                | Opcode::And
                | Opcode::Div
                | Opcode::Mul
                | Opcode::Or
                | Opcode::Rem
                | Opcode::ShiftLeft
                | Opcode::ShiftRight
                | Opcode::Sub
                | Opcode::Xor => {
                    let lhs = read_register!(instruction.src0);
                    let rhs = read_register!(instruction.src1);
                    let value = binary(
                        instruction.opcode,
                        lhs,
                        rhs,
                        function_index,
                        pc,
                    )?;
                    write_register!(instruction.dst, value);
                }
                Opcode::CompareEq
                | Opcode::CompareGe
                | Opcode::CompareGt
                | Opcode::CompareLe
                | Opcode::CompareLt
                | Opcode::CompareNe => {
                    let lhs = read_register!(instruction.src0);
                    let rhs = read_register!(instruction.src1);
                    let value = compare(
                        instruction.opcode,
                        lhs,
                        rhs,
                        function_index,
                        pc,
                    )?;
                    let result_ty = self.module.functions()
                        [function_index as usize]
                        .registers()[instruction.dst as usize];
                    write_register!(
                        instruction.dst,
                        Value::from_bits(result_ty, value as u64)
                    );
                }
                Opcode::Select => {
                    let condition = read_register!(instruction.src0);
                    let source = if condition.bits() != 0 {
                        instruction.src1
                    } else {
                        instruction.immediate as u16
                    };
                    let value = read_register!(source);
                    write_register!(instruction.dst, value);
                }
                Opcode::LoadLittle | Opcode::LoadBig => {
                    let base = read_register!(instruction.src0);
                    let address = effective_address(
                        base.bits(),
                        instruction.immediate,
                        function_index,
                        pc,
                    )?;
                    let bits = memory::load(
                        &self.memory,
                        address,
                        instruction.ty.bytes(),
                        instruction.opcode.byte_order().ok_or_else(|| {
                            Error::new(
                                ErrorKind::UnsupportedInstruction,
                                function_index,
                                pc,
                            )
                        })?,
                        memory::AccessLocation::new(function_index, pc),
                    )?;
                    write_register!(
                        instruction.dst,
                        Value::from_bits(instruction.ty, bits)
                    );
                }
                Opcode::MemoryGrow => {
                    return Err(Error::new(
                        ErrorKind::UnsupportedInstruction,
                        function_index,
                        pc,
                    ));
                }
                Opcode::MemorySize => {
                    let pages = self.memory.len() / PAGE_SIZE;
                    write_register!(
                        instruction.dst,
                        Value::from_bits(instruction.ty, pages as u64)
                    );
                }
                Opcode::StoreLittle | Opcode::StoreBig => {
                    let base = read_register!(instruction.src0);
                    let value = read_register!(instruction.src1);
                    let address = effective_address(
                        base.bits(),
                        instruction.immediate,
                        function_index,
                        pc,
                    )?;
                    memory::store(
                        &mut self.memory,
                        address,
                        instruction.ty.bytes(),
                        value.bits(),
                        instruction.opcode.byte_order().ok_or_else(|| {
                            Error::new(
                                ErrorKind::UnsupportedInstruction,
                                function_index,
                                pc,
                            )
                        })?,
                        memory::AccessLocation::new(function_index, pc),
                    )?;
                }
                Opcode::AtomicAddLittle
                | Opcode::AtomicAndLittle
                | Opcode::AtomicExchangeLittle
                | Opcode::AtomicLoadLittle
                | Opcode::AtomicOrLittle
                | Opcode::AtomicStoreLittle
                | Opcode::AtomicXorLittle
                | Opcode::AtomicAddBig
                | Opcode::AtomicAndBig
                | Opcode::AtomicExchangeBig
                | Opcode::AtomicLoadBig
                | Opcode::AtomicOrBig
                | Opcode::AtomicStoreBig
                | Opcode::AtomicXorBig => {
                    let operation = memory::AtomicOperation::from_opcode(
                        instruction.opcode,
                    )
                    .ok_or_else(|| {
                        Error::new(
                            ErrorKind::UnsupportedInstruction,
                            function_index,
                            pc,
                        )
                    })?;
                    let base = read_register!(instruction.src0);
                    // An atomic load names no value operand and an atomic
                    // store names no destination register.
                    let value = if operation == memory::AtomicOperation::Load {
                        0
                    } else {
                        read_register!(instruction.src1).bits()
                    };
                    let address = effective_address(
                        base.bits(),
                        instruction.immediate,
                        function_index,
                        pc,
                    )?;
                    let previous = memory::atomic(
                        &mut self.memory,
                        address,
                        instruction.ty.bytes(),
                        value,
                        operation,
                        instruction.opcode.byte_order().ok_or_else(|| {
                            Error::new(
                                ErrorKind::UnsupportedInstruction,
                                function_index,
                                pc,
                            )
                        })?,
                        memory::AccessLocation::new(function_index, pc),
                    )?;
                    if operation != memory::AtomicOperation::Store {
                        write_register!(
                            instruction.dst,
                            Value::from_bits(instruction.ty, previous)
                        );
                    }
                }
                Opcode::Branch => {
                    pc = instruction.immediate as u32;
                    continue;
                }
                Opcode::BranchIf => {
                    let condition = read_register!(instruction.src0);
                    if condition.bits() != 0 {
                        pc = instruction.immediate as u32;
                        continue;
                    }
                }
                Opcode::Call => {
                    let arguments = if instruction.src1 == 0 {
                        &[][..]
                    } else {
                        let start = instruction.src0 as usize;
                        let end = start + instruction.src1 as usize;
                        &registers[start..end]
                    };
                    let result = self.execute(
                        instruction.immediate as u32,
                        arguments,
                        depth + 1,
                    )?;
                    write_result!(instruction.dst, result);
                }
                Opcode::Return => {
                    return if instruction.src0 == UNUSED_REGISTER {
                        Ok(None)
                    } else {
                        Ok(Some(read_register!(instruction.src0)))
                    };
                }
                Opcode::Syscall => {
                    let start = instruction.src0 as usize;
                    let end = start + instruction.src1 as usize;
                    let syscall =
                        Syscall::from_number(instruction.immediate as u16)
                            .ok_or_else(|| {
                                Error::new(
                                    ErrorKind::UnsupportedSyscall,
                                    function_index,
                                    pc,
                                )
                            })?;
                    let request = SyscallRequest::from_values(
                        syscall,
                        &registers[start..end],
                        self.memory.len(),
                        function_index,
                        pc,
                    )?;
                    let maximum = request.len() as u64;
                    let memory = request.memory();
                    let memory = &mut self.memory.as_mut_slice()[memory];
                    let memory = match syscall {
                        Syscall::EdmaRead | Syscall::EpipeReceive => {
                            SyscallBuffer::GuestWrite(memory)
                        }
                        Syscall::EdmaWrite | Syscall::EpipeSend => {
                            SyscallBuffer::GuestRead(memory)
                        }
                    };
                    let transferred = self.host.syscall(
                        request,
                        memory,
                        function_index,
                        pc,
                    )?;
                    if transferred > maximum {
                        return Err(Error::new(
                            ErrorKind::InvalidArgument,
                            function_index,
                            pc,
                        ));
                    }
                    write_register!(instruction.dst, Value::u64(transferred));
                }
                Opcode::Trap => {
                    return Err(Error::new(
                        ErrorKind::Trap,
                        function_index,
                        pc,
                    ));
                }
                Opcode::PortableFallback => {
                    let record =
                        u32::try_from(instruction.immediate).map_err(|_| {
                            Error::new(
                                ErrorKind::InvalidModule,
                                function_index,
                                pc,
                            )
                        })?;
                    let arguments = registers[..function.params().len()]
                        .iter()
                        .map(|value| value.bits())
                        .collect::<Vec<_>>();
                    let portable = self.portable.as_ref().ok_or_else(|| {
                        Error::new(ErrorKind::InvalidModule, function_index, pc)
                    })?;
                    // The flag is carried, never re-derived: `self.fuel`
                    // is this invocation's remainder, so an unmetered guest
                    // would look metered the moment one instruction retired.
                    let limits = Limits {
                        call_depth: self.limits.call_depth - depth - 1,
                        fuel: self.fuel,
                        metered: self.limits.metered,
                    };
                    let (bits, fuel) = portable.invoke_domain_record(
                        &mut self.memory,
                        &mut self.host,
                        record,
                        &arguments,
                        limits,
                        &mut self.portable_host_validated,
                    )?;
                    self.fuel = fuel;
                    return Ok(function
                        .result()
                        .map(|ty| Value::from_bits(ty, bits)));
                }
            }
            pc = next;
        }
    }

    /// Returns the syscall provider.
    #[inline]
    pub fn host_mut(&mut self) -> &mut H {
        &mut self.host
    }

    /// Invokes a function by index.
    pub fn invoke(
        &mut self,
        function: u32,
        args: &[Value],
    ) -> Result<Option<Value>> {
        self.validate_memory(function, 0)?;
        self.fuel = self.limits.fuel;
        let result = self.execute(function, args, 0);
        self.validate_memory(function, 0)?;
        result
    }

    /// Invokes the module entry function.
    #[inline]
    pub fn invoke_entry(&mut self, args: &[Value]) -> Result<Option<Value>> {
        self.invoke(self.module.entry(), args)
    }

    /// Returns the execution limits.
    #[inline]
    pub const fn limits(&self) -> Limits {
        self.limits
    }

    /// Returns guest memory.
    #[inline]
    pub fn memory(&self) -> &M {
        self.memory.linear()
    }

    /// Returns the immutable page count and allocation identity.
    #[inline]
    pub const fn memory_layout(&self) -> MemoryLayout {
        self.memory.layout()
    }

    /// Returns mutable guest memory.
    #[inline]
    pub fn memory_mut(&mut self) -> &mut M {
        self.memory.linear_mut()
    }

    /// Replaces the execution limits.
    #[inline]
    pub fn set_limits(&mut self, limits: Limits) {
        self.limits = limits;
        self.fuel = self.fuel.min(limits.fuel);
    }

    #[inline]
    fn validate_memory(&mut self, function: u32, pc: u32) -> Result<()> {
        self.memory.check_linear_identity(function, pc)
    }
}

fn verify_module(module: &Module) -> Result<()> {
    verify(module)
        .map_err(|_| Error::new(ErrorKind::InvalidModule, u32::MAX, u32::MAX))
}

fn binary(
    opcode: Opcode,
    lhs: Value,
    rhs: Value,
    function: u32,
    pc: u32,
) -> Result<Value> {
    if lhs.ty() != rhs.ty() {
        return Err(Error::new(ErrorKind::InvalidModule, function, pc));
    }
    let ty = lhs.ty();
    macro_rules! float {
        ($primitive:ty) => {{
            let lhs = <$primitive>::from_bits(lhs.bits() as _);
            let rhs = <$primitive>::from_bits(rhs.bits() as _);
            let value = match opcode {
                Opcode::Add => lhs + rhs,
                Opcode::Div => lhs / rhs,
                Opcode::Mul => lhs * rhs,
                Opcode::Sub => lhs - rhs,
                _ => {
                    return Err(Error::new(
                        ErrorKind::UnsupportedInstruction,
                        function,
                        pc,
                    ));
                }
            };
            value.to_bits() as u64
        }};
    }
    let bits = match ty {
        ValueType::F32 => float!(f32),
        ValueType::F64 => float!(f64),
        ValueType::I32 => {
            integer_i32(opcode, lhs.bits(), rhs.bits(), function, pc)?
        }
        ValueType::I64 => {
            integer_i64(opcode, lhs.bits(), rhs.bits(), function, pc)?
        }
        ValueType::U32 => {
            integer_u32(opcode, lhs.bits(), rhs.bits(), function, pc)?
        }
        ValueType::U64 => {
            integer_u64(opcode, lhs.bits(), rhs.bits(), function, pc)?
        }
    };
    Ok(Value::from_bits(ty, bits))
}

fn compare(
    opcode: Opcode,
    lhs: Value,
    rhs: Value,
    function: u32,
    pc: u32,
) -> Result<bool> {
    if lhs.ty() != rhs.ty() {
        return Err(Error::new(ErrorKind::InvalidModule, function, pc));
    }
    macro_rules! compare {
        ($lhs:expr, $rhs:expr) => {
            match opcode {
                Opcode::CompareEq => $lhs == $rhs,
                Opcode::CompareGe => $lhs >= $rhs,
                Opcode::CompareGt => $lhs > $rhs,
                Opcode::CompareLe => $lhs <= $rhs,
                Opcode::CompareLt => $lhs < $rhs,
                Opcode::CompareNe => $lhs != $rhs,
                _ => {
                    return Err(Error::new(
                        ErrorKind::UnsupportedInstruction,
                        function,
                        pc,
                    ));
                }
            }
        };
    }
    Ok(match lhs.ty() {
        ValueType::F32 => compare!(
            f32::from_bits(lhs.bits() as u32),
            f32::from_bits(rhs.bits() as u32)
        ),
        ValueType::F64 => {
            compare!(f64::from_bits(lhs.bits()), f64::from_bits(rhs.bits()))
        }
        ValueType::I32 => {
            compare!(lhs.bits() as u32 as i32, rhs.bits() as u32 as i32)
        }
        ValueType::I64 => compare!(lhs.bits() as i64, rhs.bits() as i64),
        ValueType::U32 => compare!(lhs.bits() as u32, rhs.bits() as u32),
        ValueType::U64 => compare!(lhs.bits(), rhs.bits()),
    })
}

fn effective_address(
    base: u64,
    offset: i64,
    function: u32,
    pc: u32,
) -> Result<u64> {
    if offset >= 0 {
        base.checked_add(offset as u64)
    } else {
        base.checked_sub(offset.unsigned_abs())
    }
    .ok_or_else(|| Error::new(ErrorKind::MemoryOutOfBounds, function, pc))
}

fn get(
    registers: &[Value],
    register: u16,
    function: u32,
    pc: u32,
) -> Result<Value> {
    registers
        .get(register as usize)
        .copied()
        .ok_or_else(|| Error::new(ErrorKind::InvalidModule, function, pc))
}

macro_rules! integer {
    [
        $(
            {
                $name:ident: $bits:ty => $primitive:ty,
                signed = $signed:literal
            }
        ),* $(,)?
    ] => {
        $(
            fn $name(
                opcode: Opcode,
                lhs: u64,
                rhs: u64,
                function: u32,
                pc: u32,
            ) -> Result<u64> {
                let lhs = lhs as $bits as $primitive;
                let rhs = rhs as $bits as $primitive;
                let value = match opcode {
                    Opcode::Add => lhs.wrapping_add(rhs),
                    Opcode::And => lhs & rhs,
                    Opcode::Div if rhs == 0 => {
                        return Err(Error::new(
                            ErrorKind::DivisionByZero,
                            function,
                            pc,
                        ));
                    }
                    Opcode::Div
                        if $signed
                            && lhs == <$primitive>::MIN
                            && rhs == !0 =>
                    {
                        return Err(Error::new(
                            ErrorKind::NumericOverflow,
                            function,
                            pc,
                        ));
                    }
                    Opcode::Div => lhs / rhs,
                    Opcode::Mul => lhs.wrapping_mul(rhs),
                    Opcode::Or => lhs | rhs,
                    Opcode::Rem if rhs == 0 => {
                        return Err(Error::new(
                            ErrorKind::DivisionByZero,
                            function,
                            pc,
                        ));
                    }
                    Opcode::Rem
                        if $signed
                            && lhs == <$primitive>::MIN
                            && rhs == !0 => 0,
                    Opcode::Rem => lhs % rhs,
                    Opcode::ShiftLeft => lhs.wrapping_shl(rhs as u32),
                    Opcode::ShiftRight => lhs.wrapping_shr(rhs as u32),
                    Opcode::Sub => lhs.wrapping_sub(rhs),
                    Opcode::Xor => lhs ^ rhs,
                    _ => {
                        return Err(Error::new(
                            ErrorKind::UnsupportedInstruction,
                            function,
                            pc,
                        ));
                    }
                };
                Ok(value as $bits as u64)
            }
        )*
    };
}

integer![
    { integer_i32: u32 => i32, signed = true },
    { integer_i64: u64 => i64, signed = true },
    { integer_u32: u32 => u32, signed = false },
    { integer_u64: u64 => u64, signed = false },
];

fn set(
    registers: &mut [Value],
    register: u16,
    value: Value,
    function: u32,
    pc: u32,
) -> Result<()> {
    let target = registers
        .get_mut(register as usize)
        .ok_or_else(|| Error::new(ErrorKind::InvalidModule, function, pc))?;
    if target.ty() != value.ty() {
        return Err(Error::new(ErrorKind::InvalidModule, function, pc));
    }
    *target = value;
    Ok(())
}

fn unary(
    opcode: Opcode,
    value: Value,
    function: u32,
    pc: u32,
) -> Result<Value> {
    let bits = match (opcode, value.ty()) {
        (Opcode::Neg, ValueType::F32) => {
            (-f32::from_bits(value.bits() as u32)).to_bits() as u64
        }
        (Opcode::Neg, ValueType::F64) => {
            (-f64::from_bits(value.bits())).to_bits()
        }
        (Opcode::Neg, ValueType::I32 | ValueType::U32) => {
            (0_u32).wrapping_sub(value.bits() as u32) as u64
        }
        (Opcode::Neg, ValueType::I64 | ValueType::U64) => {
            (0_u64).wrapping_sub(value.bits())
        }
        (Opcode::Not, ValueType::I32 | ValueType::U32) => {
            !(value.bits() as u32) as u64
        }
        (Opcode::Not, ValueType::I64 | ValueType::U64) => !value.bits(),
        _ => {
            return Err(Error::new(
                ErrorKind::UnsupportedInstruction,
                function,
                pc,
            ));
        }
    };
    Ok(Value::from_bits(value.ty(), bits))
}

#[cfg(test)]
mod tests {
    extern crate alloc;

    use alloc::{vec, vec::Vec};

    use polyasm::{
        ALWAYS_CAPABILITY_MASK, ByteOrder, Function, Instruction, Syscall,
        ValueType,
        executable::{
            self, AbiParam, CallingConvention, Function as ExecutableFunction,
            Image, InstructionRecord, InstructionStream, Linkage,
            Opcode as ExecutableOpcode, ScalarType,
        },
    };

    use crate::memory::LinearMemory;

    use super::*;

    fn explicit_function(
        name: &str,
        params: Vec<ValueType>,
        result: Option<ValueType>,
        registers: Vec<ValueType>,
        code: Vec<Instruction>,
    ) -> Function {
        let mut function = Function::new(name, params, result, registers, code);
        let root_capabilities = if matches!(
            function.code(),
            [instruction] if instruction.opcode == Opcode::PortableFallback
        ) {
            0
        } else {
            ALWAYS_CAPABILITY_MASK
        };
        assert!(function.push_always_partition(root_capabilities));
        function
    }

    #[derive(Clone, Debug, Default)]
    struct RecordingHost {
        overreport: bool,
        request: Option<SyscallRequest>,
    }

    impl Host for RecordingHost {
        fn syscall(
            &mut self,
            request: SyscallRequest,
            memory: SyscallBuffer<'_>,
            _function: u32,
            _pc: u32,
        ) -> Result<u64> {
            let len = request.len();
            let SyscallBuffer::GuestWrite(memory) = memory else {
                return Err(Error::new(ErrorKind::InvalidArgument, 0, 0));
            };
            memory.fill(0x2a);
            self.request = Some(request);
            Ok(len as u64 + self.overreport as u64)
        }
    }

    fn defined_portable(
        name: &str,
        params: Vec<AbiParam>,
        returns: Vec<AbiParam>,
        code: Vec<InstructionRecord>,
    ) -> ExecutableFunction {
        ExecutableFunction::defined(
            name,
            Linkage::Local,
            CallingConvention::Fast,
            params,
            returns,
            1,
            InstructionStream::new(&code).unwrap(),
            Vec::new(),
        )
    }

    fn portable_entry_module() -> Module {
        let mut module = Module::new(1);
        module.push_function(explicit_function(
            "entry",
            vec![],
            Some(ValueType::I32),
            vec![],
            vec![Instruction::portable_fallback(0)],
        ));

        let mut image = Image::new(0);
        image.push_function(defined_portable(
            "entry",
            vec![],
            vec![AbiParam::normal(ScalarType::I32)],
            vec![
                InstructionRecord::new(
                    ExecutableOpcode::Xconst16,
                    4,
                    1,
                    vec![0, 42, 0],
                )
                .unwrap(),
                InstructionRecord::new(ExecutableOpcode::Ret, 1, 1, vec![])
                    .unwrap(),
            ],
        ));
        module.push_section(executable::encode(&image).unwrap());
        module
    }

    fn nested_portable_module() -> Module {
        let mut module = Module::new(1);
        module.push_function(explicit_function(
            "a-entry",
            vec![],
            Some(ValueType::U64),
            vec![ValueType::U64, ValueType::U64],
            vec![
                Instruction::constant(ValueType::U64, 0, 8),
                Instruction::constant(ValueType::U64, 1, 42),
                Instruction::store(ByteOrder::Little, ValueType::U64, 0, 1, 0),
                Instruction::call(ValueType::U64, 1, 0, 0, 1),
                Instruction::return_(ValueType::U64, 1),
            ],
        ));
        module.push_function(explicit_function(
            "b-portable",
            vec![],
            Some(ValueType::U64),
            vec![],
            vec![Instruction::portable_fallback(1)],
        ));

        let i64 = AbiParam::normal(ScalarType::I64);
        let mut image = Image::new(0);
        image.push_function(defined_portable(
            "a-entry",
            vec![],
            vec![i64],
            vec![
                InstructionRecord::new(ExecutableOpcode::Xone, 2, 1, vec![0])
                    .unwrap(),
                InstructionRecord::new(ExecutableOpcode::Ret, 1, 1, vec![])
                    .unwrap(),
            ],
        ));
        image.push_function(defined_portable(
            "b-portable",
            vec![],
            vec![i64],
            vec![
                InstructionRecord::new(
                    ExecutableOpcode::XLoad64LeO32,
                    7,
                    1,
                    vec![0, 1, 8, 0, 0, 0],
                )
                .unwrap(),
                InstructionRecord::new(ExecutableOpcode::Ret, 1, 1, vec![])
                    .unwrap(),
            ],
        ));
        module.push_section(executable::encode(&image).unwrap());
        module
    }

    /// One domain module whose PolyASM fallback carries an unlowered opcode.
    ///
    /// `Fsqrt64` has no Cranelift lowering, so the two lanes part on this
    /// body: the switch loop runs it and the compiled lane refuses it. That
    /// is what makes the lane the derived artifact actually retired on
    /// observable. It names an opcode neither measured guest carries, so no
    /// batch lifted for those guests takes the canary's teeth out.
    fn unlowered_portable_module() -> Module {
        let mut module = Module::new(1);
        module.push_function(explicit_function(
            "a-entry",
            vec![],
            Some(ValueType::U64),
            vec![ValueType::U64],
            vec![
                Instruction::call(ValueType::U64, 0, 0, 0, 1),
                Instruction::return_(ValueType::U64, 0),
            ],
        ));
        module.push_function(explicit_function(
            "b-portable",
            vec![],
            Some(ValueType::U64),
            vec![],
            vec![Instruction::portable_fallback(1)],
        ));

        let i64 = AbiParam::normal(ScalarType::I64);
        let mut image = Image::new(0);
        image.push_function(defined_portable(
            "a-entry",
            vec![],
            vec![i64],
            vec![
                InstructionRecord::new(ExecutableOpcode::Xone, 2, 1, vec![0])
                    .unwrap(),
                InstructionRecord::new(ExecutableOpcode::Ret, 1, 1, vec![])
                    .unwrap(),
            ],
        ));
        image.push_function(defined_portable(
            "b-portable",
            vec![],
            vec![i64],
            vec![
                InstructionRecord::new(
                    ExecutableOpcode::Fsqrt64,
                    3,
                    1,
                    vec![0, 0],
                )
                .unwrap(),
                InstructionRecord::new(ExecutableOpcode::Xone, 2, 1, vec![0])
                    .unwrap(),
                InstructionRecord::new(ExecutableOpcode::Ret, 1, 1, vec![])
                    .unwrap(),
            ],
        ));
        module.push_section(executable::encode(&image).unwrap());
        module
    }

    #[test]
    fn a_named_lane_reaches_the_artifact_the_module_derives() {
        // The interpreter derives its own artifact from the module, so a lane
        // named on the artifact an engine holds does not reach it. Left at the
        // default, a build carrying both lanes retires every fallback on the
        // switch loop -- and answers a caller who asked for the compiled lane
        // with interpreted time under the compiled lane's name.
        //
        // Each arm runs only where its lane was compiled, so this checks the
        // one lane an interpreter-free or a switch-loop-only build has and
        // both where both are present.
        for (lane, expected) in [
            (PortableLane::Interpreter, Ok(Some(Value::u64(1)))),
            (PortableLane::Native, Err(ErrorKind::LaneUnavailable)),
        ] {
            if !lane.is_compiled() {
                continue;
            }
            let module = unlowered_portable_module();
            let memory = LinearMemory::new(module.memory_pages()).unwrap();
            let mut interpreter =
                Interpreter::with_parts(&module, memory, UnsupportedHost)
                    .unwrap();
            interpreter.set_portable_lane(lane).unwrap();
            assert_eq!(interpreter.portable_lane(), Some(lane));
            assert_eq!(
                interpreter.invoke_entry(&[]).map_err(|error| error.kind()),
                expected,
            );
        }
    }

    /// One module whose PolyASM fallback retires more instructions than the
    /// budget a domain call threads into it.
    fn long_portable_module() -> Module {
        let mut module = Module::new(1);
        module.push_function(explicit_function(
            "a-entry",
            vec![],
            Some(ValueType::U64),
            vec![ValueType::U64],
            vec![
                Instruction::call(ValueType::U64, 0, 0, 0, 1),
                Instruction::return_(ValueType::U64, 0),
            ],
        ));
        module.push_function(explicit_function(
            "b-portable",
            vec![],
            Some(ValueType::U64),
            vec![],
            vec![Instruction::portable_fallback(1)],
        ));

        let i64 = AbiParam::normal(ScalarType::I64);
        let mut image = Image::new(0);
        image.push_function(defined_portable(
            "a-entry",
            vec![],
            vec![i64],
            vec![
                InstructionRecord::new(ExecutableOpcode::Xone, 2, 1, vec![0])
                    .unwrap(),
                InstructionRecord::new(ExecutableOpcode::Ret, 1, 1, vec![])
                    .unwrap(),
            ],
        ));
        let mut body = Vec::new();
        for _ in 0..8 {
            body.push(
                InstructionRecord::new(ExecutableOpcode::Xone, 2, 1, vec![0])
                    .unwrap(),
            );
        }
        body.push(
            InstructionRecord::new(ExecutableOpcode::Ret, 1, 1, vec![])
                .unwrap(),
        );
        image.push_function(defined_portable(
            "b-portable",
            vec![],
            vec![i64],
            body,
        ));
        module.push_section(executable::encode(&image).unwrap());
        module
    }

    #[test]
    fn an_unmetered_budget_survives_the_remainder_a_domain_call_threads() {
        // A domain call hands its callee the budget it has left, so a lane
        // deciding whether to meter from that number meters every guest an
        // engine configured not to meter: the remainder is never the sentinel
        // the engine set. The flag is what survives the threading.
        //
        // This is the whole path rather than one lowering in isolation --
        // a domain function retires instructions, calls its PolyASM fallback,
        // and the fallback retires more of them than the number it was
        // handed. `an_unbounded_budget_emits_no_charge_at_all` proves the
        // emitted body carries no charge; this proves the flag still says so
        // by the time that body is compiled.
        let module = long_portable_module();
        for (metered, expected) in [
            (false, Ok(Some(Value::u64(1)))),
            (true, Err(ErrorKind::FuelExhausted)),
        ] {
            for lane in [PortableLane::Interpreter, PortableLane::Native] {
                if !lane.is_compiled() {
                    continue;
                }
                let memory = LinearMemory::new(module.memory_pages()).unwrap();
                let mut interpreter =
                    Interpreter::with_parts(&module, memory, UnsupportedHost)
                        .unwrap();
                interpreter.set_portable_lane(lane).unwrap();
                interpreter.set_limits(Limits {
                    call_depth: 8,
                    fuel: 4,
                    metered,
                });
                assert_eq!(
                    interpreter
                        .invoke_entry(&[])
                        .map_err(|error| error.kind()),
                    expected,
                    "lane {lane:?} metered {metered}",
                );
            }
        }
    }

    fn portable_call_module() -> Module {
        let mut module = Module::new(1);
        module.push_function(explicit_function(
            "a-entry",
            vec![],
            Some(ValueType::U64),
            vec![ValueType::U64],
            vec![
                Instruction::call(ValueType::U64, 0, 0, 0, 1),
                Instruction::return_(ValueType::U64, 0),
            ],
        ));
        module.push_function(explicit_function(
            "b-portable",
            vec![],
            Some(ValueType::U64),
            vec![],
            vec![Instruction::portable_fallback(1)],
        ));
        module.push_function(explicit_function(
            "c-helper",
            vec![],
            Some(ValueType::U64),
            vec![ValueType::U64],
            vec![
                Instruction::constant(ValueType::U64, 0, 42),
                Instruction::return_(ValueType::U64, 0),
            ],
        ));

        let i64 = AbiParam::normal(ScalarType::I64);
        let mut image = Image::new(0);
        image.push_function(defined_portable(
            "a-entry",
            vec![],
            vec![i64],
            vec![
                InstructionRecord::new(ExecutableOpcode::Xone, 2, 1, vec![0])
                    .unwrap(),
                InstructionRecord::new(ExecutableOpcode::Ret, 1, 1, vec![])
                    .unwrap(),
            ],
        ));
        image.push_function(defined_portable(
            "b-portable",
            vec![],
            vec![i64],
            vec![
                InstructionRecord::new(
                    ExecutableOpcode::PushFrame,
                    1,
                    1,
                    vec![],
                )
                .unwrap(),
                InstructionRecord::new(
                    ExecutableOpcode::Call,
                    5,
                    1,
                    vec![7, 0, 0, 0],
                )
                .unwrap(),
                InstructionRecord::new(
                    ExecutableOpcode::PopFrame,
                    1,
                    1,
                    vec![],
                )
                .unwrap(),
                InstructionRecord::new(ExecutableOpcode::Ret, 1, 1, vec![])
                    .unwrap(),
            ],
        ));
        image.push_function(defined_portable(
            "c-helper",
            vec![],
            vec![i64],
            vec![
                InstructionRecord::new(
                    ExecutableOpcode::Xconst16,
                    4,
                    1,
                    vec![0, 42, 0],
                )
                .unwrap(),
                InstructionRecord::new(ExecutableOpcode::Ret, 1, 1, vec![])
                    .unwrap(),
            ],
        ));
        module.push_section(executable::encode(&image).unwrap());
        module
    }

    #[test]
    fn ordered_reinterpret_preserves_every_float_integer_bit() {
        let _memory = crate::memory::lock_default_memory();
        let cases = [
            (ValueType::F32, ValueType::U32, 0x7fc0_1234),
            (ValueType::U32, ValueType::F32, 0x8000_0001),
            (ValueType::F64, ValueType::U64, 0x7ff8_1234_5678_9abc),
            (ValueType::U64, ValueType::F64, 0x8000_0000_0000_0001),
        ];
        for order in [ByteOrder::Little, ByteOrder::Big] {
            for (source, destination, bits) in cases {
                let mut module = Module::new(1);
                module.push_function(explicit_function(
                    "reinterpret",
                    vec![],
                    Some(destination),
                    vec![source, destination],
                    vec![
                        Instruction::constant(source, 0, bits as i64),
                        Instruction::reinterpret(order, destination, 1, 0),
                        Instruction::return_(destination, 1),
                    ],
                ));
                let mut interpreter = Interpreter::new(&module).unwrap();
                assert_eq!(
                    interpreter.invoke_entry(&[]),
                    Ok(Some(Value::from_bits(destination, bits))),
                );
            }
        }
    }

    #[test]
    fn executes_portable_fallback_at_the_entry() {
        let module = portable_entry_module();
        let memory = LinearMemory::new(module.memory_pages()).unwrap();
        let mut interpreter =
            Interpreter::with_parts(&module, memory, UnsupportedHost).unwrap();

        assert_eq!(interpreter.invoke_entry(&[]), Ok(Some(Value::i32(42))));
    }

    #[test]
    fn nested_portable_fallback_shares_the_exact_fixed_memory() {
        let module = nested_portable_module();
        let mut memory = LinearMemory::new(module.memory_pages()).unwrap();
        memory.as_mut_slice()[100] = 0x5a;
        let base = memory.as_slice().as_ptr();
        let mut interpreter =
            Interpreter::with_parts(&module, memory, UnsupportedHost).unwrap();

        assert_eq!(interpreter.memory().as_slice().as_ptr(), base);
        assert_eq!(interpreter.invoke_entry(&[]), Ok(Some(Value::u64(42))));
        assert_eq!(interpreter.memory().as_slice().as_ptr(), base);
        assert_eq!(
            &interpreter.memory().as_slice()[8..16],
            &42_u64.to_le_bytes()
        );
        assert_eq!(interpreter.memory().as_slice()[100], 0x5a);
    }

    #[test]
    fn portable_fallback_uses_the_callers_single_fuel_budget() {
        let module = nested_portable_module();
        let memory = LinearMemory::new(module.memory_pages()).unwrap();
        let mut interpreter =
            Interpreter::with_parts(&module, memory, UnsupportedHost).unwrap();

        interpreter.set_limits(Limits::metered(2, 7));
        assert_eq!(
            interpreter.invoke_entry(&[]).unwrap_err().kind(),
            ErrorKind::FuelExhausted
        );

        interpreter.set_limits(Limits::metered(2, 8));
        assert_eq!(interpreter.invoke_entry(&[]), Ok(Some(Value::u64(42))));
    }

    #[test]
    fn portable_fallback_uses_the_callers_single_depth_limit() {
        let module = nested_portable_module();
        let memory = LinearMemory::new(module.memory_pages()).unwrap();
        let mut interpreter =
            Interpreter::with_parts(&module, memory, UnsupportedHost).unwrap();

        interpreter.set_limits(Limits::metered(1, 8));
        assert_eq!(
            interpreter.invoke_entry(&[]).unwrap_err().kind(),
            ErrorKind::CallDepthExceeded
        );

        interpreter.set_limits(Limits::metered(2, 8));
        assert_eq!(interpreter.invoke_entry(&[]), Ok(Some(Value::u64(42))));
    }

    #[test]
    fn portable_calls_share_the_domain_call_depth_limit() {
        let module = portable_call_module();
        let memory = LinearMemory::new(module.memory_pages()).unwrap();
        let mut interpreter =
            Interpreter::with_parts(&module, memory, UnsupportedHost).unwrap();

        interpreter.set_limits(Limits::metered(2, 9));
        assert_eq!(
            interpreter.invoke_entry(&[]).unwrap_err().kind(),
            ErrorKind::CallDepthExceeded
        );

        interpreter.set_limits(Limits::metered(3, 9));
        assert_eq!(interpreter.invoke_entry(&[]), Ok(Some(Value::u64(42))));
    }

    #[test]
    fn executes_integer_function() {
        let _memory = crate::memory::lock_default_memory();
        let mut module = Module::new(1);
        module.push_function(explicit_function(
            "sum",
            vec![ValueType::I64, ValueType::I64],
            Some(ValueType::I64),
            vec![ValueType::I64, ValueType::I64, ValueType::I64],
            vec![
                Instruction::binary(Opcode::Add, ValueType::I64, 2, 0, 1),
                Instruction::return_(ValueType::I64, 2),
            ],
        ));

        let mut interpreter = Interpreter::new(&module).unwrap();
        ::polyasm_format::polyasm_supported_host! { all(feature = "host-pinned-memory")
            {
                assert!(interpreter.memory_layout().is_pinned());
                assert_eq!(
                    interpreter.memory().as_slice().as_ptr() as usize,
                    crate::LINEAR_MEMORY_BASE
                );
            }
        }
        let result = interpreter
            .invoke_entry(&[Value::i64(20), Value::i64(22)])
            .unwrap()
            .unwrap();
        assert_eq!(result, Value::i64(42));
    }

    #[test]
    fn executes_zero_argument_calls_without_indexing_the_sentinel() {
        let mut module = Module::new(1);
        module.push_function(explicit_function(
            "constant",
            vec![],
            Some(ValueType::I32),
            vec![ValueType::I32],
            vec![
                Instruction::constant(ValueType::I32, 0, 42),
                Instruction::return_(ValueType::I32, 0),
            ],
        ));
        module.push_function(explicit_function(
            "entry",
            vec![],
            Some(ValueType::I32),
            vec![ValueType::I32],
            vec![
                Instruction::call(ValueType::I32, 0, 0, 0, 0),
                Instruction::return_(ValueType::I32, 0),
            ],
        ));
        module.set_entry(1);

        let memory = LinearMemory::new(module.memory_pages()).unwrap();
        let mut interpreter =
            Interpreter::with_parts(&module, memory, UnsupportedHost).unwrap();
        assert_eq!(interpreter.invoke_entry(&[]), Ok(Some(Value::i32(42))));
    }

    #[test]
    fn rejects_invalid_module_before_memory_allocation() {
        let mut module = Module::new(::polyasm::limits::MAX_MEMORY_PAGES + 1);
        module.push_function(explicit_function(
            "empty",
            vec![],
            None,
            vec![],
            vec![Instruction::return_void()],
        ));
        assert_eq!(
            Interpreter::new(&module).err().unwrap().kind(),
            ErrorKind::InvalidModule
        );
    }

    #[test]
    fn validates_syscall_request_and_result_abi() {
        let mut module = Module::new(1);
        module.push_function(explicit_function(
            "edma_read",
            vec![ValueType::U64; 4],
            Some(ValueType::U64),
            vec![ValueType::U64; 5],
            vec![
                Instruction::syscall(4, 0, Syscall::EdmaRead),
                Instruction::return_(ValueType::U64, 4),
            ],
        ));
        let args = [Value::u64(7), Value::u64(9), Value::u64(8), Value::u64(4)];
        let memory = LinearMemory::new(1).unwrap();
        let mut interpreter =
            Interpreter::with_parts(&module, memory, RecordingHost::default())
                .unwrap();

        assert_eq!(interpreter.invoke_entry(&args), Ok(Some(Value::u64(4))));
        assert_eq!(
            interpreter.host_mut().request,
            Some(SyscallRequest::Edma {
                endpoint: 7,
                memory: 8..12,
                operation: Syscall::EdmaRead,
                remote_offset: 9,
            })
        );
        assert_eq!(&interpreter.memory().as_slice()[8..12], &[0x2a; 4]);

        interpreter.host_mut().overreport = true;
        assert_eq!(
            interpreter.invoke_entry(&args).unwrap_err().kind(),
            ErrorKind::InvalidArgument
        );

        interpreter.host_mut().overreport = false;
        interpreter.host_mut().request = None;
        let mut invalid = args;
        invalid[2] = Value::u64(PAGE_SIZE as u64 - 1);
        assert_eq!(
            interpreter.invoke_entry(&invalid).unwrap_err().kind(),
            ErrorKind::MemoryOutOfBounds
        );
        assert_eq!(interpreter.host_mut().request, None);
    }

    #[test]
    fn preserves_integer_trap_and_overflow_semantics() {
        macro_rules! rejects_zero_divisor {
            [ $( $integer:ident ),* $(,)? ] => {
                $(
                    assert_eq!(
                        $integer(Opcode::Div, 1, 0, 7, 9),
                        Err(Error::new(ErrorKind::DivisionByZero, 7, 9))
                    );
                )*
            };
        }

        rejects_zero_divisor![
            integer_i32,
            integer_i64,
            integer_u32,
            integer_u64,
        ];
        assert_eq!(
            integer_i32(
                Opcode::Div,
                i32::MIN as u32 as u64,
                u32::MAX as u64,
                7,
                9,
            ),
            Err(Error::new(ErrorKind::NumericOverflow, 7, 9))
        );
        assert_eq!(
            integer_i64(Opcode::Rem, i64::MIN as u64, u64::MAX, 7, 9,),
            Ok(0)
        );
        assert_eq!(
            integer_u32(Opcode::ShiftRight, 0x8000_0000, 33, 7, 9),
            Ok(0x4000_0000)
        );
    }
}
