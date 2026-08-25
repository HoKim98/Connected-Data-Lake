use crate::portable::machine::{
    AbiType, ErrorKind, FixedMemory, Instruction, Limits, Memory, PortableHost,
    Program, Result,
    abi::{canonical_argument, initialize_arguments, normal_scalar},
    primary_index,
    state::{
        LINK_REGISTER_SENTINEL, Machine, ResultRegister, STACK_POINTER,
        failure, target,
    },
};

impl<'a, M, H> Machine<'a, M, H>
where
    M: FixedMemory,
    H: PortableHost,
{
    pub(super) fn new(
        program: &'a Program,
        memory: &'a mut Memory<M>,
        host: &'a mut H,
        entry: u32,
        args: &[u64],
        limits: Limits,
    ) -> Result<Self> {
        let ip = program.index_of(entry).ok_or_else(|| {
            failure(ErrorKind::InvalidArgument, u32::MAX, entry)
        })?;
        let function = program
            .function_by_record(
                program
                    .at(ip)
                    .ok_or_else(|| {
                        failure(ErrorKind::InvalidArgument, u32::MAX, entry)
                    })?
                    .function,
            )
            .ok_or_else(|| {
                failure(ErrorKind::InvalidArgument, u32::MAX, entry)
            })?;
        let result_register = match function.returns.as_slice() {
            [] => ResultRegister::None,
            [result] if normal_scalar(*result) => match result.ty() {
                AbiType::I8 | AbiType::I16 | AbiType::I32 | AbiType::I64 => {
                    ResultRegister::Integer(result.ty())
                }
                AbiType::F16 | AbiType::F32 | AbiType::F64 => {
                    ResultRegister::Float(result.ty())
                }
                AbiType::I128 | AbiType::F128 => {
                    return Err(failure(
                        ErrorKind::InvalidArgument,
                        function.record,
                        entry,
                    ));
                }
            },
            _ => {
                return Err(failure(
                    ErrorKind::InvalidArgument,
                    function.record,
                    entry,
                ));
            }
        };
        let mut floating = [0; 32];
        let mut registers = [0; 32];
        initialize_arguments(
            function,
            args,
            &mut registers,
            &mut floating,
            entry,
        )?;
        memory.reset_stack(u32::MAX, entry)?;
        let sp = memory.stack_pointer();
        registers[STACK_POINTER] = sp;
        Ok(Self {
            call_depth: 0,
            call_limit: limits.call_depth,
            floating,
            fp: sp,
            fuel: limits.fuel,
            host,
            lr: LINK_REGISTER_SENTINEL,
            memory,
            ip,
            program,
            registers,
            result_register,
        })
    }

    pub(super) fn run(mut self) -> Result<(u64, u64)> {
        // The program outlives this machine, so its address is taken once and
        // every fetch borrows out of it directly. The per-step clone this
        // replaces existed only to end the borrow on `self` before `execute`
        // takes `&mut self`, and it copied an `Instruction` -- a record that
        // owns a `Vec` of branch targets -- once for every instruction the
        // guest retires.
        let program: &'a Program = self.program;
        loop {
            let instruction = program.at(self.ip).ok_or_else(|| {
                failure(ErrorKind::InvalidModule, u32::MAX, u32::MAX)
            })?;
            let function = instruction.function;
            if self.fuel == 0 {
                return Err(failure(
                    ErrorKind::FuelExhausted,
                    function,
                    instruction.pc,
                ));
            }
            self.fuel -= 1;
            self.ip = instruction.next_index;
            if self.execute(function, instruction)? {
                self.memory.check_identity(function, instruction.pc)?;
                let result = match self.result_register {
                    ResultRegister::None => 0,
                    ResultRegister::Float(ty) => {
                        canonical_argument(ty, self.floating[0])
                    }
                    ResultRegister::Integer(ty) => {
                        canonical_argument(ty, self.registers[0])
                    }
                };
                return Ok((result, self.fuel));
            }
        }
    }

    fn execute(
        &mut self,
        function: u32,
        instruction: &Instruction,
    ) -> Result<bool> {
        let Some(opcode) = primary_index(instruction.opcode) else {
            self.extended(instruction, function)?;
            return Ok(false);
        };
        match opcode {
            0 => {}
            1 => {
                if self.lr == LINK_REGISTER_SENTINEL {
                    return Ok(true);
                }
                self.ip = self.program.index_of(self.lr).ok_or_else(|| {
                    failure(ErrorKind::InvalidModule, function, instruction.pc)
                })?;
                self.call_depth = self.call_depth.saturating_sub(1);
            }
            2..=6 => self.call(instruction, function)?,
            7 => {
                self.call_indirect(instruction.regs[0], instruction, function)?
            }
            8 => self.ip = target(instruction, function)?,
            9 => {
                self.ip = self.register_pc(
                    instruction.regs[0],
                    instruction,
                    function,
                )?
            }
            10 => {
                if self.get32(instruction.regs[0]) != 0 {
                    self.ip = target(instruction, function)?;
                }
            }
            11 => {
                if self.get32(instruction.regs[0]) == 0 {
                    self.ip = target(instruction, function)?;
                }
            }
            12..=23 => {
                if self.branch_register(opcode, instruction.regs) {
                    self.ip = target(instruction, function)?;
                }
            }
            24..=63 => {
                if self.branch_immediate(
                    opcode,
                    instruction.regs[0],
                    instruction.aux,
                ) {
                    self.ip = target(instruction, function)?;
                }
            }
            64 => {
                let index = (self.get32(instruction.regs[0]) as usize)
                    .min(instruction.targets.len() - 1);
                self.ip = instruction.targets[index];
            }
            65 => {
                self.set64(instruction.regs[0], self.get64(instruction.regs[1]))
            }
            66 => self.set64(instruction.regs[0], 0),
            67 => self.set64(instruction.regs[0], 1),
            68..=71 => self.constant(instruction),
            72..=127 => self.arithmetic(instruction, function)?,
            128..=167 => self.memory(instruction, function)?,
            168 => self.push_frame(function, instruction.pc)?,
            169 => self.pop_frame(function, instruction.pc)?,
            170 => self.push_frame_save(instruction, function)?,
            171 => self.pop_frame_restore(instruction, function)?,
            172 => {
                self.stack_alloc(instruction.aux, function, instruction.pc)?
            }
            173 => {
                self.stack_free(instruction.aux, function, instruction.pc)?
            }
            174..=181 => self.convert(instruction),
            182..=219 => self.integer(instruction, function)?,
            _ => {
                return Err(failure(
                    ErrorKind::UnsupportedInstruction,
                    function,
                    instruction.pc,
                ));
            }
        }
        Ok(false)
    }

    fn call(&mut self, instruction: &Instruction, function: u32) -> Result<()> {
        self.enter_call(function, instruction.pc)?;
        let values = [
            self.get64(instruction.regs[0]),
            self.get64(instruction.regs[1]),
            self.get64(instruction.regs[2]),
            self.get64(instruction.regs[3]),
        ];
        let arity =
            usize::try_from(primary_index(instruction.opcode).unwrap() - 2)
                .map_err(|_| {
                    failure(ErrorKind::InvalidModule, function, instruction.pc)
                })?;
        self.registers[..arity].copy_from_slice(&values[..arity]);
        self.lr = instruction.next;
        self.ip = target(instruction, function)?;
        Ok(())
    }

    fn call_indirect(
        &mut self,
        register: u8,
        instruction: &Instruction,
        function: u32,
    ) -> Result<()> {
        self.enter_call(function, instruction.pc)?;
        self.lr = instruction.next;
        self.ip = self.register_pc(register, instruction, function)?;
        Ok(())
    }

    fn enter_call(&mut self, function: u32, pc: u32) -> Result<()> {
        if self.call_depth >= self.call_limit() {
            return Err(failure(ErrorKind::CallDepthExceeded, function, pc));
        }
        self.call_depth += 1;
        Ok(())
    }

    #[inline]
    fn call_limit(&self) -> u32 {
        self.call_limit
    }

    fn constant(&mut self, instruction: &Instruction) {
        let value = match primary_index(instruction.opcode).unwrap() {
            68 => i64::from(instruction.immediate as i8),
            69 => i64::from(instruction.immediate as i16),
            70 => i64::from(instruction.immediate as i32),
            71 => instruction.immediate,
            _ => unreachable!(),
        };
        self.set64(instruction.regs[0], value as u64);
    }

    fn branch_register(&self, opcode: u32, registers: [u8; 6]) -> bool {
        let a32 = self.get32(registers[0]);
        let b32 = self.get32(registers[1]);
        let a64 = self.get64(registers[0]);
        let b64 = self.get64(registers[1]);
        match opcode {
            12 => a32 == b32,
            13 => a32 != b32,
            14 => (a32 as i32) < (b32 as i32),
            15 => (a32 as i32) <= (b32 as i32),
            16 => a32 < b32,
            17 => a32 <= b32,
            18 => a64 == b64,
            19 => a64 != b64,
            20 => (a64 as i64) < (b64 as i64),
            21 => (a64 as i64) <= (b64 as i64),
            22 => a64 < b64,
            23 => a64 <= b64,
            _ => false,
        }
    }

    fn branch_immediate(&self, opcode: u32, register: u8, bits: u32) -> bool {
        let pair = (opcode - 24) / 2;
        let narrow = opcode.is_multiple_of(2);
        if pair < 10 {
            if pair < 6 {
                let a = self.get32(register) as i32;
                let b = if narrow {
                    i32::from(bits as u8 as i8)
                } else {
                    bits as i32
                };
                return compare_signed(pair % 6, i64::from(a), i64::from(b));
            }
            let a = self.get32(register);
            let b = if narrow { u32::from(bits as u8) } else { bits };
            return compare_unsigned(pair - 6, u64::from(a), u64::from(b));
        }
        let pair = pair - 10;
        if pair < 6 {
            let a = self.get64(register) as i64;
            let b = if narrow {
                i64::from(bits as u8 as i8)
            } else {
                i64::from(bits as i32)
            };
            compare_signed(pair, a, b)
        } else {
            let a = self.get64(register);
            let b = if narrow {
                u64::from(bits as u8)
            } else {
                u64::from(bits)
            };
            compare_unsigned(pair - 6, a, b)
        }
    }

    /// Resolves a guest-computed program counter to a fetch index.
    ///
    /// An indirect transfer names its destination in a register, so this is
    /// the only place besides a return where the machine searches for one.
    fn register_pc(
        &self,
        register: u8,
        instruction: &Instruction,
        function: u32,
    ) -> Result<u32> {
        self.program.index_of(self.get32(register)).ok_or_else(|| {
            failure(ErrorKind::InvalidModule, function, instruction.pc)
        })
    }
}

fn compare_signed(operation: u32, a: i64, b: i64) -> bool {
    match operation {
        0 => a == b,
        1 => a != b,
        2 => a < b,
        3 => a > b,
        4 => a <= b,
        5 => a >= b,
        _ => false,
    }
}

fn compare_unsigned(operation: u32, a: u64, b: u64) -> bool {
    match operation {
        0 => a < b,
        1 => a <= b,
        2 => a > b,
        3 => a >= b,
        _ => false,
    }
}
