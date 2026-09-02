use ::polytime_portable::portable::abi::initialize_arguments;
use ::wasm_direct_core::primitive::ShortPrimitive;

use super::{
    ErrorKind, FixedMemory, Instruction, Limits, Memory, PortableHost, Program,
    Result, primary_index,
    state::{
        FLOATING_REGISTERS, INTEGER_REGISTERS, LINK_REGISTER_SENTINEL, Machine,
        ResultRegister, STACK_POINTER, failure, target,
    },
};
use crate::consts::{FIRST_BRANCH_IMMEDIATE, FIRST_CALL};

impl<'a, M, H> Machine<'a, M, H>
where
    M: FixedMemory,
    H: PortableHost,
{
    /// Builds an activation at one entry, with its arguments already in place.
    ///
    /// Everything that can fail does so here rather than on the first step: an
    /// entry that names no record, a record with no function, a signature the
    /// arguments do not fit. That is what lets [`Machine::run`] have no
    /// start-up case and treat every iteration identically.
    ///
    /// The link register starts at `LINK_REGISTER_SENTINEL` rather than at a
    /// real index, which is how a return from the outermost frame is told
    /// from a return into a caller -- the loop reads that sentinel to know
    /// the guest is done.
    ///
    /// The stack is reset before the pointer is read, so the entry sees a stack
    /// in a known state whatever the previous activation left.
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
        let result_register = ResultRegister::of(function, entry)?;
        let mut floating = [0; FLOATING_REGISTERS];
        let mut registers = [0; INTEGER_REGISTERS];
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
            ip: Some(ip),
            program,
            registers,
            result_register,
        })
    }

    /// Retires instructions until the guest returns from its outermost frame.
    ///
    /// Takes `self` by value: an activation runs exactly once, and consuming it
    /// means no caller can restart a machine whose registers already hold the
    /// results of a finished run.
    ///
    /// The program's borrow is taken once, before the loop, rather than per
    /// step. The clone this replaces existed only to end the borrow on
    /// `self` before `execute` takes `&mut self`, and it copied an
    /// `Instruction` -- a record owning a `Vec` of branch targets -- once
    /// for every instruction retired.
    ///
    /// Fuel is charged only when `metered` is set, because the engine turns its
    /// budget off with a flag and this lane has to read the same flag: charging
    /// where the engine asked for no charge is a per-instruction cost the lane
    /// beside it never pays, and it would also leave the two lanes reporting
    /// different remainders for one guest.
    ///
    /// `ip` advances before `execute` runs, so a transfer simply overwrites it
    /// and a fall-through needs no separate step.
    pub(super) fn run(mut self) -> Result<(u64, Option<u64>)> {
        let program: &'a Program = self.program;
        loop {
            let instruction =
                self.ip.and_then(|ip| program.at(ip)).ok_or_else(|| {
                    failure(ErrorKind::InvalidModule, u32::MAX, u32::MAX)
                })?;
            let function = instruction.function;
            if let Some(remaining) = &mut self.fuel {
                let Some(spent) = remaining.checked_sub(1) else {
                    return Err(failure(
                        ErrorKind::FuelExhausted,
                        function,
                        instruction.pc,
                    ));
                };
                *remaining = spent;
            }
            self.ip = instruction.next_index;
            if self.execute(function, instruction)? {
                self.memory.check_identity(function, instruction.pc)?;
                let result = self
                    .result_register
                    .read(&self.registers, &self.floating)?;
                return Ok((result, self.fuel));
            }
        }
    }

    /// Performs one instruction and answers whether the guest has finished.
    ///
    /// A `bool` rather than an enum because there are exactly two outcomes the
    /// loop acts on -- keep going, or return the result -- and every other
    /// decision is already expressed by what the instruction did to `ip`.
    ///
    /// An opcode outside the primary table is routed to the extended decoder
    /// rather than refused, which is what keeps the primary dispatch a
    /// dense jump table instead of a table with holes in it.
    ///
    /// The primary ordinal is read once here and handed to every group it
    /// dispatches into. Each group used to recover it for itself, which cost
    /// a second tag comparison per instruction retired and left each group
    /// holding an `Option` it could only answer by trapping; the ordinal a
    /// group receives is instead one this match has already bounded.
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
                self.ip =
                    Some(self.program.index_of(self.lr).ok_or_else(|| {
                        failure(
                            ErrorKind::InvalidModule,
                            function,
                            instruction.pc,
                        )
                    })?);
                self.call_depth = self.call_depth.saturating_sub(1);
            }
            2..=6 => self.call(opcode, instruction, function)?,
            7 => {
                self.call_indirect(instruction.regs[0], instruction, function)?
            }
            8 => self.ip = Some(target(instruction, function)?),
            9 => {
                self.ip = Some(self.register_pc(
                    instruction.regs[0],
                    instruction,
                    function,
                )?);
            }
            10 => {
                if self.get32(instruction.regs[0]) != 0 {
                    self.ip = Some(target(instruction, function)?);
                }
            }
            11 => {
                if self.get32(instruction.regs[0]) == 0 {
                    self.ip = Some(target(instruction, function)?);
                }
            }
            12..=23 => {
                if self.branch_register(opcode, instruction.regs) {
                    self.ip = Some(target(instruction, function)?);
                }
            }
            24..=63 => {
                if self.branch_immediate(
                    opcode,
                    instruction.regs[0],
                    instruction.aux,
                ) {
                    self.ip = Some(target(instruction, function)?);
                }
            }
            64 => {
                let index = self.get32(instruction.regs[0]).to_usize();
                let arm = instruction
                    .targets
                    .get(index)
                    .or_else(|| instruction.targets.last())
                    .ok_or_else(|| {
                        failure(
                            ErrorKind::InvalidModule,
                            function,
                            instruction.pc,
                        )
                    })?;
                self.ip = Some(*arm);
            }
            65 => {
                self.set64(instruction.regs[0], self.get64(instruction.regs[1]))
            }
            66 => self.set64(instruction.regs[0], 0),
            67 => self.set64(instruction.regs[0], 1),
            68..=71 => self.constant(opcode, instruction, function)?,
            72..=127 => self.arithmetic(opcode, instruction, function)?,
            128..=167 => self.memory(opcode, instruction, function)?,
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
            174..=181 => self.convert(opcode, instruction, function)?,
            182..=219 => self.integer(opcode, instruction, function)?,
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

    /// Enters a direct call, moving the argument registers into place.
    ///
    /// All four candidate arguments are read before any is written, because the
    /// destinations overlap the sources: a call passing `r1` into `r0` would
    /// otherwise clobber `r1` before reading it. The arity comes from the
    /// opcode rather than from the callee's signature, so the copy is
    /// exactly as wide as the call site declared.
    fn call(
        &mut self,
        opcode: u32,
        instruction: &Instruction,
        function: u32,
    ) -> Result<()> {
        self.enter_call(function, instruction.pc)?;
        let values = [
            self.get64(instruction.regs[0]),
            self.get64(instruction.regs[1]),
            self.get64(instruction.regs[2]),
            self.get64(instruction.regs[3]),
        ];
        let arity = opcode.wrapping_sub(FIRST_CALL).to_usize();
        let sources = values.get(..arity).ok_or_else(|| {
            failure(ErrorKind::InvalidModule, function, instruction.pc)
        })?;
        let destinations =
            self.registers.get_mut(..arity).ok_or_else(|| {
                failure(ErrorKind::InvalidModule, function, instruction.pc)
            })?;
        destinations.copy_from_slice(sources);
        self.lr = instruction.next;
        self.ip = Some(target(instruction, function)?);
        Ok(())
    }

    /// Enters a call whose destination the guest computed.
    ///
    /// No argument shuffle: an indirect call in this encoding passes its
    /// arguments already in place, so the only work is the depth check and
    /// the transfer.
    #[inline]
    fn call_indirect(
        &mut self,
        register: u8,
        instruction: &Instruction,
        function: u32,
    ) -> Result<()> {
        self.enter_call(function, instruction.pc)?;
        self.lr = instruction.next;
        self.ip = Some(self.register_pc(register, instruction, function)?);
        Ok(())
    }

    /// Charges one frame against the call-depth budget, or refuses.
    ///
    /// Checked before the depth is raised rather than after, so a guest that is
    /// exactly at the limit is refused instead of being allowed one frame past
    /// it. Both call paths go through here, which is the only reason a
    /// limit means the same thing for direct and indirect calls.
    #[inline]
    fn enter_call(&mut self, function: u32, pc: u32) -> Result<()> {
        if self
            .call_limit
            .is_some_and(|limit| self.call_depth >= limit)
        {
            return Err(failure(ErrorKind::CallDepthExceeded, function, pc));
        }
        self.call_depth = self.call_depth.checked_add(1).ok_or_else(|| {
            failure(ErrorKind::CallDepthExceeded, function, pc)
        })?;
        Ok(())
    }

    /// Materialises an immediate, sign-extended to the width its opcode names.
    ///
    /// Each narrow form extends through the signed type of its own width, so a
    /// small negative constant reaches the register as a full 64-bit negative
    /// rather than as a small positive.
    ///
    /// The final arm answers a refusal rather than claiming it cannot be
    /// reached. The caller dispatches on exactly these four ordinals, so the
    /// arm is dead on every path this crate has; a claim in a comment is not
    /// something a reader can check, and a refusal costs nothing on the path
    /// that is taken.
    fn constant(
        &mut self,
        opcode: u32,
        instruction: &Instruction,
        function: u32,
    ) -> Result<()> {
        let value = match opcode {
            68 => i64::from(instruction.immediate as i8),
            69 => i64::from(instruction.immediate as i16),
            70 => i64::from(instruction.immediate as i32),
            71 => instruction.immediate,
            _ => {
                return Err(failure(
                    ErrorKind::UnsupportedInstruction,
                    function,
                    instruction.pc,
                ));
            }
        };
        self.set64(instruction.regs[0], value as u64);
        Ok(())
    }

    /// Evaluates a register-against-register branch condition.
    ///
    /// Both widths of both operands are read up front rather than inside the
    /// match. The reads are from an array already in cache and the branch
    /// on width would cost more than the two loads it saves.
    ///
    /// An unknown opcode answers `false` -- not taken -- rather than trapping,
    /// because `decode` already refused any opcode that reaches here, so the
    /// arm exists to make the match total and not to handle a real case.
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

    /// Evaluates a register-against-constant branch condition.
    ///
    /// The opcode is decoded arithmetically rather than through a table: the
    /// encoding lays these out as pairs, one narrow and one wide immediate per
    /// comparison, so `(opcode - 24) / 2` names the comparison and the low bit
    /// names the immediate's width. That is why the table is dense and why
    /// adding a comparison means extending the range rather than editing
    /// arms.
    ///
    /// Each subtraction wraps rather than borrowing, because the caller's
    /// match arm has already put the ordinal above the value being taken off
    /// it; wrapping is the spelling that says so without a check whose other
    /// side cannot be reached.
    ///
    /// The narrow forms sign- or zero-extend according to whether the
    /// comparison is signed, which is what makes `-1` as a narrow signed
    /// immediate compare equal to a register holding all ones.
    fn branch_immediate(&self, opcode: u32, register: u8, bits: u32) -> bool {
        let pair = opcode.wrapping_sub(FIRST_BRANCH_IMMEDIATE) / 2;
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
            return compare_unsigned(
                pair.wrapping_sub(6),
                u64::from(a),
                u64::from(b),
            );
        }
        let pair = pair.wrapping_sub(10);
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
            compare_unsigned(pair.wrapping_sub(6), a, b)
        }
    }

    /// Resolves a guest-computed program counter to a fetch index.
    ///
    /// An indirect transfer names its destination in a register, so this is
    /// the only place besides a return where the machine searches for one.
    #[inline]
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

/// The six signed comparisons, indexed by the position the encoding gives them.
///
/// Both operands arrive already widened to `i64`, so one function serves the
/// 32- and 64-bit forms and there is one place a comparison could be spelled
/// wrong rather than two.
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

/// The unsigned comparisons, indexed the same way.
///
/// This table has four entries where the signed one has six: equality and
/// inequality do not depend on signedness, so the encoding carries them once,
/// in the signed arm. The indices are the encoding's, not a choice made here.
fn compare_unsigned(operation: u32, a: u64, b: u64) -> bool {
    match operation {
        0 => a < b,
        1 => a <= b,
        2 => a > b,
        3 => a >= b,
        _ => false,
    }
}
