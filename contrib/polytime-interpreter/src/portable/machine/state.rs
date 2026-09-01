use super::{
    AbiType, Error, ErrorKind, FixedMemory, Instruction, Memory, NO_INDEX,
    PortableHost, Program, Result,
};

pub(super) use ::polytime_portable::portable::abi::{
    FLOATING_REGISTERS, INTEGER_REGISTERS, LINK_REGISTER_SENTINEL,
    POINTER_BYTES, ResultRegister, STACK_POINTER, failure,
};

pub(super) struct Machine<'a, M, H> {
    pub(crate) call_depth: u32,
    pub(crate) call_limit: u32,
    pub(crate) floating: [u64; FLOATING_REGISTERS],
    pub(crate) fp: u64,
    pub(crate) fuel: u64,
    pub(crate) host: &'a mut H,
    pub(crate) lr: u32,
    /// Whether this machine spends `fuel`, as the engine configured it.
    pub(crate) metered: bool,
    pub(crate) memory: &'a mut Memory<M>,
    /// Program-wide index of the instruction to retire next.
    pub(crate) ip: u32,
    pub(crate) program: &'a Program,
    /// The guest integer register file.
    ///
    /// Every access folds its operand into the bank with a remainder rather
    /// than a bounds test: `decode` already refused any operand outside it,
    /// so the fold is unreachable, and where the bank is a power of two it
    /// is the same single `and` the ceiling used to be spelled as.
    pub(crate) registers: [u64; INTEGER_REGISTERS],
    pub(crate) result_register: ResultRegister,
}

impl<'a, M, H> Machine<'a, M, H>
where
    M: FixedMemory,
    H: PortableHost,
{
    #[inline]
    pub(super) fn get32(&self, register: u8) -> u32 {
        self.registers[usize::from(register) % INTEGER_REGISTERS] as u32
    }

    #[inline]
    pub(super) fn get64(&self, register: u8) -> u64 {
        self.registers[usize::from(register) % INTEGER_REGISTERS]
    }

    #[inline]
    pub(super) fn get128(&self, low: u8, high: u8) -> u128 {
        u128::from(self.get64(low)) | (u128::from(self.get64(high)) << 64)
    }

    #[inline]
    pub(super) fn float32(&self, register: u8) -> f32 {
        f32::from_bits(self.float_bits32(register))
    }

    #[inline]
    pub(super) fn float64(&self, register: u8) -> f64 {
        f64::from_bits(self.float_bits64(register))
    }

    #[inline]
    pub(super) fn float_bits32(&self, register: u8) -> u32 {
        self.floating[usize::from(register) % FLOATING_REGISTERS] as u32
    }

    #[inline]
    pub(super) fn float_bits64(&self, register: u8) -> u64 {
        self.floating[usize::from(register) % FLOATING_REGISTERS]
    }

    /// Writes one word-sized result, clearing the rest of the register.
    ///
    /// A word-sized opcode names 32 bits, and what it leaves in the other 32
    /// is the ABI's to decide. Zeroing is what the host already does: every
    /// x86-64 write to a 32-bit register clears the upper half, so the JIT
    /// lane spends one move here where preserving would cost it a mask, a
    /// widen and a merge on the destination's dependency chain. Preserving
    /// would also hand a guest the old half of a register it never wrote,
    /// which is a value no source language names.
    #[inline]
    pub(super) fn set32(&mut self, register: u8, value: u32) {
        let register =
            &mut self.registers[usize::from(register) % INTEGER_REGISTERS];
        *register = (*register & 0xffff_ffff_0000_0000) | u64::from(value);
    }

    #[inline]
    pub(super) fn set64(&mut self, register: u8, value: u64) {
        self.registers[usize::from(register) % INTEGER_REGISTERS] = value;
    }

    #[inline]
    pub(super) fn set128(&mut self, low: u8, high: u8, value: u128) {
        self.set64(low, value as u64);
        self.set64(high, (value >> 64) as u64);
    }

    #[inline]
    pub(super) fn set_float32(&mut self, register: u8, value: f32) {
        self.set_float_bits32(register, value.to_bits())
    }

    #[inline]
    pub(super) fn set_float64(&mut self, register: u8, value: f64) {
        self.set_float_bits64(register, value.to_bits())
    }

    /// Writes a slot's low half, which is where a single-precision value
    /// lives, leaving the half a double-precision value would occupy alone.
    #[inline]
    pub(super) fn set_float_bits32(&mut self, register: u8, value: u32) {
        let slot =
            &mut self.floating[usize::from(register) % FLOATING_REGISTERS];
        *slot = (*slot & (u64::from(u32::MAX) << 32)) | u64::from(value);
    }

    #[inline]
    pub(super) fn set_float_bits64(&mut self, register: u8, value: u64) {
        self.floating[usize::from(register) % FLOATING_REGISTERS] = value;
    }
}

/// Returns the resolved destination of one control transfer.
///
/// [`crate::portable::decode`] proved this index names a decoded instruction
/// before the machine ever ran, so a transfer costs one field read.
#[inline]
pub(super) fn target(instruction: &Instruction, function: u32) -> Result<u32> {
    if instruction.target_index == NO_INDEX {
        return Err(failure(
            ErrorKind::InvalidModule,
            function,
            instruction.pc,
        ));
    }
    Ok(instruction.target_index)
}

/// Returns the address one instruction names as a value.
///
/// A materialized address is a guest-visible number -- a function pointer or
/// a linear-memory datum -- and never the fetch index a transfer uses, so it
/// stays the linked address the relocation wrote.
#[inline]
pub(super) fn address(instruction: &Instruction, function: u32) -> Result<u32> {
    u32::try_from(instruction.immediate).map_err(|_| {
        failure(ErrorKind::InvalidModule, function, instruction.pc)
    })
}
