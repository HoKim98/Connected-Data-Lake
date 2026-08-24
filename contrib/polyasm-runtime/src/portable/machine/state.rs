use super::{
    AbiType, Error, ErrorKind, FixedMemory, Instruction, Memory, PortableHost,
    Program, Result,
};

pub(super) const LINK_REGISTER_SENTINEL: u32 = u32::MAX;
pub(super) const POINTER_BYTES: usize = 8;
pub(super) const STACK_POINTER: usize = 30;

#[derive(Copy, Clone)]
pub(super) enum ResultRegister {
    None,
    Float(AbiType),
    Integer(AbiType),
}

pub(super) struct Machine<'a, M, H> {
    pub(super) call_depth: u32,
    pub(super) call_limit: u32,
    pub(super) floating: [u64; 32],
    pub(super) fp: u64,
    pub(super) fuel: u64,
    pub(super) host: &'a mut H,
    pub(super) lr: u32,
    pub(super) memory: &'a mut Memory<M>,
    pub(super) pc: u32,
    pub(super) program: &'a Program,
    pub(super) registers: [u64; 32],
    pub(super) result_register: ResultRegister,
}

impl<'a, M, H> Machine<'a, M, H>
where
    M: FixedMemory,
    H: PortableHost,
{
    #[inline]
    pub(super) fn get32(&self, register: u8) -> u32 {
        self.registers[register as usize] as u32
    }

    #[inline]
    pub(super) fn get64(&self, register: u8) -> u64 {
        self.registers[register as usize]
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
        self.floating[register as usize] as u32
    }

    #[inline]
    pub(super) fn float_bits64(&self, register: u8) -> u64 {
        self.floating[register as usize]
    }

    #[inline]
    pub(super) fn set32(&mut self, register: u8, value: u32) {
        let register = &mut self.registers[register as usize];
        *register = (*register & 0xffff_ffff_0000_0000) | u64::from(value);
    }

    #[inline]
    pub(super) fn set64(&mut self, register: u8, value: u64) {
        self.registers[register as usize] = value;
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
        let slot = &mut self.floating[register as usize];
        *slot = (*slot & (u64::from(u32::MAX) << 32)) | u64::from(value);
    }

    #[inline]
    pub(super) fn set_float_bits64(&mut self, register: u8, value: u64) {
        self.floating[register as usize] = value;
    }
}

pub(super) fn target(instruction: &Instruction, function: u32) -> Result<u32> {
    u32::try_from(instruction.immediate).map_err(|_| {
        failure(ErrorKind::InvalidModule, function, instruction.pc)
    })
}

#[inline]
pub(super) fn failure(kind: ErrorKind, function: u32, pc: u32) -> Error {
    Error::new(kind, function, pc)
}
