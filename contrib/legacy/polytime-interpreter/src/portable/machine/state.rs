pub(super) use ::polytime_portable::portable::abi::{
    FLOATING_REGISTERS, INTEGER_REGISTERS, LINK_REGISTER_SENTINEL,
    POINTER_BYTES, ResultRegister, STACK_POINTER, failure,
};

use super::{
    ErrorKind, FixedMemory, Instruction, Memory, PortableHost, Program, Result,
};

/// One guest activation: its register files, its stack, and where it is.
///
/// Everything is borrowed rather than owned -- the program, the memory and the
/// host all outlive the activation -- so entering a guest allocates nothing and
/// a machine is built and dropped per invocation without touching the heap.
///
/// The two register files are separate arrays rather than one tagged bank
/// because every opcode already knows which file it names: a single bank would
/// put a discriminant on the hot path to answer a question the decode settled.
pub(super) struct Machine<'a, M, H> {
    pub(crate) call_depth: u32,
    /// The call depth this activation may reach, or `None` for no ceiling.
    pub(crate) call_limit: Option<u32>,
    pub(crate) floating: [u64; FLOATING_REGISTERS],
    pub(crate) fp: u64,
    /// What is left of this activation's instruction budget, or `None` where
    /// it spends none.
    ///
    /// `None` rather than a maximum beside a flag: a budget and a boolean
    /// saying whether the budget counts are two fields that can disagree, and
    /// a sentinel maximum is one wrapping subtraction from claiming there is
    /// no ceiling at all.
    pub(crate) fuel: Option<u64>,
    pub(crate) host: &'a mut H,
    pub(crate) lr: u32,
    pub(crate) memory: &'a mut Memory<M>,
    /// Program-wide index of the instruction to retire next, absent where
    /// the retired instruction named no successor.
    ///
    /// An `Option` because the last instruction of an image has no next one
    /// and the loop advances before it executes: a reserved index here would
    /// be read as a position by the very next fetch, and the run that ended
    /// on that instruction would be told its image was invalid.
    pub(crate) ip: Option<u32>,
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
    /// Reads a register's low word.
    ///
    /// The truncation is the read: a word-sized opcode names 32 bits and what
    /// sits in the other half is not its business. See [`Machine::set32`]
    /// for why the write clears rather than preserves that half.
    #[inline]
    pub(super) fn get32(&self, register: u8) -> u32 {
        self.registers[usize::from(register) % INTEGER_REGISTERS] as u32
    }

    /// Reads a whole register.
    ///
    /// The `% INTEGER_REGISTERS` fold is not a bounds check -- `decode` already
    /// refused every operand outside the bank, so it is unreachable. It is here
    /// because the compiler needs a proof the index is in range, and where the
    /// bank is a power of two the fold is one `and` rather than a branch.
    #[inline]
    pub(super) fn get64(&self, register: u8) -> u64 {
        self.registers[usize::from(register) % INTEGER_REGISTERS]
    }

    /// Reads a pair of registers as one wide value, low half first.
    ///
    /// A 128-bit guest value occupies two registers because the file is 64 bits
    /// wide; which of the pair holds which half is a convention the decoder and
    /// this function have to share, and it is spelled here.
    #[inline]
    pub(super) fn get128(&self, low: u8, high: u8) -> u128 {
        u128::from(self.get64(low)) | (u128::from(self.get64(high)) << 64)
    }

    /// Reads a single-precision value from a float register.
    ///
    /// Goes through the bits rather than transmuting, so a signalling NaN in
    /// the guest's register is carried across unchanged instead of being
    /// quieted by an intermediate arithmetic operation.
    #[inline]
    pub(super) fn float32(&self, register: u8) -> f32 {
        f32::from_bits(self.float_bits32(register))
    }

    /// Reads a double-precision value, through the bits for the same reason as
    /// [`Machine::float32`].
    #[inline]
    pub(super) fn float64(&self, register: u8) -> f64 {
        f64::from_bits(self.float_bits64(register))
    }

    /// Reads the low half of a float slot as raw bits.
    ///
    /// Kept separate from [`Machine::float32`] because a bit-level opcode -- a
    /// reinterpretation, a sign copy -- must not round-trip through `f32`,
    /// which would quiet a signalling NaN the guest deliberately placed
    /// there.
    #[inline]
    pub(super) fn float_bits32(&self, register: u8) -> u32 {
        self.floating[usize::from(register) % FLOATING_REGISTERS] as u32
    }

    /// Reads a whole float slot as raw bits, for the same reason.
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

    /// Writes a whole register. No masking is needed, because a 64-bit opcode
    /// names every bit of the destination.
    #[inline]
    pub(super) fn set64(&mut self, register: u8, value: u64) {
        self.registers[usize::from(register) % INTEGER_REGISTERS] = value;
    }

    /// Writes a wide value across a register pair, low half first, matching the
    /// order [`Machine::get128`] reads them back in.
    #[inline]
    pub(super) fn set128(&mut self, low: u8, high: u8, value: u128) {
        self.set64(low, value as u64);
        self.set64(high, (value >> 64) as u64);
    }

    /// Writes a single-precision value into a float slot's low half, leaving
    /// the other half alone -- see [`Machine::set_float_bits32`].
    #[inline]
    pub(super) fn set_float32(&mut self, register: u8, value: f32) {
        self.set_float_bits32(register, value.to_bits())
    }

    /// Writes a double-precision value, which occupies the whole slot.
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

    /// Writes a whole float slot as raw bits, so a bit-level opcode can place a
    /// pattern -- a signalling NaN among them -- that going through `f64` would
    /// alter.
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
    instruction.target_index.ok_or_else(|| {
        failure(ErrorKind::InvalidModule, function, instruction.pc)
    })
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
