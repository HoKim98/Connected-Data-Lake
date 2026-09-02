use core::sync::atomic::{Ordering, fence};

use polyasm_format::executable::{
    AtomicOperation, AtomicSpelling, ByteOrder, Opcode,
};

use ::wasm_direct_core::primitive::ShortPrimitive;

use super::{
    ErrorKind, FixedMemory, Instruction, PortableHost, Result,
    state::{Machine, POINTER_BYTES, failure},
};
use crate::consts::{
    ACCESS_BYTES, ACCESS_GROUP, BIG_ENDIAN_LOCAL_BIAS, FIRST_ACCESS,
    FLOAT32_BYTES,
};

impl<'a, M, H> Machine<'a, M, H>
where
    M: FixedMemory,
    H: PortableHost,
{
    /// Performs a load or a store from the primary access group.
    ///
    /// The opcode's position within its block of ten decides both the width and
    /// the direction: the first six are loads and the rest stores, and the
    /// index also selects the byte count. That arithmetic is why the group
    /// is contiguous in the encoding, and why adding a width means widening
    /// the block rather than editing a table.
    ///
    /// The address is computed before either side runs, so an out-of-bounds
    /// access is refused without having read or written anything.
    ///
    /// The width table is read through `get` rather than indexed. The position
    /// is already folded into the table's own length by the remainder above,
    /// so the absent arm is dead and the compiler drops the test; what it
    /// buys is that the fold and the table agree by construction instead of
    /// by a reader trusting that they do.
    #[inline]
    pub(super) fn memory(
        &mut self,
        opcode: u32,
        instruction: &Instruction,
        function: u32,
    ) -> Result<()> {
        let local = opcode.wrapping_sub(FIRST_ACCESS) % ACCESS_GROUP;
        let len = ACCESS_BYTES.get(local.to_usize()).copied().ok_or_else(
            || failure(ErrorKind::InvalidModule, function, instruction.pc),
        )?;
        let address = self.address(opcode, instruction, len, function)?;
        let register = instruction.regs[0];
        if local < 6 {
            let value = self.memory.load_little(
                address,
                len,
                function,
                instruction.pc,
            )?;
            self.extend(register, local, value, function, instruction.pc)?;
        } else {
            self.memory.store_little(
                address,
                len,
                self.get64(register),
                function,
                instruction.pc,
            )?;
        }
        Ok(())
    }

    /// Computes an access's effective address by its addressing family.
    ///
    /// Four families, each a block of ten opcodes: register-plus-immediate,
    /// register-plus-register, the wasm form that bounds-checks against the
    /// declared memory, and the absolute form. The family is read off the
    /// opcode range because that is what the encoding assigns; nothing here
    /// chooses it.
    #[inline]
    fn address(
        &self,
        opcode: u32,
        instruction: &Instruction,
        len: usize,
        function: u32,
    ) -> Result<u64> {
        match opcode {
            128..=137 => self.offset_address(instruction, function),
            138..=147 => self.based_address(instruction, function),
            148..=157 => self.wasm_address(instruction, len, function),
            158..=167 => {
                let bits = instruction.aux;
                let bound_address = self.get64(((bits >> 21) & 0x1f) as u8);
                let bound_offset = u64::from((bits >> 8) as u8);
                let bound_address = bound_address
                    .checked_add(bound_offset)
                    .ok_or_else(|| {
                        failure(
                            ErrorKind::MemoryOutOfBounds,
                            function,
                            instruction.pc,
                        )
                    })?;
                let bound = self.memory.load_little(
                    bound_address,
                    POINTER_BYTES,
                    function,
                    instruction.pc,
                )?;
                let wasm = u64::from(self.get32(((bits >> 16) & 0x1f) as u8));
                let address = wasm
                    .checked_add(u64::from(bits as u8))
                    .ok_or_else(|| {
                        failure(
                            ErrorKind::MemoryOutOfBounds,
                            function,
                            instruction.pc,
                        )
                    })?;
                checked_bound(address, len, bound, function, instruction.pc)?;
                self.linear_address(address, len, function, instruction.pc)
            }
            _ => {
                Err(failure(ErrorKind::InvalidModule, function, instruction.pc))
            }
        }
    }

    /// Resolves one `z` address, whose base register may name no memory.
    ///
    /// Operating on a null base is the addressing mode's own trap, so it is
    /// answered before the displacement is even added.
    fn based_address(
        &self,
        instruction: &Instruction,
        function: u32,
    ) -> Result<u64> {
        if self.get64(instruction.regs[1]) == 0 {
            return Err(failure(
                ErrorKind::MemoryOutOfBounds,
                function,
                instruction.pc,
            ));
        }
        self.offset_address(instruction, function)
    }

    /// Resolves one `g32` address, whose base, bound and Wasm address share
    /// a single packed word and whose bounds check is part of the address.
    fn wasm_address(
        &self,
        instruction: &Instruction,
        len: usize,
        function: u32,
    ) -> Result<u64> {
        let bits = instruction.aux;
        let bound = self.get64(((bits >> 21) & 0x1f) as u8);
        let wasm = u64::from(self.get32(((bits >> 16) & 0x1f) as u8));
        let offset = u64::from(bits as u16);
        let address = wasm.checked_add(offset).ok_or_else(|| {
            failure(ErrorKind::MemoryOutOfBounds, function, instruction.pc)
        })?;
        checked_bound(address, len, bound, function, instruction.pc)?;
        self.linear_address(address, len, function, instruction.pc)
    }

    /// Proves a guarded Wasm offset belongs to the real linear extent.
    ///
    /// The instruction's claimed bound is checked first, but it is not trusted
    /// as the allocation bound. Returning the raw offset only after this
    /// second check keeps `g32` out of the private-stack namespace without a
    /// virtual-base tag that could alias a raw offset on a 32-bit host.
    #[inline]
    fn linear_address(
        &self,
        offset: u64,
        len: usize,
        function: u32,
        pc: u32,
    ) -> Result<u64> {
        checked_bound(offset, len, self.memory.len() as u64, function, pc)?;
        Ok(offset)
    }

    /// Adds a signed immediate to a base register.
    ///
    /// Goes through [`add_signed`], so a negative offset that would take the
    /// address below zero is a bounds failure rather than a wrap to the top of
    /// the address space -- which would otherwise pass a naive upper-bound
    /// check.
    #[inline]
    fn offset_address(
        &self,
        instruction: &Instruction,
        function: u32,
    ) -> Result<u64> {
        add_signed(self.get64(instruction.regs[1]), instruction.immediate)
            .ok_or_else(|| {
                failure(ErrorKind::MemoryOutOfBounds, function, instruction.pc)
            })
    }

    /// Places one loaded value in the float bank at its own width.
    ///
    /// A single-precision destination is written the one way a
    /// single-precision value is ever written, so a narrow load and a narrow
    /// constant leave the register alike.
    #[inline]
    fn extend_float(&mut self, register: u8, len: usize, value: u64) {
        if len == FLOAT32_BYTES {
            self.set_float_bits32(register, value as u32);
        } else {
            self.set_float_bits64(register, value);
        }
    }

    /// Reads the float bank at the width one store names.
    #[inline]
    fn float_operand(&self, register: u8, len: usize) -> u64 {
        if len == FLOAT32_BYTES {
            u64::from(self.float_bits32(register))
        } else {
            self.float_bits64(register)
        }
    }

    /// Places a loaded integer in the register at the width and signedness its
    /// opcode named.
    ///
    /// The narrow signed forms extend through the signed type of their own
    /// width, so a loaded `0xff` at byte width reaches the register as `-1`
    /// and not as 255.
    ///
    /// Both callers derive `local` from an access opcode's position within its
    /// block, and both pass only loads, so the refusing arm is dead. It is a
    /// refusal rather than a claim of impossibility because that is the only
    /// form a reader can check, and it sits off the path every load takes.
    #[inline]
    fn extend(
        &mut self,
        register: u8,
        local: u32,
        value: u64,
        function: u32,
        pc: u32,
    ) -> Result<()> {
        match local {
            0 | 2 | 4 => self.set32(register, value as u32),
            1 => self.set32(register, (value as u8 as i8 as i32) as u32),
            3 => self.set32(register, (value as u16 as i16 as i32) as u32),
            5 => self.set64(register, value),
            _ => {
                return Err(failure(
                    ErrorKind::UnsupportedInstruction,
                    function,
                    pc,
                ));
            }
        }
        Ok(())
    }

    /// Performs the extended access group -- the float and atomic accesses that
    /// do not fit the primary table's block of ten.
    /// The three addressing modes carry the same value register and the same
    /// widths; only the address they resolve from differs.
    pub(super) fn extended_o32(
        &mut self,
        operation: u32,
        instruction: &Instruction,
        function: u32,
    ) -> Result<()> {
        let len = match operation {
            13 | 14 | 17 => 2,
            15 | 18 | 20 | 22 | 24 | 26 | 28 | 30 | 32 | 34 => 4,
            16 | 19 | 21 | 23 | 25 | 27 | 29 | 31 | 33 | 35 => 8,
            _ => {
                return Err(failure(
                    ErrorKind::UnsupportedInstruction,
                    function,
                    instruction.pc,
                ));
            }
        };
        let address = match operation {
            13..=27 => self.offset_address(instruction, function)?,
            28..=31 => self.based_address(instruction, function)?,
            32..=35 => self.wasm_address(instruction, len, function)?,
            _ => {
                return Err(failure(
                    ErrorKind::UnsupportedInstruction,
                    function,
                    instruction.pc,
                ));
            }
        };
        match operation {
            13..=16 => {
                let value = self.memory.load_big(
                    address,
                    len,
                    function,
                    instruction.pc,
                )?;
                self.extend(
                    instruction.regs[0],
                    operation.wrapping_sub(BIG_ENDIAN_LOCAL_BIAS),
                    value,
                    function,
                    instruction.pc,
                )?;
            }
            17..=19 => self.memory.store_big(
                address,
                len,
                self.get64(instruction.regs[0]),
                function,
                instruction.pc,
            )?,
            20 | 21 => {
                let value = self.memory.load_big(
                    address,
                    len,
                    function,
                    instruction.pc,
                )?;
                self.extend_float(instruction.regs[0], len, value);
            }
            22 | 23 => self.memory.store_big(
                address,
                len,
                self.float_operand(instruction.regs[0], len),
                function,
                instruction.pc,
            )?,
            24 | 25 | 28 | 29 | 32 | 33 => {
                let value = self.memory.load_little(
                    address,
                    len,
                    function,
                    instruction.pc,
                )?;
                self.extend_float(instruction.regs[0], len, value);
            }
            26 | 27 | 30 | 31 | 34 | 35 => self.memory.store_little(
                address,
                len,
                self.float_operand(instruction.regs[0], len),
                function,
                instruction.pc,
            )?,
            _ => {
                return Err(failure(
                    ErrorKind::UnsupportedInstruction,
                    function,
                    instruction.pc,
                ));
            }
        }
        Ok(())
    }

    /// Executes one PolyASM atomic instruction.
    ///
    /// The operation, the width and the byte order come back out of the same
    /// `polyasm-format` table the emitter encoded the instruction from, so
    /// this executor cannot name an access the emitter never wrote.
    ///
    /// A fence names no memory and so no register and no order of its own: it
    /// orders the accesses around it and performs none, which is why it
    /// leaves before any operand is read.
    ///
    /// Every atomic but the store leaves the value it observed in its
    /// destination, zero-extended: sign extension is an ordinary instruction
    /// and never part of an atomic.
    pub(super) fn atomic(
        &mut self,
        instruction: &Instruction,
        function: u32,
    ) -> Result<()> {
        let opcode = instruction.opcode;
        let pc = instruction.pc;
        if opcode == Opcode::AtomicFence {
            fence(Ordering::SeqCst);
            return Ok(());
        }
        let (operation, spelling) = atomic_shape(opcode, function, pc)?;
        let big = spelling.byte_order() == Some(ByteOrder::Big);
        let len = spelling.bytes();
        let address = add_signed(
            u64::from(self.get32(instruction.regs[1])),
            instruction.immediate,
        )
        .ok_or_else(|| {
            failure(ErrorKind::MemoryOutOfBounds, function, instruction.pc)
        })?;
        let [destination, _, source, ..] = instruction.regs;
        let expected = self.get64(destination);
        let operand = self.get64(source);
        let observed = match (operation, big) {
            (AtomicOperation::Load, false) => {
                self.memory.atomic_load_little(address, len, function, pc)?
            }
            (AtomicOperation::Load, true) => {
                self.memory.atomic_load_big(address, len, function, pc)?
            }
            (AtomicOperation::Store, false) => {
                self.memory
                    .atomic_store_little(address, len, operand, function, pc)?;
                return Ok(());
            }
            (AtomicOperation::Store, true) => {
                self.memory
                    .atomic_store_big(address, len, operand, function, pc)?;
                return Ok(());
            }
            (_, false) => self.memory.atomic_update_little(
                address, len, operation, expected, operand, function, pc,
            )?,
            (_, true) => self.memory.atomic_update_big(
                address, len, operation, expected, operand, function, pc,
            )?,
        };
        self.set64(destination, observed);
        Ok(())
    }
}

/// Names the operation and the spelling one atomic opcode carries.
fn atomic_shape(
    opcode: Opcode,
    function: u32,
    pc: u32,
) -> Result<(AtomicOperation, AtomicSpelling)> {
    AtomicOperation::from_opcode(opcode)
        .zip(AtomicSpelling::from_opcode(opcode))
        .ok_or_else(|| failure(ErrorKind::UnsupportedInstruction, function, pc))
}

/// Refuses an access that runs past the memory, including one that wraps.
///
/// The end is computed with a checked add rather than compared as
/// `address <= bound - len`: the latter underflows when the memory is shorter
/// than the access, which would admit exactly the accesses this exists to
/// refuse.
fn checked_bound(
    address: u64,
    len: usize,
    bound: u64,
    function: u32,
    pc: u32,
) -> Result<()> {
    let end = address
        .checked_add(len as u64)
        .filter(|end| *end <= bound)
        .ok_or_else(|| failure(ErrorKind::MemoryOutOfBounds, function, pc))?;
    let _ = end;
    Ok(())
}

/// Adds a signed offset to an unsigned address, in `i128`, refusing anything
/// outside `u64`.
///
/// The wider intermediate is what makes both directions exact: a negative
/// offset larger than the base and a positive one past `u64::MAX` both leave
/// the range and answer `None`, where 64-bit wrapping arithmetic would turn
/// either into a plausible-looking address.
#[inline]
fn add_signed(value: u64, offset: i64) -> Option<u64> {
    i128::from(value)
        .checked_add(i128::from(offset))
        .and_then(|address| u64::try_from(address).ok())
}
