use ::polytime_portable::error::Error;
use ::wasm_direct_core::primitive::U64Primitive;

use super::{
    ErrorKind, FixedMemory, Instruction, PORTABLE_STACK_BASE,
    PORTABLE_STACK_BYTES, PortableHost, Result,
    state::{Machine, POINTER_BYTES, STACK_POINTER, failure},
};
use crate::consts::{
    SAVED_REGISTERS, SAVED_REGISTER_BASE, SAVED_SLOT_BYTES,
};

impl<'a, M, H> Machine<'a, M, H>
where
    M: FixedMemory,
    H: PortableHost,
{
    /// Opens a frame: saves the return address and the caller's frame pointer,
    /// then makes this frame current.
    ///
    /// The order is the contract [`Machine::pop_frame`] unwinds in reverse, and
    /// the frame pointer is set only after both pushes, so a failure
    /// part-way leaves the old frame still current rather than a half-built
    /// one.
    #[inline]
    pub(super) fn push_frame(&mut self, function: u32, pc: u32) -> Result<()> {
        self.push(u64::from(self.lr), function, pc)?;
        self.push(self.fp, function, pc)?;
        self.fp = self.stack_pointer(function, pc)?;
        Ok(())
    }

    /// Closes a frame, discarding anything the body allocated.
    ///
    /// The stack pointer is reset to the frame pointer first, which is what
    /// frees the body's allocations without counting them: a body that
    /// allocated and never freed is unwound by this one assignment.
    ///
    /// The saved link register is narrowed back to `u32` with a checked
    /// conversion -- a stack slot is 64 bits wide and a value that does not
    /// fit was never a return address this machine pushed.
    #[inline]
    pub(super) fn pop_frame(&mut self, function: u32, pc: u32) -> Result<()> {
        self.set_sp(self.fp, function, pc)?;
        self.fp = self.pop(function, pc)?;
        self.lr = u32::try_from(self.pop(function, pc)?)
            .map_err(|_| failure(ErrorKind::InvalidModule, function, pc))?;
        Ok(())
    }

    /// Opens a frame and spills the callee-saved registers the instruction
    /// names.
    ///
    /// One instruction rather than a prologue of pushes, because the encoding
    /// carries the saved set as a mask: the guest pays one instruction for a
    /// prologue whatever its width, and this lane spends one loop instead of
    /// retiring one instruction per register.
    pub(super) fn push_frame_save(
        &mut self,
        instruction: &Instruction,
        function: u32,
    ) -> Result<()> {
        let amount = instruction.immediate as u64;
        let full = amount.checked_add((2 * POINTER_BYTES) as u64).ok_or_else(
            || failure(ErrorKind::NumericOverflow, function, instruction.pc),
        )?;
        let old_sp = self.stack_pointer(function, instruction.pc)?;
        let new_sp = old_sp.checked_sub(full).ok_or_else(|| {
            failure(ErrorKind::MemoryOutOfBounds, function, instruction.pc)
        })?;
        self.set_sp(new_sp, function, instruction.pc)?;
        let link_slot = old_sp
            .checked_sub(POINTER_BYTES.to_u64())
            .ok_or_else(|| bounds(function, instruction.pc))?;
        let frame_slot = link_slot
            .checked_sub(POINTER_BYTES.to_u64())
            .ok_or_else(|| bounds(function, instruction.pc))?;
        self.memory.store_little(
            link_slot,
            POINTER_BYTES,
            u64::from(self.lr),
            function,
            instruction.pc,
        )?;
        self.memory.store_little(
            frame_slot,
            POINTER_BYTES,
            self.fp,
            function,
            instruction.pc,
        )?;
        self.fp = new_sp
            .checked_add(amount)
            .ok_or_else(|| bounds(function, instruction.pc))?;
        let mut offset = amount;
        for bit in 0..SAVED_REGISTERS {
            if instruction.aux & (1 << bit) == 0 {
                continue;
            }
            offset = offset.checked_sub(SAVED_SLOT_BYTES.to_u64()).ok_or_else(
                || failure(ErrorKind::InvalidModule, function, instruction.pc),
            )?;
            let slot = new_sp
                .checked_add(offset)
                .ok_or_else(|| bounds(function, instruction.pc))?;
            let value = self.saved_register(bit, function, instruction.pc)?;
            self.memory.store_little(
                slot,
                SAVED_SLOT_BYTES,
                value,
                function,
                instruction.pc,
            )?;
        }
        Ok(())
    }

    /// Restores those registers and closes the frame.
    ///
    /// Walks the mask in the same direction as
    /// [`Machine::push_frame_save`], not the reverse. These slots are
    /// addressed arithmetically -- each register's offset is recomputed from
    /// the same base and the same walk -- rather than pushed and popped, so
    /// the two agree slot for slot without the order being flipped. Reversing
    /// the walk here would in fact restore every register from its
    /// neighbour's slot.
    ///
    /// The frame itself is closed afterwards through
    /// [`Machine::pop_frame`], which does use the stack discipline, so the
    /// saved link register and frame pointer come back in the reverse order
    /// they were written.
    pub(super) fn pop_frame_restore(
        &mut self,
        instruction: &Instruction,
        function: u32,
    ) -> Result<()> {
        let mut offset = instruction.immediate as u64;
        for bit in 0..SAVED_REGISTERS {
            if instruction.aux & (1 << bit) == 0 {
                continue;
            }
            offset = offset.checked_sub(SAVED_SLOT_BYTES.to_u64()).ok_or_else(
                || failure(ErrorKind::InvalidModule, function, instruction.pc),
            )?;
            let slot = self
                .stack_pointer(function, instruction.pc)?
                .checked_add(offset)
                .ok_or_else(|| bounds(function, instruction.pc))?;
            let value = self.memory.load_little(
                slot,
                SAVED_SLOT_BYTES,
                function,
                instruction.pc,
            )?;
            self.set_saved_register(bit, value, function, instruction.pc)?;
        }
        self.pop_frame(function, instruction.pc)
    }

    /// Moves the stack pointer down by `amount`.
    ///
    /// The subtraction is checked and then [`Machine::set_sp`] range-checks the
    /// result, so an allocation larger than the whole stack is refused twice
    /// over rather than wrapping to a high address that would pass the
    /// range test.
    pub(super) fn stack_alloc(
        &mut self,
        amount: u32,
        function: u32,
        pc: u32,
    ) -> Result<()> {
        let sp = self
            .stack_pointer(function, pc)?
            .checked_sub(u64::from(amount))
            .ok_or_else(|| bounds(function, pc))?;
        self.set_sp(sp, function, pc)
    }

    /// Moves the stack pointer back up by `amount`, checked the same way, so
    /// freeing more than was allocated is refused rather than leaving the
    /// pointer above the stack's top.
    pub(super) fn stack_free(
        &mut self,
        amount: u32,
        function: u32,
        pc: u32,
    ) -> Result<()> {
        let sp = self
            .stack_pointer(function, pc)?
            .checked_add(u64::from(amount))
            .ok_or_else(|| bounds(function, pc))?;
        self.set_sp(sp, function, pc)
    }

    /// Reads one pointer-sized slot and moves the stack pointer up.
    ///
    /// The load happens before the pointer moves, so a load that fails leaves
    /// the stack exactly as it was. The add needs no check of its own
    /// because [`Machine::set_sp`] refuses anything past the stack's top.
    #[inline]
    fn pop(&mut self, function: u32, pc: u32) -> Result<u64> {
        let sp = self.stack_pointer(function, pc)?;
        let value = self.memory.load_little(sp, POINTER_BYTES, function, pc)?;
        let next = sp
            .checked_add(POINTER_BYTES.to_u64())
            .ok_or_else(|| bounds(function, pc))?;
        self.set_sp(next, function, pc)?;
        Ok(value)
    }

    /// Moves the stack pointer down and writes one pointer-sized slot.
    ///
    /// The opposite order from [`Machine::pop`], and necessarily so: the slot
    /// being written is the one the new pointer names, so the pointer has
    /// to move first. A push that fails its store therefore leaves the
    /// pointer already lowered, which is safe because the slot is inside
    /// the stack and holds no live value.
    fn push(&mut self, value: u64, function: u32, pc: u32) -> Result<()> {
        let sp = self
            .stack_pointer(function, pc)?
            .checked_sub(POINTER_BYTES.to_u64())
            .ok_or_else(|| bounds(function, pc))?;
        self.set_sp(sp, function, pc)?;
        self.memory
            .store_little(sp, POINTER_BYTES, value, function, pc)
    }

    /// Writes the stack pointer, refusing any value outside the guest stack.
    ///
    /// Every move of the pointer goes through here, which is what makes the
    /// stack's extent a single check rather than one per operation. The
    /// range is inclusive at the top because an empty stack points one past
    /// its last slot -- excluding it would refuse the state the guest
    /// starts in.
    fn set_sp(&mut self, sp: u64, function: u32, pc: u32) -> Result<()> {
        let end = PORTABLE_STACK_BASE
            .checked_add(PORTABLE_STACK_BYTES.to_u64())
            .ok_or_else(|| bounds(function, pc))?;
        if !(PORTABLE_STACK_BASE..=end).contains(&sp) {
            return Err(bounds(function, pc));
        }
        let slot = self
            .registers
            .get_mut(STACK_POINTER)
            .ok_or_else(|| bounds(function, pc))?;
        *slot = sp;
        Ok(())
    }

    /// Reads the guest stack pointer out of the register file.
    ///
    /// Every stack operation reads it through here rather than indexing the
    /// bank, so the one place the pointer's slot is named is also the one
    /// place a register file too short to hold it is refused.
    #[inline]
    fn stack_pointer(&self, function: u32, pc: u32) -> Result<u64> {
        self.registers
            .get(STACK_POINTER)
            .copied()
            .ok_or_else(|| bounds(function, pc))
    }

    /// Reads the callee-saved register one mask bit names.
    ///
    /// The saved set begins at [`SAVED_REGISTER_BASE`] and runs
    /// [`SAVED_REGISTERS`] wide, so a bit's position and a register's name are
    /// the same fact; resolving it here keeps that correspondence in one
    /// place for the spill and the reload alike.
    #[inline]
    fn saved_register(&self, bit: usize, function: u32, pc: u32) -> Result<u64> {
        SAVED_REGISTER_BASE
            .checked_add(bit)
            .and_then(|index| self.registers.get(index).copied())
            .ok_or_else(|| failure(ErrorKind::InvalidModule, function, pc))
    }

    /// Writes that same register, resolved the same way.
    #[inline]
    fn set_saved_register(
        &mut self,
        bit: usize,
        value: u64,
        function: u32,
        pc: u32,
    ) -> Result<()> {
        let slot = SAVED_REGISTER_BASE
            .checked_add(bit)
            .and_then(|index| self.registers.get_mut(index))
            .ok_or_else(|| failure(ErrorKind::InvalidModule, function, pc))?;
        *slot = value;
        Ok(())
    }
}

/// The refusal every stack operation raises when an address leaves the stack.
///
/// One helper rather than the same three-argument construction at a dozen
/// call sites, so a bound that moves is reported the one way.
#[inline]
fn bounds(function: u32, pc: u32) -> Error {
    failure(ErrorKind::MemoryOutOfBounds, function, pc)
}
