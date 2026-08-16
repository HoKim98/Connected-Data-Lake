extern crate alloc;

use alloc::{boxed::Box, vec::Vec};
use core::{mem, ops::Range};

use crate::{
    error::{Error, ErrorKind, Result},
    fixed::{FixedMemory, MemoryLayout},
};

/// Fixed byte length of the private Pulley execution stack.
pub const PORTABLE_STACK_BYTES: usize = 8 * 1024 * 1024;

/// Virtual base used only for the private Pulley execution stack.
pub const PORTABLE_STACK_BASE: u64 = 1 << 63;

/// A permission-checked view of fixed PolyASM guest memory.
pub trait PortableGuestMemory {
    /// Returns the immutable physical base of the fixed linear allocation.
    fn linear_base_ptr(&self) -> *const u8;

    /// Returns the mutable physical base of the fixed linear allocation.
    fn linear_base_mut_ptr(&mut self) -> *mut u8;

    /// Returns the fixed linear-memory byte length.
    fn len(&self) -> usize;

    /// Returns whether the fixed linear memory is empty.
    #[inline]
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Borrows a validated linear-memory or private-stack range.
    fn read(
        &self,
        address: u64,
        len: usize,
        function: u32,
        pc: u32,
    ) -> Result<&[u8]>;

    /// Mutably borrows a validated writable range.
    fn write(
        &mut self,
        address: u64,
        len: usize,
        function: u32,
        pc: u32,
    ) -> Result<&mut [u8]>;
}

pub(crate) struct Memory<M> {
    layout: MemoryLayout,
    linear: Box<M>,
    read_only: Vec<Range<usize>>,
    stack: Vec<u8>,
    stack_address: usize,
}

impl<M> Memory<M>
where
    M: FixedMemory,
{
    pub(super) fn new(
        linear: M,
        pages: u32,
        initialized: &[u8],
        read_only: &[Range<usize>],
    ) -> Result<Self> {
        Self::build(linear, pages, initialized, read_only, true, true)
    }

    pub(crate) fn preserving(
        linear: M,
        pages: u32,
        initialized: &[u8],
        read_only: &[Range<usize>],
        with_stack: bool,
    ) -> Result<Self> {
        Self::build(linear, pages, initialized, read_only, false, with_stack)
    }

    fn build(
        linear: M,
        pages: u32,
        initialized: &[u8],
        read_only: &[Range<usize>],
        clear: bool,
        with_stack: bool,
    ) -> Result<Self> {
        let mut linear = Box::new(linear);
        let layout =
            MemoryLayout::capture(&mut *linear, pages).ok_or_else(|| {
                failure(ErrorKind::MemoryUnavailable, u32::MAX, u32::MAX)
            })?;
        if initialized.len() > layout.bytes()
            || !valid_read_only(read_only, initialized.len())
        {
            return Err(failure(ErrorKind::InvalidModule, u32::MAX, u32::MAX));
        }

        let bytes = linear.as_mut_slice();
        if clear {
            bytes.fill(0);
        }
        bytes[..initialized.len()].copy_from_slice(initialized);

        let mut stack = Vec::new();
        let stack_len = if with_stack { PORTABLE_STACK_BYTES } else { 0 };
        stack.try_reserve_exact(stack_len).map_err(|_| {
            failure(ErrorKind::MemoryUnavailable, u32::MAX, u32::MAX)
        })?;
        stack.resize(stack_len, 0);
        let stack_address = stack.as_ptr() as usize;

        Ok(Self {
            layout,
            linear,
            read_only: read_only.to_vec(),
            stack,
            stack_address,
        })
    }

    #[inline]
    pub(crate) const fn layout(&self) -> MemoryLayout {
        self.layout
    }

    #[inline]
    pub(crate) fn linear(&self) -> &M {
        &self.linear
    }

    #[inline]
    pub(crate) fn linear_mut(&mut self) -> &mut M {
        &mut self.linear
    }

    pub(crate) fn check_linear_identity(
        &mut self,
        function: u32,
        pc: u32,
    ) -> Result<()> {
        if self.layout.matches(&mut *self.linear) {
            return Ok(());
        }
        Err(failure(ErrorKind::MemoryUnavailable, function, pc))
    }

    pub(super) fn check_identity(
        &mut self,
        function: u32,
        pc: u32,
    ) -> Result<()> {
        self.check_linear_identity(function, pc)?;
        if self.stack.as_ptr() as usize != self.stack_address
            || self.stack.len() != PORTABLE_STACK_BYTES
        {
            return Err(failure(ErrorKind::MemoryUnavailable, function, pc));
        }
        Ok(())
    }

    pub(super) fn reset_stack(&mut self, function: u32, pc: u32) -> Result<()> {
        self.check_identity(function, pc)?;
        self.stack.fill(0);
        Ok(())
    }

    #[inline]
    pub(super) const fn linear_base(&self) -> u64 {
        polyasm::LINEAR_MEMORY_BASE as u64
    }

    #[inline]
    pub(super) const fn stack_pointer(&self) -> u64 {
        PORTABLE_STACK_BASE + PORTABLE_STACK_BYTES as u64
    }

    pub(super) fn load_little(
        &self,
        address: u64,
        len: usize,
        function: u32,
        pc: u32,
    ) -> Result<u64> {
        let bytes = self.read(address, len, function, pc)?;
        if len > mem::size_of::<u64>() {
            return Err(failure(ErrorKind::InvalidArgument, function, pc));
        }
        let mut value = [0; mem::size_of::<u64>()];
        value[..len].copy_from_slice(bytes);
        Ok(u64::from_le_bytes(value))
    }

    pub(super) fn load_big(
        &self,
        address: u64,
        len: usize,
        function: u32,
        pc: u32,
    ) -> Result<u64> {
        let bytes = self.read(address, len, function, pc)?;
        if len > mem::size_of::<u64>() {
            return Err(failure(ErrorKind::InvalidArgument, function, pc));
        }
        let mut value = [0; mem::size_of::<u64>()];
        value[mem::size_of::<u64>() - len..].copy_from_slice(bytes);
        Ok(u64::from_be_bytes(value))
    }

    pub(super) fn store_little(
        &mut self,
        address: u64,
        len: usize,
        value: u64,
        function: u32,
        pc: u32,
    ) -> Result<()> {
        if len > mem::size_of::<u64>() {
            return Err(failure(ErrorKind::InvalidArgument, function, pc));
        }
        self.write(address, len, function, pc)?
            .copy_from_slice(&value.to_le_bytes()[..len]);
        Ok(())
    }

    pub(super) fn store_big(
        &mut self,
        address: u64,
        len: usize,
        value: u64,
        function: u32,
        pc: u32,
    ) -> Result<()> {
        if len > mem::size_of::<u64>() {
            return Err(failure(ErrorKind::InvalidArgument, function, pc));
        }
        let bytes = value.to_be_bytes();
        self.write(address, len, function, pc)?
            .copy_from_slice(&bytes[mem::size_of::<u64>() - len..]);
        Ok(())
    }

    fn observe(&self) -> bool {
        self.linear.as_slice().as_ptr() as usize == self.layout.address()
            && self.linear.as_slice().len() == self.layout.bytes()
            && self.linear.is_pinned() == self.layout.is_pinned()
            && self.stack.as_ptr() as usize == self.stack_address
            && self.stack.len() == PORTABLE_STACK_BYTES
    }

    fn region(
        &self,
        address: u64,
        len: usize,
        function: u32,
        pc: u32,
    ) -> Result<Region> {
        if !self.observe() {
            return Err(failure(ErrorKind::MemoryUnavailable, function, pc));
        }
        if let Some(range) = offset_range(address, len, self.linear.len()) {
            return Ok(Region::Linear(range));
        }
        if let Some(offset) = address.checked_sub(self.linear_base())
            && let Some(range) = offset_range(offset, len, self.linear.len())
        {
            return Ok(Region::Linear(range));
        }
        if let Some(offset) = address.checked_sub(PORTABLE_STACK_BASE)
            && let Some(range) = offset_range(offset, len, self.stack.len())
        {
            return Ok(Region::Stack(range));
        }
        Err(failure(ErrorKind::MemoryOutOfBounds, function, pc))
    }
}

// SAFETY: `linear` is boxed before its identity is captured, and the wrapper
// exposes neither replacement nor resize operations for that provider.
unsafe impl<M> FixedMemory for Memory<M>
where
    M: FixedMemory,
{
    #[inline]
    fn as_slice(&self) -> &[u8] {
        self.linear.as_slice()
    }

    #[inline]
    fn as_mut_slice(&mut self) -> &mut [u8] {
        self.linear.as_mut_slice()
    }

    #[inline]
    fn is_pinned(&self) -> bool {
        self.linear.is_pinned()
    }
}

impl<M> PortableGuestMemory for Memory<M>
where
    M: FixedMemory,
{
    #[inline]
    fn linear_base_ptr(&self) -> *const u8 {
        self.linear.as_slice().as_ptr()
    }

    #[inline]
    fn linear_base_mut_ptr(&mut self) -> *mut u8 {
        self.linear.as_mut_slice().as_mut_ptr()
    }

    #[inline]
    fn len(&self) -> usize {
        self.linear.len()
    }

    fn read(
        &self,
        address: u64,
        len: usize,
        function: u32,
        pc: u32,
    ) -> Result<&[u8]> {
        match self.region(address, len, function, pc)? {
            Region::Linear(range) => Ok(&self.linear.as_slice()[range]),
            Region::Stack(range) => Ok(&self.stack[range]),
        }
    }

    fn write(
        &mut self,
        address: u64,
        len: usize,
        function: u32,
        pc: u32,
    ) -> Result<&mut [u8]> {
        match self.region(address, len, function, pc)? {
            Region::Linear(range) => {
                if self.read_only.iter().any(|item| {
                    item.start < range.end && range.start < item.end
                }) {
                    return Err(failure(
                        ErrorKind::MemoryReadOnly,
                        function,
                        pc,
                    ));
                }
                Ok(&mut self.linear.as_mut_slice()[range])
            }
            Region::Stack(range) => Ok(&mut self.stack[range]),
        }
    }
}

enum Region {
    Linear(Range<usize>),
    Stack(Range<usize>),
}

fn offset_range(
    address: u64,
    len: usize,
    bound: usize,
) -> Option<Range<usize>> {
    let start = usize::try_from(address).ok()?;
    let end = start.checked_add(len)?;
    (end <= bound).then_some(start..end)
}

fn valid_read_only(ranges: &[Range<usize>], initialized: usize) -> bool {
    let mut previous = 0;
    for range in ranges {
        if range.start > range.end
            || range.end > initialized
            || range.start < previous
        {
            return false;
        }
        previous = range.end;
    }
    true
}

#[inline]
fn failure(kind: ErrorKind, function: u32, pc: u32) -> Error {
    Error::new(kind, function, pc)
}

#[cfg(test)]
mod tests {
    extern crate alloc;

    use alloc::{vec, vec::Vec};

    use super::*;
    use crate::PAGE_SIZE;

    struct Relocating {
        active: usize,
        allocations: [Vec<u8>; 2],
    }

    // Deliberately violates `FixedMemory` to prove fail-closed identity checks.
    unsafe impl FixedMemory for Relocating {
        fn as_slice(&self) -> &[u8] {
            &self.allocations[self.active]
        }

        fn as_mut_slice(&mut self) -> &mut [u8] {
            &mut self.allocations[self.active]
        }
    }

    #[test]
    fn allocation_identity_and_explicit_endian_are_stable() {
        let mut memory =
            Memory::new([0_u8; PAGE_SIZE], 1, &[1, 2, 3, 4], &[]).unwrap();
        let base = memory.linear_base_ptr();
        assert_eq!(memory.linear_base_mut_ptr().cast_const(), base);
        memory.store_big(8, 4, 0x0102_0304, 1, 2).unwrap();
        memory.store_little(12, 4, 0x0102_0304, 1, 3).unwrap();

        assert_eq!(memory.load_big(8, 4, 1, 4).unwrap(), 0x0102_0304);
        assert_eq!(memory.load_little(12, 4, 1, 5).unwrap(), 0x0102_0304);
        assert_eq!(memory.read(8, 8, 1, 6).unwrap(), &[1, 2, 3, 4, 4, 3, 2, 1]);
        assert_eq!(memory.linear_base_ptr(), base);
        assert_eq!(
            memory.stack_pointer(),
            PORTABLE_STACK_BASE + PORTABLE_STACK_BYTES as u64
        );
        memory.check_identity(1, 7).unwrap();
    }

    #[test]
    fn rejects_out_of_bounds_read_only_and_relocated_memory() {
        let provider = Relocating {
            active: 0,
            allocations: [vec![0; PAGE_SIZE], vec![0; PAGE_SIZE]],
        };
        let read_only = 1..3;
        let mut memory = Memory::new(
            provider,
            1,
            &[1, 2, 3, 4],
            core::slice::from_ref(&read_only),
        )
        .unwrap();

        assert_eq!(
            memory.write(1, 1, 4, 5).unwrap_err().kind(),
            ErrorKind::MemoryReadOnly
        );
        assert_eq!(
            memory.read(PAGE_SIZE as u64, 1, 4, 6).unwrap_err().kind(),
            ErrorKind::MemoryOutOfBounds
        );
        memory.linear.active = 1;
        assert_eq!(
            memory.read(0, 1, 4, 7).unwrap_err().kind(),
            ErrorKind::MemoryUnavailable
        );
    }
}
