//! The fixed guest allocation every executable instance is placed in.
//!
//! An instance never grows or moves its linear memory: it captures one
//! allocation's address and byte length once and refuses every later use that
//! does not still find exactly that allocation. This module holds the trait a
//! provider implements and the capture that judges it.

use ::polyasm_format::limits::MAX_MEMORY_BYTES;
use ::wasm_direct_core::primitive::{BigPrimitive, Primitive};

use crate::global::linear_memory_base;
pub use ::polytime_core::geometry::guest_page_bytes;

/// A linear guest-memory provider whose allocation cannot grow or move.
///
/// # Safety
///
/// Implementations must expose the same non-empty allocation, base address,
/// and byte length through both slice methods for the complete lifetime of the
/// value. They must not grow, shrink, replace, or reallocate that allocation.
/// If [`FixedMemory::is_pinned`] returns true, the complete allocation must be
/// prefaulted, locked against paging.
pub unsafe trait FixedMemory {
    /// Returns the complete fixed allocation.
    fn as_slice(&self) -> &[u8];

    /// Returns the complete mutable fixed allocation.
    fn as_mut_slice(&mut self) -> &mut [u8];

    /// Returns whether every page is locked against paging.
    #[inline]
    fn is_pinned(&self) -> bool {
        false
    }

    /// Returns whether this allocation is the head of one reservation of the
    /// whole PolyASM guest address space.
    ///
    /// A guest address is thirty-two bits wide, so an allocation that begins
    /// one four-gigabyte reservation holds every address the guest can name:
    /// the linear extent at offset zero and the private stack at its own
    /// offset, with the rest of the reservation unreadable. That is what lets
    /// the compiled lane resolve a guest address by addition alone.
    #[inline]
    fn is_reserved(&self) -> bool {
        false
    }

    /// Returns whether the fixed allocation is empty.
    #[inline]
    fn is_empty(&self) -> bool {
        self.as_slice().is_empty()
    }

    /// Returns the fixed allocation size in bytes.
    #[inline]
    fn len(&self) -> usize {
        self.as_slice().len()
    }
}

// SAFETY: a boxed slice owns one heap allocation whose address and length are
// fixed when it is made; moving the box moves the pointer and never the bytes,
// and no method of `Box<[u8]>` can grow or shrink what it points at.
unsafe impl FixedMemory for ::alloc::boxed::Box<[u8]> {
    #[inline]
    fn as_slice(&self) -> &[u8] {
        self
    }

    #[inline]
    fn as_mut_slice(&mut self) -> &mut [u8] {
        self
    }
}

// SAFETY: an array has a compile-time length and moving the mutable reference
// cannot move, replace, or resize the referenced array.
unsafe impl<const N: usize> FixedMemory for [u8; N] {
    #[inline]
    fn as_slice(&self) -> &[u8] {
        self
    }

    #[inline]
    fn as_mut_slice(&mut self) -> &mut [u8] {
        self
    }
}

// SAFETY: a slice fixes its address and length for the lifetime of the borrow.
unsafe impl FixedMemory for [u8] {
    #[inline]
    fn as_slice(&self) -> &[u8] {
        self
    }

    #[inline]
    fn as_mut_slice(&mut self) -> &mut [u8] {
        self
    }
}

// SAFETY: the exclusive borrow prevents replacing or resizing the provider,
// while the provider's own contract preserves its allocation identity.
unsafe impl<T> FixedMemory for &mut T
where
    T: FixedMemory + ?Sized,
{
    #[inline]
    fn as_slice(&self) -> &[u8] {
        T::as_slice(&**self)
    }

    #[inline]
    fn as_mut_slice(&mut self) -> &mut [u8] {
        T::as_mut_slice(&mut **self)
    }

    #[inline]
    fn is_pinned(&self) -> bool {
        T::is_pinned(&**self)
    }

    #[inline]
    fn is_reserved(&self) -> bool {
        T::is_reserved(&**self)
    }
}

/// Backwards-compatible name for [`FixedMemory`].
pub use FixedMemory as GuestMemory;

/// Captured page count and allocation identity for one executable instance.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct MemoryLayout {
    address: usize,
    bytes: usize,
    pages: u32,
    pinned: bool,
    reserved: bool,
}

impl MemoryLayout {
    /// Captures a fixed allocation that exactly matches `pages` PolyASM pages.
    pub fn capture(
        memory: &mut (impl FixedMemory + ?Sized),
        pages: u32,
    ) -> Option<Self> {
        let expected = memory_len(pages)?;
        let (address, bytes, pinned, reserved) = observe(memory)?;
        if bytes != expected {
            return None;
        }
        Some(Self {
            address,
            bytes,
            pages,
            pinned,
            reserved,
        })
    }

    /// Returns the immutable base address retained by the executable instance.
    #[inline]
    pub const fn address(self) -> usize {
        self.address
    }

    /// Returns the exact allocation size in bytes.
    #[inline]
    pub const fn bytes(self) -> usize {
        self.bytes
    }

    /// Returns whether all backing pages are locked before capture.
    #[inline]
    pub const fn is_pinned(self) -> bool {
        self.pinned
    }

    /// Returns whether this allocation heads a guest address-space
    /// reservation.
    #[inline]
    pub const fn is_reserved(self) -> bool {
        self.reserved
    }

    /// Checks that an allocation still has the captured address and size.
    #[inline]
    pub fn matches(self, memory: &mut (impl FixedMemory + ?Sized)) -> bool {
        observe(memory)
            == Some((self.address, self.bytes, self.pinned, self.reserved))
    }

    /// Returns the exact allocation size in PolyASM pages.
    #[inline]
    pub const fn pages(self) -> u32 {
        self.pages
    }

    /// Returns the stable address interpreted by guest memory operations.
    ///
    /// Nothing before a reservation is made, because the address is the one
    /// the kernel answered and not one the wire format named: until something
    /// maps, there is no address for a guest to be interpreted against. It
    /// stands as a method and no `const fn` for exactly that reason: the
    /// answer is a property of this process and not of this build.
    #[inline]
    pub fn virtual_address(self) -> Option<usize> {
        linear_memory_base()
    }
}

/// Returns the byte length `pages` PolyASM guest pages occupy.
///
/// An empty memory and one larger than the wire format admits are both
/// refused here, well before the allocation that would follow.
fn memory_len(pages: u32) -> Option<usize> {
    if pages == 0 {
        return None;
    }
    let bytes =
        u64::from(pages).checked_mul(u64::from_usize(guest_page_bytes()))?;
    if bytes > MAX_MEMORY_BYTES {
        return None;
    }
    bytes.try_to_usize()
}

fn observe(
    memory: &mut (impl FixedMemory + ?Sized),
) -> Option<(usize, usize, bool, bool)> {
    let read = memory.as_slice();
    let read_address = read.as_ptr().addr();
    let read_len = read.len();
    let write = memory.as_mut_slice();
    if write.as_mut_ptr().addr() != read_address || write.len() != read_len {
        return None;
    }
    let pinned = memory.is_pinned();
    if pinned && Some(read_address) != linear_memory_base() {
        return None;
    }
    Some((read_address, read_len, pinned, memory.is_reserved()))
}
