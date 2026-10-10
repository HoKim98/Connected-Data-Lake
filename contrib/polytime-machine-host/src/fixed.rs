//! The fixed guest allocation every executable instance is placed in.
//!
//! An instance keeps its linear memory in place at one size: it captures one
//! allocation's address and byte length once and stops every later use that
//! finds anything other than exactly that allocation. This module holds the
//! trait a provider implements and the capture that judges it.

use ::polyasm_format::limits::MAX_MEMORY_BYTES;
use ::polyasm_format::syscall::PointerWidth;
use ::wasm_direct_core::primitive::{BigPrimitive, Primitive};

use crate::global::linear_memory_base;
pub use ::polytime_core::geometry::guest_page_bytes;

/// A linear guest-memory provider whose allocation keeps its size and place.
///
/// # Safety
///
/// Implementations must expose the same non-empty allocation, base address,
/// and byte length through both slice methods for the complete lifetime of the
/// value, and must keep that allocation at its size and place: zero growth,
/// shrinking, replacement or reallocation. If [`FixedMemory::is_pinned`]
/// returns true, the complete allocation must be prefaulted and locked against
/// paging.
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
    /// The provider reserves the address budget selected for the guest's
    /// pointer ABI by `polytime_core::geometry::guest_address_bytes_for`.
    /// The linear extent begins at offset zero and the private stack sits at
    /// its own guest offset. The compiled lane then resolves a guest address
    /// by addition alone. A provider reporting true must own that complete
    /// reservation for the lifetime of the allocation.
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
// fixed when it is made; moving the box moves the pointer and leaves the bytes
// in place, and every method of `Box<[u8]>` keeps the length it points at.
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

// SAFETY: an array has a compile-time length, and moving the mutable reference
// leaves the referenced array in place at its size.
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
// while the provider's own safety terms preserve its allocation identity.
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
    pointer_width: PointerWidth,
}

impl MemoryLayout {
    /// Captures a fixed allocation that exactly matches `pages` PolyASM pages.
    pub fn capture(
        memory: &mut (impl FixedMemory + ?Sized),
        pages: u32,
    ) -> Option<Self> {
        Self::capture_for_width(memory, pages, PointerWidth::Bits32)
    }

    /// Captures a fixed extent under the guest's pointer ABI.
    ///
    /// The page count stays a wire-size `u32`; its byte product is retained
    /// as `usize`, so PolyASM64 extents above four gigabytes keep their full
    /// address and length throughout the host memory path.
    pub fn capture_for_width(
        memory: &mut (impl FixedMemory + ?Sized),
        pages: u32,
        pointer_width: PointerWidth,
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
            pointer_width,
        })
    }

    /// Returns the guest pointer ABI captured with this extent.
    #[inline]
    pub const fn pointer_width(self) -> PointerWidth {
        self.pointer_width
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
    /// the kernel answered and the wire format names none: until something
    /// maps, there is no address for a guest to be interpreted against. It
    /// stands as a method in place of a `const fn` for exactly that reason:
    /// the answer is a property of this process, outside what a build fixes.
    #[inline]
    pub fn virtual_address(self) -> Option<usize> {
        linear_memory_base()
    }
}

/// Returns the byte length `pages` PolyASM guest pages occupy.
///
/// An empty memory and one larger than the wire format admits both stop
/// here, well before the allocation that would follow.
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

/// A sparse Linux mapping for a fixed PolyASM guest extent.
///
/// The mapping reserves the whole pointer-width address budget and admits
/// only the declared linear pages. Anonymous pages remain physically sparse
/// until guest code writes them. The private stack is admitted separately by
/// `portable::memory::Memory` at its guest address.
#[cfg(target_os = "linux")]
pub struct SparseGuestMemory {
    mapping: crate::sys::linux::virtual_memory::GuestMapping,
    linear_bytes: usize,
}

#[cfg(target_os = "linux")]
impl SparseGuestMemory {
    /// Reserves the address budget and admits a fixed linear extent.
    pub fn map(
        pages: u32,
        width: PointerWidth,
    ) -> ::wasm_direct_core::result::Result<Self> {
        use ::wasm_direct_core::error::{Error, ErrorKind};

        let invalid = || Error::from_kind(ErrorKind::InvalidInput);
        let linear_bytes = memory_len(pages).ok_or_else(invalid)?;
        if !::polytime_core::geometry::max_memory_pages_for(width)
            .is_some_and(|maximum| pages <= maximum)
        {
            return Err(invalid());
        }
        let reserved_bytes =
            ::polytime_core::geometry::guest_address_bytes_for(width)
                .try_to_usize()
                .ok_or_else(invalid)?;
        let mapping = crate::sys::linux::virtual_memory::GuestMapping::map(
            reserved_bytes,
        )?;
        // SAFETY: the mapping owns the full reservation; `linear_bytes` is
        // page-aligned and ends below this ABI's private stack.
        unsafe {
            crate::sys::linux::virtual_memory::commit_at(
                mapping.base(),
                linear_bytes,
            )?
        };
        Ok(Self {
            mapping,
            linear_bytes,
        })
    }

    /// Returns the complete reserved virtual address budget.
    #[inline]
    pub fn reserved_bytes(&self) -> usize {
        self.mapping.len()
    }
}

// SAFETY: `GuestMapping` owns a stable, live reservation. Its admitted linear
// window has a fixed base and length; moving this wrapper moves only metadata.
#[cfg(target_os = "linux")]
unsafe impl FixedMemory for SparseGuestMemory {
    #[inline]
    fn as_slice(&self) -> &[u8] {
        // SAFETY: `map` admitted this entire anonymous linear extent, and
        // this shared borrow outlives no mapping owned by `self`.
        unsafe {
            ::core::slice::from_raw_parts(
                self.mapping.base(),
                self.linear_bytes,
            )
        }
    }

    #[inline]
    fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: `map` admitted this entire anonymous linear extent. The
        // unique borrow of `self` gives this slice exclusive access.
        unsafe {
            ::core::slice::from_raw_parts_mut(
                self.mapping.base(),
                self.linear_bytes,
            )
        }
    }

    #[inline]
    fn is_reserved(&self) -> bool {
        true
    }
}
