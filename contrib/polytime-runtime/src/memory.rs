extern crate alloc;

use core::slice;
#[cfg(test)]
use core::{
    mem,
    ops::Range,
    sync::atomic::{AtomicBool, Ordering},
};

#[cfg(test)]
use polyasm::{ByteOrder, Opcode};
#[cfg(test)]
use wasm_direct_core::atomic::AccessMode;

pub use polyasm::{LINEAR_MEMORY_BASE, PAGE_SIZE};
use wasm_direct_core::buf::Buf;

use crate::error::{Error, ErrorKind, Result};
pub use crate::fixed::{FixedMemory, GuestMemory, MemoryLayout};
::polyasm_format::polyasm_supported_host! { all(feature = "host-pinned-memory")
    use crate::virtual_memory::VirtualMemory;
}

#[cfg(test)]
static DEFAULT_MEMORY_TEST_LOCK: AtomicBool = AtomicBool::new(false);

/// Held for as long as a test may observe the process-wide guest reservation.
///
/// [`DefaultMemory`] is pinned at one fixed virtual address, so two tests that
/// take it at once do not get two memories -- the second reservation fails, or
/// worse, succeeds against a mapping the first still owns. Rust runs tests in
/// threads of one process, so the exclusion has to live here rather than in the
/// harness.
#[cfg(test)]
pub(crate) struct DefaultMemoryTestGuard;

/// Takes that exclusion, spinning rather than blocking.
///
/// A spin is right because the critical section is one reservation and one
/// unmap: parking a thread costs more than the wait, and `no_std` here has no
/// parking primitive to reach for anyway.
#[cfg(test)]
pub(crate) fn lock_default_memory() -> DefaultMemoryTestGuard {
    while DEFAULT_MEMORY_TEST_LOCK
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        ::core::hint::spin_loop();
    }
    DefaultMemoryTestGuard
}

#[cfg(test)]
impl Drop for DefaultMemoryTestGuard {
    /// Releases the exclusion on the way out of the test, including a panicking
    /// one, so a single failing test does not turn every later test into a
    /// reservation failure.
    #[inline]
    fn drop(&mut self) {
        DEFAULT_MEMORY_TEST_LOCK.store(false, Ordering::Release);
    }
}

/// Fixed-size guest memory taken from one guest address-space reservation.
///
/// A PolyASM guest address is thirty-two bits wide, so the whole space one
/// guest can name fits in a four-gigabyte reservation. Taking the linear
/// extent from the head of one leaves the private stack's own guest address
/// inside the same reservation, which is what lets the compiled lane resolve
/// every guest address by adding it to a single base. Where no reservation is
/// available the extent is an ordinary allocation and only the switch loop can
/// run the guest.
#[derive(Debug)]
pub struct LinearMemory {
    capacity: usize,
    store: crate::virtual_memory::VirtualMemory,
}

impl LinearMemory {
    /// Allocates exactly `pages` PolyASM virtual pages.
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "new_linear_memory",
        level = tracing::Level::INFO,
        skip(),
    ))]
    #[inline]
    pub fn new(pages: u32) -> Option<Self> {
        Self::reserved(memory_len(pages)?)
    }

    /// Takes the whole guest address space at [`LINEAR_MEMORY_BASE`] and admits
    /// `capacity` bytes at its head.
    ///
    /// The reservation covers the full 32-bit space rather than just the linear
    /// extent because the private stack's guest address lives at the top of
    /// that same space. Reserving only the extent would leave the rest
    /// available to an unrelated mapping, and the compiled lane -- which
    /// resolves a guest address by adding it to one base and lets the
    /// hardware refuse everything else -- would then reach a stranger's
    /// memory instead of trapping.
    ///
    /// The parameter is bytes rather than pages because [`memory_len`] has
    /// already refused the page counts a guest may not declare; the only
    /// check left is the one against the reservation's own size.
    fn reserved(capacity: usize) -> Option<Self> {
        let bytes = ::polytime_portable::portable::memory::GUEST_ADDRESS_BYTES;
        if capacity > bytes {
            return None;
        }
        let fixed =
            ::core::ptr::without_provenance_mut::<u8>(LINEAR_MEMORY_BASE);
        let reservation =
            crate::virtual_memory::reserve_at(fixed, bytes).ok()?;
        let base = reservation.as_ptr().cast_mut().cast::<u8>();
        // SAFETY: the window opens the reservation just taken, at its own
        // base, and is no larger than it.
        unsafe { crate::virtual_memory::commit_at(base, capacity) }.ok()?;
        Some(Self {
            capacity,
            store: reservation,
        })
    }

    /// The reservation's base, typed for byte arithmetic.
    ///
    /// Read back out of the reservation on each use rather than cached beside
    /// `capacity`, so that the reservation stays the single owner of the
    /// address the two slice views and `Drop` all have to agree on.
    #[inline]
    fn base(&self) -> *mut u8 {
        self.store.as_ptr().cast_mut().cast()
    }
}

// SAFETY: construction performs the only allocation, the type exposes no
// operation that can replace, resize, or reserve it, and the committed window
// of a reservation is initialized before it is handed out.
unsafe impl FixedMemory for LinearMemory {
    /// Exposes only the admitted prefix, never the whole reservation.
    ///
    /// The reservation is four gigabytes wide so that guest addresses resolve
    /// by addition, but only `capacity` bytes were ever committed. Handing
    /// out the reservation's length would hand out unmapped pages, so the
    /// guest's declared page count is what bounds the slice.
    #[inline]
    fn as_slice(&self) -> &[u8] {
        // SAFETY: the window is committed and zeroed for its whole length.
        unsafe { slice::from_raw_parts(self.base(), self.capacity) }
    }

    /// The same admitted prefix under an exclusive borrow.
    ///
    /// Bounded by `capacity` for the same reason as the shared view: the pages
    /// past it are reserved address space, not memory.
    #[inline]
    fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: as the shared borrow, and this borrow is exclusive.
        unsafe { slice::from_raw_parts_mut(self.base(), self.capacity) }
    }

    /// Answers `true` unconditionally because there is no `LinearMemory` that
    /// reached a caller without the reservation -- construction takes it or
    /// returns `None`.
    ///
    /// The compiled lane reads this to decide it may resolve a guest address by
    /// adding it to a single base, so the answer being a constant is the point:
    /// a runtime test would have no false case to find.
    #[inline]
    fn is_reserved(&self) -> bool {
        true
    }
}

::polyasm_format::polyasm_supported_host! { all(feature = "host-pinned-memory")
    /// Fixed-virtual-address, page-backed guest memory for hosted execution.
    ///
    /// The whole guest address space is reserved rather than only the linear
    /// extent. A PolyASM guest address is a 32-bit quantity -- the private
    /// stack ends at `0xffff_0000` and the second spelling of a linear cell
    /// only sets one high bit -- so one four-gigabyte reservation at
    /// [`LINEAR_MEMORY_BASE`] covers every address a guest can name. What the
    /// guest owns is admitted inside it and everything else stays unreadable,
    /// which is what lets the compiled lane resolve a guest address by adding
    /// it to the base and leave the refusal to the hardware.
    #[derive(Debug)]
    pub struct PinnedMemory {
        capacity: usize,
        reservation: VirtualMemory,
    }
}

::polyasm_format::polyasm_supported_host! { all(feature = "host-pinned-memory")
    impl PinnedMemory {
        /// Reserves the guest address space and admits `pages` of it.
        pub fn new(pages: u32) -> ::wasm_direct_core::result::Result<Self> {
            let capacity = memory_len(pages).ok_or_else(|| {
                ::wasm_direct_core::error::Error::from_kind(
                    ::wasm_direct_core::error::ErrorKind::InvalidInput,
                )
            })?;
            let addr =
                ::core::ptr::without_provenance_mut::<u8>(LINEAR_MEMORY_BASE);
            let reservation = crate::virtual_memory::reserve_at(
                addr,
                ::polytime_portable::portable::memory::GUEST_ADDRESS_BYTES,
            )?;
            // SAFETY: the window opens the reservation just taken, at its own
            // base, and the guest's declared extent is never larger than it.
            unsafe {
                crate::virtual_memory::commit_at(addr, capacity)
            }?;
            // SAFETY: the same window, now readable and writable.
            unsafe {
                crate::virtual_memory::lock_at(addr, capacity)
            }?;
            Ok(Self { capacity, reservation })
        }
    }
}

::polyasm_format::polyasm_supported_host! { all(feature = "host-pinned-memory")
    // SAFETY: `VirtualMemory` owns one immutable-length mapping until drop and
    // `pinned_at` additionally fixes and locks its virtual pages.
    unsafe impl FixedMemory for PinnedMemory {
        /// The admitted, locked prefix of the guest address space.
        ///
        /// `PinnedMemory::new` commits and then locks exactly `capacity` bytes; the
        /// rest of the reservation exists to deny addresses, not to be read. Widening
        /// this to the reservation would expose pages the constructor deliberately left
        /// unmapped.
        fn as_slice(&self) -> &[u8] {
            // SAFETY: `PinnedMemory::new` admitted and locked exactly this
            // prefix of the reservation it holds.
            unsafe {
                slice::from_raw_parts(
                    self.reservation.as_ptr().cast(),
                    self.capacity,
                )
            }
        }

        /// The same locked prefix under an exclusive borrow, bounded identically.
        fn as_mut_slice(&mut self) -> &mut [u8] {
            // SAFETY: This exclusive borrow owns the admitted prefix.
            unsafe {
                slice::from_raw_parts_mut(
                    self.reservation.as_ptr().cast_mut().cast(),
                    self.capacity,
                )
            }
        }

        /// Answers `true` because construction locks the admitted window or fails.
        ///
        /// This is the distinction from [`LinearMemory`], which reserves at the same
        /// fixed address but does not lock: a caller that needs the pages to stay
        /// resident -- device DMA into guest memory, for one -- reads this rather than
        /// the type name.
        #[inline]
        fn is_pinned(&self) -> bool {
            true
        }

        /// Answers `true` for the same reason as the pinned answer above: the
        /// reservation at [`LINEAR_MEMORY_BASE`] is taken during construction or
        /// construction fails.
        #[inline]
        fn is_reserved(&self) -> bool {
            true
        }
    }
}

::polyasm_format::polyasm_supported_host! { all(feature = "host-pinned-memory")
    /// The memory implementation the switch loop is instantiated over.
    pub type DefaultMemory = PinnedMemory;
}

::polyasm_format::polyasm_supported_host! { not(feature = "host-pinned-memory")
    /// The memory implementation the switch loop is instantiated over.
    pub type DefaultMemory = LinearMemory;
}

/// Builds the memory the switch loop is instantiated over, and refuses one that
/// did not land where the compiled lane assumes it did.
///
/// The pinned build re-reads the captured layout instead of trusting the
/// constructor. The lane resolves every guest address by adding it to
/// [`LINEAR_MEMORY_BASE`], so a mapping that succeeded at some other address,
/// or one the host declined to lock, is not a slower memory but a wrong one.
/// Turning that into `MemoryUnavailable` here makes it an instantiation
/// failure instead of a wild access much later, with nothing left to point at
/// the cause.
pub(crate) fn default_memory(pages: u32) -> Result<DefaultMemory> {
    ::polyasm_format::polyasm_supported_host! { all(feature = "host-pinned-memory")
        {
            let mut memory = PinnedMemory::new(pages).map_err(|_| {
                Error::new(ErrorKind::MemoryUnavailable, u32::MAX, u32::MAX)
            })?;
            let layout =
                MemoryLayout::capture(&mut memory, pages).ok_or_else(|| {
                    Error::new(ErrorKind::MemoryUnavailable, u32::MAX, u32::MAX)
                })?;
            if !layout.is_pinned() || layout.address() != LINEAR_MEMORY_BASE {
                return Err(Error::new(
                    ErrorKind::MemoryUnavailable,
                    u32::MAX,
                    u32::MAX,
                ));
            }
            Ok(memory)
        }
    }
    ::polyasm_format::polyasm_supported_host! { not(feature = "host-pinned-memory")
        {
            let mut memory = LinearMemory::new(pages).ok_or_else(|| {
                Error::new(ErrorKind::MemoryUnavailable, u32::MAX, u32::MAX)
            })?;
            MemoryLayout::capture(&mut memory, pages).ok_or_else(|| {
                Error::new(ErrorKind::MemoryUnavailable, u32::MAX, u32::MAX)
            })?;
            Ok(memory)
        }
    }
}

/// Converts a guest page count to bytes, refusing the counts a guest may not
/// declare.
///
/// Zero is refused because a memory with no pages has no base for the lane to
/// resolve against. The upper bound is `polyasm::limits::MAX_MEMORY_PAGES`
/// rather than a number chosen here, so that every memory implementation
/// rejects exactly the page counts the spec rejects. The multiply is checked so
/// that a 32-bit host answers `None` instead of a wrapped length.
pub(crate) fn memory_len(pages: u32) -> Option<usize> {
    if pages == 0 || pages > ::polyasm::limits::MAX_MEMORY_PAGES {
        return None;
    }
    (pages as usize).checked_mul(PAGE_SIZE)
}

/// Where a guest access came from, so a refusal names the instruction and not
/// only the address.
///
/// The two halves travel as one value because every fallible access in this
/// module needs both and neither is meaningful alone; as separate `u32`
/// parameters they are trivially swappable at a call site and the swap is
/// invisible until someone reads an error report.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct AccessLocation {
    function: u32,
    pc: u32,
}

impl AccessLocation {
    /// The only way to build one, since the fields are private.
    ///
    /// `const` so that a caller with literal coordinates -- the tests, mostly
    /// -- pays nothing to name a location.
    #[inline]
    pub(crate) const fn new(function: u32, pc: u32) -> Self {
        Self { function, pc }
    }
}

/// Reads `len` bytes at a guest address in the requested byte order.
///
/// Under `#[cfg(test)]` because the shipping lanes load through their own
/// compiled or interpreted paths; this is the reference those are compared
/// against, so it is written to be obviously right rather than fast.
///
/// A width wider than `u64` answers `InvalidArgument` rather than a bounds
/// error: no PolyASM load opcode names one, so reaching that arm means the
/// caller is wrong, not the guest, and the two must not be reported alike.
#[cfg(test)]
pub(crate) fn load(
    memory: &impl GuestMemory,
    address: u64,
    len: usize,
    order: ByteOrder,
    location: AccessLocation,
) -> Result<u64> {
    let AccessLocation { function, pc } = location;
    if len > mem::size_of::<u64>() {
        return Err(Error::new(ErrorKind::InvalidArgument, function, pc));
    }
    let range = range(memory, address, len, function, pc)?;
    let bytes = &memory.as_slice()[range];
    let mut value = [0; mem::size_of::<u64>()];
    Ok(match order {
        ByteOrder::Little => {
            value[..len].copy_from_slice(bytes);
            u64::from_le_bytes(value)
        }
        ByteOrder::Big => {
            value[mem::size_of::<u64>() - len..].copy_from_slice(bytes);
            u64::from_be_bytes(value)
        }
    })
}

/// The read-modify-write an atomic opcode asks for, held apart from the width
/// and the byte order it asks for it in.
///
/// Splitting the three is what lets one implementation cover every atomic
/// opcode: `AtomicAddLittle` and `AtomicAddBig` fold onto the same operation
/// with the order passed beside it, so adding a width or an order does not
/// multiply the arms here.
///
/// `CompareExchange` carries its `expected` value because it is the one
/// operation whose outcome depends on the previous contents, and it is gated
/// because only the graph compiler and the tests can emit it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum AtomicOperation {
    Add,
    And,
    Or,
    Xor,
    Exchange,
    #[cfg(any(test, feature = "compiler-graph"))]
    CompareExchange {
        expected: u64,
    },
    Load,
    Store,
}

#[cfg(test)]
impl AtomicOperation {
    /// The opcode half of that split.
    ///
    /// Total, with `None` for everything unmapped, so that an atomic opcode
    /// added to the spec and forgotten here fails the test that reaches it
    /// instead of being quietly executed as some other operation.
    pub(crate) const fn from_opcode(opcode: Opcode) -> Option<Self> {
        match opcode {
            Opcode::AtomicAddLittle | Opcode::AtomicAddBig => Some(Self::Add),
            Opcode::AtomicAndLittle | Opcode::AtomicAndBig => Some(Self::And),
            Opcode::AtomicOrLittle | Opcode::AtomicOrBig => Some(Self::Or),
            Opcode::AtomicXorLittle | Opcode::AtomicXorBig => Some(Self::Xor),
            Opcode::AtomicExchangeLittle | Opcode::AtomicExchangeBig => {
                Some(Self::Exchange)
            }
            Opcode::AtomicLoadLittle | Opcode::AtomicLoadBig => {
                Some(Self::Load)
            }
            Opcode::AtomicStoreLittle | Opcode::AtomicStoreBig => {
                Some(Self::Store)
            }
            _ => None,
        }
    }
}

/// The reference read-modify-write the compiled and interpreted atomic paths
/// are held to.
///
/// Two alignment checks, and the difference between them is the whole point.
/// The guest address is checked first and a straddling access is
/// `MemoryOutOfBounds`, because that verdict must not depend on where the host
/// placed the allocation. The host pointer is checked second and reports
/// `MemoryUnavailable`, because a base too coarse to carry a width the guest
/// legally named is a memory this host cannot provide -- not a guest error.
///
/// Loads and stores route to a single access and everything else to a
/// read-modify-write, so the update closure never has to invent a previous
/// value for an operation that does not observe one. That dispatch is also
/// why the read-modify-write path can treat a load or a store as unreachable.
/// An atomic store observes no previous value at all, so the value it reports
/// is zero rather than whatever happened to be there.
#[cfg(test)]
pub(crate) fn atomic(
    memory: &mut impl GuestMemory,
    address: u64,
    len: usize,
    value: u64,
    operation: AtomicOperation,
    order: ByteOrder,
    location: AccessLocation,
) -> Result<u64> {
    let AccessLocation { function, pc } = location;
    if !address.is_multiple_of(len as u64) {
        return Err(Error::new(ErrorKind::MemoryOutOfBounds, function, pc));
    }
    let range = range(memory, address, len, function, pc)?;
    let ptr = memory.as_mut_slice()[range].as_mut_ptr();
    if !(ptr as usize).is_multiple_of(len) {
        return Err(Error::new(ErrorKind::MemoryUnavailable, function, pc));
    }

    macro_rules! single {
        ($primitive:ty) => {{
            match operation {
                AtomicOperation::Load => {
                    // SAFETY: `range` proves validity, the alignment was
                    // checked, and every atomic opcode path uses the same
                    // atomic discipline.
                    let encoded = unsafe {
                        ::wasm_direct_core::atomic::load::<
                            { AccessMode::AtomicSeqCst },
                            $primitive,
                        >(ptr.cast())
                    };
                    Ok(match order {
                        ByteOrder::Little => {
                            <$primitive>::from_le(encoded) as u64
                        }
                        ByteOrder::Big => <$primitive>::from_be(encoded) as u64,
                    })
                }
                _ => {
                    let value = value as $primitive;
                    let encoded = match order {
                        ByteOrder::Little => value.to_le(),
                        ByteOrder::Big => value.to_be(),
                    };
                    // SAFETY: identical to the atomic load above, and `range`
                    // also proves the location is writable.
                    unsafe {
                        ::wasm_direct_core::atomic::store::<
                            { AccessMode::AtomicSeqCst },
                            $primitive,
                        >(ptr.cast(), encoded)
                    };
                    Ok(0)
                }
            }
        }};
    }

    macro_rules! update {
        ($primitive:ty) => {{
            let value = value as $primitive;
            // SAFETY: `range` proves validity, the alignment was checked, and
            // every atomic opcode path uses the same atomic discipline.
            match unsafe {
                ::wasm_direct_core::atomic::update::<
                    { AccessMode::AtomicSeqCst },
                    $primitive,
                    _,
                >(ptr.cast(), |encoded_previous| {
                    let previous = match order {
                        ByteOrder::Little => {
                            <$primitive>::from_le(encoded_previous)
                        }
                        ByteOrder::Big => {
                            <$primitive>::from_be(encoded_previous)
                        }
                    };
                    let next = match operation {
                        AtomicOperation::Add => previous.wrapping_add(value),
                        AtomicOperation::And => previous & value,
                        AtomicOperation::Or => previous | value,
                        AtomicOperation::Xor => previous ^ value,
                        AtomicOperation::Exchange => value,
                        #[cfg(any(test, feature = "compiler-graph"))]
                        AtomicOperation::CompareExchange { expected }
                            if previous as u64 == expected =>
                        {
                            value
                        }
                        #[cfg(any(test, feature = "compiler-graph"))]
                        AtomicOperation::CompareExchange { .. } => return None,
                        AtomicOperation::Load | AtomicOperation::Store => {
                            return None;
                        }
                    };
                    Some(match order {
                        ByteOrder::Little => next.to_le(),
                        ByteOrder::Big => next.to_be(),
                    })
                })
            } {
                Ok(previous) => Ok(match order {
                    ByteOrder::Little => <$primitive>::from_le(previous) as u64,
                    ByteOrder::Big => <$primitive>::from_be(previous) as u64,
                }),
                #[cfg(any(test, feature = "compiler-graph"))]
                Err(previous)
                    if matches!(
                        operation,
                        AtomicOperation::CompareExchange { .. }
                    ) =>
                {
                    Ok(match order {
                        ByteOrder::Little => {
                            <$primitive>::from_le(previous) as u64
                        }
                        ByteOrder::Big => {
                            <$primitive>::from_be(previous) as u64
                        }
                    })
                }
                Err(_) => Err(Error::new(ErrorKind::Trap, function, pc)),
            }
        }};
    }

    match (operation, len) {
        (AtomicOperation::Load | AtomicOperation::Store, 4) => single!(u32),
        (AtomicOperation::Load | AtomicOperation::Store, 8) => single!(u64),
        (_, 4) => update!(u32),
        (_, 8) => update!(u64),
        _ => Err(Error::new(ErrorKind::InvalidArgument, function, pc)),
    }
}

/// The reference store, and the mirror of [`load`].
///
/// A narrow big-endian store takes the tail of the eight-byte encoding and a
/// little-endian one the head; that asymmetry is what makes a narrow store and
/// a narrow load of the same value agree in both orders. Under
/// `#[cfg(test)]` for the same reason as [`load`].
#[cfg(test)]
pub(crate) fn store(
    memory: &mut impl GuestMemory,
    address: u64,
    len: usize,
    value: u64,
    order: ByteOrder,
    location: AccessLocation,
) -> Result<()> {
    let AccessLocation { function, pc } = location;
    if len > mem::size_of::<u64>() {
        return Err(Error::new(ErrorKind::InvalidArgument, function, pc));
    }
    let range = range(memory, address, len, function, pc)?;
    let bytes = match order {
        ByteOrder::Little => value.to_le_bytes(),
        ByteOrder::Big => value.to_be_bytes(),
    };
    let bytes = match order {
        ByteOrder::Little => &bytes[..len],
        ByteOrder::Big => &bytes[mem::size_of::<u64>() - len..],
    };
    memory.as_mut_slice()[range].copy_from_slice(bytes);
    Ok(())
}

/// Turns a guest address and a width into a host slice range, or the bounds
/// error.
///
/// The `usize` conversion is fallible and kept separate from the end check
/// because a guest address is 64 bits at this boundary while a host index need
/// not be: on a 32-bit host an address above `usize::MAX` is out of bounds, not
/// a wrapped small index. Both failures report the same `MemoryOutOfBounds` at
/// the same instruction, so the guest cannot read the host's word size out of
/// the error it gets back.
#[cfg(test)]
fn range(
    memory: &impl GuestMemory,
    address: u64,
    len: usize,
    function: u32,
    pc: u32,
) -> Result<Range<usize>> {
    let start = usize::try_from(address)
        .map_err(|_| Error::new(ErrorKind::MemoryOutOfBounds, function, pc))?;
    let end = start
        .checked_add(len)
        .filter(|end| *end <= memory.len())
        .ok_or_else(|| {
            Error::new(ErrorKind::MemoryOutOfBounds, function, pc)
        })?;
    Ok(start..end)
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::*;

    /// The widest indivisible width, and therefore the alignment a base must
    /// carry before any atomic can be performed on it.
    const ATOMIC_ALIGNMENT: usize = mem::size_of::<u64>();

    /// Places the guest base at a chosen residue of `ATOMIC_ALIGNMENT`, which
    /// is the one thing an atomic's outcome must never depend on.
    struct Skewed {
        bytes: Vec<u8>,
        skew: usize,
    }

    impl Skewed {
        /// Allocates a buffer one alignment wider than a page and picks the
        /// offset whose host address has the requested residue.
        ///
        /// Over-allocating is the only portable way to get a chosen
        /// misalignment: the allocator's own base is not controllable,
        /// so the skew is computed from it after the fact.
        fn new(residue: usize) -> Self {
            let mut bytes = Vec::new();
            bytes.resize(PAGE_SIZE + ATOMIC_ALIGNMENT, 0);
            let base = bytes.as_ptr() as usize;
            let skew = (ATOMIC_ALIGNMENT + residue - base % ATOMIC_ALIGNMENT)
                % ATOMIC_ALIGNMENT;
            Self { bytes, skew }
        }
    }

    // SAFETY: the buffer is allocated once and the view never moves or resizes.
    unsafe impl FixedMemory for Skewed {
        /// A page-sized view starting at the skewed offset, which is what makes
        /// the guest base sit at the chosen residue.
        fn as_slice(&self) -> &[u8] {
            &self.bytes[self.skew..self.skew + PAGE_SIZE]
        }

        /// The same skewed page under an exclusive borrow.
        fn as_mut_slice(&mut self) -> &mut [u8] {
            &mut self.bytes[self.skew..self.skew + PAGE_SIZE]
        }
    }

    ::polyasm_format::polyasm_supported_host! { all(feature = "host-pinned-memory")
        /// Pins the three properties the compiled lane depends on and cannot check:
        /// that the mapping is at [`LINEAR_MEMORY_BASE`], that it is locked, and that
        /// it starts zeroed. A host that quietly relocated the mapping would still
        /// pass every functional test and fail only under the lane.
        #[test]
        fn pinned_memory_owns_the_exact_locked_zeroed_mapping() {
            let _memory_lock = lock_default_memory();
            let mut memory = PinnedMemory::new(1).unwrap();
            let layout = MemoryLayout::capture(&mut memory, 1).unwrap();

            assert_eq!(layout.address(), LINEAR_MEMORY_BASE);
            assert!(layout.is_pinned());
            assert!(memory.as_slice().iter().all(|byte| *byte == 0));
            memory.as_mut_slice()[PAGE_SIZE - 1] = 0xa5;
            assert_eq!(memory.as_slice()[PAGE_SIZE - 1], 0xa5);
        }
    }

    /// Fixes the default order, so that a change of host architecture cannot
    /// silently change what a guest program observes.
    #[test]
    fn fixed_memory_is_little_endian() {
        let mut memory = LinearMemory::new(1).unwrap();
        store(
            &mut memory,
            7,
            4,
            0x4433_2211,
            ByteOrder::Little,
            AccessLocation::new(0, 0),
        )
        .unwrap();
        assert_eq!(
            load(&memory, 7, 4, ByteOrder::Little, AccessLocation::new(0, 0),),
            Ok(0x4433_2211)
        );
        assert_eq!(&memory.as_slice()[7..11], &[0x11, 0x22, 0x33, 0x44]);
    }

    /// The other half of that: the big-endian opcodes must produce big-endian
    /// bytes on a little-endian host, since the order is a property of the
    /// opcode and not of where it runs.
    #[test]
    fn fixed_memory_is_big_endian_when_requested() {
        let mut memory = LinearMemory::new(1).unwrap();
        store(
            &mut memory,
            7,
            4,
            0x4433_2211,
            ByteOrder::Big,
            AccessLocation::new(0, 0),
        )
        .unwrap();
        assert_eq!(
            load(&memory, 7, 4, ByteOrder::Big, AccessLocation::new(0, 0),),
            Ok(0x4433_2211)
        );
        assert_eq!(&memory.as_slice()[7..11], &[0x44, 0x33, 0x22, 0x11]);
    }

    /// Guards the bounds arithmetic against the address that wraps rather than
    /// the address that is merely too large -- the case a naive `start +
    /// len <= size` would admit.
    #[test]
    fn fixed_memory_rejects_overflow() {
        let memory = LinearMemory::new(1).unwrap();
        assert_eq!(
            load(
                &memory,
                PAGE_SIZE as u64 - 1,
                4,
                ByteOrder::Little,
                AccessLocation::new(0, 0),
            )
            .unwrap_err()
            .kind(),
            ErrorKind::MemoryOutOfBounds
        );
    }

    /// Covers every arithmetic operation at both widths, because the widths
    /// take different macro expansions and a bug in one is invisible from
    /// the other.
    #[test]
    fn updates_both_atomic_widths() {
        let mut memory = LinearMemory::new(1).unwrap();
        store(
            &mut memory,
            8,
            4,
            7,
            ByteOrder::Little,
            AccessLocation::new(0, 0),
        )
        .unwrap();
        store(
            &mut memory,
            16,
            8,
            11,
            ByteOrder::Big,
            AccessLocation::new(0, 0),
        )
        .unwrap();

        assert_eq!(
            atomic(
                &mut memory,
                8,
                4,
                5,
                AtomicOperation::Add,
                ByteOrder::Little,
                AccessLocation::new(0, 0),
            ),
            Ok(7)
        );
        assert_eq!(
            atomic(
                &mut memory,
                16,
                8,
                3,
                AtomicOperation::Xor,
                ByteOrder::Big,
                AccessLocation::new(0, 0),
            ),
            Ok(11)
        );
        assert_eq!(
            load(&memory, 8, 4, ByteOrder::Little, AccessLocation::new(0, 0),),
            Ok(12)
        );
        assert_eq!(
            load(&memory, 16, 8, ByteOrder::Big, AccessLocation::new(0, 0),),
            Ok(8)
        );
    }

    /// Holds the atomic path to the same byte-order rules as the plain load and
    /// store, which is easy to lose because the atomic intrinsics operate on
    /// host integers and the conversion has to be done around them.
    ///
    /// It also pins that an atomic load leaves the location exactly as it
    /// found it, which the read-modify-write machinery underneath makes easy
    /// to break without any byte order being wrong.
    #[test]
    fn atomic_load_and_store_observe_each_explicit_byte_order() {
        for (order, address) in [
            (ByteOrder::Little, 8),
            (ByteOrder::Big, 16),
            (ByteOrder::Little, 24),
            (ByteOrder::Big, 32),
        ] {
            for len in [4, 8] {
                let mut memory = LinearMemory::new(1).unwrap();
                store(
                    &mut memory,
                    address,
                    len,
                    7,
                    order,
                    AccessLocation::new(0, 0),
                )
                .unwrap();

                assert_eq!(
                    atomic(
                        &mut memory,
                        address,
                        len,
                        0,
                        AtomicOperation::Load,
                        order,
                        AccessLocation::new(0, 0),
                    ),
                    Ok(7)
                );
                assert_eq!(
                    load(
                        &memory,
                        address,
                        len,
                        order,
                        AccessLocation::new(0, 0),
                    ),
                    Ok(7)
                );
                assert_eq!(
                    atomic(
                        &mut memory,
                        address,
                        len,
                        11,
                        AtomicOperation::Store,
                        order,
                        AccessLocation::new(0, 0),
                    ),
                    Ok(0)
                );
                assert_eq!(
                    load(
                        &memory,
                        address,
                        len,
                        order,
                        AccessLocation::new(0, 0),
                    ),
                    Ok(11)
                );
            }
        }
    }

    /// Pins the refusal, not the behaviour: a misaligned atomic must be a guest
    /// error and never a torn access that happens to work on x86.
    #[test]
    fn atomic_load_and_store_reject_a_misaligned_address() {
        let mut memory = LinearMemory::new(1).unwrap();

        for operation in [AtomicOperation::Load, AtomicOperation::Store] {
            assert_eq!(
                atomic(
                    &mut memory,
                    6,
                    4,
                    1,
                    operation,
                    ByteOrder::Little,
                    AccessLocation::new(0, 0),
                )
                .unwrap_err()
                .kind(),
                ErrorKind::MemoryOutOfBounds,
            );
        }
    }

    /// The test the [`Skewed`] memory exists for. The same guest program must
    /// get the same verdict on every host, so the alignment check reads the
    /// guest address and the host's own base must not be able to change the
    /// answer.
    ///
    /// A base congruent to 4 is what makes the two cases disagree: it leaves
    /// guest address 4 host-aligned at width 8 and guest address 8
    /// host-misaligned, so a check that judged the host slot would have
    /// inverted both verdicts. The guest address decides instead, and a base
    /// too coarse to carry the width is reported as unusable memory rather
    /// than as a guest error.
    #[test]
    fn atomic_alignment_follows_the_guest_address_not_the_host_base() {
        let mut skewed = Skewed::new(ATOMIC_ALIGNMENT / 2);
        for (address, kind) in [
            (4_u64, ErrorKind::MemoryOutOfBounds),
            (8, ErrorKind::MemoryUnavailable),
        ] {
            assert_eq!(
                atomic(
                    &mut skewed,
                    address,
                    8,
                    1,
                    AtomicOperation::Store,
                    ByteOrder::Little,
                    AccessLocation::new(0, 0),
                )
                .unwrap_err()
                .kind(),
                kind
            );
        }

        let mut aligned = Skewed::new(0);
        assert_eq!(
            atomic(
                &mut aligned,
                8,
                8,
                7,
                AtomicOperation::Store,
                ByteOrder::Little,
                AccessLocation::new(0, 0),
            ),
            Ok(0)
        );
        assert_eq!(
            load(&aligned, 8, 8, ByteOrder::Little, AccessLocation::new(0, 0)),
            Ok(7)
        );
    }

    /// Pins the failure return: a compare-exchange that did not swap still
    /// reports what it saw, because a caller that only learned `false`
    /// would have to read again and race.
    #[test]
    fn compare_exchange_returns_the_observed_value() {
        let mut memory = LinearMemory::new(1).unwrap();
        store(
            &mut memory,
            24,
            8,
            11,
            ByteOrder::Big,
            AccessLocation::new(0, 0),
        )
        .unwrap();

        assert_eq!(
            atomic(
                &mut memory,
                24,
                8,
                17,
                AtomicOperation::CompareExchange { expected: 11 },
                ByteOrder::Big,
                AccessLocation::new(0, 0),
            ),
            Ok(11)
        );
        assert_eq!(
            load(&memory, 24, 8, ByteOrder::Big, AccessLocation::new(0, 0),),
            Ok(17)
        );
        assert_eq!(
            atomic(
                &mut memory,
                24,
                8,
                19,
                AtomicOperation::CompareExchange { expected: 11 },
                ByteOrder::Big,
                AccessLocation::new(0, 0),
            ),
            Ok(17)
        );
        assert_eq!(
            load(&memory, 24, 8, ByteOrder::Big, AccessLocation::new(0, 0),),
            Ok(17)
        );
    }
}
