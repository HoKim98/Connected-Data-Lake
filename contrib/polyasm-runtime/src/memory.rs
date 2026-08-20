extern crate alloc;

use alloc::vec::Vec;
#[cfg(all(
    feature = "pinned-memory",
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64"
    )
))]
use core::slice;
#[cfg(test)]
use core::sync::atomic::{AtomicBool, Ordering};
use core::{mem, ops::Range};

use polyasm::{ByteOrder, Opcode};
pub use polyasm::{LINEAR_MEMORY_BASE, PAGE_SIZE};
use wasm_direct_core::atomic::AccessMode;
#[cfg(all(
    feature = "pinned-memory",
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64"
    )
))]
use wasm_direct_core::buf::Buf;

use crate::error::{Error, ErrorKind, Result};
pub use crate::fixed::{FixedMemory, GuestMemory, MemoryLayout};
#[cfg(all(
    feature = "pinned-memory",
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64"
    )
))]
use crate::virtual_memory::VirtualMemory;

#[cfg(test)]
static DEFAULT_MEMORY_TEST_LOCK: AtomicBool = AtomicBool::new(false);

#[cfg(test)]
pub(crate) struct DefaultMemoryTestGuard;

#[cfg(test)]
pub(crate) fn lock_default_memory() -> DefaultMemoryTestGuard {
    while DEFAULT_MEMORY_TEST_LOCK
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
    DefaultMemoryTestGuard
}

#[cfg(test)]
impl Drop for DefaultMemoryTestGuard {
    #[inline]
    fn drop(&mut self) {
        DEFAULT_MEMORY_TEST_LOCK.store(false, Ordering::Release);
    }
}

/// Allocator-backed fixed-size guest memory for portable and `no_std` hosts.
#[derive(Clone, Debug)]
pub struct LinearMemory(Vec<u8>);

impl LinearMemory {
    /// Allocates exactly `pages` PolyASM virtual pages.
    pub fn new(pages: u32) -> Option<Self> {
        let len = memory_len(pages)?;
        let mut memory = Vec::new();
        memory.try_reserve_exact(len).ok()?;
        memory.resize(len, 0);
        Some(Self(memory))
    }
}

// SAFETY: construction performs the only allocation and the type exposes no
// operation that can replace, resize, or reserve its backing `Vec`.
unsafe impl FixedMemory for LinearMemory {
    #[inline]
    fn as_slice(&self) -> &[u8] {
        &self.0
    }

    #[inline]
    fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

/// Fixed-virtual-address, page-backed guest memory for hosted execution.
#[cfg(all(
    feature = "pinned-memory",
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64"
    )
))]
#[derive(Debug)]
pub struct PinnedMemory(VirtualMemory);

#[cfg(all(
    feature = "pinned-memory",
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64"
    )
))]
impl PinnedMemory {
    /// Maps exactly `pages` virtual pages at [`LINEAR_MEMORY_BASE`].
    pub fn new(pages: u32) -> wasm_direct_core::result::Result<Self> {
        let capacity = memory_len(pages).ok_or_else(|| {
            wasm_direct_core::error::Error::from_kind(
                wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
        let addr = core::ptr::without_provenance_mut::<u8>(LINEAR_MEMORY_BASE);
        let memory = VirtualMemory::pinned_at(addr, capacity)?;
        Ok(Self(memory))
    }
}

#[cfg(all(
    feature = "pinned-memory",
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64"
    )
))]
// SAFETY: `VirtualMemory` owns one immutable-length mapping until drop and
// `pinned_at` additionally fixes and locks its virtual pages.
unsafe impl FixedMemory for PinnedMemory {
    fn as_slice(&self) -> &[u8] {
        // SAFETY: `PinnedMemory::new` initializes the complete mapping.
        unsafe { slice::from_raw_parts(self.0.as_ptr().cast(), self.0.len()) }
    }

    fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: This exclusive borrow owns the initialized mapping.
        unsafe {
            slice::from_raw_parts_mut(
                self.0.as_ptr().cast_mut().cast(),
                self.0.len(),
            )
        }
    }

    #[inline]
    fn is_pinned(&self) -> bool {
        self.0.is_locked()
    }
}

/// The memory implementation used by [`crate::Interpreter::new`].
#[cfg(all(
    feature = "pinned-memory",
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64"
    )
))]
pub type DefaultMemory = PinnedMemory;

/// The memory implementation used by [`crate::Interpreter::new`].
#[cfg(not(all(
    feature = "pinned-memory",
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64"
    )
)))]
pub type DefaultMemory = LinearMemory;

pub(crate) fn default_memory(pages: u32) -> Result<DefaultMemory> {
    #[cfg(all(
        feature = "pinned-memory",
        target_os = "linux",
        any(
            target_arch = "aarch64",
            target_arch = "riscv64",
            target_arch = "x86_64"
        )
    ))]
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
    #[cfg(not(all(
        feature = "pinned-memory",
        target_os = "linux",
        any(
            target_arch = "aarch64",
            target_arch = "riscv64",
            target_arch = "x86_64"
        )
    )))]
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

pub(crate) fn memory_len(pages: u32) -> Option<usize> {
    if pages == 0 || pages > polyasm::limits::MAX_MEMORY_PAGES {
        return None;
    }
    (pages as usize).checked_mul(PAGE_SIZE)
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) struct AccessLocation {
    function: u32,
    pc: u32,
}

impl AccessLocation {
    #[inline]
    pub(crate) const fn new(function: u32, pc: u32) -> Self {
        Self { function, pc }
    }
}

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

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum AtomicOperation {
    Add,
    And,
    Or,
    Xor,
    Exchange,
    #[cfg(any(test, feature = "compiler"))]
    CompareExchange {
        expected: u64,
    },
    Load,
    Store,
}

impl AtomicOperation {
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
    // The guest address decides indivisibility, exactly as on the Pulley lane:
    // an access that straddles its own width is refused like an address
    // outside the memory, and where the host placed the allocation never
    // changes that verdict. A base too coarse to carry the width the guest did
    // name leaves the memory unusable rather than the guest wrong.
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
                        wasm_direct_core::atomic::load::<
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
                // An atomic store observes no previous value, so the discarded
                // result is reported as zero.
                _ => {
                    let value = value as $primitive;
                    let encoded = match order {
                        ByteOrder::Little => value.to_le(),
                        ByteOrder::Big => value.to_be(),
                    };
                    // SAFETY: identical to the atomic load above, and `range`
                    // also proves the location is writable.
                    unsafe {
                        wasm_direct_core::atomic::store::<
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
                wasm_direct_core::atomic::update::<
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
                        #[cfg(any(test, feature = "compiler"))]
                        AtomicOperation::CompareExchange { expected }
                            if previous as u64 == expected =>
                        {
                            value
                        }
                        #[cfg(any(test, feature = "compiler"))]
                        AtomicOperation::CompareExchange { .. } => return None,
                        // The width dispatch routes a load or a store to the
                        // single-access path, so neither reaches this
                        // read-modify-write.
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
                #[cfg(any(test, feature = "compiler"))]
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
    use super::*;

    /// The widest indivisible width, and therefore the alignment a base must
    /// carry before any atomic can be performed on it.
    const ATOMIC_ALIGNMENT: usize = mem::size_of::<u64>();

    // Places the guest base at a chosen residue of `ATOMIC_ALIGNMENT`, which
    // is the one thing an atomic's outcome must never depend on.
    struct Skewed {
        bytes: Vec<u8>,
        skew: usize,
    }

    impl Skewed {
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
        fn as_slice(&self) -> &[u8] {
            &self.bytes[self.skew..self.skew + PAGE_SIZE]
        }

        fn as_mut_slice(&mut self) -> &mut [u8] {
            &mut self.bytes[self.skew..self.skew + PAGE_SIZE]
        }
    }

    #[cfg(all(
        feature = "pinned-memory",
        target_os = "linux",
        any(
            target_arch = "aarch64",
            target_arch = "riscv64",
            target_arch = "x86_64"
        )
    ))]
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
                // The load must leave the location exactly as it found it.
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

    #[test]
    fn atomic_alignment_follows_the_guest_address_not_the_host_base() {
        // A base congruent to 4 makes guest address 4 host-aligned at width 8
        // and guest address 8 host-misaligned, so judging the host slot would
        // have inverted both verdicts. The guest address decides instead, and
        // a base that cannot carry the width is reported as unusable memory.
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
