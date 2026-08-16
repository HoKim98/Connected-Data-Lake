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
    let range = range(memory, address, len, function, pc)?;
    let ptr = memory.as_mut_slice()[range].as_mut_ptr();
    if ptr.align_offset(len) != 0 {
        return Err(Error::new(ErrorKind::MemoryOutOfBounds, function, pc));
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

    match len {
        4 => update!(u32),
        8 => update!(u64),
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
