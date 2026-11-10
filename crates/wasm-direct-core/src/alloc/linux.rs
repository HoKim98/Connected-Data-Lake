use core::{
    alloc::{GlobalAlloc, Layout},
    cell::UnsafeCell,
    cmp,
    hint::spin_loop,
    ptr::{self, null_mut},
    sync::atomic::{AtomicBool, Ordering},
};

use crate::{consts, primitive::ShortPrimitive};

const CLASS_SIZES: [usize; 12] = [
    32, 64, 128, 256, 512, 1_024, 2_048, 4_096, 8_192, 16_384, 32_768, 65_536,
];
const LARGE_CLASS: usize = usize::MAX;
const POOL_BYTES: usize = 65_536;

#[derive(Copy, Clone)]
#[repr(C)]
struct AllocationHeader {
    base: *mut u8,
    class: usize,
    span: usize,
}

#[repr(C)]
struct FreeNode {
    next: *mut FreeNode,
}

struct Class {
    head: UnsafeCell<*mut FreeNode>,
    locked: AtomicBool,
}

impl Class {
    #[inline]
    const fn new() -> Self {
        Self {
            head: UnsafeCell::new(ptr::null_mut()),
            locked: AtomicBool::new(false),
        }
    }

    #[inline]
    fn lock(&self) -> ClassGuard<'_> {
        while self
            .locked
            .compare_exchange_weak(
                false,
                true,
                Ordering::Acquire,
                Ordering::Relaxed,
            )
            .is_err()
        {
            while self.locked.load(Ordering::Relaxed) {
                spin_loop();
            }
        }
        ClassGuard(self)
    }
}

// SAFETY: Every access to `head` is serialized by `locked`.
unsafe impl Sync for Class {}

struct ClassGuard<'a>(&'a Class);

impl ClassGuard<'_> {
    #[inline]
    unsafe fn pop(&mut self) -> *mut u8 {
        // SAFETY: This guard owns the class lock.
        let head = unsafe { *self.0.head.get() };
        if head.is_null() {
            return null_mut();
        }
        // SAFETY: Free-list nodes are written only while holding this lock.
        unsafe { *self.0.head.get() = (*head).next };
        head.cast()
    }

    #[inline]
    unsafe fn push(&mut self, block: *mut u8) {
        let node = block.cast::<FreeNode>();
        // SAFETY: `block` names a class-sized, suitably aligned free block and
        // this guard owns the class lock.
        unsafe {
            node.write(FreeNode {
                next: *self.0.head.get(),
            });
            *self.0.head.get() = node;
        }
    }
}

impl Drop for ClassGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        self.0.locked.store(false, Ordering::Release);
    }
}

static CLASSES: [Class; CLASS_SIZES.len()] = [
    Class::new(),
    Class::new(),
    Class::new(),
    Class::new(),
    Class::new(),
    Class::new(),
    Class::new(),
    Class::new(),
    Class::new(),
    Class::new(),
    Class::new(),
    Class::new(),
];

/// The first-party Linux allocator used by `no_std` host runtimes.
///
/// Small allocations are served from intrusive, segregated mmap pools. Large
/// or highly aligned allocations own one mapping and return it to the kernel
/// when deallocated. No C ABI or external allocator is involved.
#[derive_const(Default)]
pub struct LinuxAllocator {
    _private: (),
}

impl LinuxAllocator {
    /// Answers the allocator an artifact owning the lang items installs.
    #[inline]
    pub const fn new() -> Self {
        Self { _private: () }
    }

    #[inline]
    fn allocate(&self, layout: Layout, zeroed: bool) -> *mut u8 {
        let Some(required) = required_size(layout) else {
            return null_mut();
        };
        let Some(class) = class_for(required) else {
            return unsafe { allocate_mapping(layout, required) };
        };

        // SAFETY: `class` is selected from the static table.
        let block = unsafe { allocate_class(class) };
        if block.is_null() {
            return null_mut();
        }

        let Some(address) =
            user_address(block.expose_provenance(), layout.align())
        else {
            // The class is selected from `required_size`, so this can only be
            // reached after an impossible address overflow. Preserve the block.
            unsafe { release_class(class, block) };
            return null_mut();
        };
        let user: *mut u8 = ptr::with_exposed_provenance_mut(address);
        let header = AllocationHeader {
            base: block,
            class,
            span: CLASS_SIZES[class],
        };
        // SAFETY: `required_size` reserves the header and alignment padding.
        unsafe { write_header(user, header) };
        if zeroed {
            // SAFETY: The selected block covers at least `layout.size()` bytes
            // starting at `user`.
            unsafe { user.write_bytes(0, layout.size()) };
        }
        user
    }
}

unsafe impl GlobalAlloc for LinuxAllocator {
    #[inline]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        self.allocate(layout, false)
    }

    #[inline]
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        self.allocate(layout, true)
    }

    #[inline]
    unsafe fn dealloc(&self, pointer: *mut u8, _layout: Layout) {
        if pointer.is_null() {
            return;
        }
        // SAFETY: `pointer` is returned by this allocator and carries no
        // deallocation.
        let header = unsafe { read_header(pointer) };
        if header.class == LARGE_CLASS {
            // SAFETY: The header retains the exact mmap base and length.
            let result = unsafe {
                let number = consts::SYS_MUNMAP.to_usize();
                syscall(
                    number,
                    [header.base.expose_provenance(), header.span, 0, 0, 0, 0],
                )
            };
            if result != 0 {
                crate::tracing::warn!("failed to unmap a mapping: {result}");
            }
        } else {
            // SAFETY: The header retains the originating size class and block.
            unsafe { release_class(header.class, header.base) };
        }
    }

    #[inline]
    unsafe fn realloc(
        &self,
        pointer: *mut u8,
        layout: Layout,
        new_size: usize,
    ) -> *mut u8 {
        if pointer.is_null() {
            let Ok(layout) = Layout::from_size_align(new_size, layout.align())
            else {
                return null_mut();
            };
            return self.allocate(layout, false);
        }

        // SAFETY: `pointer` belongs to this allocator.
        let header = unsafe { read_header(pointer) };
        let Some(end) = header.base.addr().checked_add(header.span) else {
            return null_mut();
        };
        let address = pointer.addr();
        if address <= end && new_size <= end - address {
            return pointer;
        }

        let Ok(new_layout) = Layout::from_size_align(new_size, layout.align())
        else {
            return null_mut();
        };
        let replacement = self.allocate(new_layout, false);
        if replacement.is_null() {
            return null_mut();
        }
        // SAFETY: Both allocations are valid for the smaller of their sizes
        // and cannot overlap because `replacement` is still allocated.
        unsafe {
            pointer.copy_to_nonoverlapping(
                replacement,
                cmp::min(layout.size(), new_size),
            );
            self.dealloc(pointer, layout);
        }
        replacement
    }
}

#[inline]
fn required_size(layout: Layout) -> Option<usize> {
    layout
        .size()
        .max(1)
        .checked_add(size_of::<AllocationHeader>())?
        .checked_add(layout.align().strict_sub(1))
}

#[inline]
fn class_for(required: usize) -> Option<usize> {
    CLASS_SIZES.iter().position(|&size| required <= size)
}

#[inline]
fn user_address(base: usize, align: usize) -> Option<usize> {
    base.checked_add(size_of::<AllocationHeader>())?
        .checked_add(align.strict_sub(1))
        .map(|address| address & !align.strict_sub(1))
}

#[inline]
unsafe fn write_header(pointer: *mut u8, header: AllocationHeader) {
    // SAFETY: The allocation reserves the immediately preceding header bytes;
    // the user alignment need not satisfy `AllocationHeader` alignment.
    unsafe {
        pointer
            .sub(size_of::<AllocationHeader>())
            .cast::<AllocationHeader>()
            .write_unaligned(header)
    }
}

#[inline]
unsafe fn read_header(pointer: *mut u8) -> AllocationHeader {
    // SAFETY: The pointer is returned by this allocator and the immutable
    // header occupies the immediately preceding bytes.
    unsafe {
        pointer
            .sub(size_of::<AllocationHeader>())
            .cast::<AllocationHeader>()
            .read_unaligned()
    }
}

unsafe fn allocate_class(class: usize) -> *mut u8 {
    let mut guard = CLASSES[class].lock();
    // SAFETY: The guard serializes this free list.
    let block = unsafe { guard.pop() };
    if !block.is_null() {
        return block;
    }

    let block_size = CLASS_SIZES[class];
    let mapping_size = POOL_BYTES.max(block_size);
    // SAFETY: Requests an anonymous, private, readable and writable mapping.
    let mapping = unsafe { map(mapping_size) };
    if mapping.is_null() {
        return null_mut();
    }

    let blocks = mapping_size / block_size;
    for index in 1..blocks {
        // SAFETY: Each offset names one disjoint class-sized block.
        unsafe { guard.push(mapping.add(index * block_size)) };
    }
    mapping
}

#[inline]
unsafe fn release_class(class: usize, block: *mut u8) {
    let mut guard = CLASSES[class].lock();
    // SAFETY: The header associates this block with this exact class.
    unsafe { guard.push(block) };
}

unsafe fn allocate_mapping(layout: Layout, required: usize) -> *mut u8 {
    // SAFETY: Requests an anonymous, private, readable and writable mapping.
    let mapping = unsafe { map(required) };
    if mapping.is_null() {
        return null_mut();
    }
    let base = mapping.expose_provenance();
    let Some(address) = user_address(base, layout.align()) else {
        // SAFETY: `mapping` and `required` name the just-created mapping.
        let result = unsafe {
            let number = consts::SYS_MUNMAP.to_usize();
            syscall(number, [base, required, 0, 0, 0, 0])
        };
        if result != 0 {
            crate::tracing::warn!("failed to unmap a mapping: {result}");
        }
        return null_mut();
    };
    let user: *mut u8 = ptr::with_exposed_provenance_mut(address);
    // SAFETY: `required_size` reserves the header and alignment padding.
    unsafe {
        write_header(
            user,
            AllocationHeader {
                base: mapping,
                class: LARGE_CLASS,
                span: required,
            },
        )
    };
    // Linux guarantees that anonymous mappings are initialized with zeros, so
    // `alloc_zeroed` must not fault every page in a large lazy mapping.
    user
}

#[inline]
unsafe fn map(size: usize) -> *mut u8 {
    // SAFETY: The arguments form a valid anonymous Linux mmap request.
    let result = unsafe {
        let number = consts::SYS_MMAP.to_usize();
        syscall(
            number,
            [
                0,
                size,
                (consts::PROT_READ | consts::PROT_WRITE).to_usize(),
                (consts::MAP_ANONYMOUS | consts::MAP_PRIVATE).to_usize(),
                usize::MAX,
                0,
            ],
        )
    };
    if (-4_095..0).contains(&result) || result == 0 {
        null_mut()
    } else {
        ptr::with_exposed_provenance_mut(result.cast_unsigned())
    }
}

unsafe fn syscall(number: usize, arguments: [usize; 6]) -> isize {
    cfg_select! {
        target_arch = "x86_64" => {
            let [arg0, arg1, arg2, arg3, arg4, arg5] = arguments;
            let result: isize;
            // SAFETY: Register assignment follows the Linux x86_64 syscall ABI.
            unsafe {
                ::core::arch::asm!(
                    "syscall",
                    inlateout("rax") number.cast_signed() => result,
                    in("rdi") arg0,
                    in("rsi") arg1,
                    in("rdx") arg2,
                    in("r10") arg3,
                    in("r8") arg4,
                    in("r9") arg5,
                    lateout("rcx") _,
                    lateout("r11") _,
                    options(nostack),
                );
            }
            result
        }
        target_arch = "aarch64" => {
            let [arg0, arg1, arg2, arg3, arg4, arg5] = arguments;
            let result: isize;
            // SAFETY: Register assignment follows the Linux AArch64 syscall
            // ABI.
            unsafe {
                ::core::arch::asm!(
                    "svc 0",
                    in("x8") number,
                    inlateout("x0") arg0.cast_signed() => result,
                    in("x1") arg1,
                    in("x2") arg2,
                    in("x3") arg3,
                    in("x4") arg4,
                    in("x5") arg5,
                    options(nostack),
                );
            }
            result
        }
        target_arch = "riscv64" => {
            let [arg0, arg1, arg2, arg3, arg4, arg5] = arguments;
            let result: isize;
            // SAFETY: Register assignment follows the Linux RISC-V syscall ABI.
            unsafe {
                ::core::arch::asm!(
                    "ecall",
                    in("a7") number,
                    inlateout("a0") arg0.cast_signed() => result,
                    in("a1") arg1,
                    in("a2") arg2,
                    in("a3") arg3,
                    in("a4") arg4,
                    in("a5") arg5,
                    options(nostack),
                );
            }
            result
        }
    }
}

/// Copies `len` bytes without relying on a C runtime.
///
/// # Safety
///
/// `source` and `destination` must name valid, non-overlapping ranges of at
/// least `len` bytes.
#[cfg(not(feature = "std"))]
#[unsafe(no_mangle)]
unsafe extern "C" fn memcpy(
    destination: *mut ::core::ffi::c_void,
    source: *const ::core::ffi::c_void,
    len: usize,
) -> *mut ::core::ffi::c_void {
    let output = destination;
    // SAFETY: The C `memcpy` contract guarantees disjoint valid ranges.
    unsafe { copy_forward(destination.cast(), source.cast(), len) };
    output
}

/// Copies a valid range from low to high addresses.
///
/// # Safety
///
/// Both ranges must be valid for `len` bytes. They must either be disjoint or
/// have `destination <= source`, which makes forward copying overlap-safe.
#[cfg(not(feature = "std"))]
#[inline]
unsafe fn copy_forward(
    destination: *mut u8,
    source: *const u8,
    remaining: usize,
) {
    cfg_select! {
        target_arch = "x86_64" => unsafe {
            // SAFETY: The caller provides disjoint ranges and `rep movsb`
            // copies exactly `remaining` bytes.
            ::core::arch::asm!(
                "rep movsb",
                inout("rdi") destination => _,
                inout("rsi") source => _,
                inout("rcx") remaining => _,
                options(nostack, preserves_flags),
            );
        },
        target_arch = "aarch64" => unsafe {
            // SAFETY: The loop reads and writes one byte in the supplied ranges
            // per iteration.
            ::core::arch::asm!(
                "cbz {remaining}, 3f",
                "2:",
                "ldrb w9, [{source}], #1",
                "strb w9, [{destination}], #1",
                "subs {remaining}, {remaining}, #1",
                "b.ne 2b",
                "3:",
                source = inout(reg) source => _,
                destination = inout(reg) destination => _,
                remaining = inout(reg) remaining => _,
                out("x9") _,
                options(nostack),
            );
        },
        target_arch = "riscv64" => unsafe {
            // SAFETY: The loop reads and writes one byte in the supplied ranges
            // per iteration.
            ::core::arch::asm!(
                "beqz {remaining}, 3f",
                "2:",
                "lbu t0, 0({source})",
                "sb t0, 0({destination})",
                "addi {source}, {source}, 1",
                "addi {destination}, {destination}, 1",
                "addi {remaining}, {remaining}, -1",
                "bnez {remaining}, 2b",
                "3:",
                source = inout(reg) source => _,
                destination = inout(reg) destination => _,
                remaining = inout(reg) remaining => _,
                out("t0") _,
                options(nostack),
            );
        },
    }
}

/// Moves `len` bytes without relying on a C runtime.
///
/// # Safety
///
/// `source` and `destination` must name valid ranges of at least `len` bytes.
#[cfg(not(feature = "std"))]
#[unsafe(no_mangle)]
unsafe extern "C" fn memmove(
    destination: *mut ::core::ffi::c_void,
    source: *const ::core::ffi::c_void,
    len: usize,
) -> *mut ::core::ffi::c_void {
    let destination = destination.cast::<u8>();
    let source = source.cast::<u8>();
    if destination.addr() <= source.addr()
        || destination.addr() >= source.addr().saturating_add(len)
    {
        // SAFETY: The branch proves that forward copying is overlap-safe.
        unsafe { copy_forward(destination, source, len) };
        return destination.cast();
    }
    let mut remaining = len;
    while remaining != 0 {
        remaining -= 1;
        // SAFETY: Reverse order preserves every source byte for overlapping
        // ranges. Volatile accesses prevent lowering this implementation back
        // into a recursive `memmove` call.
        unsafe {
            destination
                .add(remaining)
                .write_volatile(source.add(remaining).read_volatile())
        }
    }
    destination.cast()
}

/// Fills `len` bytes without relying on a C runtime.
///
/// # Safety
///
/// `destination` must name a writable range of at least `len` bytes.
#[cfg(not(feature = "std"))]
#[unsafe(no_mangle)]
unsafe extern "C" fn memset(
    destination: *mut ::core::ffi::c_void,
    value: ::core::ffi::c_int,
    len: usize,
) -> *mut ::core::ffi::c_void {
    use crate::primitive::SplitPrimitive;

    let output = destination;
    let destination = destination.cast::<u8>();
    let value = value.cast_unsigned().low_half().low_half();
    let remaining = len;
    cfg_select! {
        target_arch = "x86_64" => unsafe {
            // SAFETY: The caller provides the writable range and `rep stosb`
            // writes exactly `remaining` bytes.
            ::core::arch::asm!(
                "rep stosb",
                inout("rdi") destination => _,
                in("al") value,
                inout("rcx") remaining => _,
                options(nostack, preserves_flags),
            );
        },
        target_arch = "aarch64" => unsafe {
            // SAFETY: The loop writes one byte in the supplied range per
            // iteration.
            ::core::arch::asm!(
                "cbz {remaining}, 3f",
                "2:",
                "strb {value:w}, [{destination}], #1",
                "subs {remaining}, {remaining}, #1",
                "b.ne 2b",
                "3:",
                destination = inout(reg) destination => _,
                value = in(reg) usize::from(value),
                remaining = inout(reg) remaining => _,
                options(nostack),
            );
        },
        target_arch = "riscv64" => unsafe {
            // SAFETY: The loop writes one byte in the supplied range per
            // iteration.
            ::core::arch::asm!(
                "beqz {remaining}, 3f",
                "2:",
                "sb {value}, 0({destination})",
                "addi {destination}, {destination}, 1",
                "addi {remaining}, {remaining}, -1",
                "bnez {remaining}, 2b",
                "3:",
                destination = inout(reg) destination => _,
                value = in(reg) usize::from(value),
                remaining = inout(reg) remaining => _,
                options(nostack),
            );
        },
    }
    output
}

/// Compares `len` bytes without relying on a C runtime.
///
/// # Safety
///
/// `lhs` and `rhs` must name readable ranges of at least `len` bytes.
#[cfg(not(feature = "std"))]
#[unsafe(no_mangle)]
unsafe extern "C" fn memcmp(
    lhs: *const ::core::ffi::c_void,
    rhs: *const ::core::ffi::c_void,
    len: usize,
) -> ::core::ffi::c_int {
    let lhs = lhs.cast::<u8>();
    let rhs = rhs.cast::<u8>();
    for index in 0..len {
        // SAFETY: The caller supplies two readable ranges. Volatile reads keep
        // this implementation independent of an external `memcmp` symbol.
        let lhs = unsafe { lhs.add(index).read_volatile() };
        // SAFETY: The same reasoning for the right-hand range.
        let rhs = unsafe { rhs.add(index).read_volatile() };
        if lhs != rhs {
            return ::core::ffi::c_int::from(lhs)
                - ::core::ffi::c_int::from(rhs);
        }
    }
    0
}

#[cfg(test)]
mod tests {
    extern crate alloc;
    extern crate std;

    use alloc::vec::Vec;
    use core::alloc::GlobalAlloc;

    use crate::primitive::{SplitPrimitive, U64Primitive};

    use super::*;

    static ALLOCATOR: LinuxAllocator = LinuxAllocator::new();

    /// Answers the byte a filling test writes at a given index.
    ///
    /// The pattern repeats every two hundred and fifty-six bytes, which is the
    /// whole of what a byte names, so the index reaches it by its least
    /// significant eighth and the rest of it names which repetition this is.
    #[inline]
    fn byte_at(index: usize) -> u8 {
        index.to_u64().low_half().low_half().low_half()
    }

    #[test]
    fn honors_size_and_alignment_classes() {
        let mut allocations = Vec::new();
        for size in [0, 1, 7, 32, 255, 4_096, 65_536, 131_072] {
            for align in [1, 2, 8, 64, 4_096, 131_072] {
                let layout = Layout::from_size_align(size, align).unwrap();
                // SAFETY: `layout` is valid and each result is deallocated
                // once.
                let pointer = unsafe { ALLOCATOR.alloc(layout) };
                assert!(!pointer.is_null(), "size={size}, align={align}");
                assert_eq!(pointer.addr() % align, 0);
                // SAFETY: The allocation covers `size` bytes.
                unsafe { pointer.write_bytes(0xa5, size) };
                allocations.push((pointer, layout));
            }
        }
        for (pointer, layout) in allocations {
            // SAFETY: Each tuple is a live allocation from `ALLOCATOR`.
            unsafe { ALLOCATOR.dealloc(pointer, layout) }
        }
    }

    #[test]
    fn zeroes_reused_blocks() {
        let layout = Layout::from_size_align(384, 64).unwrap();
        // SAFETY: `layout` is valid.
        let pointer = unsafe { ALLOCATOR.alloc(layout) };
        assert!(!pointer.is_null());
        // SAFETY: The allocation covers the entire layout.
        unsafe {
            pointer.write_bytes(0xa5, layout.size());
            ALLOCATOR.dealloc(pointer, layout);
        }

        // SAFETY: `layout` is valid.
        let pointer = unsafe { ALLOCATOR.alloc_zeroed(layout) };
        assert!(!pointer.is_null());
        // SAFETY: The allocation covers the entire layout.
        let bytes =
            unsafe { ::core::slice::from_raw_parts(pointer, layout.size()) };
        assert!(bytes.iter().all(|&byte| byte == 0));
        // SAFETY: `pointer` remains live.
        unsafe { ALLOCATOR.dealloc(pointer, layout) }
    }

    #[test]
    fn realloc_preserves_the_old_prefix() {
        let old = Layout::from_size_align(37, 32).unwrap();
        // SAFETY: `old` is valid.
        let pointer = unsafe { ALLOCATOR.alloc(old) };
        assert!(!pointer.is_null());
        for index in 0..old.size() {
            // SAFETY: Every index lies within `old`.
            unsafe { pointer.add(index).write(byte_at(index)) }
        }

        // SAFETY: `pointer` belongs to `ALLOCATOR` with layout `old`.
        let grown = unsafe { ALLOCATOR.realloc(pointer, old, 200_000) };
        assert!(!grown.is_null());
        assert_eq!(grown.addr() % old.align(), 0);
        for index in 0..old.size() {
            // SAFETY: Every checked byte lies in the preserved prefix.
            assert_eq!(unsafe { grown.add(index).read() }, byte_at(index));
        }
        let grown_layout =
            Layout::from_size_align(200_000, old.align()).unwrap();
        // SAFETY: `grown` belongs to `ALLOCATOR` with `grown_layout`.
        unsafe { ALLOCATOR.dealloc(grown, grown_layout) }
    }

    #[test]
    fn realloc_reuses_capacity_and_preserves_original_on_failure() {
        let original = Layout::from_size_align(96, 32).unwrap();
        // SAFETY: `original` is valid.
        let pointer = unsafe { ALLOCATOR.alloc(original) };
        assert!(!pointer.is_null());
        // SAFETY: The allocation covers `original`.
        unsafe { pointer.write_bytes(0x5a, original.size()) };

        // SAFETY: The size remains within the same allocated size class.
        let grown = unsafe { ALLOCATOR.realloc(pointer, original, 112) };
        assert_eq!(grown, pointer);
        let grown_layout = Layout::from_size_align(112, 32).unwrap();
        // SAFETY: Shrinking remains within the same allocation.
        let shrunk = unsafe { ALLOCATOR.realloc(grown, grown_layout, 48) };
        assert_eq!(shrunk, pointer);

        let shrunk_layout = Layout::from_size_align(48, 32).unwrap();
        // SAFETY: The requested replacement is expected to fail while the
        // original allocation remains live.
        let failed = unsafe {
            ALLOCATOR.realloc(shrunk, shrunk_layout, isize::MAX.cast_unsigned())
        };
        assert!(failed.is_null());
        // SAFETY: Failed realloc preserves the original allocation and prefix.
        let bytes = unsafe {
            ::core::slice::from_raw_parts(shrunk, shrunk_layout.size())
        };
        assert!(bytes.iter().all(|&byte| byte == 0x5a));
        // SAFETY: `shrunk` remains owned with `shrunk_layout`.
        unsafe { ALLOCATOR.dealloc(shrunk, shrunk_layout) }
    }

    #[test]
    fn large_zeroed_mapping_is_lazy_and_zero_filled() {
        let layout = Layout::from_size_align(2 << 20, 131_072).unwrap();
        // SAFETY: `layout` is valid.
        let pointer = unsafe { ALLOCATOR.alloc_zeroed(layout) };
        assert!(!pointer.is_null());
        assert_eq!(pointer.addr() % layout.align(), 0);
        for index in [0, 1, 4_095, 4_096, layout.size() - 1] {
            // SAFETY: Each probe lies within the live mapping.
            assert_eq!(unsafe { pointer.add(index).read() }, 0);
        }
        // SAFETY: `pointer` belongs to `ALLOCATOR` with `layout`.
        unsafe { ALLOCATOR.dealloc(pointer, layout) }
    }

    #[test]
    fn rejects_unrepresentable_layouts_without_mapping() {
        let layout = unsafe {
            // SAFETY: This deliberately exercises address-size overflow while
            // retaining a valid power-of-two alignment.
            Layout::from_size_align_unchecked(isize::MAX.cast_unsigned(), 1)
        };
        // SAFETY: `layout` is structurally valid; allocation may fail.
        assert!(unsafe { ALLOCATOR.alloc(layout) }.is_null());
    }

    #[test]
    fn serializes_concurrent_reuse() {
        let mut threads = Vec::new();
        for thread in 0..8 {
            threads.push(std::thread::spawn(move || {
                for iteration in 0..2_000 {
                    let size = 1 + ((thread * 97 + iteration * 31) % 8_192);
                    let align = 1 << ((thread + iteration) % 8);
                    let layout = Layout::from_size_align(size, align).unwrap();
                    // SAFETY: `layout` is valid and this thread owns the
                    // result.
                    let pointer = unsafe { ALLOCATOR.alloc(layout) };
                    assert!(!pointer.is_null());
                    // SAFETY: This thread exclusively owns the allocation.
                    unsafe {
                        pointer.write_bytes(byte_at(thread), size);
                        ALLOCATOR.dealloc(pointer, layout);
                    }
                }
            }));
        }
        for thread in threads {
            thread.join().unwrap();
        }
    }
}
