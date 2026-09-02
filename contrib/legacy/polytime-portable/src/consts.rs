//! Every constant this crate defines.
//!
//! Three families live here. The PolyASM machine's own fixed geometry -- the
//! guest address space, the private stack, the register file width, the ABI's
//! argument register counts -- which is fixed by the format and the Pulley
//! calling convention rather than chosen here. The Linux ABI numbers the
//! host lane issues raw system calls with, which are the kernel's values and
//! are read off the kernel's own tables. And a handful of sentinels the
//! decoded form uses in place of an absent index.
//!
//! Everything that comes from the host lane carries the same
//! `polyasm_supported_host!` gate its module carries, so nothing in this file
//! is compiled on a target the host lane is not built for. Each name is
//! re-exported from the module that owns its subject, so the public paths are
//! unchanged.

use core::mem;

use wasm_direct_core::atomic::AccessMode;

::polyasm_format::polyasm_supported_host! { all()
    #[cfg(target_arch = "x86_64")]
    /// The `clock_gettime` system call number on x86-64.
    ///
    /// Linux gives each architecture its own numbering, so the number is per-target
    /// and is read off the kernel's own table rather than derived. The host lane
    /// issues raw system calls with no libc between it and the kernel, which is why
    /// these numbers have to appear in this crate at all.
    pub const CLOCK_GET_TIME: usize = 228;
}

::polyasm_format::polyasm_supported_host! { all()
    #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
    /// The `clock_gettime` system call number on aarch64 and riscv64.
    ///
    /// Both architectures use the generic `asm-generic/unistd.h` numbering, so they
    /// share one value where x86-64 needs its own.
    pub const CLOCK_GET_TIME: usize = 113;
}

::polyasm_format::polyasm_supported_host! { all()
    #[cfg(target_arch = "x86_64")]
    /// The `close` system call number on x86-64.
    pub const CLOSE: usize = 3;
}

::polyasm_format::polyasm_supported_host! { all()
    #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
    /// The `close` system call number on aarch64 and riscv64.
    ///
    /// The generic numbering both share; x86-64's is different because its table
    /// predates it.
    pub const CLOSE: usize = 57;
}

::polyasm_format::polyasm_supported_host! { all()
    #[cfg(target_arch = "x86_64")]
    /// The `exit_group` system call number on x86-64.
    ///
    /// `exit_group` rather than `exit` because the whole process must go, not just
    /// the calling thread.
    pub const EXIT_GROUP: usize = 231;
}

::polyasm_format::polyasm_supported_host! { all()
    #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
    /// The `exit_group` system call number on aarch64 and riscv64.
    pub const EXIT_GROUP: usize = 94;
}

/// Byte size of the whole PolyASM guest address space.
///
/// Every address a guest can name lies below this: the private stack ends at
/// [`PORTABLE_STACK_TOP`], the linear extent ends where the stack begins, and
/// the second spelling of a linear cell only sets one high bit that the
/// compiled lane masks off. Reserving the whole of it and admitting only what
/// the guest owns is what lets an address be resolved by addition alone.
pub const GUEST_ADDRESS_BYTES: usize = 1 << 32;

/// The alignment the guest-work layout descriptor block is allocated at.
///
/// Four, because every field of the block is a `u32`. It is named apart from
/// [`GUEST_LAYOUT_BYTES`] because the two are handed to the guest's own
/// allocator as separate arguments -- `heap_alloc` takes a size and an
/// alignment -- and the ABI that pairing has to match is verified in
/// [`crate::portable::link`].
pub const GUEST_LAYOUT_ALIGN: usize = 4;

/// The bytes the guest-work layout descriptor block occupies.
///
/// A guest reports three `Layout`s -- its future, its parameters and its
/// return -- as six `u32` fields, a size and an alignment each, so the block
/// is six words wide. It is written as a multiple of the field width rather
/// than as twenty-four so the block cannot be sized apart from the fields it
/// holds.
///
/// Both the compiled lane and the switch loop allocate this block through the
/// guest's own `heap_alloc` and read it back, so the two have to agree on its
/// size exactly; that is why it lives in the crate they both depend on rather
/// than in either of them.
pub const GUEST_LAYOUT_BYTES: usize = 6 * ::core::mem::size_of::<u32>();

::polyasm_format::polyasm_supported_host! { all()
    #[cfg(target_arch = "x86_64")]
    /// The `openat` system call number on x86-64.
    ///
    /// `openat` rather than `open`, because the generic numbering the other
    /// architectures use has no `open` at all; passing [`AT_FDCWD`] as the directory
    /// gives it the same meaning.
    pub const OPEN_AT: usize = 257;
}

::polyasm_format::polyasm_supported_host! { all()
    #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
    /// The `openat` system call number on aarch64 and riscv64.
    pub const OPEN_AT: usize = 56;
}

/// Largest linear-memory page count that leaves the private stack disjoint.
///
/// The linear extent begins at zero and the stack begins at
/// [`PORTABLE_STACK_BASE`], so the linear extent may hold exactly as many
/// pages as fit below that base: 0xff7f_0000 divided by the guest page size.
/// That is 65,407 rather than the full 65,536 a thirty-two-bit space would
/// hold, and the difference is precisely the eight mebibytes the stack takes.
/// The identity is asserted at compile time further down this file, so the
/// three values cannot be changed out of step.
pub const PORTABLE_MAX_MEMORY_PAGES: u32 = 65_407;

/// Virtual base used only for the private PolyASM execution stack.
///
/// The stack is placed at the top of the guest's thirty-two-bit space rather
/// than inside the linear extent, so guest code cannot reach it with an
/// ordinary linear address and a runaway stack cannot corrupt guest data. The
/// base is [`PORTABLE_STACK_BYTES`] below [`PORTABLE_STACK_TOP`], and it is a
/// multiple of the widest atomic width, which is what lets an address alone
/// decide an atomic's alignment.
pub const PORTABLE_STACK_BASE: u64 = 0xff7f_0000;

/// Fixed byte length of the private PolyASM execution stack.
///
/// Eight mebibytes, matching the default thread stack a Linux host gives, so
/// a guest that recurses about as deep as native code would gets about as
/// far. It is fixed rather than grown because the stack sits at a fixed
/// virtual base ([`PORTABLE_STACK_BASE`]) directly above the linear extent:
/// growing it would move the boundary that [`PORTABLE_MAX_MEMORY_PAGES`] is
/// derived from.
pub const PORTABLE_STACK_BYTES: usize = 8 * 1024 * 1024;

/// Alignment the guest's non-writable data is grouped and padded to.
///
/// Non-writable data is a property of each data object, and the objects are
/// interleaved with writable ones in the order the image declares them. A
/// page cannot be made non-writable while it still holds a writable object,
/// so the objects are placed rather than taken in order: every non-writable
/// one first, in one extent that begins and ends on this boundary, and every
/// other one after it. That extent is what the host makes non-writable, and
/// it is why the compiled lane emits no read-only test at all.
///
/// The value is the smallest page a supported host uses. A host with larger
/// pages refuses the protection and the instance is answered on the lane that
/// tests in software.
pub const PROTECT_ALIGNMENT: u32 = 4_096;

::polyasm_format::polyasm_supported_host! { all()
    #[cfg(target_arch = "x86_64")]
    /// The `read` system call number on x86-64.
    ///
    /// Zero, because `read` is the first entry of the x86-64 table.
    pub const READ: usize = 0;
}

::polyasm_format::polyasm_supported_host! { all()
    #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
    /// The `read` system call number on aarch64 and riscv64.
    pub const READ: usize = 63;
}

::polyasm_format::polyasm_supported_host! { all()
    #[cfg(target_arch = "x86_64")]
    /// The `write` system call number on x86-64.
    pub const WRITE: usize = 1;
}

::polyasm_format::polyasm_supported_host! { all()
    #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
    /// The `write` system call number on aarch64 and riscv64.
    pub const WRITE: usize = 64;
}

/// How many opcodes one ordinary access block holds.
///
/// Ten: six loads then four stores, and every addressing mode repeats the
/// same block. Folding an access ordinal by this figure names its position
/// inside whichever mode it belongs to, which is the position the width and
/// the direction are both read off.
pub(crate) const ACCESS_GROUP: u32 = 10;

/// The host alignment one indivisible access of the widest PolyASM atomic width
/// needs, and therefore the alignment both memory bases already carry.
///
/// Eight bytes, written as the size of the widest atomic type rather than as
/// a literal so that widening that type carries the alignment with it. Both
/// guest memory bases are multiples of it, which is asserted at compile time
/// further down this file; that is what lets the guest address alone decide
/// whether an atomic is aligned, with no run-time test of the host base.
pub(crate) const ATOMIC_ALIGNMENT: usize = mem::size_of::<u64>();

::polyasm_format::polyasm_supported_host! { all()
    /// The directory descriptor that means "resolve relative to the current
    /// directory".
    ///
    /// Linux spells it as the negative sentinel -100 in a signed descriptor field,
    /// so it is written as a negative `isize` cast rather than as the large unsigned
    /// number it becomes. Passing it to [`OPEN_AT`] is what makes `openat` behave as
    /// `open`, which is the only way to open a path on the architectures whose table
    /// has no `open`.
    pub(crate) const AT_FDCWD: usize = (-100_isize) as usize;
}

/// Program counter bits one bucket of [`Program::buckets`] covers.
///
/// A PolyASM instruction occupies a handful of bytes, so a bucket this wide
/// holds a few instructions: the index answers where to start reading and the
/// flat vector answers the rest by walking forward over adjacent memory.
pub(crate) const BUCKET_SHIFT: u32 = 6;

::polyasm_format::polyasm_supported_host! { all()
    /// The Linux clock id for the monotonic clock.
    ///
    /// Monotonic and not `CLOCK_REALTIME`, because what this lane measures is
    /// elapsed time and a realtime clock can be stepped backwards by an
    /// administrator or by NTP. One is the kernel's own value for it.
    pub(crate) const CLOCK_MONOTONIC: usize = 1;
}

::polyasm_format::polyasm_supported_host! { all()
    /// The `mmap` flag for a mapping backed by no file.
    ///
    /// Every extent this crate reserves is anonymous: the guest's address space is
    /// zero-filled memory, never a view of a file, so no descriptor is ever passed
    /// to `mmap`. The value is the kernel's, and it is x86-64's rather than the
    /// generic one, which is why it is spelled here as a literal from the kernel
    /// table.
    pub(crate) const MAP_ANONYMOUS: usize = 0x20;
}

::polyasm_format::polyasm_supported_host! { all()
    /// The `mmap` flag that demands the requested address and fails if it is taken.
    ///
    /// Plain `MAP_FIXED` would silently unmap whatever already held the address,
    /// which would let a reservation destroy live memory; this flag fails instead.
    /// That failure is what makes reserving the guest's fixed address space safe to
    /// attempt at all.
    pub(crate) const MAP_FIXED_NOREPLACE: usize = 0x10_0000;
}

::polyasm_format::polyasm_supported_host! { all()
    /// The `mmap` flag that declines to reserve swap for the mapping.
    ///
    /// The guest address space is reserved whole and only a fraction of it is ever
    /// touched, so committing backing store for all of it up front would fail on any
    /// host with a strict overcommit policy. This asks the kernel for address space
    /// rather than for memory.
    pub(crate) const MAP_NORESERVE: usize = 0x4000;
}

::polyasm_format::polyasm_supported_host! { all()
    /// The `mmap` flag for a copy-on-write mapping visible to this process alone.
    ///
    /// Guest memory is never shared with another process, so the mapping is private;
    /// the alternative would publish the guest's address space to anything that
    /// mapped the same object.
    pub(crate) const MAP_PRIVATE: usize = 0x02;
}

::polyasm_format::polyasm_supported_host! { all()
    /// The nanoseconds in one second.
    ///
    /// `clock_gettime` answers a `timespec` of separate seconds and nanoseconds, and
    /// this lane reports one nanosecond count, so the two fields are folded with
    /// this factor. It is named rather than written inline because the same factor
    /// has to be used by every conversion in the lane and a mistyped zero would be
    /// invisible.
    pub(crate) const NANOSECONDS_PER_SECOND: u64 = 1_000_000_000;
}

/// The first primary ordinal of the ordinary access group.
///
/// The four addressing modes follow contiguously from here, each an
/// [`ACCESS_GROUP`]-wide block, so an access's distance from this ordinal
/// names its mode and its position together.
pub(crate) const FIRST_ACCESS: u32 = 128;

/// The bytes reserved at guest address zero so that no object can be placed
/// there.
///
/// Placement starts one byte in rather than at zero, which is what keeps a null
/// guest pointer distinguishable from a pointer to the first data object. One
/// byte is enough because the next object's own alignment moves it further
/// anyway; reserving more would only waste address space.
pub(crate) const NULL_DATA_BYTES: u32 = 1;

::polyasm_format::polyasm_supported_host! { all()
    /// The `openat` flag that closes the descriptor across an `exec`.
    ///
    /// Set on every descriptor this lane opens, so a descriptor cannot leak into a
    /// child process that was never meant to have it. Written in octal because the
    /// kernel's own header does, which keeps it comparable to that header by eye.
    pub(crate) const O_CLOEXEC: usize = 0o2_000_000;
}

::polyasm_format::polyasm_supported_host! { all()
    /// The `openat` flag that creates the file if it does not exist.
    ///
    /// Paired with [`WRITE_MODE`], which supplies the permissions a newly created
    /// file is given.
    pub(crate) const O_CREAT: usize = 0o100;
}

::polyasm_format::polyasm_supported_host! { all()
    /// The `openat` access mode for reading only.
    ///
    /// Zero, because the access mode occupies the low two bits of the flag word and
    /// read-only is the absence of both. It is named rather than left as a bare zero
    /// so an open's intent is legible at the call site.
    pub(crate) const O_RDONLY: usize = 0;
}

::polyasm_format::polyasm_supported_host! { all()
    /// The `openat` flag that truncates an existing file to zero length.
    ///
    /// Used with [`O_WRONLY`] so that writing a path replaces its contents rather
    /// than overwriting a prefix of them and leaving an older tail behind.
    pub(crate) const O_TRUNC: usize = 0o1_000;
}

::polyasm_format::polyasm_supported_host! { all()
    /// The `openat` access mode for writing only.
    ///
    /// One, the second of the two low bits of the flag word.
    pub(crate) const O_WRONLY: usize = 1;
}

/// Exclusive stack end, with one virtual page left above it as a guard.
///
/// 0xffff_0000 rather than 0x1_0000_0000: the last sixty-four kibibytes of
/// the thirty-two-bit space are deliberately left out, so a stack that runs
/// past its top lands in unmapped space and faults instead of wrapping to
/// address zero. Keeping it below `u32::MAX` is asserted at compile time
/// further down this file.
pub(crate) const PORTABLE_STACK_TOP: u64 = 0xffff_0000;

::polyasm_format::polyasm_supported_host! { all()
    #[cfg(any(feature = "compiler-cranelift", feature = "runtime-jit"))]
    /// The `mmap` protection bit that permits instruction fetch.
    ///
    /// Only the lanes that generate machine code need it, which is why it carries
    /// the compiler and JIT feature gate: a build with neither never maps anything
    /// executable, and the bit is not even compiled in.
    pub(crate) const PROT_EXEC: usize = 0x04;
}

::polyasm_format::polyasm_supported_host! { all()
    /// The `mmap` protection word that permits nothing.
    ///
    /// Zero, and it is the protection the guest's address space is first reserved
    /// with: the whole extent is claimed unreadable and unwritable, and only the
    /// part the guest actually owns is then made accessible. Reserving inaccessible
    /// first is what makes an out-of-range guest address fault rather than land on
    /// some other mapping.
    pub(crate) const PROT_NONE: usize = 0x00;
}

::polyasm_format::polyasm_supported_host! { all()
    /// The `mmap` protection bit that permits reading.
    pub(crate) const PROT_READ: usize = 0x01;
}

::polyasm_format::polyasm_supported_host! { all()
    /// The `mmap` protection bit that permits writing.
    ///
    /// Withheld from the extent described by [`PROTECT_ALIGNMENT`], which is how the
    /// guest's non-writable data is enforced by the hardware rather than by a test
    /// in the compiled lane.
    pub(crate) const PROT_WRITE: usize = 0x02;
}

/// The single discipline every atomic PolyASM access shares: one sequentially
/// consistent total order over the whole fixed guest memory.
///
/// PolyASM's atomics carry no per-access ordering, so there is one ordering
/// and it is the strongest one. That is what makes a guest's observed
/// interleaving the same on every host: a weaker default would let two hosts
/// disagree about an order the guest never specified, and no guest could then
/// be reasoned about portably. Naming it once means no access site can pick a
/// different one.
pub(crate) const SEQ_CST: AccessMode = AccessMode::AtomicSeqCst;

/// The bytes at the top of the private stack that a reset always scrubs.
///
/// `reset_stack` zeroes from the lowest offset the last call dirtied, and this
/// is the floor on that range: even a call that reported dirtying nothing has
/// its top four kibibytes cleared. That covers the frames a shallow call leaves
/// behind without the cost of scrubbing the whole eight-megabyte stack, and it
/// is one page, so the scrub touches one page's worth of lines and no more.
pub(crate) const STACK_RESET_WINDOW: usize = 4 * 1024;

::polyasm_format::polyasm_supported_host! { all()
    /// The permission bits a file created by this lane is given.
    ///
    /// Octal 666 is read and write for everyone, which the process umask then
    /// narrows; it is the mode a plain `creat` uses, so a file this lane creates is
    /// indistinguishable from one any other tool created. No execute bit is offered,
    /// because nothing this lane writes is a program.
    pub(crate) const WRITE_MODE: usize = 0o666;
}

/// The geometry every other value in this file is only consistent within.
///
/// One guest cell is named three ways: as an offset, as
/// `LINEAR_MEMORY_BASE + offset`, and as `PORTABLE_STACK_BASE + offset`. The
/// three spellings agree on alignment only while both virtual bases are
/// multiples of the widest atomic width, which is what lets the guest address
/// alone decide an atomic's alignment. The remaining assertions pin the stack
/// against the linear extent: the stack begins exactly where the last linear
/// page ends, it is exactly [`PORTABLE_STACK_BYTES`] long, and it stays
/// inside the thirty-two-bit space. Changing any one of the four values
/// without the others fails the build here rather than at run time.
const _: () = {
    assert!(::polyasm::LINEAR_MEMORY_BASE.is_multiple_of(ATOMIC_ALIGNMENT));
    assert!(PORTABLE_STACK_BASE.is_multiple_of(ATOMIC_ALIGNMENT as u64));
    assert!(
        PORTABLE_STACK_BASE
            == PORTABLE_MAX_MEMORY_PAGES as u64 * ::polyasm::PAGE_SIZE as u64
    );
    assert!(
        PORTABLE_STACK_BASE + PORTABLE_STACK_BYTES as u64 == PORTABLE_STACK_TOP
    );
    assert!(PORTABLE_STACK_TOP <= u32::MAX as u64);
};
