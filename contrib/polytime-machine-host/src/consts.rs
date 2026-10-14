//! Every constant this crate names, one module per source module that reads
//! it.
//!
//! The top level holds the widths the guest register file is laid out in,
//! which `polyasm-format` states and this file narrows to the type that holds
//! them, and the spans a lane scrubs or seats within. `arch` holds the numbers
//! an instruction set spells, `sys` the numbers a kernel answers, and every
//! other module the numbers its namesake source module reads.

use core::mem;

use ::polyasm_format::syscall;
use ::wasm_direct_core::{atomic::AccessMode, primitive::Primitive};

/// The host alignment one indivisible access of the widest PolyASM atomic width
/// needs, and therefore the alignment both memory bases carry.
///
/// Eight bytes, written as the size of the widest atomic type in place of a
/// literal, so that widening that type carries the alignment with it. Both
/// guest memory bases are multiples of it, which lets the guest address alone
/// decide whether an atomic is aligned, with zero run-time checks of the host
/// base.
pub(crate) const ATOMIC_ALIGNMENT: usize = mem::size_of::<u64>();

/// The widest argument or answer list any registered host call names.
///
/// Read from the closed syscall table rather than named again here, so a
/// call the table grows a longer signature for is still served by a fixed
/// array.
pub const HOST_CALL_WIDTH: usize = {
    let mut widest = 0;
    let mut index = 0;
    while index < syscall::DESCRIPTORS.len() {
        let descriptor = syscall::DESCRIPTORS[index];
        if descriptor.params().len() > widest {
            widest = descriptor.params().len();
        }
        if descriptor.returns().len() > widest {
            widest = descriptor.returns().len();
        }
        index += 1;
    }
    widest
};

/// The width a guest register name is spelled in.
///
/// The register-set width `polyasm-format` publishes, narrowed to the byte a
/// directive names a register by. It is read off the specification and stated
/// once, so a bank the format widens is a bank this file follows, with one
/// number to change.
///
/// A width past a byte names registers no directive reaches, so the
/// unreachable arm answers [`u8::MAX`]: a file that wide stops where it is
/// laid out, whole and untruncated.
pub(crate) const REGISTER_NAME_WIDTH: u8 =
    match ::polyasm_format::executable::REGISTER_SET_WIDTH.try_to_u8() {
        Some(width) => width,
        None => u8::MAX,
    };

/// The single discipline every atomic PolyASM access shares: one sequentially
/// consistent total order over the whole fixed guest memory.
///
/// PolyASM's atomics carry no per-access ordering, so there is one ordering
/// and it is the strongest one. That makes a guest's observed interleaving the
/// same on every host: a weaker default lets two hosts disagree about an order
/// the guest leaves open, and a guest stays portable under one order alone.
/// Naming it once keeps every access site on that one.
pub(crate) const SEQ_CST: AccessMode = AccessMode::AtomicSeqCst;

/// Bits a thirty-two-bit runtime value carries.
///
/// A [`crate::value::Value`] holds every width in one `u64`, so a narrow type
/// has to say which half of it is its own. The canonical form of a
/// thirty-two-bit value is the low half with the upper half zero, which is
/// what lets two values of the same type be compared as their bits.
///
/// It is written as a mask in place of a narrowing to `u32` and a widening
/// back, because a mask says that the upper half is dropped on purpose where a
/// narrowing says only that it overflowed.
pub(crate) const SINGLE_WIDTH_VALUE_MASK: u64 = 0xffff_ffff;

/// The bytes at the top of the private stack that a reset always scrubs.
///
/// `reset_stack` zeroes from the lowest offset the last call dirtied, and
/// this is the floor on that range: even a call that reported dirtying
/// nothing has its top four kibibytes cleared. That covers the frames a
/// shallow call leaves behind without the cost of scrubbing the whole
/// eight-megabyte stack, and it is one host page, so the scrub touches one
/// page worth of lines and no more.
pub(crate) const STACK_RESET_WINDOW: usize = 4 * 1024;

/// The window width at which every address is already at a window head.
///
/// Written as the size of the unit the code buffer is indexed in, so a
/// machine whose code is counted in something wider carries that width here
/// with it, in place of a bare one.
///
/// It is a width, and the absence of gaps follows from its value. A landing
/// sought at this width is already where it is asked to be and no gap is
/// written, which is the emission this machine makes with no window named; so
/// the handle that carries it has one kind of answer, a number of bytes, and
/// a reader of it holds one.
pub(crate) const UNSEATED_WINDOW: usize = mem::size_of::<u8>();

/// Bytes one register of the vector bank occupies.
///
/// Sixteen, which is the narrowest vector PolyASM's packed rows name. It is
/// stated apart from [`WORD_BYTES`] because the two are different facts that
/// happen to be powers of the same two: a scalar slot is as wide as a guest
/// word and a vector slot as wide as a vector.
pub const VECTOR_BYTES: u8 = 16;

/// Bytes one guest register occupies in the file and in a frame.
///
/// The specification's own stack slot, narrowed to the width an access is
/// spelled in. It is read off `polyasm-format` and stated once, so the stride
/// a frame steps by and the stride the file is laid out in are one statement.
///
/// A slot too wide to name in a byte is an access no width here spells, so
/// the unreachable arm answers [`u8::MAX`]: the layout stops where it is
/// computed, at its own stride.
pub const WORD_BYTES: u8 =
    match ::polyasm_format::executable::STACK_SLOT_BYTES.try_to_u8() {
        Some(bytes) => bytes,
        None => u8::MAX,
    };

pub(crate) mod arch {
    pub(crate) mod aarch64 {
        use crate::consts::raw::{PAGE_LOG_REGISTER, PAGE_LOG_SCRATCH};

        /// The page-log base register, as the five-bit field an instruction
        /// word names it in.
        pub(crate) const LOG: u32 = u32::from(PAGE_LOG_REGISTER);

        /// The register a page-log mark computes its granule index in, as the
        /// five-bit field an instruction word names it in.
        pub(crate) const MARK: u32 = u32::from(PAGE_LOG_SCRATCH);

        pub(crate) mod private {
            /// Bytes a freestanding record's frame reserves for the registers
            /// its opening saves, above the invocation-private storage.
            pub(crate) const FREESTANDING_SAVED_BYTES: usize = 32;

            /// The stack pointer, as the five-bit base field of a load or a
            /// store names it.
            pub(crate) const STACK_POINTER: u32 = 31;

            /// The zero register, as the five-bit source field of a store
            /// names it.
            pub(crate) const ZERO_REGISTER: u32 = 31;
        }
    }

    pub(crate) mod x86_64 {
        use crate::arch::x86_64::Register;

        /// Native seats available for the duration of one guest record.
        ///
        /// R10, R8 and R9 are caller-saved and published and reloaded around
        /// calls. Counted memory and four-argument rows use the ordinary
        /// scratch registers. The remaining seats are preserved by the
        /// record's entrance and return. R15 stays last: records with
        /// invocation-private storage exclude that seat.
        pub(crate) const RESIDENCE: [Register; 8] = [
            Register::R10,
            Register::Rbx,
            Register::R12,
            Register::R13,
            Register::R14,
            Register::R8,
            Register::R9,
            Register::R15,
        ];

        pub(crate) mod float {
            /// How many guest floating registers one record seats in XMM
            /// registers.
            pub(crate) const CAPACITY: usize = 12;
        }
    }
}

pub(crate) mod executable {
    /// Bytes of one host page, the alignment every ELF segment keeps.
    pub(crate) const PAGE: usize = 4096;

    /// Bytes the startup code of a packed executable occupies ahead of the
    /// record bodies.
    pub(crate) const STARTUP_BYTES: usize = 512;

    pub(crate) mod packet {
        /// A distinct read-only segment, outside the process's guest linear
        /// memory.
        pub(crate) const ADDRESS: u64 = 0x0000_0002_0000_0000;
    }
}

#[cfg(feature = "kernels")]
pub(crate) mod kernels {
    pub(crate) mod fold {
        /// How many elements one step of a fold reads at a time.
        pub(crate) const CHUNK: usize = 1024;
    }

    pub(crate) mod pool {
        /// How many spins a worker waits for the next row before it yields its
        /// core.
        pub(crate) const SPINS: u32 = 1 << 8;

        /// How long a worker keeps yielding its core, between rows, before it
        /// sleeps.
        pub(crate) const YIELDING: ::std::time::Duration =
            ::std::time::Duration::from_millis(2);
    }

    pub(crate) mod product {
        /// How many bytes ahead of its tile the streaming road asks for each
        /// column's next line.
        #[cfg(target_arch = "x86_64")]
        pub(crate) const AHEAD: usize = 1024;

        /// How many rows one block of the packed road holds.
        pub(crate) const BLOCK_ROWS: usize = 120;

        /// How many depth steps one panel of the packed road holds.
        #[cfg(target_arch = "x86_64")]
        pub(crate) const PANEL_DEPTH: usize = 192;

        /// How many depth steps of each column the staged road copies at a
        /// time.
        #[cfg(target_arch = "x86_64")]
        pub(crate) const STAGE: usize = 16384;
    }
}

pub(crate) mod library {
    /// What every elementary host entry is named under: the prefix, then the
    /// registry name of the row it answers.
    pub const ELEMENTARY_SYMBOL_PREFIX: &str =
        crate::library::elementary_symbol_prefix!();

    /// The host entry a dedicated `EpipeRunHost` instruction calls.
    ///
    /// Its C ABI is `fn(*mut Return, *const u8, u64) -> WorkId`. The symbol
    /// names the official eDMA builtin
    /// `wasm-direct::interface::e-pipe::run-host-raw`
    /// that `wasm-direct-core` declares in `src/builtins/epipe.rs`.
    pub const EPIPE_RUN_HOST_SYMBOL: &str =
        "wasm-direct::interface::e-pipe::run-host-raw";

    /// What every host operation an emitted body enters is named under.
    ///
    /// The registered numeric identity of the operation follows the prefix.
    pub const HOST_CALL_SYMBOL_PREFIX: &str =
        crate::library::host_call_symbol_prefix!();

    /// The thread-local word an emitted body reads its linear memory base from.
    ///
    /// The host defines it and the library imports it strongly, so a library
    /// opens only in a process that publishes the base.
    pub const LINEAR_MEMORY_BASE_SYMBOL: &str =
        crate::library::linear_memory_base_symbol!();

    /// What the objects of a guest library are linked with.
    ///
    /// `-nostdlib` keeps the startup objects out. The library leaves the linear
    /// memory base and the host operations undefined, and the loader resolves
    /// them at open time: `-z now` binds every one of them when the library
    /// opens. `-Bsymbolic` binds the library's own symbols to its own
    /// definitions, which a stub's instruction-relative reference into the
    /// register file requires. The stack is marked non-executable explicitly.
    pub const LINKER_ARGUMENTS: &[&str] = &[
        "-shared",
        "-nostdlib",
        "-Wl,-Bsymbolic",
        "-Wl,-z,noexecstack",
        "-Wl,-z,now",
    ];

    cfg_select! {
        target_arch = "aarch64" => {
            /// The Cargo target linker override that names the driver in
            /// place of [`LINKER_PROGRAM`].
            pub const LINKER_ENVIRONMENT: &str =
                "CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER";
        }
        target_arch = "arm" => {
            /// The Cargo target linker override that names the driver in
            /// place of [`LINKER_PROGRAM`].
            pub const LINKER_ENVIRONMENT: &str =
                "CARGO_TARGET_ARMV7_UNKNOWN_LINUX_GNUEABIHF_LINKER";
        }
        target_arch = "riscv64" => {
            /// The Cargo target linker override that names the driver in
            /// place of [`LINKER_PROGRAM`].
            pub const LINKER_ENVIRONMENT: &str =
                "CARGO_TARGET_RISCV64GC_UNKNOWN_LINUX_GNU_LINKER";
        }
        target_arch = "x86_64" => {
            /// The Cargo target linker override that names the driver in
            /// place of [`LINKER_PROGRAM`], so a cross-run process links with
            /// the driver of its own architecture.
            pub const LINKER_ENVIRONMENT: &str =
                "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER";
        }
        _ => {}
    }

    /// The compiler driver that links a guest library.
    ///
    /// The driver knows where this host's linker lives and which flavour it is.
    pub const LINKER_PROGRAM: &str = "cc";

    /// The status a resident offload entry answers when the call stays with its
    /// source body: the call site then enters the callee record as an ordinary
    /// call, so a call the runtime declines runs on the CPU.
    pub const OFFLOAD_DECLINED: u64 = 0x4445_434c;

    /// What every operator host entry is named under: the prefix, then the
    /// registry name of the row it answers.
    ///
    /// The entry has the C ABI `fn(descriptor: u64, memory: u64) -> u64`, the
    /// host-call convention's second argument being the base of guest linear
    /// memory: it reads the descriptor at that guest address, answers the
    /// operator over the guest memory the calling thread maps, and returns the
    /// status word the call the row is answers in guest register zero.
    pub const OPERATOR_SYMBOL_PREFIX: &str =
        crate::library::operator_symbol_prefix!();

    /// The host entry a dedicated `RuntimeWorkAbort` instruction calls, with
    /// the C ABI `fn(WorkId)`.
    pub const RUNTIME_WORK_ABORT_SYMBOL: &str = "wasm-direct::runtime::abort";

    /// The host entry a dedicated `RuntimeWorkRead` instruction calls, with the
    /// C ABI `fn() -> WorkId`.
    pub const RUNTIME_WORK_READ_SYMBOL: &str =
        "wasm-direct::runtime::current::id";

    /// The host entry a dedicated `RuntimeWorkWakeCurrent` instruction calls,
    /// with the C ABI `fn()`.
    pub const RUNTIME_WORK_WAKE_CURRENT_SYMBOL: &str =
        "wasm-direct::runtime::current::wake";

    /// The host entry a dedicated `RuntimeWorkWake` instruction calls, with the
    /// C ABI `fn(WorkId)`.
    pub const RUNTIME_WORK_WAKE_SYMBOL: &str = "wasm-direct::runtime::wake";
}

pub(crate) mod options {
    /// Whether a round trip that clears its cell is one write of zero into the
    /// upper half.
    pub(crate) const CLEAR_UPPER_HALF_ROUND_TRIPS: bool = false;

    /// Whether a zero extension of a register whose upper half stands at zero
    /// emits nothing.
    pub(crate) const COUNTED_EXTENSION: bool = false;

    /// Whether a record leaves the last seat of an odd bank empty.
    pub(crate) const EVEN_RESIDENT_BANK: bool = false;

    /// Whether a held guest register survives the branch it is written back at.
    pub(crate) const HOLD_ACROSS_BRANCH: bool = true;

    /// Whether a landing one edge reaches keeps what the cache holds.
    pub(crate) const HOLD_ACROSS_LANDING: bool = false;

    /// The number the host machine answers when a guest asks which one it is.
    pub(crate) const IDENTITY: u32 = 0;

    /// Whether an addition whose answer is neither operand is spelled as
    /// address arithmetic.
    pub(crate) const INDEXED_ADD: bool = true;

    /// Whether a linear-memory access names the base and the guest address
    /// together in one operand byte.
    pub(crate) const INDEX_LINEAR_ACCESSES: bool = true;

    /// The slot of the guest register file that carries the indirect
    /// dispatcher: the slot after every bank the guest writes.
    pub(crate) const INDIRECT_DISPATCH_SLOT: u32 =
        crate::file::Region::IndirectDispatch.slot();

    /// The window of instruction bytes a landing is seated at the head of:
    /// every address is a window head.
    pub(crate) const LANDING_WINDOW: usize = crate::consts::UNSEATED_WINDOW;

    /// Whether a write-back is narrowed to the registers a reader exists for.
    pub(crate) const LIVE_WRITE_BACK: bool = true;

    /// Whether a call site names how far into the guest file its callee
    /// reaches.
    pub(crate) const NARROW_CALL_READERS: bool = false;

    /// Whether the held bank reaches this host's callee-saved registers.
    pub(crate) const PRESERVED_BANK: bool = false;

    /// Whether one cell of a record's own frame stays in a host register for
    /// the whole record.
    pub(crate) const PROMOTE_FRAME_CELL: bool = true;

    /// Whether a load of a cell is written down beside a store of one.
    pub(crate) const RECORD_LOADED_CELLS: bool = true;

    /// Whether a record keeps its hottest guest registers in host ones
    /// throughout.
    pub(crate) const RESIDENT_BANK: bool = true;

    /// Whether a forwarding permission reaches past the first address of its
    /// row.
    pub(crate) const SEAT_BEYOND_FIRST_READ: bool = true;

    /// Whether a call site pays what its seats owe the file once, at the
    /// transfer.
    pub(crate) const SETTLE_ONCE_A_CALL: bool = true;

    /// The bytes at the top of linear memory the guest stack takes at most.
    pub(crate) const STACK_BYTES: u64 = 8 * 1024 * 1024;

    /// The status a body answers when it ran to its end.
    pub(crate) const STATUS_RETURNED: u32 = 0;

    /// The status a body answers when it reached a trap.
    pub(crate) const STATUS_TRAPPED: u32 = 1;

    /// Whether the machine reads back its own bytes to decide that a held
    /// value still stands.
    pub(crate) const VOUCH_BY_READING_BACK: bool = true;

    /// Whether a cell read and written straight back unchanged stays
    /// unspelled.
    pub(crate) const WITHDRAW_SETTLED_ROUND_TRIPS: bool = true;
}

pub(crate) mod raw {
    /// Record number that MemoryCopy calls name for the bulk-copy routine.
    pub const BULK_COPY_RECORD: u32 = u32::MAX;

    /// Status an operator routine answers for a row it leaves to the call the
    /// row carries (`Aarch64Operator`).
    pub const OPERATOR_DECLINED: u64 = 0x5a;

    /// Page-log bytes: one per granule of the 32-bit guest address space.
    pub const PAGE_LOG_BYTES: u64 = 1 << (32 - PAGE_LOG_GRANULE_SHIFT);

    /// One page-log byte stands for `1 << PAGE_LOG_GRANULE_SHIFT` guest bytes.
    pub const PAGE_LOG_GRANULE_SHIFT: u8 = 16;

    /// Register that holds the page-log base inside a body lowered with a page
    /// log (`aarch64_entries`). The body keeps it intact.
    pub const PAGE_LOG_REGISTER: u8 = 23;

    /// Register each page-log mark computes its granule index in.
    pub const PAGE_LOG_SCRATCH: u8 = 24;
}

pub(crate) mod sys {
    pub(crate) mod linux {
        use ::wasm_direct_core::primitive::SignedPrimitive;

        /// The directory descriptor that means "resolve relative to the
        /// current directory".
        ///
        /// Linux spells it as the negative sentinel -100 in a signed
        /// descriptor field, so it is written as a negative `isize`
        /// reinterpreted rather than as the large unsigned number it becomes.
        /// Passing it to `openat` is what makes `openat` behave as `open`,
        /// which is the one way to open a path on the architectures whose
        /// table has no `open`.
        pub(crate) const AT_FDCWD: usize = (-100_isize).to_unsigned();

        /// The Linux clock id for the monotonic clock.
        ///
        /// Monotonic over `CLOCK_REALTIME`, because what this lane measures is
        /// elapsed time and an administrator or NTP steps a realtime clock
        /// backwards. One is the kernel's own value for it.
        pub(crate) const CLOCK_MONOTONIC: usize = 1;

        /// The `madvise` advice that asks for transparent huge pages over a
        /// range.
        pub(crate) const MADV_HUGEPAGE: usize = 14;

        /// The `mmap` flag for a mapping backed by no file.
        ///
        /// Every extent this crate reserves is anonymous: the guest's address
        /// space is zero-filled memory and `mmap` takes no descriptor. The
        /// value is the kernel's x86-64 one, spelled here as a literal from
        /// the kernel table.
        pub(crate) const MAP_ANONYMOUS: usize = 0x20;

        /// The `mmap` flag that demands the requested address and fails if it
        /// is taken.
        ///
        /// Plain `MAP_FIXED` unmaps whatever holds the address, which lets a
        /// reservation destroy live memory; this flag fails instead. That
        /// failure is what makes reserving the guest's fixed address space
        /// safe to attempt.
        pub(crate) const MAP_FIXED_NOREPLACE: usize = 0x10_0000;

        /// The `mmap` flag that reserves no swap for the mapping.
        ///
        /// The guest address space is reserved whole and the guest touches a
        /// fraction of it, so committing backing store for all of it up front
        /// fails on a host with a strict overcommit policy. This asks the
        /// kernel for address space rather than for memory.
        pub(crate) const MAP_NORESERVE: usize = 0x4000;

        /// The `mmap` flag for a copy-on-write mapping visible to this process
        /// alone.
        ///
        /// Guest memory stays inside this process, so the mapping is private;
        /// a shared one publishes the guest's address space to anything that
        /// maps the same object.
        pub(crate) const MAP_PRIVATE: usize = 0x02;

        /// The nanoseconds in one second.
        ///
        /// `clock_gettime` answers a `timespec` of separate seconds and
        /// nanoseconds, and this lane reports one nanosecond count, so the two
        /// fields are folded with this factor.
        pub(crate) const NANOSECONDS_PER_SECOND: u64 = 1_000_000_000;

        /// The `openat` flag that closes the descriptor across an `exec`.
        ///
        /// Set on every descriptor this lane opens, so a descriptor stays out
        /// of every child process. Written in octal as the kernel's own header
        /// writes it.
        pub(crate) const O_CLOEXEC: usize = 0o2_000_000;

        /// The `openat` flag that creates the file if it is absent.
        ///
        /// Paired with [`WRITE_MODE`], which supplies the permissions a newly
        /// created file is given.
        pub(crate) const O_CREAT: usize = 0o100;

        /// The `openat` access mode for reading only.
        ///
        /// Zero, because the access mode occupies the low two bits of the flag
        /// word and read-only is the absence of both. It is named so an open's
        /// intent reads at the call site.
        pub(crate) const O_RDONLY: usize = 0;

        /// The `openat` flag that truncates an existing file to zero length.
        ///
        /// Used with [`O_WRONLY`] so that writing a path replaces its contents
        /// whole.
        pub(crate) const O_TRUNC: usize = 0o1_000;

        /// The `openat` access mode for writing only.
        ///
        /// One, the second of the two low bits of the flag word.
        pub(crate) const O_WRONLY: usize = 1;

        /// The `mmap` protection bit that permits instruction fetch.
        ///
        /// Four, the third of the protection bits. The lane that generates
        /// host instructions maps its code with it.
        pub(crate) const PROT_EXEC: usize = 0x04;

        /// The `mmap` protection word that permits nothing.
        ///
        /// Zero, and it is the protection the guest's address space is first
        /// reserved with: the whole extent is claimed unreadable and
        /// unwritable, and the part the guest owns is then made accessible.
        /// Reserving inaccessible first is what makes an out-of-range guest
        /// address fault where it lands.
        pub(crate) const PROT_NONE: usize = 0x00;

        /// The `mmap` protection bit that permits reading.
        pub(crate) const PROT_READ: usize = 0x01;

        /// The `mmap` protection bit that permits writing.
        ///
        /// Withheld from the extent the guest marked non-writable, which is
        /// how the hardware enforces the guest's non-writable data.
        pub(crate) const PROT_WRITE: usize = 0x02;

        /// The mode word an open that creates no file hands the kernel.
        ///
        /// `openat` reads its fourth argument only when `O_CREAT` is set, so
        /// an open that creates nothing passes a word the kernel skips.
        pub(crate) const UNREAD_MODE: usize = 0;

        /// The permission bits a file created by this lane is given.
        ///
        /// Octal 666 is read and write for everyone, which the process umask
        /// then narrows; it is the mode a plain `creat` uses. The mode offers
        /// no execute bit, because this lane writes data and no programs.
        pub(crate) const WRITE_MODE: usize = 0o666;

        pub(crate) mod executable {
            use ::wasm_direct_core::primitive::U64Primitive;

            use crate::consts::executable::PAGE;

            /// The `exit` system call number on AArch64.
            pub(crate) const EXIT_AARCH64: u8 = 93;

            /// The `exit` system call number on RISC-V.
            pub(crate) const EXIT_RISCV64: u8 = 93;

            /// The `exit` system call number on x86-64.
            pub(crate) const EXIT_X86_64: u8 = 60;

            /// The address the first ELF load segment is placed at.
            pub(crate) const LOAD_ADDRESS: u64 = 0x0040_0000;

            /// The address the text of a packed executable starts at, one page
            /// past the headers.
            pub(crate) const TEXT_ADDRESS: u64 = LOAD_ADDRESS + PAGE.to_u64();

            /// The process exit status a trapped guest ends with.
            pub(crate) const TRAPPED: u8 = 125;
        }

        /// The Linux system call numbers this crate invokes.
        ///
        /// Linux numbers its calls per architecture, and the table is the
        /// kernel's: a different system on the same processor carries none of
        /// these numbers. The architecture selects which row of that table is
        /// meant, so the selection is one `cfg_select!` whose arms name every
        /// table this crate carries.
        pub(crate) mod syscall {
            cfg_select! {
                target_arch = "x86_64" => {
                    /// The `clock_gettime` system call number.
                    pub const CLOCK_GET_TIME: usize = 228;

                    /// The `close` system call number.
                    pub const CLOSE: usize = 3;

                    /// The `exit_group` system call number.
                    ///
                    /// `exit_group` over `exit`, because the whole process
                    /// goes along with the calling thread.
                    pub const EXIT_GROUP: usize = 231;

                    /// The `madvise` system call number.
                    pub const MADVISE: usize = 28;

                    /// The `mlock` system call number.
                    pub const MLOCK: usize = 149;

                    /// The `mmap` system call number.
                    pub const MMAP: usize = 9;

                    /// The `mprotect` system call number.
                    pub const MPROTECT: usize = 10;

                    /// The `munmap` system call number.
                    pub const MUNMAP: usize = 11;

                    /// The `openat` system call number.
                    ///
                    /// `openat` over `open`, because the generic numbering the
                    /// other architectures use carries `openat` alone; passing
                    /// `AT_FDCWD` as the directory gives it the same meaning.
                    pub const OPEN_AT: usize = 257;

                    /// The `read` system call number.
                    ///
                    /// Zero, because `read` is the first entry of the x86-64
                    /// table.
                    pub const READ: usize = 0;

                    /// The `write` system call number.
                    pub const WRITE: usize = 1;
                }
                any(target_arch = "aarch64", target_arch = "riscv64") => {
                    /// The `clock_gettime` system call number.
                    ///
                    /// Both architectures use the generic
                    /// `asm-generic/unistd.h` numbering, so they share one
                    /// value where x86-64 takes its own.
                    pub const CLOCK_GET_TIME: usize = 113;

                    /// The `close` system call number.
                    pub const CLOSE: usize = 57;

                    /// The `exit_group` system call number.
                    pub const EXIT_GROUP: usize = 94;

                    /// The `riscv_flush_icache` system call number.
                    #[cfg(target_arch = "riscv64")]
                    pub const FLUSH_INSTRUCTION_CACHE: usize = 259;

                    /// The `madvise` system call number.
                    pub const MADVISE: usize = 233;

                    /// The `mlock` system call number.
                    pub const MLOCK: usize = 228;

                    /// The `mmap` system call number.
                    pub const MMAP: usize = 222;

                    /// The `mprotect` system call number.
                    pub const MPROTECT: usize = 226;

                    /// The `munmap` system call number.
                    pub const MUNMAP: usize = 215;

                    /// The `openat` system call number.
                    pub const OPEN_AT: usize = 56;

                    /// The `read` system call number.
                    pub const READ: usize = 63;

                    /// The `write` system call number.
                    pub const WRITE: usize = 64;
                }
                target_arch = "arm" => {
                    /// The `clock_gettime64` system call number.
                    pub const CLOCK_GET_TIME: usize = 403;

                    /// The `close` system call number.
                    pub const CLOSE: usize = 6;

                    /// The `exit_group` system call number.
                    pub const EXIT_GROUP: usize = 248;

                    /// The private `cacheflush` system call number.
                    pub const FLUSH_INSTRUCTION_CACHE: usize = 0x000f_0002;

                    /// The `madvise` system call number.
                    pub const MADVISE: usize = 220;

                    /// The `mlock` system call number.
                    pub const MLOCK: usize = 150;

                    /// The `mmap2` system call number, whose offset counts
                    /// pages; every mapping here passes offset zero.
                    pub const MMAP: usize = 192;

                    /// The `mprotect` system call number.
                    pub const MPROTECT: usize = 125;

                    /// The `munmap` system call number.
                    pub const MUNMAP: usize = 91;

                    /// The `openat` system call number.
                    pub const OPEN_AT: usize = 322;

                    /// The `read` system call number.
                    pub const READ: usize = 3;

                    /// The `write` system call number.
                    pub const WRITE: usize = 4;
                }
                _ => {
                    ::core::compile_error!(
                        "this crate carries a system call table for x86-64, \
                         AArch64, RISC-V and Arm alone"
                    );
                }
            }
        }

        pub(crate) mod virtual_memory {
            /// The least span one guest reservation covers, from its base.
            ///
            /// An emitted lane forms a 32-bit guest address as a 64-bit sum: a
            /// zero-extended base plus a signed displacement, or a
            /// zero-extended base plus a zero-extended index
            /// shifted by up to three plus a signed displacement.
            /// Every such sum at or past 2^32 lies in [2^32, 2^36). A
            /// reservation of 2^36 bytes holds all of them, and the
            /// part past the committed window stays unreadable and
            /// unwritable, so each such access faults.
            pub(crate) const GUARDED_SPAN: u64 = 1 << 36;
        }
    }
}
