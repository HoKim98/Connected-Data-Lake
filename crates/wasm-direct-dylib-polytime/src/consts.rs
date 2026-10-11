//! Every constant this crate defines.
//!
//! Isolated here so that a value has one declaration and one place to read why
//! it holds. Each is a budget the host lowering sizes a caller-lent buffer
//! from, or a number the object this crate writes is spelled in, an
//! instruction field, a relocation kind, a symbol name. Both are constants
//! like any other, so they are declared here and pointed at rather than
//! written into the code as literals.

use ::object::Architecture;
use ::polyasm_format::syscall::Id;

pub(crate) use ::polyasm_format::work::{
    MANIFEST_LENGTH_KIND, MANIFEST_POINTER_KIND,
};
pub(crate) use ::polytime_machine_host::library::{
    EPIPE_RUN_HOST_SYMBOL, HOST_CALL_SYMBOL_PREFIX, LINEAR_MEMORY_BASE_SYMBOL,
    LINKER_ARGUMENTS, LINKER_PROGRAM, RUNTIME_WORK_ABORT_SYMBOL,
    RUNTIME_WORK_READ_SYMBOL, RUNTIME_WORK_WAKE_CURRENT_SYMBOL,
    RUNTIME_WORK_WAKE_SYMBOL,
};

/// The complete non-transport core import inventory.
///
/// Transport calls use [`Host::syscall`] and stay outside this list on
/// purpose, so they reach a provider as transport calls alone.
pub(crate) const CORE_IDS: &[Id] = &[
    Id::PipePreadRaw,
    Id::PipePwriteRaw,
    Id::PipeCopyPiped,
    Id::PipeClose,
    Id::PipeGetMaxPipeSize,
    Id::PipeGetPipeSize,
    Id::PipeReadRaw,
    Id::PipeWriteRaw,
    Id::SocketRecvRaw,
    Id::SocketSendRaw,
    Id::SocketAcceptMultishotRaw,
    Id::SocketBindTcpRaw,
    Id::SocketConnectTcpRaw,
    Id::SocketListen,
    Id::SocketConnectUnixRaw,
    Id::SocketBindUdpRaw,
    Id::SocketConnectUdpRaw,
    Id::SocketAcceptRaw,
    Id::SocketBindUnixRaw,
    Id::FilesystemOpenFileRaw,
    Id::FilesystemOpenFileWithStatxRaw,
    Id::FilesystemStatxRaw,
    Id::FilesystemMkdirRaw,
    Id::FilesystemUnlinkRaw,
    Id::FilesystemFsync,
    Id::FilesystemRmdirRaw,
    Id::FilesystemFlock,
    Id::FilesystemReadLinkRaw,
    Id::FilesystemRenameRaw,
    Id::FilesystemStreamListdirRaw,
    Id::ClockWallClockNowRaw,
    Id::TimeSleepRaw,
    Id::ClockFillRandomRaw,
    Id::EpipeSpawnRaw,
    Id::ProcessSpawnRaw,
    Id::ProcessStatus,
    Id::ProcessWait,
    Id::ProcessTerminate,
    Id::ProcessRelease,
];

/// The guest register one record leaves its result in.
///
/// Zero, the same slot the first argument arrives in, which is what
/// `polytime-core`'s result classification reads. It is spelled apart from
/// [`GUEST_FIRST_ARGUMENT`] because the two are different facts that happen
/// to agree, and a lane that moved one alone would be wrong in a way a shared
/// constant would hide.
pub(crate) const GUEST_RESULT: u8 = 0;

/// What the guest-counter-to-body index is named.
///
/// A name, apart from a kind: one index stands, so a type closes over an
/// empty choice. One place spells it, apart from the one site that writes
/// it, so the shim reading it and the object defining it stay together.
pub(crate) const INDEX_SYMBOL: &str = ".guest.record.index";

/// What the shim that translates a computed call is named.
///
/// A name for the same reason [`INDEX_SYMBOL`] is one.
pub(crate) const INDIRECT_SYMBOL: &str = ".guest.shim.indirect";

/// The program name the LLVM frontend's settings are read under.
pub(crate) const LLVM_FRONTEND: &str = "polytime-frontend-llvm";

/// The LLVM frontend's setting that carries a container on into a target's
/// code.
pub(crate) const LLVM_TARGET_FLAG: &str = "--llvm-target";

/// The target both compiled lanes carry a container into: this host.
pub(crate) const LLVM_HOST_TARGET: &str = "x86_64-unknown-linux-gnu";

/// The program name the Cranelift frontend's settings are read under.
pub(crate) const CRANELIFT_FRONTEND: &str = "polytime-frontend-cranelift";

/// The Cranelift frontend's setting that carries a container on into a
/// target's code.
pub(crate) const CRANELIFT_TARGET_FLAG: &str = "--cranelift-target";

/// Bytes of instruction room one directive takes at most.
///
/// Derived rather than guessed: the widest directive this machine writes is a
/// frame that preserves the whole callee-saved bank, which costs a fetch and
/// a store per register preserved plus the frame arithmetic around them, and
/// x86-64 fixes fifteen bytes as the longest instruction that assembles at
/// all. [`MACHINE_HOST_INSTRUCTIONS_PER_DIRECTIVE`] times
/// [`MACHINE_HOST_INSTRUCTION_BYTES`] is therefore a bound, apart from any
/// estimate.
///
/// A per-record budget is what stood here, and it is the wrong unit: records
/// differ by two orders of magnitude in how many steps they carry, so a
/// figure generous for the median stopped every body above it. Directives are
/// the unit code size actually scales with, and the walk counts them before
/// anything is written.
pub(crate) const MACHINE_HOST_CODE_BYTES_PER_DIRECTIVE: usize =
    MACHINE_HOST_INSTRUCTIONS_PER_DIRECTIVE * MACHINE_HOST_INSTRUCTION_BYTES;

/// Bytes of instruction room the host lowering lends per record.
///
/// The host machine a guest is lowered into allocates nothing
/// and grows nothing, so the whole image's code buffer is sized before the
/// walk starts and a record that runs past its share fails the walk rather
/// than reallocating. Four kibibytes is the order one record of the guests
/// measured here compiles to, and being generous costs address space
/// rather than time: the buffer is written from its start, so pages past what
/// is emitted stay untouched.
pub(crate) const MACHINE_HOST_CODE_BYTES_PER_RECORD: usize = 1 << 13;

/// Instructions one directive becomes at most.
///
/// A directive is one step's worth of work and most become one instruction.
/// The widest is a frame that preserves all sixteen registers of the
/// callee-saved bank at two instructions each, with the prologue, the frame
/// arithmetic and the cache traffic around it, so the real worst case sits
/// near forty. Sixty-four is that with room above it.
pub(crate) const MACHINE_HOST_INSTRUCTIONS_PER_DIRECTIVE: usize = 64;

/// The longest instruction this machine's target admits.
///
/// Fifteen bytes, which x86-64 fixes for every instruction regardless of what
/// it spells. Sixteen is written so the product above stays a power of two,
/// and one byte of slack per instruction is a figure nothing reads back.
pub(crate) const MACHINE_HOST_INSTRUCTION_BYTES: usize = 16;

/// Unresolved call sites the host lowering lends per record.
///
/// A call is left pending until every record is closed, because records are
/// emitted in whatever order the walk reaches them, and a host operation is
/// left pending for good: its code lies outside the image, so a relocation
/// is the only answer and the same table carries it. The budget is
/// per record rather than per image so that the table grows with the call
/// graph it has to hold.
///
/// Thirty-two, because host calls take entries beside the calls into records
/// and a body that makes as many of one as of the other fills a table sized
/// for either alone. Nothing is lost by the room: the table is one word per
/// entry and the whole of it is one allocation the emitter makes once.
pub(crate) const MACHINE_HOST_PENDING_ENTRIES_PER_RECORD: usize = 1 << 5;

/// The register file width the host lowering walks a record against.
///
/// The PolyASM specification's own number, read from `polyasm-format` rather
/// than restated: a register set is carried as one `u32` of bits, so exactly
/// this many registers per bank are nameable and a walk given fewer would
/// stop bodies the format allows.
pub(crate) const MACHINE_HOST_REGISTERS: usize =
    ::polyasm_format::executable::REGISTER_SET_WIDTH;

/// Bytes a work's manifest is aligned to.
///
/// One: it is a string of bytes a host reads through a pointer and a length,
/// and nothing indexes it at a wider stride.
pub(crate) const MANIFEST_ALIGNMENT: u64 = 1;

/// What a work's manifest bytes are named in the object.
///
/// A name, apart from a kind, for the reason [`INDEX_SYMBOL`] is one. The
/// work's number follows, because a library publishes one of these per work
/// and two works carry the same manifest text at times.
pub(crate) const MANIFEST_SYMBOL_PREFIX: &str = ".guest.work.manifest.";

/// The extension the relocatable object is written beside the library under.
///
/// The object is kept rather than deleted: it is what the library is linked
/// from, and reading a disassembly of it is how an emitted body is checked
/// against what the machine said it wrote.
pub(crate) const OBJECT_EXTENSION: &str = "o";

/// What one record's body is named when the image gave it no name.
///
/// The record number follows, so a profile of a guest whose names the
/// compiler dropped still names every body apart.
pub(crate) const RECORD_SYMBOL_PREFIX: &str = ".guest.record.";

/// What a call the host left unserved answers the guest with.
///
/// Zero, a *defined* value in the guest's answer register, so a guest reads
/// this call's own answer, apart from a stale one the last call left there.
/// The number means the interface's own failure: every operation this library
/// reaches answers a handle or a count, and both are nonzero on success.
pub(crate) const STOPPED_ANSWER: u32 = 0;

/// What the body every unlowered record is reached through is named.
///
/// A name for the same reason [`INDEX_SYMBOL`] is one.
pub(crate) const STOPPED_SYMBOL: &str = ".guest.record.stopped";

/// What the guest register file is published to the host as.
///
/// A host operation is reached through a pointer the file carries, and the
/// host alone writes that pointer, so the file is exported rather than kept
/// private. One name, apart from one per work: a library
/// is one image with one file, and every work of it is entered through the
/// same registers.
pub(crate) const REGISTER_FILE_SYMBOL: &str =
    "wasm-direct::polytime::register-file";

/// The ELF machine written into every relocatable and shared object.
#[cfg(target_arch = "x86_64")]
pub(crate) const OBJECT_ARCHITECTURE: Architecture = Architecture::X86_64;

#[cfg(target_arch = "aarch64")]
pub(crate) const OBJECT_ARCHITECTURE: Architecture = Architecture::Aarch64;

#[cfg(target_arch = "riscv64")]
pub(crate) const OBJECT_ARCHITECTURE: Architecture = Architecture::Riscv64;

/// Architecture-specific ELF header flags for emitted native instructions.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub(crate) const OBJECT_ELF_FLAGS: u32 = 0;

#[cfg(target_arch = "riscv64")]
pub(crate) const OBJECT_ELF_FLAGS: u32 =
    ::object::elf::EF_RISCV_FLOAT_ABI_DOUBLE;

/// The relocation that writes a symbol's own address into a field.
#[cfg(target_arch = "x86_64")]
pub(crate) const RELOCATION_ABSOLUTE: u32 = ::object::elf::R_X86_64_64;

#[cfg(target_arch = "aarch64")]
pub(crate) const RELOCATION_ABSOLUTE: u32 = ::object::elf::R_AARCH64_ABS64;

#[cfg(target_arch = "riscv64")]
pub(crate) const RELOCATION_ABSOLUTE: u32 = ::object::elf::R_RISCV_64;

/// The relocation that writes a distance from the field to an entered symbol.
#[cfg(target_arch = "x86_64")]
pub(crate) const RELOCATION_ENTERED: u32 = ::object::elf::R_X86_64_PLT32;

#[cfg(target_arch = "aarch64")]
pub(crate) const RELOCATION_ENTERED: u32 = ::object::elf::R_AARCH64_CALL26;

#[cfg(target_arch = "riscv64")]
pub(crate) const RELOCATION_ENTERED: u32 = ::object::elf::R_RISCV_JAL;

/// The relocation that enters a symbol supplied by another ELF image.
#[cfg(target_arch = "x86_64")]
pub(crate) const RELOCATION_EXTERNAL_ENTERED: u32 =
    ::object::elf::R_X86_64_PLT32;

#[cfg(target_arch = "aarch64")]
pub(crate) const RELOCATION_EXTERNAL_ENTERED: u32 =
    ::object::elf::R_AARCH64_CALL26;

#[cfg(target_arch = "riscv64")]
pub(crate) const RELOCATION_EXTERNAL_ENTERED: u32 =
    ::object::elf::R_RISCV_CALL_PLT;

/// The first relocation that forms an address relative to an instruction.
#[cfg(target_arch = "x86_64")]
pub(crate) const RELOCATION_RELATIVE: u32 = ::object::elf::R_X86_64_PC32;

#[cfg(target_arch = "aarch64")]
pub(crate) const RELOCATION_RELATIVE: u32 =
    ::object::elf::R_AARCH64_ADR_PREL_LO21;

#[cfg(target_arch = "riscv64")]
pub(crate) const RELOCATION_RELATIVE: u32 = ::object::elf::R_RISCV_PCREL_HI20;

/// The page-relative first half of a native two-instruction address.
#[cfg(target_arch = "aarch64")]
pub(crate) const RELOCATION_RELATIVE_PAGE: u32 =
    ::object::elf::R_AARCH64_ADR_PREL_PG_HI21;

/// The second half of a native two-instruction address.
#[cfg(target_arch = "aarch64")]
pub(crate) const RELOCATION_RELATIVE_LOW: u32 =
    ::object::elf::R_AARCH64_ADD_ABS_LO12_NC;

#[cfg(target_arch = "riscv64")]
pub(crate) const RELOCATION_RELATIVE_LOW: u32 =
    ::object::elf::R_RISCV_PCREL_LO12_I;

/// The first relocation that names one thread-local symbol's descriptor.
#[cfg(target_arch = "x86_64")]
pub(crate) const RELOCATION_TLS_GENERAL_DYNAMIC: u32 =
    ::object::elf::R_X86_64_TLSGD;

#[cfg(target_arch = "aarch64")]
pub(crate) const RELOCATION_TLS_GENERAL_DYNAMIC: u32 =
    ::object::elf::R_AARCH64_TLSGD_ADR_PAGE21;

#[cfg(target_arch = "riscv64")]
pub(crate) const RELOCATION_TLS_GENERAL_DYNAMIC: u32 =
    ::object::elf::R_RISCV_TLS_GD_HI20;

/// The second half of a native general-dynamic TLS descriptor address.
#[cfg(target_arch = "aarch64")]
pub(crate) const RELOCATION_TLS_GENERAL_DYNAMIC_LOW: u32 =
    ::object::elf::R_AARCH64_TLSGD_ADD_LO12_NC;

#[cfg(target_arch = "riscv64")]
pub(crate) const RELOCATION_TLS_GENERAL_DYNAMIC_LOW: u32 =
    ::object::elf::R_RISCV_PCREL_LO12_I;

/// What resolves one thread-local address at run time.
///
/// The dynamic loader answers this, so a library naming it needs nothing of a
/// C library. It takes the descriptor a target general-dynamic TLS relocation
/// named and answers the address that thread-local stands at in the calling
/// thread.
pub(crate) const TLS_RESOLVER_SYMBOL: &str = "__tls_get_addr";

pub(crate) mod core_host {

    /// The width this boundary reads an address slot at.
    ///
    /// A registered import's address slots state no scalar, and the width that
    /// fills them is the image's. Decoding fixes it: an image whose
    /// imports disagree about their address width is stopped before it loads,
    /// so by the time a call arrives here the image has exactly one width
    /// and the only question left is whether the value fits an address. The
    /// wider of the two answers that for both, and reading it narrower
    /// would stop a sixty-four-bit image's own addresses.
    pub(crate) const ADDRESS_SLOT_WIDTH:
        ::polyasm_format::syscall::PointerWidth =
        ::polyasm_format::syscall::PointerWidth::Bits64;
}

#[cfg(feature = "std")]
pub(crate) mod offload {
    /// Bytes the host-call gate brings back around one operation's result slot:
    /// every registered operation answers through a `Return` slot of at most
    /// one page (the widest, a directory entry, holds 256 name bytes).
    pub(crate) const RETURN_SPAN: u64 = 4096;

    pub(crate) mod native {

        /// Block counts of the probe calls one SHA-256 admission runs.
        pub(crate) const SHA256_PROBES: [usize; 5] = [0, 1, 2, 3, 7];

        /// The admission of a callee runs.
        pub(crate) const PENDING: u8 = 0;

        /// Every kernel disagrees with the callee: its calls run its body.
        pub(crate) const STOPPED: u8 = u8::MAX;

        /// The reference image's heap ceiling as a share of the 32-bit
        /// guest stack base: the guest allocator owns the low quarter.
        pub(crate) const REFERENCE_HEAP_SHARE: u64 = 4;

        /// Bytes of the stack every reference call steps on.
        pub(crate) const REFERENCE_STACK_BYTES: u64 = 8 << 20;

        /// Alignment of the reference stack's base.
        pub(crate) const REFERENCE_STACK_ALIGN: u64 = 4096;

        /// Most steps one reference call takes.
        pub(crate) const REFERENCE_STEPS: u64 = 1 << 40;

        pub(crate) mod q6 {
            use crate::offload::native::q6::Draw;

            /// Argument words of one call.
            pub(crate) const WORDS: usize = 10;

            /// Bytes of the bounds a scan reads: start day and end day
            /// (`i32`), the lowest and highest discount and the quantity
            /// limit (`i64`), C layout.
            pub(crate) const BOUNDS_BYTES: usize = 32;

            /// Bytes of the total a scan writes: the revenue (`i128`, offset
            /// 0) and whether its sum left the `i128` range (one byte,
            /// offset 16).
            pub(crate) const TOTAL_BYTES: usize = 17;

            /// Column lengths (ship dates, discounts, quantities, prices) of
            /// the probe calls one admission runs, and the values each probe
            /// draws.
            pub(crate) const PROBES: [([usize; 4], Draw); 8] = [
                ([0, 0, 0, 0], Draw::Near),
                ([1, 1, 1, 1], Draw::Near),
                ([3, 3, 3, 3], Draw::Edge),
                ([7, 7, 7, 7], Draw::Wide),
                ([9, 9, 9, 9], Draw::Wide),
                ([64, 64, 64, 64], Draw::Near),
                ([257, 300, 260, 258], Draw::Near),
                ([1024, 1024, 1024, 1024], Draw::Near),
            ];
        }
    }

    pub(crate) mod reback {
        /// Bytes of a page the index keys it by.
        pub(crate) const PREFIX: usize = 32;

        /// Pages of one read range searched for a prefix other than zeros.
        pub(crate) const KEY_SEARCH: u64 = 64;

        /// `MLOCK_ONFAULT`: lock present pages and the pages later faults
        /// bring.
        pub(crate) const MLOCK_ONFAULT: libc::c_uint = 1;

        /// `PAGEMAP_SCAN` of `/proc/self/pagemap` (`_IOWR('f', 16, struct
        /// pm_scan_arg)`).
        pub(crate) const PAGEMAP_SCAN: libc::c_ulong = 0xc060_6610;

        /// `PAGE_IS_FILE`: a file page or shared anonymous page.
        pub(crate) const PAGE_IS_FILE: u64 = 1 << 2;

        /// `PAGE_IS_PRESENT`: the page is present.
        pub(crate) const PAGE_IS_PRESENT: u64 = 1 << 3;
    }
}

/// Constants of [`crate::settings`].
pub(crate) mod settings {
    /// Selected candidates take at least one part in this many of the
    /// outermost candidate time.
    pub(crate) const PROFILE_SHARE: u64 = 100;

    /// Bytes laid in front of the emitted guest text.
    pub(crate) const TEXT_PAD: usize = 0;
}

#[cfg(feature = "std")]
pub(crate) mod wasm {
    use ::polytime_machine_wasm::PAGE_BYTES;
    use ::wasm_direct_core::primitive::U64Primitive;

    /// Bytes reserved for every record's WebAssembly instructions together.
    ///
    /// The machine is deliberately fixed-arena: it embeds in a target that
    /// owns no allocator, while this compiler chooses a generous
    /// build-time arena and constructs it directly on the heap. Sixty-four
    /// mebibytes covers more than a million ordinary WebAssembly
    /// instructions and costs the build process only while an explicitly
    /// requested `.wasm` is being produced.
    pub(crate) const CODE_BYTES: usize = 1 << 26;

    /// Bytes of heap guaranteed between initialized data and the private stack.
    ///
    /// One WebAssembly page is also the module allocator's growth unit. Keeping
    /// one in the initial memory means the source allocator has a non-empty
    /// extent even for an image whose initialized data ends on a page boundary.
    pub(crate) const HEAP_BYTES: u64 = PAGE_BYTES.to_u64();

    /// Largest module arena this compiler retries with.
    ///
    /// A WebAssembly binary uses thirty-two-bit section and body lengths, and a
    /// one-gibibyte compiler-side buffer is already wider than any image this
    /// fixed instruction arena produces. The ceiling also distinguishes a
    /// short output slice from a semantic `OutOfMemory` stop: the latter is
    /// returned after bounded retries rather than making the compiler chase the
    /// format's four-gibibyte theoretical limit.
    pub(crate) const MAX_MODULE_BYTES: usize = 1 << 30;

    /// How many landing and transfer fixups one record carries at most.
    ///
    /// This arena is reset when a record closes, so its bound is per body,
    /// apart from the module. It is intentionally wider than the executable
    /// function-count bound: a single generated state machine has many more
    /// basic-block edges than the image has functions at times.
    pub(crate) const STEPS_PER_RECORD: usize = 1 << 20;

    /// Bytes in the private stack at the top of the declared linear memory.
    pub(crate) const STACK_BYTES: u64 = PAGE_BYTES.to_u64();

    /// The maximum linear memory whose heap boundary the PolyASM linker
    /// names.
    ///
    /// Linked data addresses and heap-boundary records are currently `u32` even
    /// for a `polyasm64` image. A `wasm64` module declares more memory at will,
    /// but doing so here would make the linker truncate the heap authority
    /// before the WebAssembly target ever saw it, so both widths close at the
    /// linker's real boundary.
    pub(crate) const LINKED_MEMORY_BYTES: u64 = 1_u64 << u32::BITS;
}
