//! Every constant this crate defines.
//!
//! Isolated here so that a value has one declaration and one place to read why
//! it holds. Each is the default of a flag in [`crate::PolytimeEngineBuilder`],
//! a budget the emitter sizes a caller-lent buffer from, or a number the object
//! this crate writes is spelled in, an instruction field, a relocation kind, a
//! symbol name. All three are constants like any other, so they are declared
//! here and pointed at rather than written into the code as literals.

use ::object::Architecture;
use ::polyasm_format::syscall::Id;

use crate::emitter::Emitter;

pub(crate) use ::polyasm_format::work::{
    MANIFEST_LENGTH_KIND, MANIFEST_POINTER_KIND,
};
pub(crate) use ::polytime_machine_host::library::{
    EPIPE_RUN_HOST_SYMBOL, HOST_CALL_SYMBOL_PREFIX, LINEAR_MEMORY_BASE_SYMBOL,
    LINKER_ARGUMENTS, LINKER_ENVIRONMENT, LINKER_PROGRAM,
    RUNTIME_WORK_ABORT_SYMBOL, RUNTIME_WORK_READ_SYMBOL,
    RUNTIME_WORK_WAKE_CURRENT_SYMBOL, RUNTIME_WORK_WAKE_SYMBOL,
};

/// The complete non-transport core import inventory.
///
/// Transport calls use [`Host::syscall`] and are intentionally absent. A
/// provider cannot make those calls appear as portable core calls.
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
    Id::ProcessSpawnRaw,
    Id::ProcessStatus,
    Id::ProcessWait,
    Id::ProcessTerminate,
    Id::ProcessRelease,
];

/// The emitter a build that is asked for nothing compiles a guest with.
///
/// [`Emitter::MachineHost`], the one lowering this tree carries. A default
/// names a route that exists, so an unqualified run proceeds past the command
/// line.
pub(crate) const DEFAULT_EMITTER: Emitter = Emitter::MachineHost;

/// The guest register one record leaves its result in.
///
/// Zero, the same slot the first argument arrives in, which is what
/// `polytime-core`'s result classification reads. It is spelled apart from
/// [`GUEST_FIRST_ARGUMENT`] because the two are different facts that happen
/// to agree, and a lane that moved one and not the other would be wrong in a
/// way a shared constant would hide.
pub(crate) const GUEST_RESULT: u8 = 0;

/// What the guest-counter-to-body index is named.
///
/// A name and not a kind: nothing chooses between several indexes, so there is
/// no set for a type to close over. One place spells it, and not the one
/// site that writes it so that the shim reading it and the object defining it
/// cannot drift apart.
pub(crate) const INDEX_SYMBOL: &str = ".guest.record.index";

/// What the shim that translates a computed call is named.
///
/// A name for the same reason [`INDEX_SYMBOL`] is one.
pub(crate) const INDIRECT_SYMBOL: &str = ".guest.shim.indirect";

/// Bytes of instruction room one directive can take.
///
/// Derived rather than guessed: the widest directive this machine writes is a
/// frame that preserves the whole callee-saved bank, which costs a fetch and
/// a store per register preserved plus the frame arithmetic around them, and
/// x86-64 fixes fifteen bytes as the longest instruction that assembles at
/// all. [`MACHINE_HOST_INSTRUCTIONS_PER_DIRECTIVE`] times
/// [`MACHINE_HOST_INSTRUCTION_BYTES`] is therefore a bound and not an
/// estimate.
///
/// A per-record budget is what stood here, and it is the wrong unit: records
/// differ by two orders of magnitude in how many steps they carry, so a
/// figure generous for the median stopped every body above it. Directives are
/// the unit code size actually scales with, and the walk counts them before
/// anything is written.
pub(crate) const MACHINE_HOST_CODE_BYTES_PER_DIRECTIVE: usize =
    MACHINE_HOST_INSTRUCTIONS_PER_DIRECTIVE * MACHINE_HOST_INSTRUCTION_BYTES;

/// Bytes of instruction room the second emitter lends per record.
///
/// The machine that emits under [`Emitter::MachineHost`] allocates nothing
/// and grows nothing, so the whole image's code buffer is sized before the
/// walk starts and a record that runs past its share fails the walk rather
/// than reallocating. Four kibibytes is the order one record of the guests
/// measured here compiles to, and being generous costs address space
/// rather than time: the buffer is written from its start, so pages past what
/// is emitted are never touched.
pub(crate) const MACHINE_HOST_CODE_BYTES_PER_RECORD: usize = 1 << 13;

/// Instructions one directive can become.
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
/// and one byte of slack per instruction is not a figure anything reads back.
pub(crate) const MACHINE_HOST_INSTRUCTION_BYTES: usize = 16;

/// Unresolved call sites the second emitter lends per record.
///
/// A call is left pending until every record is closed, because records are
/// emitted in whatever order the walk reaches them, and a host operation is
/// left pending for good: its code is not in the image at all, so a
/// relocation is the only answer and the same table carries it. The budget is
/// per record rather than per image so that the table grows with the call
/// graph it has to hold.
///
/// Thirty-two, because host calls take entries beside the calls into records
/// and a body that makes as many of one as of the other fills a table sized
/// for either alone. Nothing is lost by the room: the table is one word per
/// entry and the whole of it is one allocation the emitter makes once.
pub(crate) const MACHINE_HOST_PENDING_ENTRIES_PER_RECORD: usize = 1 << 5;

/// The register file width the second emitter walks a record against.
///
/// The PolyASM specification's own number, read from `polyasm-format` rather
/// than restated: a register set is carried as one `u32` of bits, so exactly
/// this many registers per bank can be named and a walk given fewer would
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
/// A name and not a kind, for the reason [`INDEX_SYMBOL`] is one. The work's
/// number follows, because a library publishes one of these per work and two
/// works may carry the same manifest text.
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

/// What a call the host could not serve answers the guest with.
///
/// Zero, a *defined* value in the guest's answer register, so a guest reads
/// this call's own answer and never a stale one the last call left there.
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
/// only address that pointer can be written from is the host's, so the file is
/// exported rather than kept private. One name and not one per work: a library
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

/// Bytes of guest memory one host test drives.
///
/// Sixteen, which is wider than every access those tests make and narrow
/// enough that an out-of-bounds one is reached by a small number. The tests
/// that use it read it from here for the same reason everything else does:
/// the window and the array that backs it are one number, not two.

/// What resolves one thread-local address at run time.
///
/// The dynamic loader answers this, so a library naming it needs nothing of a
/// C library. It takes the descriptor a target general-dynamic TLS relocation
/// named and answers the address that thread-local stands at in the calling
/// thread.
pub(crate) const TLS_RESOLVER_SYMBOL: &str = "__tls_get_addr";

/// Bytes of one host page: the unit the guest memory protection, the
/// pagemap reads and the replica regions round to.
pub(crate) const PAGE: u64 = 4096;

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
    /// Bytes each of the start, middle and end probes of a file-backed
    /// region compares with the file.
    pub(crate) const FILE_PROBE_BYTES: u64 = 64;

    /// Pages the fault handler opens for one runtime operation before
    /// `Execution::settle` closes them again; more fall back to every record
    /// page.
    pub(crate) const OPENED_SLOTS: usize = 64;

    /// Pages the guest touched beside device bytes whose record pieces ride
    /// along with every D2H.
    pub(crate) const HOT_PAGES: usize = 256;

    /// Stepped guest accesses the host-visibility trace reports.
    #[cfg(feature = "tracing")]
    pub(crate) const TRACED_STEPS: u64 = 4000;

    /// Answered works the observation spans at most once a bucket exists.
    pub(crate) const OBSERVE_WORKS: usize = 8;

    /// Host-held inputs up to this size renew their watch at every call; wider
    /// ones keep the seal epoch of their sealed pages.
    pub(crate) const WATCH_RENEW_BYTES: u64 = 64 << 10;

    /// Fresh ports from this size on take whole guest pages of their own.
    pub(crate) const OWN_PAGES_BYTES: u64 = 64 << 10;

    /// Host-updated inputs from this size on compare the pages opened since
    /// their last call alone.
    pub(crate) const CHANGED_PAGES_BYTES: usize = 1 << 20;

    /// Bytes one guest access to device-held output bytes brings back at least:
    /// the aligned span around the access, within the dirty record.
    pub(crate) const GUEST_READ_SPAN: usize = 64 << 10;

    /// The deployment lifecycle of one image: PROFILING → OBSERVING → PLANNING
    /// → DEPLOYING → ADMITTING → SERVING, or CPU_ONLY from any of them. Calls
    /// run their CPU bodies in every phase but SERVING.
    pub(crate) const OBSERVING: u8 = 0;

    /// The plan groups are held and their stages load.
    pub(crate) const DEPLOYING: u8 = 1;

    /// Admitted stages serve their calls on the device.
    pub(crate) const SERVING: u8 = 2;

    /// Every call runs its CPU body for the rest of the process.
    pub(crate) const CPU_ONLY: u8 = 3;

    /// The first warm-up work ranks the candidates before any is traced.
    pub(crate) const PROFILING: u8 = 4;

    /// Stages derive from the observed buckets and compile.
    pub(crate) const PLANNING: u8 = 5;

    /// Every captured call runs on the device against its CPU result.
    pub(crate) const ADMITTING: u8 = 6;

    /// Stopped roots discovery reports, the widest closures first.
    #[cfg(all(feature = "npu", target_os = "linux"))]
    pub(crate) const RETAINED_SHOWN: usize = 16;

    /// Characters of a deployment stop the stored outcome keeps.
    pub(crate) const OUTCOME_REASON: usize = 400;

    /// Words of the host file a call site fills: the argument registers of the
    /// register protocol, the array address of the words protocol.
    pub(crate) const FILE_WORDS: usize =
        polytime_machine_host::consts::HOST_CALL_WIDTH;

    /// Bytes the host-call gate brings back around one operation's result slot:
    /// every registered operation answers through a `Return` slot of at most
    /// one page (the widest, a directory entry, holds 256 name bytes).
    pub(crate) const RETURN_SPAN: u64 = 4096;

    /// Inputs from this size on share their captured bytes.
    pub(crate) const SHARED_CAPTURE: usize = 1 << 20;

    /// Fused PEs the schedule check compiles for: the cluster a stage lease
    /// gives.
    pub(crate) const SCHEDULE_PES: u8 = 4;

    /// Seal losses kept for the inputs' write checks.
    pub(crate) const SEAL_LOG: usize = 256;

    /// Host-updated inputs from this size on seal once their bytes hold still.
    pub(crate) const STABLE_INPUT_BYTES: u64 = 1 << 16;

    #[cfg(all(feature = "npu", target_os = "linux"))]
    pub(crate) mod admission {

        /// Inputs from this size on take the live-bytes test of
        /// [`live_constants`].
        pub(crate) const STABLE_BYTES: u64 = 1 << 16;
    }

    pub(crate) mod cache {

        /// Where the compiled artifacts of this process live.
        pub(crate) const AREA: &str = "artifacts/stages";
    }

    pub(crate) mod classes {

        pub(crate) use crate::consts::PAGE;

        /// Guard bytes between the regions of one replica.
        pub(crate) const GAP: u64 = 1 << 20;

        /// Interpreter steps one fitting trace set may take before it thins
        /// out.
        pub(crate) const DENSE_STEPS: u64 = 400_000_000;

        /// Identity base of the runtime ports: above every host address.
        pub(crate) const RUNTIME_PORT: u64 = 1 << 62;

        /// Bytes of the private stack a register-protocol copy enters with.
        pub(crate) const STACK_BYTES: u64 = 8 << 20;

        /// Exact buckets one callee takes at most: every exact bucket compiles
        /// and loads a stage of its own, and a callee whose calls
        /// spread over more buckets keeps its CPU body.
        pub(crate) const EXACT_BUCKETS: usize = 64;
    }

    #[cfg(all(feature = "npu", target_os = "linux"))]
    pub(crate) mod linear {
        use polytime_machine_npu::compiler::linear as program;

        pub(crate) use crate::consts::PAGE;

        /// Pages of the scratch mapping one write-fault timing protects.
        pub(crate) const FAULT_PROBE_PAGES: u64 = 256;

        /// Pagemap entries one read of `/proc/self/pagemap` takes.
        pub(crate) const PAGEMAP_BATCH: u64 = 1 << 16;

        /// The linear program compiles and loads on its PE.
        pub(crate) const DEPLOYING: u8 = 0;

        /// The loaded linear program serves its callees.
        pub(crate) const SERVING: u8 = 1;

        /// Every callee runs its CPU body for the rest of the process.
        pub(crate) const CPU_ONLY: u8 = 2;

        /// Bytes one entry of the page log covers.
        pub(crate) const GRANULE: u64 = 1 << program::PAGE_LOG_GRANULE_SHIFT;

        /// The 32-bit guest address space.
        pub(crate) const GUEST_BLOCK: u64 = 1 << 32;

        /// A 32-bit guest's addresses and counts fill the low half of a
        /// register.
        pub(crate) const GUEST_MASK: u64 = GUEST_BLOCK - 1;

        /// Register file and native stack.
        pub(crate) const LOCAL_BYTES: u64 = 8 << 20;

        /// Region bytes between the guest block and the local area: a store
        /// through a native address marks the granule `(address -
        /// linear) mod 2^32`, and this gap puts every such granule in
        /// the middle of the guest address space, far from data, heap
        /// and stack.
        pub(crate) const LOCAL_GAP: u64 = 2 << 30;

        /// Bytes of the local area the register file takes at most; the
        /// native stack takes the rest.
        pub(crate) const REGISTER_FILE_LIMIT: u64 = 64 << 10;

        /// (start, bytes) pairs the launcher discards from the PE caches.
        pub(crate) const UPLOAD_ENTRIES: u64 = 1 << 16;

        /// Argument registers one call hands the device: every register the
        /// linear call protocol stores into the host file.
        pub(crate) const ARGUMENTS: usize =
            polytime_machine_host::consts::HOST_CALL_WIDTH;

        /// Objects a mirror tracks at most; the least recently read leave
        /// first.
        pub(crate) const OBJECT_LIMIT: usize = 1 << 16;
    }

    pub(crate) mod native {

        /// Block counts of the probe calls one SHA-256 admission runs.
        pub(crate) const SHA256_PROBES: [usize; 5] = [0, 1, 2, 3, 7];

        /// The admission of a callee runs.
        pub(crate) const PENDING: u8 = 0;

        /// Every kernel disagrees with the callee: its calls run its body.
        pub(crate) const STOPPED: u8 = u8::MAX;
    }

    #[cfg(all(feature = "npu", target_os = "linux"))]
    pub(crate) mod placement {

        /// Weight of the newest sample in a running rate.
        pub(crate) const SMOOTHING: f64 = 0.25;

        /// Calls between two placement lines.
        pub(crate) const REPORT_EVERY: u64 = 256;

        /// Weight the newest completed generation takes in [`Reuse`].
        pub(crate) const REUSE_DECAY: f64 = 1.0 / 64.0;
    }

    pub(crate) mod protect {
        pub(crate) use crate::consts::PAGE;

        /// A guest page readable and writable.
        pub(crate) const OPEN: u8 = 0;

        /// A guest page whose bytes live on the device: every access faults.
        pub(crate) const CLOSED: u8 = 1;

        /// A guest page readable alone: a write faults.
        pub(crate) const SEALED: u8 = 2;

        /// The protection site that materializes device bytes.
        pub(crate) const MATERIALIZE: usize = 0;

        /// The protection site of an input edge.
        pub(crate) const EDGE: usize = 1;

        /// The protection site of a copy-back.
        pub(crate) const COPY_BACK: usize = 2;

        /// The protection site of a bulk change.
        pub(crate) const BULK: usize = 3;

        /// The protection site that closes settled pages.
        pub(crate) const SETTLE_CLOSE: usize = 4;

        /// The protection site that opens settled pages.
        pub(crate) const SETTLE_OPEN: usize = 5;

        /// The protection site of a single step.
        pub(crate) const STEP: usize = 6;

        /// The protection site of a guest fault.
        pub(crate) const FAULT: usize = 7;

        /// The protection site that seals pages.
        pub(crate) const SEAL: usize = 8;

        /// Faults in a row one thread takes at one address of a page the table
        /// holds open, before the fault goes to the handler this one replaced:
        /// the table holds a page open only while the kernel does, so a
        /// second fault there comes from elsewhere.
        pub(crate) const REOPEN_LIMIT: u32 = 2;

        /// Single steps one page takes between two device calls.
        pub(crate) const STEP_BUDGET: u8 = 8;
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

#[cfg(feature = "std")]
pub(crate) mod wasm {
    use ::polytime_machine_wasm::PAGE_BYTES;

    /// Bytes reserved for every record's WebAssembly instructions together.
    ///
    /// The machine is deliberately fixed-arena: it can be embedded in a target
    /// that owns no allocator, while this compiler chooses a generous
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
    pub(crate) const HEAP_BYTES: u64 = PAGE_BYTES as u64;

    /// Largest module arena this compiler retries with.
    ///
    /// A WebAssembly binary uses thirty-two-bit section and body lengths, and a
    /// one-gibibyte compiler-side buffer is already wider than any image this
    /// fixed instruction arena can produce. The ceiling also distinguishes a
    /// short output slice from a semantic `OutOfMemory` stop: the latter is
    /// returned after bounded retries rather than making the compiler chase the
    /// format's four-gibibyte theoretical limit.
    pub(crate) const MAX_MODULE_BYTES: usize = 1 << 30;

    /// How many landing and transfer fixups one record may carry.
    ///
    /// This arena is reset when a record closes, so its bound is per body and
    /// not per module. It is intentionally wider than the executable
    /// function-count bound: a single generated state machine may have many
    /// more basic-block edges than the image has functions.
    pub(crate) const STEPS_PER_RECORD: usize = 1 << 20;

    /// Bytes in the private stack at the top of the declared linear memory.
    pub(crate) const STACK_BYTES: u64 = PAGE_BYTES as u64;

    /// The maximum linear memory whose heap boundary the PolyASM linker can
    /// name.
    ///
    /// Linked data addresses and heap-boundary records are currently `u32` even
    /// for a `polyasm64` image. A `wasm64` module can declare more memory, but
    /// doing so here would make the linker truncate the heap authority before
    /// the WebAssembly target ever saw it, so both widths close at the
    /// linker's real boundary.
    pub(crate) const LINKED_MEMORY_BYTES: u64 = 1_u64 << u32::BITS;
}
