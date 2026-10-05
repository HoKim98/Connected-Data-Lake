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
/// [`Emitter::MachineHost`], because it is the only lowering this tree still
/// carries: the route every recorded number is taken from lived in
/// `polytime-jit` and went with that crate. A default has to name a route
/// that exists, or an unqualified run fails where the command line is read.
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
/// figure generous for the median refused every body above it. Directives are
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
/// refuse bodies the format allows.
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
/// Zero, and it is not a sentinel for absence: it is a *defined* value put
/// where an undefined one stood. An earlier road left the guest's answer
/// register holding whatever the last call had left there, so a guest
/// of zero trust read a stale answer as this call's own and carried it
/// forward. What the number means is the interface's own failure: every
/// operation this library reaches answers a handle or a count, and neither is
/// zero on success.
pub(crate) const REFUSED_ANSWER: u32 = 0;

/// What the body every unlowered record is reached through is named.
///
/// A name for the same reason [`INDEX_SYMBOL`] is one.
pub(crate) const REFUSED_SYMBOL: &str = ".guest.record.refused";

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
#[cfg(test)]
pub(crate) const TEST_MEMORY_BYTES: usize = 16;

/// What resolves one thread-local address at run time.
///
/// The dynamic loader answers this, so a library naming it needs nothing of a
/// C library. It takes the descriptor a target general-dynamic TLS relocation
/// named and answers the address that thread-local stands at in the calling
/// thread.
pub(crate) const TLS_RESOLVER_SYMBOL: &str = "__tls_get_addr";
