//! Every constant this crate defines.
//!
//! Isolated here so that a value has one declaration and one place to read why
//! it holds. Each is the default of a flag in [`crate::PolytimeEngineBuilder`],
//! a budget the emitter sizes a caller-lent buffer from, or a number the object
//! this crate writes is spelled in, an instruction field, a relocation kind, a
//! symbol name. All three are constants like any other, so they are declared
//! here and pointed at rather than written into the code as literals.

use ::polyasm_format::syscall::Id;

use crate::emitter::Emitter;

/// The byte one body borrows the frame register with.
///
/// `push %rbp`, which is the whole of the prologue this machine emits. It is
/// read out of the emitted code rather than off the instruction map, because
/// the map records what the machine said it wrote and the question a frame
/// audit asks is what it wrote.
pub(crate) const BORROW_FRAME: u8 = 0x55;

/// The distance a four-byte address field is written relative to.
///
/// Minus four. Every field this crate leaves for the linker sits at the end of
/// its own instruction, and the processor adds it to the address of the
/// instruction *after* that, four bytes past where the field begins. The linker
/// computes its distance from the field itself, so this is what closes the gap
/// between the two, and it is the same for every field because every one of
/// them is four bytes wide and last.
pub(crate) const CALL_DISPLACEMENT: i64 = -4;

/// The operand digit that spells a comparison against a constant.
///
/// Seven, from the group-1 table this host encodes an immediate arithmetic
/// operation by: the digit sits where a second register name would and says
/// which of the eight operations of that group the instruction is.
pub(crate) const COMPARE_EXTENSION: u8 = 7;

/// The complete non-transport core import inventory.
///
/// Transport calls use [`Host::syscall`] and are intentionally absent. A
/// provider cannot make those calls appear as portable core calls.
pub(crate) const CORE_IDS: &[Id] = &[
    Id::RuntimeAbort,
    Id::RuntimeWake,
    Id::RuntimeCurrentWake,
    Id::RuntimeCurrentId,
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
    Id::FilesystemOpenFileRaw,
    Id::FilesystemOpenFileWithStatxRaw,
    Id::FilesystemStatxRaw,
    Id::FilesystemMkdirRaw,
    Id::FilesystemUnlinkRaw,
    Id::FilesystemFsync,
    Id::FilesystemRmdirRaw,
    Id::FilesystemStreamListdirRaw,
    Id::ClockWallClockNowRaw,
    Id::TimeSleepRaw,
    Id::ClockFillRandomRaw,
    Id::EpipeRunHostRaw,
    Id::EpipeSpawnRaw,
];

/// The emitter a build that is asked for nothing compiles a guest with.
///
/// [`Emitter::MachineHost`], because it is the only lowering this tree still
/// carries: the route every recorded number is taken from lived in
/// `polytime-jit` and went with that crate. A default has to name a route
/// that exists, or an unqualified run fails where the command line is read.
pub(crate) const DEFAULT_EMITTER: Emitter = Emitter::MachineHost;

/// The first host register a stub keeps a value in across a guest call.
///
/// One. It is caller-saved, so a stub owes it to nobody, and no body this
/// machine emits reaches it without the stub having placed something there
/// first: it is written and read between two calls and never across one.
pub(crate) const ENTRY_FIRST_SCRATCH: u8 = 1;

/// The host register a stub keeps its own caller's argument in.
///
/// Three. It is callee-saved, which is exactly what the value needs: the
/// argument is the host pointer a lifecycle role is handed, and a stub uses
/// it after entering the guest, so it has to survive a call into a body that
/// clobbers every caller-saved register it holds a guest register in.
pub(crate) const ENTRY_SAVED_ARGUMENT: u8 = 3;

/// The host register a body keeps the guest frame in.
///
/// Five. A stub never writes it. It is preserved and given back anyway, for two
/// reasons: a body that stands a frame writes it and gives it back itself, and
/// a stub that preserved it is one that stays correct if a body ever does not,
/// and preserving a third register is also what leaves the stack aligned at
/// every call the stub makes.
pub(crate) const ENTRY_SAVED_FRAME: u8 = 5;

/// The host register a stub keeps a guest address in across a guest call.
///
/// Thirteen. Callee-saved like [`ENTRY_SAVED_ARGUMENT`], because the one value
/// it carries (where the guest heap placed the layout record) is read only
/// after a second body has run.
pub(crate) const ENTRY_SAVED_SCRATCH: u8 = 13;

/// The second host register a stub keeps a value in across a guest call.
///
/// Two, and caller-saved for the same reason [`ENTRY_FIRST_SCRATCH`] is.
pub(crate) const ENTRY_SECOND_SCRATCH: u8 = 2;

/// The guest register one record's first argument arrives in.
///
/// Zero, which is what `polytime-core`'s own argument placement writes the
/// first integer argument into. It is named rather than written as a literal
/// because the stubs place an argument at exactly the same slot that lane
/// does, and the two have to move together.
pub(crate) const GUEST_FIRST_ARGUMENT: u8 = 0;

/// The poll a role answers when the body behind it refused to go on.
///
/// Two, which is `wasm-direct-core`'s `GuestPoll::Trap`. It is written out
/// because a stub places it as an immediate and an immediate is a number; the
/// crate's own test reads the discriminant back out of the type and refuses
/// if the two ever part.
pub(crate) const GUEST_POLL_TRAP: u32 = 2;

/// The guest register one record leaves its result in.
///
/// Zero, the same slot the first argument arrives in, which is what
/// `polytime-core`'s result classification reads. It is spelled apart from
/// [`GUEST_FIRST_ARGUMENT`] because the two are different facts that happen
/// to agree, and a lane that moved one and not the other would be wrong in a
/// way a shared constant would hide.
pub(crate) const GUEST_RESULT: u8 = 0;

/// The guest register one record's second argument arrives in.
///
/// One, for the same reason [`GUEST_FIRST_ARGUMENT`] is zero.
pub(crate) const GUEST_SECOND_ARGUMENT: u8 = 1;

/// What every host operation an emitted body enters is named under.
///
/// The registered numeric identity of the operation follows, because that
/// number is the wire and the audit name beside it in the closed table is not:
/// two operations may never share a number, and a name is a thing a table may
/// spell differently tomorrow. Spelling the symbol from the number is also what
/// keeps this crate from carrying a second copy of the table.
///
/// Strongly undefined, one per operation. What that buys is the check an
/// ordinal pays for on every call: a library naming an operation the process
/// does not serve refuses to load at all, so nothing downstream has to ask
/// whether a number names something.
///
/// The text is a call and not a literal written here, because
/// [`crate::publish`] has to spell the same prefix inside an
/// `#[unsafe(export_name = ...)]`, which admits a literal and never a
/// constant. One `macro_rules!` answers both, so the name a library imports
/// and the name this process defines cannot part.
pub(crate) const HOST_CALL_SYMBOL_PREFIX: &str = host_call_symbol_prefix!();

/// Bytes one field of the host's copy of a layout record occupies.
///
/// Eight, the host's pointer width. The host side of the layout is a run of
/// `usize`, and the guest's side is a run of guest pointers, so the two
/// strides part whenever the guest is narrower than this host. How wide the
/// guest's own field is stays `polytime-core`'s answer, because both lanes
/// that read the record ask it there.
pub(crate) const HOST_LAYOUT_FIELD_BYTES: u8 = 8;

/// Bytes into one index entry the body's address sits at.
///
/// Eight, which is past the guest program counter the entry is searched by.
pub(crate) const INDEX_ADDRESS_OFFSET: u8 = 8;

/// Bytes the record index is aligned to.
///
/// Sixteen, which is one entry, so no entry of the search straddles two lines
/// that a probe would otherwise have to fetch both of.
pub(crate) const INDEX_ALIGNMENT: u64 = 16;

/// Bytes one entry of the record index occupies.
///
/// Sixteen: the guest program counter a body begins at, and the address that
/// body is linked to. Two words and no slot number in between, because the
/// slot is only ever a way of reaching the second word and the linker can
/// write that word directly.
pub(crate) const INDEX_ENTRY_BYTES: usize = 16;

/// What the guest-counter-to-body index is named.
///
/// A name and not a kind: nothing chooses between several indexes, so there is
/// no set for a type to close over. One place spells it, and not the one
/// site that writes it so that the shim reading it and the object defining it
/// cannot drift apart.
pub(crate) const INDEX_SYMBOL: &str = ".guest.record.index";

/// The address scale that reaches one word of the index.
///
/// Three, which is the power of two an address byte names a stride of eight
/// by. The search indexes the entries two words at a time, so the stride is a
/// word and the doubling is in the number, not in the scale.
pub(crate) const INDEX_WORD_SCALE: u8 = 3;

/// The host register the indirect shim holds the upper bound in.
///
/// Eleven. It, [`INDIRECT_LOW`], [`INDIRECT_PROBE`] and [`INDIRECT_INDEX`] are
/// all caller-saved and all outside the argument the shim is handed, so the
/// search costs the body that reached it nothing beyond what it had
/// spilled.
pub(crate) const INDIRECT_HIGH: u8 = 11;

/// The host register the indirect shim holds the index's address in.
///
/// It is a host register and the sixteen of them are
/// [`::polytime_machine_host::HostRegister`]. It stays a number here only
/// until the stub assembler takes that type throughout, which is the same
/// change that moves the machine's own `FILE`, `SCRATCH` and `FRAME` onto it.
pub(crate) const INDIRECT_INDEX: u8 = 10;

/// The host register the indirect shim holds the lower bound in.
///
/// A host register, and a number here for the same reason
/// [`INDIRECT_INDEX`] is.
pub(crate) const INDIRECT_LOW: u8 = 8;

/// The host register the indirect shim holds the entry under test in.
///
/// A host register, and a number here for the same reason
/// [`INDIRECT_INDEX`] is.
pub(crate) const INDIRECT_PROBE: u8 = 9;

/// What the shim that translates a computed call is named.
///
/// A name for the same reason [`INDEX_SYMBOL`] is one.
pub(crate) const INDIRECT_SYMBOL: &str = ".guest.shim.indirect";

/// The operand digit that spells a transfer through a register.
///
/// Four, from the group-5 table this host encodes an indirect transfer by.
pub(crate) const JUMP_EXTENSION: u8 = 4;

/// What the base of the guest's linear memory is looked for under.
///
/// Strongly undefined, as every symbol under [`HOST_CALL_SYMBOL_PREFIX`] is. A
/// library with no base address would take every guest access, a hundred
/// and sixty thousand of them, to host address zero and upward. A host that
/// does not publish this cannot open the library at all, which turns a silent
/// write into someone else's memory into a load that answers.
///
/// It is imported rather than built into the emitted code because the address
/// is the host's to choose. Baking it made the two separately compiled
/// binaries agree by promise, and every item of a `.poly` is zero trust: a
/// guest whose baked address disagreed with where the host mapped would write
/// wherever the guest said. Imported, that disagreement cannot be spelled --
/// there is one value, and it is the one the host mapped at.
pub(crate) const LINEAR_MEMORY_BASE_SYMBOL: &str =
    "wasm-direct::polytime::linear-memory-base";

/// What the object is handed to the linker with.
///
/// `-nostdlib` keeps the startup objects and the C library out. What is *not*
/// passed is `--no-undefined`, and its absence is the point: the base of the
/// guest's linear memory is imported from the host on purpose, so a library
/// that names no undefined symbol would be a library that had baked the
/// address in. The check `--no-undefined` gave up is bought back by the loader,
/// which refuses to open a library whose strong imports it cannot resolve --
/// later than a link error and stricter, because it also catches a host that
/// dropped the symbol after this is built.
///
/// The stack is marked non-executable explicitly because the object carries no
/// note saying so and a linker that finds none assumes the worst.
///
/// `-Bsymbolic` is the one that is not hygiene. A stub reaches the register
/// file by an address relative to its own instruction, which a linker may only
/// write where the symbol cannot be replaced at load time; an exported symbol
/// is replaceable by default, so without this the link refuses the very
/// reference the emitted code is built on. Binding the library's own symbols
/// to its own definitions is also what a guest wants: nothing in the host
/// process may stand in for a record of this image.
///
/// `-z now` is what makes the loader answer for every host operation at the
/// moment the library is opened. Left lazy, a symbol no process defines is
/// discovered by the first call that needs it, in the middle of a measured
/// run, as a fatal error with no answer to give the guest; resolved eagerly,
/// it is one open that fails and a run that never starts. It is also what
/// takes the resolver stub off the first call to each operation.
pub(crate) const LINKER_ARGUMENTS: &[&str] = &[
    "-shared",
    "-nostdlib",
    "-Wl,-Bsymbolic",
    "-Wl,-z,noexecstack",
    "-Wl,-z,now",
];

/// What is asked to turn the object into a shared library.
///
/// The C compiler driver rather than the linker itself, because the driver is
/// what knows where this host's linker lives and which of its flavours it is.
pub(crate) const LINKER_PROGRAM: &str = "cc";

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
pub(crate) const MACHINE_HOST_CODE_BYTES_PER_RECORD: usize = 1 << 12;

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

/// Instruction-map entries the second emitter lends per record.
///
/// The map carries one entry per emitted host instruction, which is what a
/// transfer inside a record resolves through. It is counted in entries rather
/// than bytes because the machine indexes it, and a quarter of the code budget
/// holds a body whose instructions average four bytes, shorter than any
/// transfer this emitter writes, so the map runs out no sooner than the code it
/// describes.
pub(crate) const MACHINE_HOST_MAP_ENTRIES_PER_RECORD: usize = 1 << 10;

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

/// What the length of a work's manifest is published to a host as.
///
/// The two manifest symbols are spelled apart from
/// [`::polyasm_format::work::Work::kind`] because they are not lifecycle roles:
/// a role is entered to run the work and these two are read to describe it, and
/// the dylib contract resolves them optionally where it requires every role.
pub(crate) const MANIFEST_LENGTH_KIND: &str = "manifest-len";

/// What the address of a work's manifest is published to a host as.
///
/// A name, for the reason [`MANIFEST_LENGTH_KIND`] is one.
pub(crate) const MANIFEST_POINTER_KIND: &str = "manifest-ptr";

/// What a work's manifest bytes are named in the object.
///
/// A name and not a kind, for the reason [`INDEX_SYMBOL`] is one. The work's
/// number follows, because a library publishes one of these per work and two
/// works may carry the same manifest text.
pub(crate) const MANIFEST_SYMBOL_PREFIX: &str = ".guest.work.manifest.";

/// The operand slot that says an address of two registers follows.
///
/// Four. It sits where a register name would and is not one: an instruction
/// naming it carries a second byte saying which two registers form the
/// address.
pub(crate) const MODRM_ADDRESSED: u8 = 4;

/// The addressing mode that names a register itself.
///
/// Three, the mode in which no memory is reached at all.
pub(crate) const MODRM_DIRECT: u8 = 3;

/// The addressing mode that reaches memory with no displacement.
///
/// Zero, which is the mode the address-of-two-registers and the
/// relative-to-this-instruction forms are both spelled in.
pub(crate) const MODRM_INDEXED: u8 = 0;

/// The operand slot that says an address relative to this instruction
/// follows.
///
/// Five, under [`MODRM_INDEXED`] alone. It is what makes a reference to a
/// symbol of the same object cost no dynamic relocation.
pub(crate) const MODRM_RELATIVE: u8 = 5;

/// The addressing mode whose displacement is one byte.
///
/// One. It reaches the layout record's fields, which sit within a few dozen
/// bytes of the pointer they are read through.
pub(crate) const MODRM_SHORT: u8 = 1;

/// The addressing mode whose displacement is four bytes.
///
/// Two. It reaches the register file, whose slots run past what one byte
/// covers once the floating bank is counted.
pub(crate) const MODRM_WIDE: u8 = 2;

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

/// The first byte of the instruction one body refuses to go on with.
///
/// Two bytes, because the one this host raises an illegal operation with is
/// two. A single byte would have matched the start of half the instruction
/// set.
pub(crate) const REFUSE_FIRST: u8 = 0x0f;

/// The second byte of the instruction one body refuses to go on with.
///
/// One byte of a two-byte opcode and not a kind of anything: it is meaningless
/// apart from [`REFUSE_FIRST`], and the pair spells exactly one instruction,
/// so there is no set of alternatives for a type to close over.
pub(crate) const REFUSE_SECOND: u8 = 0x0b;

/// Bytes the guest register file is aligned to.
///
/// Sixteen, the widest access any body makes of it.
pub(crate) const REGISTER_FILE_ALIGNMENT: u64 = 16;

/// What the guest register file is published to the host as.
///
/// A host operation is reached through a pointer the file carries, and the
/// only address that pointer can be written from is the host's, so the file is
/// exported rather than kept private. One name and not one per work: a library
/// is one image with one file, and every work of it is entered through the
/// same registers.
pub(crate) const REGISTER_FILE_SYMBOL: &str =
    "wasm-direct::polytime::register-file";

/// The relocation that writes a symbol's own address into a field.
///
/// One, which is this host's `R_X86_64_64`. It is what fills a word of data
/// with an address, and in a shared object the loader is what finishes it.
pub(crate) const RELOCATION_ABSOLUTE: u32 = 1;

/// The relocation that writes a distance from the field to an entered symbol.
///
/// Four, which is this host's `R_X86_64_PLT32`. A call is bound by it rather
/// than by [`RELOCATION_RELATIVE`] so that the linker may route the entry
/// through a stub where it has to.
pub(crate) const RELOCATION_ENTERED: u32 = 4;

/// The relocation that writes a distance from the field to a symbol.
///
/// Two, which is this host's `R_X86_64_PC32`. It is what an address formed
/// relative to the instruction is bound by.
pub(crate) const RELOCATION_RELATIVE: u32 = 2;

/// The relocation that names one thread-local symbol's descriptor.
///
/// Nineteen, which is this host's `R_X86_64_TLSGD`. A module opened after the
/// program starts reaches a thread-local through a descriptor and a call, so
/// this names the descriptor and [`RELOCATION_ENTERED`] names the call.
pub(crate) const RELOCATION_TLS_GENERAL_DYNAMIC: u32 = 19;

/// The byte one body gives the frame register back with.
///
/// `pop %rbp`, the epilogue's whole of it.
pub(crate) const RETURN_FRAME: u8 = 0x5d;

/// The byte one body answers its caller with.
///
/// One opcode and not a kind: this machine writes exactly one way of answering
/// a caller, so there is nothing to choose between.
pub(crate) const RETURN_TO_CALLER: u8 = 0xc3;

/// The instruction prefix that names registers above the seventh and widens
/// an operation.
///
/// Sixty-four. On its own it changes nothing, which is why an instruction that
/// needs none of what the four bits below add writes no prefix at all.
pub(crate) const REX: u8 = 0x40;

/// The prefix bit that names the high half of the register an address is
/// formed from.
pub(crate) const REX_BASE: u8 = 0x01;

/// The prefix bit that names the high half of the register an address is
/// offset by.
pub(crate) const REX_INDEX: u8 = 0x02;

/// The prefix bit that names the high half of the register an instruction
/// reads or writes.
pub(crate) const REX_REGISTER: u8 = 0x04;

/// The prefix bit that widens an operation to sixty-four bits.
///
/// One bit of the prefix. The four bits are not alternatives, because an
/// instruction may need any combination of them at once, so they are a set of
/// flags and
/// not a set of kinds, and each is named where it is combined.
pub(crate) const REX_WIDE: u8 = 0x08;

/// The operand digit that spells an unsigned halving.
///
/// Five, from the shift group. The search halves a count and never a signed
/// value, so the logical form is the one it names.
pub(crate) const SHIFT_RIGHT_EXTENSION: u8 = 5;

/// What separates the namespace from the name in one published work.
///
/// A work carries the two joined in its manifest and nothing else names them,
/// so this is how they are read back apart. It is the same separator
/// `wasm-direct-core` joins a symbol with, which is why a work read out of the
/// manifest and a symbol built from it agree.
pub(crate) const SYMBOL_SEPARATOR: &str = "::";

/// Bytes of guest memory one host test drives.
///
/// Sixteen, which is wider than every access those tests make and narrow
/// enough that an out-of-bounds one is reached by a small number. The tests
/// that use it read it from here for the same reason everything else does:
/// the window and the array that backs it are one number, not two.
#[cfg(test)]
pub(crate) const TEST_MEMORY_BYTES: usize = 16;

/// Bytes every emitted body and stub is aligned to.
///
/// Sixteen, this host's instruction fetch granularity, so a body never begins
/// in the middle of a fetch line.
pub(crate) const TEXT_ALIGNMENT: u64 = 16;

/// What resolves one thread-local address at run time.
///
/// The dynamic loader answers this, so a library naming it needs nothing of a
/// C library. It takes the descriptor a `R_X86_64_TLSGD` relocation named and
/// answers the address that thread-local stands at in the calling thread.
pub(crate) const TLS_RESOLVER_SYMBOL: &str = "__tls_get_addr";
