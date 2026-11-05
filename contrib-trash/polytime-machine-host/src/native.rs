//! What the compiling machine leaves behind besides the bytes.
//!
//! The bytes alone say nothing about themselves. A linker handed a text
//! section sees one stretch of bytes with every record in it, and a call whose
//! callee lives outside the image is a displacement field the emitter had
//! nothing to write into. Both answers are recorded as the record is written,
//! because that is the only point at which they are known, and both are read
//! back after every record is written, because that is the first point at
//! which they are acted on.
//!
//! The first answer is what the caller reads off the machine's `output` as
//! each record closes, and [`Pending`] is the second. [`Entered`] is
//! what a [`Pending`] names, and it is an enum rather than a number because
//! the two things a call enters are bound by different roads: a record
//! becomes a symbol this image defines, and a host operation becomes a symbol
//! the process outside it does.
//!
//! # Why every cell is an `Option`
//!
//! A machine allocates nothing, so the room for both of these is lent by the
//! caller, and lent room exists before anything is recorded into it. What a
//! cell holds before its record is written is *absence*, and absence is
//! [`None`]. A filler value would have to be some [`Pending`] with a zero in
//! every field, and a call site genuinely left at offset zero is
//! indistinguishable from it — the reader would be deciding, out of a number,
//! a question the number leaves open.

use ::alloc::vec::Vec;
use ::polyasm_format::{
    syscall::{Id, PointerWidth},
    work::Role,
};
use ::polytime_core::capability::Capabilities;

use crate::record::{Transfer, Waiting};

/// The linker-owned data placements used while emitting symbolic addresses.
#[derive(Copy, Clone, Debug)]
pub(crate) struct NativeDataBindings<'lent> {
    /// Guest offsets indexed by original data record identity.
    pub(crate) placements:
        &'lent [::polytime_core::portable::link::DataPlacement],
}

/// Everything the native machine borrows while emitting an image.
#[derive(Debug)]
pub struct NativeMachineInput<'lent> {
    /// The instruction bytes the machine fills.
    pub code: &'lent mut [u8],
    /// Guest offsets indexed by original data record identity, the
    /// placements the linker gave every data record.
    pub data_placements:
        &'lent [::polytime_core::portable::link::DataPlacement],
    /// Every function ordinal beside the guest program counter an indirect
    /// call names it by.
    pub function_placements: &'lent [(u32, u32)],
    /// The capabilities the surrounding machine set promises.
    pub capabilities: Capabilities,
    /// The guest register file shared by every bank and native ABI pointer.
    pub register_file: &'lent mut [u64],
    /// One byte offset for every step that becomes a landing.
    pub landings: &'lent mut [Option<usize>],
    /// The guest's linear memory.
    pub linear_memory: &'lent mut [u8],
    /// Room for calls whose targets are bound after emission.
    pub pending_relocations: &'lent mut [Option<Pending>],
    /// Room for branches whose landings occur later in the record.
    pub waiting_transfers: &'lent mut [Option<Waiting>],
}

/// The native products visible without exposing an architecture assembler.
#[derive(Copy, Clone, Debug)]
pub struct NativeMachineOutput<'seen> {
    /// The code emitted through the current offset.
    pub code: &'seen [u8],
    /// The next byte the machine will emit.
    pub current_offset: usize,
    /// Every call site that still requires an object relocation.
    pub pending_relocations: &'seen [Option<Pending>],
    /// The byte the code of the record that closed most recently began at.
    ///
    /// A machine spends bytes between one record and the next at times, so
    /// the offset a caller reads before directing a body differs from the
    /// byte that body's first instruction stands at. This is that byte, and
    /// it is absent until a record has closed.
    pub record_offset: Option<usize>,
    /// The object and stub layout required by this machine.
    pub stub_abi: NativeStubAbi,
}

/// Object-facing facts shared by every stub of one native machine.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct NativeStubAbi {
    /// The addend applied to a relative field ending its instruction.
    pub relative_relocation_addend: i64,
    /// The byte offset of a body address inside one indirect-index entry.
    pub index_address_offset: usize,
    /// The alignment required by the indirect index.
    pub index_alignment: u64,
    /// The bytes occupied by one indirect-index entry.
    pub index_entry_bytes: usize,
    /// The alignment required by the thread-local guest register file.
    ///
    /// The alignment required by the thread-local guest register file.
    ///
    /// It is a page, and what a page buys is read off an artifact rather
    /// than assumed: lowering it lets the object's thread-locals be reached
    /// without a call into the loader, which is worth two and a third
    /// nanoseconds off every entry, and costs twenty-eight nanoseconds on the
    /// body that enters once and runs a thousand times. Both a line and the
    /// widest register hold the second reading where it stands, so what the
    /// page holds is where the shorter entry stubs place every record after
    /// them, apart from the alignment of the file. Until that is measured
    /// with the placement held still, the page stays.
    pub register_file_alignment: usize,
    /// The bytes required by the thread-local guest register file.
    pub register_file_bytes: usize,
    /// The minimum alignment required by emitted native text.
    pub text_alignment: usize,
}

/// What one unresolved field in a native stub names.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum NativeStubTarget {
    /// The entry point that translates an indirect guest call.
    IndirectDispatcher,
    /// The sorted guest-counter-to-body index.
    IndirectIndex,
    /// The thread-local guest register file descriptor.
    IntegerRegisterFile,
    /// The thread-local guest linear-memory-base descriptor.
    LinearMemoryBase,
    /// One work's manifest bytes.
    Manifest,
    /// One emitted guest record.
    Record(u32),
    /// The platform loader's thread-local resolver.
    ThreadLocalResolver,
}

/// One linker field left by a native stub.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct NativeStubRelocation {
    /// The field's byte offset from the beginning of the stub.
    pub offset: u64,
    /// The symbol the linker must bind there.
    pub target: NativeStubTarget,
}

/// One native stub and all linker fields it leaves unresolved.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NativeStub {
    /// The native instructions in execution order.
    pub code: Vec<u8>,
    /// The linker fields in emission order.
    pub relocations: Vec<NativeStubRelocation>,
}

/// The command that emits the body every unavailable record is bound to.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct NativeTrapStub {}

/// A resident accelerator call reached through the ordinary record ABI.
///
/// An entry that answers the machine's declined status leaves the call to
/// `record`, the callee body, which the stub then enters in place.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct NativeOffloadStub {
    pub entry: u64,
    pub context: u64,
    pub record: u32,
}

/// The command that emits the indirect-call dispatcher.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct NativeIndirectStub {
    /// The number of sorted records the dispatcher searches.
    pub indexed_records: u32,
}

/// The command that emits a reader for one work's manifest address.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct NativeManifestPointerStub {}

/// The command that emits a reader for one work's manifest length.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct NativeManifestLengthStub {
    /// The number of manifest bytes returned by the reader.
    pub byte_length: u32,
}

/// Calls one guest record with three host-supplied integer words.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct NativeRecordStub {
    pub record: u32,
    pub stack_pointer: u64,
}

/// The command that emits one guest-work lifecycle entry point.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct NativeEntryStub {
    /// The record that allocates the guest's layout scratch block.
    pub heap_record: u32,
    /// The width of addresses carried by the guest image.
    pub pointer_width: PointerWidth,
    /// The guest record entered by this lifecycle role.
    pub record: u32,
    /// The lifecycle role this entry point serves.
    pub role: Role,
    /// The initial guest stack pointer.
    pub stack_pointer: u64,
}

/// What one entry a body writes reaches.
///
/// A body calls two kinds of thing whose address stays unknown while it is
/// being written: another record of the same image, and an operation the host
/// process serves. Both leave the same hole in the same instruction, and the
/// hole is filled by different means, so what fills it is decided by which
/// variant this is rather than by a range check on a number. A single number
/// carrying both would need a rule saying which half of its range meant
/// which, and that rule would be stated once where the number is written and
/// again where it is read.
///
/// # What an address row leaves behind
///
/// A row that *forms* an address rather than entering one leaves the same
/// hole, and it is here for the same reason: `DataAddress` and
/// `FunctionAddress` write the address of a thing the emitter leaves unknown
/// too. They are two variants in place of one with a flag, because a data
/// object and a function are numbered by two different tables of the image
/// and a binder handed one number with a flag beside it would be reading the
/// flag to decide which table to ask.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Entered {
    /// The data object of this number, at this many bytes into it.
    Data {
        /// The data object of the image, as the image numbers its objects.
        target_index: u32,
        /// How far into that object the address the row forms points.
        target_offset: u32,
    },

    /// The function of this number, at this many bytes into it.
    Function {
        /// The function of the image, as the image numbers its bodies.
        target_index: u32,
        /// How far into that body the address the row forms points.
        target_offset: u32,
    },

    /// Runs one host-owned ePipe command through its dedicated native entry.
    ///
    /// The emitted call follows the host C ABI with the resolved return-slot
    /// pointer, resolved command pointer and command length as its three
    /// arguments, and reads the returned work identity from the C result.
    EpipeRunHost,

    /// The host operation the closed numeric table names.
    ///
    /// Unlike the dedicated variants in this enum, this enters the generic
    /// two-pointer adapter with the guest register file and linear-memory
    /// base. Its typed identity names values of the closed table alone.
    Host(Id),

    /// The record of this number, as the program numbers its bodies.
    Record(u32),

    /// Aborts the runtime work named by the operation's target operand.
    ///
    /// The emitted call follows the host C ABI with that work identity as its
    /// sole argument and consumes no result.
    RuntimeWorkAbort,

    /// Reads the identity of the runtime work currently being polled.
    ///
    /// The emitted call takes no argument and reads the work identity from
    /// the host C result.
    RuntimeWorkRead,

    /// Wakes the runtime work named by the operation's target operand.
    ///
    /// The emitted call follows the host C ABI with that work identity as its
    /// sole argument and consumes no result.
    RuntimeWorkWake,

    /// Wakes the runtime work currently being polled.
    ///
    /// The emitted call takes no argument and consumes no result.
    RuntimeWorkWakeCurrent,

    /// Answers the elementary row of this opcode through its host entry.
    ///
    /// The emitted call follows the host C ABI `fn(u64) -> u64`, or
    /// `fn(u64, u64) -> u64` for a two-operand row, over the operand words
    /// exactly as the registers hold them, and the answer word is written
    /// back whole. [`crate::library::elementary_symbol`] names the entry.
    Elementary(::polyasm_format::executable::Opcode),

    /// Answers the operator row of this opcode through its host entry.
    ///
    /// The emitted call follows the host C ABI `fn(u64, u64) -> u64` over the
    /// descriptor address the row's register holds and the guest memory base
    /// the second argument register keeps, and the status word is written
    /// back whole into guest register zero, where the call the row is
    /// answers. [`crate::library::operator_symbol`] names the entry.
    Operator(::polyasm_format::executable::Opcode),
}

/// One entry whose target this machine had no address to write.
///
/// Recorded where the entry is emitted, because the instruction's own
/// displacement field is what the binder has to reach and only the emitter
/// knows where it put it. The two bytes are the emitter's own answer, apart
/// from any second reading of the encoding: the hole is where the emitter left
/// it, and the byte the instruction ended at is what a relative displacement
/// is measured from, which is the one thing about this encoding a reader gets
/// wrong.
///
/// It carries bytes in place of a map entry. A map entry names an instruction
/// and leaves the binder to ask a second statement of the encoding how wide
/// that instruction is and where inside it the field sits; the emitter knows
/// both without asking, because it has just written them.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Pending {
    /// The hole the entry left, and where it is measured from.
    pub transfer: Transfer,

    /// What that instruction enters.
    pub entered: Entered,

    /// Original PolyASM PC of the call that emitted this transfer. The AOT
    /// binder uses it to apply a requested placement to that call alone.
    /// Other pending entries carry `None`.
    pub source_pc: Option<u32>,
}

cfg_select! {
    any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64",
    ) => {
        /// The machine of this host with zero room lent and every setting at
        /// its default.
        ///
        /// It is the target a lane names where a frontend carries a program
        /// all the way into this host's code, so it writes zero directives,
        /// and a caller reads every setting of this machine off it.
        impl Default for crate::NativeMachine<'static> {
            #[inline]
            fn default() -> Self {
                match Self::create(NativeMachineInput {
                    code: &mut [],
                    data_placements: &[],
                    function_placements: &[],
                    capabilities: Capabilities::NATIVE,
                    register_file: &mut [],
                    landings: &mut [],
                    linear_memory: &mut [],
                    pending_relocations: &mut [],
                    waiting_transfers: &mut [],
                }) {
                    Ok(machine) => machine,
                    Err(fault) => panic!(
                        "the host machine stops at its default settings: \
                         {fault}"
                    ),
                }
            }
        }
    }
    _ => {}
}
