//! Every tuning decision this machine reads.
//!
//! One struct carries them so that a decision is named once, on a command
//! line, in an environment variable and by a default, rather than being a
//! literal somewhere in the machine.

use std::string::String;

use ::clap::Parser;

/// What the host machine is told about the geometry it runs under.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Parser)]
#[command(next_help_heading = "Polytime host machine")]
pub struct HostMachineOptions {
    /// The number this machine answers when a guest asks which one it is.
    #[arg(
        long = "machine-host-identity",
        env = "POLYTIME_MACHINE_HOST_IDENTITY",
        default_value_t = crate::consts::options::IDENTITY
    )]
    pub identity: u32,

    /// How many bytes at the top of linear memory the guest stack takes at
    /// most.
    ///
    /// A record that asks for more than this stops before it runs, so a guest
    /// keeps its own stack out of the memory it addresses.
    #[arg(
        long = "machine-host-stack-bytes",
        env = "POLYTIME_MACHINE_HOST_STACK_BYTES",
        default_value_t = crate::consts::options::STACK_BYTES
    )]
    pub stack_bytes: u64,
}

impl Default for HostMachineOptions {
    /// Answers the defaults the arguments above declare.
    #[inline]
    fn default() -> Self {
        Self {
            identity: crate::consts::options::IDENTITY,
            stack_bytes: crate::consts::options::STACK_BYTES,
        }
    }
}

/// What the compiling machine is told about how to emit.
///
/// Every field is an emission decision, so it belongs to the machine that
/// emits. Each switch changes the emitted body and nothing else, so one
/// build measures both of its answers.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Parser)]
#[command(next_help_heading = "Polytime native machine")]
pub struct NativeMachineOptions {
    /// Which slot of the guest register file carries the indirect dispatcher.
    ///
    /// A call the guest computed names a program counter of the guest's own
    /// image, and the translation to a body's host address is a table the
    /// emitter writes beside the bodies. The shim that searches it is fetched
    /// from this slot, because its address is unknown when the body is
    /// emitted.
    ///
    /// The default is read off [`crate::file::Region`], the one place the
    /// file's layout is written: the slot after every bank the guest writes.
    #[arg(
        long = "machine-native-indirect-dispatch-slot",
        env = "POLYTIME_MACHINE_NATIVE_INDIRECT_DISPATCH_SLOT",
        default_value_t = crate::consts::options::INDIRECT_DISPATCH_SLOT,
    )]
    pub indirect_dispatch_slot: u32,

    /// The status a body answers when it ran to its end.
    #[arg(
        long = "machine-native-status-returned",
        env = "POLYTIME_MACHINE_NATIVE_STATUS_RETURNED",
        default_value_t = crate::consts::options::STATUS_RETURNED
    )]
    pub status_returned: u32,

    /// The status a body answers when it reached a trap.
    #[arg(
        long = "machine-native-status-trapped",
        env = "POLYTIME_MACHINE_NATIVE_STATUS_TRAPPED",
        default_value_t = crate::consts::options::STATUS_TRAPPED
    )]
    pub status_trapped: u32,

    /// Whether a held guest register survives the branch it is written back
    /// at.
    ///
    /// A conditional transfer writes every held register back before it
    /// leaves. On, the edge that falls through keeps reading the host register
    /// that still holds the guest register; off, the cache empties at the
    /// branch as it does at a landing, and every read after it is a load.
    #[arg(
        long = "machine-native-hold-across-branch",
        env = "POLYTIME_MACHINE_NATIVE_HOLD_ACROSS_BRANCH",
        default_value_t = crate::consts::options::HOLD_ACROSS_BRANCH,
        action = ::clap::ArgAction::Set
    )]
    pub hold_across_branch: bool,

    /// Whether an addition whose answer is neither operand is spelled as
    /// address arithmetic.
    ///
    /// The guest's addition names three registers and this host's `add` names
    /// two, so an answer that is neither operand costs a copy ahead of the
    /// add. Address arithmetic reads two registers and writes a third in
    /// one instruction and leaves the flags alone, which no directive here
    /// reads after an addition. An addition a walk names as carried around
    /// a loop's back edge keeps the copy and the two-operand sum, because
    /// the three-operand form is longer in latency on a dependency chain.
    #[arg(
        long = "machine-native-indexed-add",
        env = "POLYTIME_MACHINE_NATIVE_INDEXED_ADD",
        default_value_t = crate::consts::options::INDEXED_ADD,
        action = ::clap::ArgAction::Set
    )]
    pub indexed_add: bool,

    /// Whether a zero extension of a register whose upper half already stands
    /// at zero emits nothing.
    ///
    /// A thirty-two-bit step of this host clears the high half of the register
    /// it writes, so a later zero extension of that register is a truncation
    /// of a half that is zero. The set of such registers is filled by zero
    /// extensions, by every narrow step and by every unsigned load of four
    /// bytes or fewer, and emptied by any other write and wherever the file
    /// stops being this run's to know. The elision happens where the answer
    /// and the operand share one host register.
    #[arg(
        long = "machine-native-counted-extension",
        env = "POLYTIME_MACHINE_NATIVE_COUNTED_EXTENSION",
        default_value_t = crate::consts::options::COUNTED_EXTENSION,
        action = ::clap::ArgAction::Set
    )]
    pub counted_extension: bool,

    /// Whether a landing one edge reaches keeps what the cache holds.
    ///
    /// A landing is where control arrives from somewhere else, so the
    /// register file is written and the cache emptied at every one of them. A
    /// landing exactly one edge reaches has nobody to agree with: the edge
    /// either falls in, carrying exactly what the cache holds, or transfers,
    /// leaving the cache empty. On, such a landing writes nothing back and
    /// empties nothing. A walk that says nothing leaves every landing joined.
    #[arg(
        long = "machine-native-hold-across-landing",
        env = "POLYTIME_MACHINE_NATIVE_HOLD_ACROSS_LANDING",
        default_value_t = crate::consts::options::HOLD_ACROSS_LANDING,
        action = ::clap::ArgAction::Set
    )]
    pub hold_across_landing: bool,

    /// Whether the machine reads back the bytes it already wrote to decide
    /// that a held value still stands.
    ///
    /// A forwarding permission names a cell a host register already holds, and
    /// the machine answers an address out of that register only where nothing
    /// since has written it. Off, position alone decides: the store ended at
    /// the byte this instruction begins at. On, the machine walks its own
    /// emission from the store to the instruction it is spelling and ends the
    /// window at the first spelling opaque to it: a transfer, a return, a
    /// landing, or a write of the carrier or the cell. It pairs with
    /// [`Self::seat_beyond_first_read`], which rests on what it decides.
    #[arg(
        long = "machine-native-vouch-by-reading-back",
        env = "POLYTIME_MACHINE_NATIVE_VOUCH_BY_READING_BACK",
        default_value_t = crate::consts::options::VOUCH_BY_READING_BACK,
        action = ::clap::ArgAction::Set
    )]
    pub vouch_by_reading_back: bool,

    /// Whether a forwarding permission reaches past the first address of the
    /// row it was given for.
    ///
    /// On, the permission is read at every address of the row and vouched for
    /// there through [`Self::vouch_by_reading_back`], so an address that comes
    /// second in a row reaches the held cell when the reads before it left the
    /// carrier alone. Off, the permission is spent at the first address.
    #[arg(
        long = "machine-native-seat-beyond-first-read",
        env = "POLYTIME_MACHINE_NATIVE_SEAT_BEYOND_FIRST_READ",
        default_value_t = crate::consts::options::SEAT_BEYOND_FIRST_READ,
        action = ::clap::ArgAction::Set
    )]
    pub seat_beyond_first_read: bool,

    /// Whether a cell read into a host register and written straight back out
    /// of it is left unspelled where the cell comes out holding what it held.
    ///
    /// A row that widens a thirty-two-bit value reads the low half of its cell
    /// and writes the whole word back; where the upper half already stood at
    /// zero, the pair changes nothing a reader of the cell sees.
    /// [`::polytime_core::machine::kept`] decides each pair out of a seat kept
    /// for every cell of the bank, dropped at every landing, record boundary
    /// and call. A whole word put back where it was taken from is wound back
    /// wherever it stands.
    #[arg(
        long = "machine-native-withdraw-settled-round-trips",
        env = "POLYTIME_MACHINE_NATIVE_WITHDRAW_SETTLED_ROUND_TRIPS",
        default_value_t = crate::consts::options::WITHDRAW_SETTLED_ROUND_TRIPS,
        action = ::clap::ArgAction::Set
    )]
    pub withdraw_settled_round_trips: bool,

    /// Whether a round trip whose cell comes out cleared is spelled as one
    /// write of nothing into the half above the value.
    ///
    /// A narrow read put straight back at the whole width clears the upper
    /// half of its cell. The replacement row clears that half itself, so
    /// [`::polytime_core::machine::kept`] answers it whole for every earlier
    /// value of the half, with [`::polytime_core::machine::Seated::Cleared`]
    /// as the folded row: two instructions become one, and the load of the
    /// cell goes with them.
    #[arg(
        long = "machine-native-clear-upper-half-round-trips",
        env = "POLYTIME_MACHINE_NATIVE_CLEAR_UPPER_HALF_ROUND_TRIPS",
        default_value_t = crate::consts::options::CLEAR_UPPER_HALF_ROUND_TRIPS,
        action = ::clap::ArgAction::Set
    )]
    pub clear_upper_half_round_trips: bool,

    /// Whether a load of a cell is written down beside a store of one.
    ///
    /// [`::polytime_core::machine::Sharing`] keeps the two in separate slots,
    /// and [`::polytime_core::machine::Standing`] says which of the two a
    /// permission was opened by: one resting on the cell alone was opened by a
    /// load and is answered out of the second slot. A value that arrives in
    /// the file rather than being computed, such as the guest stack
    /// pointer a body writes straight into memory, is forwarded through
    /// this slot.
    #[arg(
        long = "machine-native-record-loaded-cells",
        env = "POLYTIME_MACHINE_NATIVE_RECORD_LOADED_CELLS",
        default_value_t = crate::consts::options::RECORD_LOADED_CELLS,
        action = ::clap::ArgAction::Set
    )]
    pub record_loaded_cells: bool,

    /// The window of instruction bytes a landing is seated at the head of.
    ///
    /// A landing is where a loop turns, so the front end fetches from it on
    /// every turn, and one aligned window of instruction bytes is what that
    /// fetch hands over. The gap written ahead of each landing seats it at a
    /// window head; the transfers that reach the landing aim past the gap, so
    /// a loop pays for it in image bytes alone.
    ///
    /// The default is [`crate::consts::UNSEATED_WINDOW`], at which every
    /// address is a window head and no gap is written. The width stops unless
    /// it is a power of two, at the assembler. Whoever lays the code buffer
    /// down lays it at a multiple of this width, and whoever sizes it leaves
    /// room for the gaps.
    #[arg(
        long = "machine-native-landing-window",
        env = "POLYTIME_MACHINE_NATIVE_LANDING_WINDOW",
        default_value_t = crate::consts::options::LANDING_WINDOW,
    )]
    pub landing_window: usize,

    /// Whether the held bank reaches this host's callee-saved registers.
    ///
    /// The caller-saved registers cost a body nothing. On, the callee-saved
    /// half joins the bank, paid with a push at the record's opening and a pop
    /// at each exit, and a record takes it only where [`crate::native`]'s
    /// answer to `Emitter::pressure` says the record names more distinct guest
    /// registers than the volatile half holds.
    #[arg(
        long = "machine-native-preserved-bank",
        env = "POLYTIME_MACHINE_NATIVE_PRESERVED_BANK",
        default_value_t = crate::consts::options::PRESERVED_BANK,
        action = ::clap::ArgAction::Set
    )]
    pub preserved_bank: bool,

    /// Whether a write-back is narrowed to the registers a reader exists for.
    ///
    /// A walk answers, at every point control leaves, which guest registers a
    /// later step still reads. On, a held register outside that answer is
    /// left unwritten; off, every held register is written back. A walk that
    /// says nothing names every register.
    #[arg(
        long = "machine-native-live-write-back",
        env = "POLYTIME_MACHINE_NATIVE_LIVE_WRITE_BACK",
        default_value_t = crate::consts::options::LIVE_WRITE_BACK,
        action = ::clap::ArgAction::Set
    )]
    pub live_write_back: bool,

    /// Whether one cell of a record's own frame is held in a host register
    /// for as long as the record lasts.
    ///
    /// A walk names the cell wherever it shows that the record is the cell's
    /// only reader: the frame is opened once, every address into it is the
    /// stack pointer and a number, and nothing formed that way leaves the
    /// body. The cell is written back before every entry, return and trap,
    /// and read again after an entry, because the callee owns the register
    /// it stood in.
    #[arg(
        long = "machine-native-promote-frame-cell",
        env = "POLYTIME_MACHINE_NATIVE_PROMOTE_FRAME_CELL",
        default_value_t = crate::consts::options::PROMOTE_FRAME_CELL,
        action = ::clap::ArgAction::Set
    )]
    pub promote_frame_cell: bool,

    /// Whether a record keeps its hottest guest registers in host ones
    /// throughout.
    ///
    /// The seats come from [`crate::arch::x86_64::RESIDENCE`] and hold for the
    /// whole record, so every edge into every landing agrees about them and a
    /// landing owes the file nothing. A seat is written back wherever somebody
    /// else reads the file, a call, a computed call, a host operation, a
    /// return and a trap, and read back after the ones control returns
    /// from.
    #[arg(
        long = "machine-native-resident-bank",
        env = "POLYTIME_MACHINE_NATIVE_RESIDENT_BANK",
        default_value_t = crate::consts::options::RESIDENT_BANK,
        action = ::clap::ArgAction::Set
    )]
    pub resident_bank: bool,

    /// Whether a call site names how far into the guest file the body it
    /// enters reaches, so a seat holding a cell past that owes it nothing.
    ///
    /// Every direct entry this machine writes moves the caller's arguments
    /// into the file one row a register, so the registers the callee reads are
    /// the arguments the row carries. An indirect entry and an entry into the
    /// host name nothing and are answered
    /// [`::polytime_core::machine::Reader::Whole`].
    #[arg(
        long = "machine-native-narrow-call-readers",
        env = "POLYTIME_MACHINE_NATIVE_NARROW_CALL_READERS",
        default_value_t = crate::consts::options::NARROW_CALL_READERS,
        action = ::clap::ArgAction::Set
    )]
    pub narrow_call_readers: bool,

    /// Whether a call site pays what its seats owe the file once, at the
    /// transfer, rather than once before it forms the callee's arguments and
    /// once again there.
    ///
    /// The argument rows between the two payments are loads and stores this
    /// machine writes into the file both sides read, and no road out of them
    /// reaches a body that reads a cell, so the transfer is the one leaving.
    #[arg(
        long = "machine-native-settle-once-a-call",
        env = "POLYTIME_MACHINE_NATIVE_SETTLE_ONCE_A_CALL",
        default_value_t = crate::consts::options::SETTLE_ONCE_A_CALL,
        action = ::clap::ArgAction::Set
    )]
    pub settle_once_a_call: bool,

    /// Whether a record leaves the last seat of an odd bank empty, so the
    /// registers it pushes leave the host stack on the boundary without a word
    /// spent to put it there.
    ///
    /// A record that pushes an odd number of seats stands eight bytes off the
    /// boundary the platform requires at a call, and
    /// [`crate::arch::x86_64::Assembler::aligns`] pushes a word carrying
    /// nothing to cover it. On, the last seat stays empty and that word goes.
    #[arg(
        long = "machine-native-even-resident-bank",
        env = "POLYTIME_MACHINE_NATIVE_EVEN_RESIDENT_BANK",
        default_value_t = crate::consts::options::EVEN_RESIDENT_BANK,
        action = ::clap::ArgAction::Set
    )]
    pub even_resident_bank: bool,

    /// Whether an access through the guest's linear memory names the memory's
    /// base and the guest's own address together in one operand byte, rather
    /// than adding the first into the second and then reaching through it.
    ///
    /// The processor forms a base, an index and a displacement in one operand
    /// byte, which [`crate::arch::x86_64::Assembler::indexed_address`] spells.
    /// The addition it replaces leaves a sum and flags that no later step
    /// reads, and a seated index needs no load for the folded address to wait
    /// on.
    #[arg(
        long = "machine-native-index-linear-accesses",
        env = "POLYTIME_MACHINE_NATIVE_INDEX_LINEAR_ACCESSES",
        default_value_t = crate::consts::options::INDEX_LINEAR_ACCESSES,
        action = ::clap::ArgAction::Set
    )]
    pub index_linear_accesses: bool,
}

impl Default for NativeMachineOptions {
    /// Answers the defaults the arguments above declare.
    #[inline]
    fn default() -> Self {
        Self {
            indirect_dispatch_slot:
                crate::consts::options::INDIRECT_DISPATCH_SLOT,
            status_returned: crate::consts::options::STATUS_RETURNED,
            status_trapped: crate::consts::options::STATUS_TRAPPED,
            hold_across_branch: crate::consts::options::HOLD_ACROSS_BRANCH,
            indexed_add: crate::consts::options::INDEXED_ADD,
            counted_extension: crate::consts::options::COUNTED_EXTENSION,
            hold_across_landing: crate::consts::options::HOLD_ACROSS_LANDING,
            vouch_by_reading_back:
                crate::consts::options::VOUCH_BY_READING_BACK,
            seat_beyond_first_read:
                crate::consts::options::SEAT_BEYOND_FIRST_READ,
            withdraw_settled_round_trips:
                crate::consts::options::WITHDRAW_SETTLED_ROUND_TRIPS,
            clear_upper_half_round_trips:
                crate::consts::options::CLEAR_UPPER_HALF_ROUND_TRIPS,
            record_loaded_cells: crate::consts::options::RECORD_LOADED_CELLS,
            landing_window: crate::consts::options::LANDING_WINDOW,
            preserved_bank: crate::consts::options::PRESERVED_BANK,
            live_write_back: crate::consts::options::LIVE_WRITE_BACK,
            promote_frame_cell: crate::consts::options::PROMOTE_FRAME_CELL,
            resident_bank: crate::consts::options::RESIDENT_BANK,
            narrow_call_readers: crate::consts::options::NARROW_CALL_READERS,
            settle_once_a_call: crate::consts::options::SETTLE_ONCE_A_CALL,
            even_resident_bank: crate::consts::options::EVEN_RESIDENT_BANK,
            index_linear_accesses:
                crate::consts::options::INDEX_LINEAR_ACCESSES,
        }
    }
}
