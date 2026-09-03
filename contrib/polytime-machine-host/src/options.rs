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
        default_value_t = 0
    )]
    pub identity: u32,

    /// How many bytes at the top of linear memory the guest stack may take.
    ///
    /// A record that asks for more than this is refused rather than served,
    /// so a guest cannot walk its own stack into the memory it addresses.
    #[arg(
        long = "machine-host-stack-bytes",
        env = "POLYTIME_MACHINE_HOST_STACK_BYTES",
        default_value_t = 8 * 1024 * 1024
    )]
    pub stack_bytes: u64,
}

impl Default for HostMachineOptions {
    /// Answers what the environment says, which is what the command line
    /// would have answered had it been given nothing.
    #[inline]
    fn default() -> Self {
        Self::from_env()
    }
}

impl HostMachineOptions {
    /// Reads every option from the environment alone.
    #[inline]
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "host_machine_from_env",
        level = tracing::Level::INFO,
        skip(),
    ))]
    pub fn from_env() -> Self {
        Self::parse_from([env!("CARGO_PKG_NAME")])
    }
}

/// What the compiling machine is told about how to emit.
///
/// Handed over from `contrib/polytime-backend-jit`, where these are that
/// backend's options before emission is ruled to be the machine's work.
/// They are emission decisions, so they belong to whoever emits.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Parser)]
#[command(next_help_heading = "Polytime native machine")]
pub struct NativeMachineOptions {
    /// Which slot of the guest register file carries the indirect dispatcher.
    ///
    /// A call the guest computed names a program counter of the guest's own
    /// image, and a body's address on this host is not that. The translation
    /// is a table the emitter writes beside the bodies, and the shim that
    /// searches it is fetched from the file because its address is not known
    /// when the body is emitted.
    ///
    /// It is the only such pointer. A host operation stood beside it once and
    /// was reached the same way, and it is entered by its own symbol now: the
    /// operation is decided when the body is written, so nothing about it has
    /// to be carried in a register the guest could reach.
    ///
    /// The default is read off [`crate::file::Region`], which is the one place
    /// the file's layout is written: the slot after every bank the guest
    /// writes. Thirty-two stood here once and is floating register zero, so a
    /// guest that wrote its first float overwrote the address its next
    /// computed call is to be reached through; sixty-four stood here after
    /// that and is vector register zero. Reading the map instead of naming a
    /// number is what stops the third of those.
    #[arg(
        long = "machine-native-indirect-dispatch-slot",
        env = "POLYTIME_MACHINE_NATIVE_INDIRECT_DISPATCH_SLOT",
        default_value_t = crate::file::Region::IndirectDispatch.slot(),
    )]
    pub indirect_dispatch_slot: u32,

    /// The status a body answers when it ran to its end.
    #[arg(
        long = "machine-native-status-returned",
        env = "POLYTIME_MACHINE_NATIVE_STATUS_RETURNED",
        default_value_t = 0
    )]
    pub status_returned: u32,

    /// The status a body answers when it reached a trap.
    #[arg(
        long = "machine-native-status-trapped",
        env = "POLYTIME_MACHINE_NATIVE_STATUS_TRAPPED",
        default_value_t = 1
    )]
    pub status_trapped: u32,

    /// Whether a held guest register survives the branch it is written back
    /// at.
    ///
    /// A conditional transfer leaves on one edge and falls through on the
    /// other. The register file is what the leaving edge reads, so every held
    /// register is written back before the transfer either way. What this
    /// decides is the edge that falls through: reachable from that one
    /// transfer alone, so a host register still stands for the guest register
    /// it held, and the run that follows reads it instead of loading the cell
    /// the write-back just filled.
    ///
    /// Turning it off empties the cache at the branch, which is what a landing
    /// does, and every read after one costs a load. The two answers differ in
    /// the emitted body and in nothing else, so one build measures both.
    #[arg(
        long = "machine-native-hold-across-branch",
        env = "POLYTIME_MACHINE_NATIVE_HOLD_ACROSS_BRANCH",
        default_value_t = true,
        action = ::clap::ArgAction::Set
    )]
    pub hold_across_branch: bool,

    /// Whether a landing one edge reaches keeps what the cache holds.
    ///
    /// A landing is where control can arrive from somewhere else, so the
    /// register file is written and the cache emptied at every one of them.
    /// The emptying is what costs: every read after a landing is a load, and
    /// on the bodies this machine is measured against most of the loads sit
    /// within ten instructions of one.
    ///
    /// A landing only one edge reaches has nobody to agree with. The walk
    /// answers how many edges arrive; where the answer is one, the edge is
    /// either the one that falls into the landing, and then what the cache
    /// holds is exactly what arrives, or a transfer, and then nothing falls
    /// in and the step before it left the cache empty. Neither needs a
    /// write-back and neither needs an emptying.
    ///
    /// A walk that says nothing leaves every landing joined, which makes the
    /// two answers identical rather than one of them wrong. The two differ in
    /// the emitted body and in nothing else, so one build measures both.
    #[arg(
        long = "machine-native-hold-across-landing",
        env = "POLYTIME_MACHINE_NATIVE_HOLD_ACROSS_LANDING",
        default_value_t = false,
        action = ::clap::ArgAction::Set
    )]
    pub hold_across_landing: bool,

    /// Whether the held bank reaches this host's callee-saved registers.
    ///
    /// Six host registers are caller-saved and a body owes nothing for them,
    /// which is why the bank was those six and no more. What that width
    /// cannot do is keep a record's hottest guest registers resident and
    /// still leave four free for the widest step: one resident slot is all
    /// six admit, and one slot pays a load at every entry for a store it does
    /// not save.
    ///
    /// Turning this on adds the callee-saved half, which a body pays for with
    /// a push at its opening and a pop at each of its exits, and which
    /// survives an entry into anything written to this host's own convention.
    ///
    /// The two answers differ in the emitted body and in nothing else, so one
    /// build measures both.
    #[arg(
        long = "machine-native-preserved-bank",
        env = "POLYTIME_MACHINE_NATIVE_PRESERVED_BANK",
        default_value_t = false,
        action = ::clap::ArgAction::Set
    )]
    pub preserved_bank: bool,

    /// Whether a write-back is narrowed to the registers a reader exists for.
    ///
    /// A walk that reaches this machine answers, at every point control can
    /// leave, which guest registers a later step may still read. A held
    /// register outside that answer is written back for nobody, so turning
    /// this on drops the store and turning it off writes every held register
    /// back whatever the walk said.
    ///
    /// The two answers differ in the emitted body and in nothing else, so one
    /// build measures both. A walk that says nothing leaves every register
    /// named, which makes the two answers identical rather than one of them
    /// wrong.
    ///
    /// The default is off because turning it on miscompiles. `epipe-stage-1`
    /// of `demo-guest-yield` answers zero under `run` and dies of an illegal
    /// instruction under `bench` with this on, and answers zero under both
    /// with it off, every other flag held. So the walk this reads calls a
    /// register dead that something still reads, and the set it answers is
    /// wrong somewhere this measurement leaves open. It stays behind the flag
    /// until a measurement names that somewhere.
    #[arg(
        long = "machine-native-live-write-back",
        env = "POLYTIME_MACHINE_NATIVE_LIVE_WRITE_BACK",
        default_value_t = false,
        action = ::clap::ArgAction::Set
    )]
    pub live_write_back: bool,

    /// Whether one cell of a record's own frame is held in a host register
    /// for as long as the record lasts.
    ///
    /// A walk answers which cell, and answers nothing wherever it cannot show
    /// that the record is the cell's only reader: the frame is opened once,
    /// every address into it is the stack pointer and a number, and nothing
    /// formed that way leaves the body. With that shown, a host register
    /// stands for the cell and every read of it is a register read and every
    /// write a register write, so a counter a loop carries costs no memory at
    /// all between the points where control leaves the body.
    ///
    /// It is written back before every one of those points, an entry, a
    /// return and a trap, and read again after an entry, because the callee
    /// owns the register it stood in. It is *not* written back at a landing
    /// or a branch, which is what makes a loop carry it: the register stands
    /// for the cell on every path of the record, so an arriving edge finds it
    /// holding what the cell holds whichever way it came.
    ///
    /// The register comes out of the held bank, which is one fewer for guest
    /// registers while the record lasts. The two answers differ in the
    /// emitted body and in nothing else, so one build measures both.
    ///
    /// The default is on. `copy-8-1000-x` of `demo-guest-yield` measures
    /// 3.0923 µs with it off and 2.4770 µs with it on inside one run of one
    /// binary, and 3.2719 µs against 2.4827 µs in the next, every other flag
    /// held; the body it answers for grows from 171 instructions to 179 and
    /// from 825 bytes to 852, because the two instructions it takes out sit
    /// in the loop and the eight it puts in sit at the entry, the write-backs
    /// and the reads that follow them. All twenty-nine works answer what they
    /// answer with it off.
    #[arg(
        long = "machine-native-promote-frame-cell",
        env = "POLYTIME_MACHINE_NATIVE_PROMOTE_FRAME_CELL",
        default_value_t = true,
        action = ::clap::ArgAction::Set
    )]
    pub promote_frame_cell: bool,

    /// Whether a record keeps its hottest guest registers in host ones
    /// throughout.
    ///
    /// A held register stands for a guest one at a *point*, so a landing has
    /// to write the file and empty the cache: an edge arriving from somewhere
    /// else finds the host register holding whatever its own path left. That
    /// write-back is the largest single thing this machine emits, and the
    /// loop behind every landing reads back out of memory once a turn
    /// everything it carries.
    ///
    /// A register held for the whole record has no such point. The placement
    /// is the record's, so every edge into every landing agrees about it
    /// without anything computing the agreement, and the landing owes the
    /// file nothing at all. What it still owes is a write-back wherever
    /// somebody else reads the file, which is a call, a computed call, a host
    /// operation, a return and a trap, and a read back after the ones control
    /// returns from.
    ///
    /// The bank comes out of the held registers, so the record has that many
    /// fewer to allocate from point to point, and it is bounded by the floor
    /// a three-operand step needs. The two answers differ in the emitted body
    /// and in nothing else, so one build measures both.
    #[arg(
        long = "machine-native-resident-bank",
        env = "POLYTIME_MACHINE_NATIVE_RESIDENT_BANK",
        default_value_t = false,
        action = ::clap::ArgAction::Set
    )]
    pub resident_bank: bool,
}

impl Default for NativeMachineOptions {
    /// Answers what the environment says, which is what the command line
    /// would have answered had it been given nothing.
    #[inline]
    fn default() -> Self {
        Self::from_env()
    }
}

impl NativeMachineOptions {
    /// Reads every option from the environment alone.
    #[inline]
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "native_machine_from_env",
        level = tracing::Level::INFO,
        skip(),
    ))]
    pub fn from_env() -> Self {
        Self::parse_from([env!("CARGO_PKG_NAME")])
    }
}
