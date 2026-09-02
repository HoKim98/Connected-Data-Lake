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
    #[::tracing::instrument(
        name = "host_machine_from_env",
        level = tracing::Level::INFO,
        skip(),
    )]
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
    #[::tracing::instrument(
        name = "native_machine_from_env",
        level = tracing::Level::INFO,
        skip(),
    )]
    pub fn from_env() -> Self {
        Self::parse_from([env!("CARGO_PKG_NAME")])
    }
}
