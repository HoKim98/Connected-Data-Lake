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
    /// Which slot of the guest register file carries the host dispatcher.
    ///
    /// A host operation is the one entry whose address is not known when the
    /// body is emitted, so the body fetches it from the file it is entered
    /// with rather than carrying a constant that would have to be relocated.
    ///
    /// The default is read off [`crate::file::Region`], which is the one
    /// place the file's layout is written: the slot after every bank the
    /// guest writes. Thirty-two stood here once and is floating register
    /// zero, so a guest that wrote its first float overwrote the address its
    /// next host call is to be reached through; sixty-four stood here after
    /// that and is vector register zero. Reading the map instead of naming a
    /// number is what stops the third of those.
    #[arg(
        long = "machine-native-host-dispatch-slot",
        env = "POLYTIME_MACHINE_NATIVE_HOST_DISPATCH_SLOT",
        default_value_t = crate::file::Region::HostDispatch.slot(),
    )]
    pub host_dispatch_slot: u32,

    /// Which slot of the guest register file carries the indirect dispatcher.
    ///
    /// A call the guest computed names a program counter of the guest's own
    /// image, and a body's address on this host is not that. The translation
    /// is a table the emitter writes beside the bodies, and the shim that
    /// searches it is reached exactly as a host operation is (through the
    /// file), because its address is not known when the body is emitted
    /// either.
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
