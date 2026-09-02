//! Every choice this machine lets a caller make.
//!
//! One of these fields is a thing PolyASM cannot carry. A record says what one
//! thread of one data-path unit does; whether the window it addresses was
//! registered for the bus is a property of the placement rather than of the
//! body, and there is no field for it in
//! [`::polytime_core::capability::Windows`]. It is an option here so that the
//! decision is visible and a caller owns it.

use ::std::string::String;

use ::clap::Parser;

/// The policy one data-path emission is asked for.
#[derive(Clone, Debug, PartialEq, Eq, Parser)]
#[command(next_help_heading = "Polytime DPU machine")]
pub struct DpuMachineOptions {
    /// How many bytes of frame one record reserves.
    ///
    /// A data-path unit runs many threads over a small memory, so a frame is
    /// spent once for each of them. A body reserving more than this is
    /// refused here, where the refusal can say the number.
    #[arg(
        long = "machine-dpu-frame-bytes",
        env = "POLYTIME_MACHINE_DPU_FRAME_BYTES",
        default_value_t = crate::consts::FRAME_BYTES
    )]
    pub frame_bytes: u32,

    /// The name every emitted body and the table that reaches them carries.
    #[arg(
        long = "machine-dpu-module-prefix",
        env = "POLYTIME_MACHINE_DPU_MODULE_PREFIX",
        default_value = crate::consts::MODULE_PREFIX
    )]
    pub module_prefix: String,

    /// Whether the window a guest addresses is registered for the bus.
    ///
    /// A data-path unit reads host memory through a translation the driver
    /// set up, and an address outside it is not slow but unreachable. Nothing
    /// in [`::polytime_core::capability::Windows`] says whether a window has
    /// been registered, so a placement decision cannot tell a window this
    /// machine can address from one it cannot. Stating it here is the least
    /// dishonest place for it, and that this is the least dishonest place is
    /// the finding.
    #[arg(
        long = "machine-dpu-registered-window",
        env = "POLYTIME_MACHINE_DPU_REGISTERED_WINDOW",
        default_value_t = crate::consts::REGISTERED_WINDOW,
        action = ::clap::ArgAction::Set
    )]
    pub registered_window: bool,
}

impl Default for DpuMachineOptions {
    /// Answers what the environment says, which is what the command line
    /// would have answered had it been given nothing.
    #[inline]
    fn default() -> Self {
        Self::from_env()
    }
}

impl DpuMachineOptions {
    /// Reads every option from the environment alone.
    #[inline]
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "dpu_machine_from_env",
        level = tracing::Level::INFO,
        skip(),
    ))]
    pub fn from_env() -> Self {
        Self::parse_from([env!("CARGO_PKG_NAME")])
    }
}
