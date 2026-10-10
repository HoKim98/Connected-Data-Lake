//! Every choice this machine lets a caller make.
//!
//! One of these fields lies outside what PolyASM carries. A record says what
//! one thread of one data-path unit does; whether the window it addresses is
//! registered for the bus is a property of the placement rather than of the
//! body, and [`::polytime_core::capability::Windows`] holds zero fields for
//! it. It is an option here so that the decision is visible and a caller owns
//! it.

use ::clap::Parser;
use ::std::string::String;

/// The policy one data-path emission is asked for.
#[derive(Clone, Debug, PartialEq, Eq, Parser)]
#[command(next_help_heading = "Polytime DPU machine")]
pub struct DpuMachineOptions {
    /// How many bytes of frame one record reserves.
    ///
    /// A data-path unit runs many threads over a small memory, so a frame is
    /// spent once for each of them. A body reserving more than this ends
    /// with an error here, where the error says the number.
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
    /// set up, and an address outside it is unreachable.
    /// [`::polytime_core::capability::Windows`] carries zero registration
    /// state, so a placement decision sees the same window whether this
    /// machine reaches it or stays outside it. The caller states it here.
    #[arg(
        long = "machine-dpu-registered-window",
        env = "POLYTIME_MACHINE_DPU_REGISTERED_WINDOW",
        default_value_t = crate::consts::REGISTERED_WINDOW,
        action = ::clap::ArgAction::Set
    )]
    pub registered_window: bool,

    /// How many of the part's thirty-two vector registers the packed bank
    /// takes, and nothing where this machine is to hold no packed bank.
    ///
    /// `v0` through `v31` are the whole of the file, and the floating bank is
    /// the `s` and `d` views of exactly those registers. PolyASM declares the
    /// floating and the packed banks as two a guest indexes from its own
    /// zero, so a machine writing both has to divide one file between them
    /// and nothing derives where the division falls. It is a caller's
    /// decision, which is why it is here.
    ///
    /// Absent, the whole file is the floating bank and every packed step ends
    /// with an error. A width of zero ends with an error of its own, apart
    /// from the absence: the two are different answers and leaving this unset
    /// spells the absence alone.
    #[arg(
        long = "machine-dpu-vector-registers",
        env = "POLYTIME_MACHINE_DPU_VECTOR_REGISTERS"
    )]
    pub vector_registers: Option<u8>,
}

impl Default for DpuMachineOptions {
    /// Answers the policy an empty command line answers.
    #[inline]
    fn default() -> Self {
        Self {
            frame_bytes: crate::consts::FRAME_BYTES,
            module_prefix: crate::consts::MODULE_PREFIX.into(),
            registered_window: crate::consts::REGISTERED_WINDOW,
            vector_registers: None,
        }
    }
}

/// Emission owns its policy; a selected body borrows that same policy.
pub(crate) enum Configuration<'a> {
    Owned(DpuMachineOptions),
    Borrowed(&'a DpuMachineOptions),
}

impl Configuration<'_> {
    #[inline]
    pub(crate) const fn value(&self) -> &DpuMachineOptions {
        match self {
            Self::Owned(options) => options,
            Self::Borrowed(options) => options,
        }
    }
}

impl ::core::ops::Deref for Configuration<'_> {
    type Target = DpuMachineOptions;

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.value()
    }
}
