//! The switches of the offload runtime, the emitter and their reports, set
//! once from the host's command line.
//!
//! [`PolytimeSettings`] is a `clap` group [`crate::PolytimeLaneBuilder`]
//! flattens, so every host that parses a lane parses these beside it, and the
//! environment reaches each one through its field's `env` name.
//! [`crate::PolytimeLaneBuilder::build`] publishes the parsed group for the
//! process ([`publish`]); the emitter, the offload runtime and the fault
//! handlers read it through [`settings`], which answers the defaults until a
//! lane publishes its own.

#[cfg(feature = "clap")]
use alloc::string::String;
use std::{path::PathBuf, sync::OnceLock};

use crate::consts::{
    LINKER_PROGRAM,
    settings::{PROFILE_SHARE, TEXT_PAD},
};

/// The switches of the offload runtime, the emitter and their reports.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(::clap::Args))]
#[cfg_attr(feature = "clap", group(skip))]
pub struct PolytimeSettings {
    /// The native compiler driver that links an emitted image
    #[cfg_attr(
        feature = "clap",
        arg(
            long = "polytime-linker",
            env = ::polytime_machine_host::library::LINKER_ENVIRONMENT,
            value_name = "PROGRAM",
            default_value = LINKER_PROGRAM,
        )
    )]
    pub linker: PathBuf,

    /// Bytes laid in front of the emitted guest text
    #[cfg_attr(
        feature = "clap",
        arg(
            long = "polytime-text-pad",
            env = "WASM_DIRECT_GUEST_TEXT_PAD",
            value_name = "BYTES",
            default_value_t = TEXT_PAD,
        )
    )]
    pub text_pad: usize,

    /// Report each step of an AOT emission and reservation
    #[cfg_attr(
        feature = "clap",
        arg(
            long = "polytime-aot-progress",
            env = "POLYTIME_AOT_PROGRESS",
            value_parser = ::clap::builder::FalseyValueParser::new(),
        )
    )]
    pub aot_progress: bool,

    /// Keep each device output on the device until a guest access or a later
    /// call reads it
    #[cfg_attr(
        feature = "clap",
        arg(
            long = "polytime-lazy",
            env = "POLYTIME_LAZY",
            value_name = "BOOL",
            value_parser = ::clap::builder::BoolishValueParser::new(),
            action = ::clap::ArgAction::Set,
            default_value_t = false,
        )
    )]
    pub lazy: bool,

    /// Select a candidate whose warm-up time reaches one part in this many
    /// of the outermost candidate time
    #[cfg_attr(
        feature = "clap",
        arg(
            long = "polytime-profile-share",
            env = "POLYTIME_PROFILE_SHARE",
            value_name = "PARTS",
            value_parser = ::clap::value_parser!(u64).range(1..),
            default_value_t = PROFILE_SHARE,
        )
    )]
    pub profile_share: u64,

    /// The file the operator rows' counts and host kernel times land in when
    /// the process ends
    #[cfg_attr(
        feature = "clap",
        arg(
            long = "polytime-row-profile",
            env = "POLYTIME_ROW_PROFILE",
            value_name = "FILE",
        )
    )]
    pub row_profile: Option<PathBuf>,

    /// The PEs each device stage spans, the RNGD machine's own count by
    /// default
    #[cfg_attr(
        feature = "clap",
        arg(
            long = "polytime-npu-pes",
            env = "POLYTIME_NPU_PES",
            value_name = "PES",
        )
    )]
    pub npu_pes: Option<u32>,

    /// The directory a linear call keeps its device and interpreter bytes in
    #[cfg_attr(
        feature = "clap",
        arg(
            long = "polytime-npu-dump",
            env = "POLYTIME_NPU_DUMP",
            value_name = "DIR",
        )
    )]
    pub npu_dump: Option<PathBuf>,

    /// The directory every linked ahead-of-time object is kept in, the
    /// ahead-of-time form's own directory by default
    #[cfg_attr(
        feature = "clap",
        arg(
            long = "polytime-aot-directory",
            env = "POLYTIME_AOT_DIRECTORY",
            value_name = "DIR",
        )
    )]
    pub aot_directory: Option<PathBuf>,

    /// Report each guest fault on a protected page and each stepped guest
    /// access
    #[cfg_attr(
        feature = "clap",
        arg(
            long = "polytime-host-visibility-trace",
            env = "POLYTIME_HOST_VISIBILITY_TRACE",
            value_parser = ::clap::builder::FalseyValueParser::new(),
        )
    )]
    pub host_visibility_trace: bool,

    /// Report the microseconds of each part of a served call of a
    /// millisecond or more
    #[cfg_attr(
        feature = "clap",
        arg(
            long = "polytime-resident-timing",
            env = "POLYTIME_RESIDENT_TIMING",
            value_parser = ::clap::builder::FalseyValueParser::new(),
        )
    )]
    pub resident_timing: bool,

    /// Time each program's steps of every device stage beside the stage
    #[cfg_attr(
        feature = "clap",
        arg(
            long = "polytime-profile-kinds",
            env = "POLYTIME_PROFILE_KINDS",
            value_parser = ::clap::builder::FalseyValueParser::new(),
        )
    )]
    pub profile_kinds: bool,

    /// Report the wide inputs of each served call with constants
    #[cfg_attr(
        feature = "clap",
        arg(
            long = "polytime-resident-trace",
            env = "POLYTIME_RESIDENT_TRACE",
            value_parser = ::clap::builder::FalseyValueParser::new(),
        )
    )]
    pub resident_trace: bool,

    /// Report the residency decisions of the first served calls
    #[cfg_attr(
        feature = "clap",
        arg(
            long = "polytime-residency-decisions",
            env = "POLYTIME_RESIDENCY_DECISIONS",
            value_parser = ::clap::builder::FalseyValueParser::new(),
        )
    )]
    pub residency_decisions: bool,

    /// Record the page ranges of the latest seal losses
    #[cfg_attr(
        feature = "clap",
        arg(
            long = "polytime-seal-log",
            env = "POLYTIME_SEAL_LOG",
            value_name = "BOOL",
            value_parser = ::clap::builder::BoolishValueParser::new(),
            action = ::clap::ArgAction::Set,
            default_value_t = true,
        )
    )]
    pub seal_log: bool,

    /// Give each wide fresh port whole guest pages of its own
    #[cfg_attr(
        feature = "clap",
        arg(
            long = "polytime-own-pages",
            env = "POLYTIME_OWN_PAGES",
            value_name = "BOOL",
            value_parser = ::clap::builder::BoolishValueParser::new(),
            action = ::clap::ArgAction::Set,
            default_value_t = true,
        )
    )]
    pub own_pages: bool,

    /// Skip the device clear of an output the call writes whole
    #[cfg_attr(
        feature = "clap",
        arg(
            long = "polytime-resident-whole",
            env = "POLYTIME_RESIDENT_WHOLE",
            value_name = "BOOL",
            value_parser = ::clap::builder::BoolishValueParser::new(),
            action = ::clap::ArgAction::Set,
            default_value_t = true,
        )
    )]
    pub resident_whole: bool,

    /// Compare the opened pages of a wide host-updated input in place of its
    /// whole bytes
    #[cfg_attr(
        feature = "clap",
        arg(
            long = "polytime-opened-pages",
            env = "POLYTIME_OPENED_PAGES",
            value_name = "BOOL",
            value_parser = ::clap::builder::BoolishValueParser::new(),
            action = ::clap::ArgAction::Set,
            default_value_t = true,
        )
    )]
    pub opened_pages: bool,

    /// Bring the outputs the guest reads back with their call
    #[cfg_attr(
        feature = "clap",
        arg(
            long = "polytime-eager-reads",
            env = "POLYTIME_EAGER_READS",
            value_name = "BOOL",
            value_parser = ::clap::builder::BoolishValueParser::new(),
            action = ::clap::ArgAction::Set,
            default_value_t = true,
        )
    )]
    pub eager_reads: bool,

    /// Carry a container on into this host's code through the Cranelift
    /// frontend in place of the LLVM frontend
    #[cfg_attr(
        feature = "clap",
        arg(
            long = "polytime-cranelift-target",
            env = "POLYTIME_CRANELIFT_HOST_TARGET",
            value_name = "BOOL",
            value_parser = ::clap::builder::BoolishValueParser::new(),
            action = ::clap::ArgAction::Set,
            default_value_t = false,
        )
    )]
    pub cranelift_target: bool,
}

impl Default for PolytimeSettings {
    #[inline]
    fn default() -> Self {
        Self {
            linker: PathBuf::from(LINKER_PROGRAM),
            text_pad: TEXT_PAD,
            aot_progress: false,
            lazy: false,
            profile_share: PROFILE_SHARE,
            row_profile: None,
            npu_pes: None,
            npu_dump: None,
            aot_directory: None,
            host_visibility_trace: false,
            resident_timing: false,
            profile_kinds: false,
            resident_trace: false,
            residency_decisions: false,
            seal_log: true,
            own_pages: true,
            resident_whole: true,
            opened_pages: true,
            eager_reads: true,
            cranelift_target: false,
        }
    }
}

/// The settings the process runs under.
static SETTINGS: OnceLock<PolytimeSettings> = OnceLock::new();

/// Publishes `settings` for the process; the first published settings hold
/// for its lifetime.
#[inline]
pub(crate) fn publish(settings: PolytimeSettings) {
    SETTINGS.get_or_init(|| settings);
}

/// The settings the process runs under: the published ones, else the
/// defaults.
#[inline]
pub(crate) fn settings() -> &'static PolytimeSettings {
    SETTINGS.get_or_init(PolytimeSettings::default)
}
