//! Every tuning choice the textual source frontend makes, named once.
//!
//! The lowering spells every threshold, width and register number as a field
//! of [`CraneliftFrontendOptions`], and each field has a long flag, an
//! environment variable a runner's own parser reads, and a default stated
//! once in `consts.rs`. The [`Default`] implementation takes every field from
//! those defaults and reads those alone. The group is a field of
//! [`crate::CraneliftFrontend`], flattened into its own `clap` derive.

use ::alloc::{format, string::String, vec::Vec};
use ::clap::Args;
use ::polyasm_format::register::Register;

use crate::consts::polysrc;

/// What the Cranelift frontend is allowed to decide for itself while it
/// raises one textual source unit through Cranelift into PolyASM IR.
///
/// Every field is a tuning choice with a long flag, an environment variable a
/// runner's own parser reads, and a default stated once in `consts.rs`;
/// [`Default`] takes every field from those defaults.
#[derive(Clone, Debug, Args)]
#[group(id = "polytime-frontend-cranelift")]
pub(crate) struct CraneliftFrontendOptions {
    /// The Cranelift ISA whose mid-end pipeline the raised IR is optimized
    /// under.
    #[arg(
        id = "cranelift-isa",
        long = "cranelift-isa",
        env = "POLYTIME_CRANELIFT_ISA",
        default_value = crate::consts::polysrc::ISA
    )]
    pub(crate) isa: String,

    /// The Cranelift optimization level the mid-end runs at.
    #[arg(
        id = "cranelift-opt-level",
        long = "cranelift-opt-level",
        env = "POLYTIME_CRANELIFT_OPT_LEVEL",
        default_value = crate::consts::polysrc::OPT_LEVEL
    )]
    pub(crate) opt_level: String,

    /// Whether Cranelift's own IR checks run over the raised function.
    #[arg(
        id = "cranelift-ir-checks",
        long = "cranelift-ir-checks",
        env = "POLYTIME_CRANELIFT_IR_CHECKS",
        default_value_t = crate::consts::polysrc::IR_CHECKS
    )]
    pub(crate) ir_checks: bool,

    /// Whether the ISA is asked for a stack probe on entry.
    #[arg(
        id = "cranelift-probestack",
        long = "cranelift-probestack",
        env = "POLYTIME_CRANELIFT_PROBESTACK",
        default_value_t = crate::consts::polysrc::PROBESTACK
    )]
    pub(crate) probestack: bool,

    /// The record index the emitted image is entered at.
    #[arg(
        id = "cranelift-entry-record",
        long = "cranelift-entry-record",
        env = "POLYTIME_CRANELIFT_ENTRY_RECORD",
        default_value_t = crate::consts::polysrc::ENTRY_RECORD
    )]
    pub(crate) entry_record: u32,

    /// How many bytes of linear memory the emitted container declares.
    ///
    /// The header carries this and a loader reads it before any record runs,
    /// so it is a translation-time choice rather than something the runtime
    /// settles afterwards.
    #[arg(
        id = "cranelift-memory-bytes",
        long = "cranelift-memory-bytes",
        env = "POLYTIME_CRANELIFT_MEMORY_BYTES",
        default_value_t = crate::consts::polysrc::MEMORY_BYTES
    )]
    pub(crate) memory_bytes: u64,

    /// The alignment every emitted record declares.
    #[arg(
        id = "cranelift-record-alignment",
        long = "cranelift-record-alignment",
        env = "POLYTIME_CRANELIFT_RECORD_ALIGNMENT",
        default_value_t = crate::consts::polysrc::RECORD_ALIGNMENT
    )]
    pub(crate) record_alignment: u32,

    /// Bytes moved by one lowered word copy.
    #[arg(
        id = "cranelift-copy-word-bytes",
        long = "cranelift-copy-word-bytes",
        env = "POLYTIME_CRANELIFT_COPY_WORD_BYTES",
        default_value_t = crate::consts::polysrc::COPY_WORD_BYTES
    )]
    pub(crate) copy_word_bytes: u32,

    /// The largest repeat count still raised as straight-line IR.
    ///
    /// A repeat above this is raised as a loop, so the record's length stops
    /// following its trip count.
    #[arg(
        id = "cranelift-unroll-limit",
        long = "cranelift-unroll-limit",
        env = "POLYTIME_CRANELIFT_UNROLL_LIMIT",
        default_value_t = crate::consts::polysrc::UNROLL_LIMIT
    )]
    pub(crate) unroll_limit: u64,

    /// The register one record answers its result in, and passes its first
    /// argument in.
    #[arg(
        id = "cranelift-result-register",
        long = "cranelift-result-register",
        env = "POLYTIME_CRANELIFT_RESULT_REGISTER",
        value_parser = crate::options::parse_register,
        default_value = crate::consts::polysrc::RESULT_REGISTER
    )]
    pub(crate) result_register: ::polyasm_format::register::Register,

    /// How many registers at the top of the file the lowering keeps back.
    ///
    /// The topmost breaks a cycle between two edge moves and the one beneath
    /// it carries an immediate a PolyASM spelling wants in a register, so a
    /// record that needs zero of them still keeps its allocation clear of
    /// them.
    #[arg(
        id = "cranelift-scratch-registers",
        long = "cranelift-scratch-registers",
        env = "POLYTIME_CRANELIFT_SCRATCH_REGISTERS",
        default_value_t = crate::consts::polysrc::SCRATCH_REGISTERS
    )]
    pub(crate) scratch_registers: u8,

    /// The alias region every guest access is lowered into.
    ///
    /// Cranelift's alias analysis forwards a load only from a store it shows
    /// reached it, and what it shows is decided by the region an access
    /// names.
    #[arg(
        id = "cranelift-alias-region",
        long = "cranelift-alias-region",
        env = "POLYTIME_CRANELIFT_ALIAS_REGION",
        default_value = crate::consts::polysrc::ALIAS_REGION
    )]
    pub(crate) alias_region: String,

    /// Whether a guest access is lowered as one the machine keeps free of
    /// traps.
    #[arg(
        id = "cranelift-notrap-accesses",
        long = "cranelift-notrap-accesses",
        env = "POLYTIME_CRANELIFT_NOTRAP_ACCESSES",
        default_value_t = crate::consts::polysrc::NOTRAP_ACCESSES
    )]
    pub(crate) notrap_accesses: bool,
}

/// What the Cranelift frontend is allowed to decide for itself while it
/// carries PolyASM IR on through Cranelift into a target's code.
#[derive(Clone, Debug, Args)]
#[group(id = "polytime-frontend-cranelift-target")]
pub(crate) struct TargetOptions {
    /// The target PolyASM IR is carried to, as Cranelift names an ISA or a
    /// triple; absent, the frontend answers PolyASM IR alone.
    #[arg(
        id = "cranelift-target",
        long = "cranelift-target",
        env = "POLYTIME_CRANELIFT_TARGET"
    )]
    pub(crate) target: Option<String>,

    /// The Cranelift optimization level target code is compiled at.
    #[arg(
        id = "cranelift-target-opt-level",
        long = "cranelift-target-opt-level",
        env = "POLYTIME_CRANELIFT_TARGET_OPT_LEVEL",
        default_value = crate::consts::target::OPT_LEVEL
    )]
    pub(crate) opt_level: String,

    /// The ISA flags target code is compiled with, each `name=value`.
    #[arg(
        id = "cranelift-target-flags",
        long = "cranelift-target-flags",
        env = "POLYTIME_CRANELIFT_TARGET_FLAGS",
        value_delimiter = ',',
        default_values = crate::consts::target::ISA_FLAGS
    )]
    pub(crate) flags: Vec<String>,
}

/// Reads one register number of the PolyASM file.
pub(crate) fn parse_register(value: &str) -> Result<Register, String> {
    value
        .parse::<u8>()
        .ok()
        .and_then(Register::named)
        .ok_or_else(|| String::from("the register is outside the PolyASM file"))
}

impl Default for CraneliftFrontendOptions {
    #[inline]
    fn default() -> Self {
        Self {
            isa: String::from(polysrc::ISA),
            opt_level: String::from(polysrc::OPT_LEVEL),
            ir_checks: polysrc::IR_CHECKS,
            probestack: polysrc::PROBESTACK,
            entry_record: polysrc::ENTRY_RECORD,
            memory_bytes: polysrc::MEMORY_BYTES,
            record_alignment: polysrc::RECORD_ALIGNMENT,
            copy_word_bytes: polysrc::COPY_WORD_BYTES,
            unroll_limit: polysrc::UNROLL_LIMIT,
            result_register: parse_register(polysrc::RESULT_REGISTER).expect(
                "the default result register names a register of the file",
            ),
            scratch_registers: polysrc::SCRATCH_REGISTERS,
            alias_region: String::from(polysrc::ALIAS_REGION),
            notrap_accesses: polysrc::NOTRAP_ACCESSES,
        }
    }
}

impl Default for TargetOptions {
    #[inline]
    fn default() -> Self {
        Self {
            target: None,
            opt_level: String::from(crate::consts::target::OPT_LEVEL),
            flags: crate::consts::target::ISA_FLAGS
                .iter()
                .map(|flag| String::from(*flag))
                .collect(),
        }
    }
}

#[cfg(not(feature = "hosted"))]
impl Default for crate::CraneliftFrontend {
    #[inline]
    fn default() -> Self {
        Self {
            options: CraneliftFrontendOptions::default(),
            target: TargetOptions::default(),
            heap_end: None,
            library: false,
            width: crate::consts::interchange::WIDTH,
        }
    }
}
