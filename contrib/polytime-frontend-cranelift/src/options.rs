//! Every tuning choice this frontend makes, named once.
//!
//! Nothing in the lowering spells a threshold, a width or a register number
//! as a literal: each one is a field here, and each field has a long flag, an
//! environment variable a runner's own parser reads, and a default stated
//! once in `consts.rs`. [`Options::default`] takes every field from those
//! defaults and reads nothing else.

use ::alloc::{string::String, vec::Vec};
use ::clap::Parser;
use ::cranelift_codegen::ir::UserExternalName;
use ::polyasm_format::register::Register;

use crate::consts::polysrc;

/// One module symbol associated with a Cranelift external reference.
#[derive(Clone, Debug)]
pub struct ExternalSymbol {
    /// The namespace and index recorded by the owning Cranelift module.
    pub reference: UserExternalName,
    /// The exact symbol spelling associated with that reference.
    pub name: String,
}

fn parse_register(value: &str) -> Result<Register, String> {
    value
        .parse::<u8>()
        .ok()
        .and_then(Register::named)
        .ok_or_else(|| String::from("the register is outside the PolyASM file"))
}

/// The tuning choices one Cranelift translation is made under.
#[derive(Clone, Debug, Parser)]
#[command(name = "polytime-frontend-cranelift")]
pub struct Options {
    /// Module symbol identities supplied by the caller that owns relocations.
    /// Numeric external references alone cannot identify an intrinsic.
    #[arg(skip)]
    pub symbols: Vec<ExternalSymbol>,

    /// The Cranelift ISA whose mid-end pipeline the raised IR is optimized
    /// under.
    #[arg(
        long = "cranelift-isa",
        env = "POLYTIME_CRANELIFT_ISA",
        default_value = crate::consts::polysrc::ISA
    )]
    pub isa: String,

    /// The Cranelift optimization level the mid-end runs at.
    #[arg(
        long = "cranelift-opt-level",
        env = "POLYTIME_CRANELIFT_OPT_LEVEL",
        default_value = crate::consts::polysrc::OPT_LEVEL
    )]
    pub opt_level: String,

    /// Whether Cranelift's own IR verifier runs over the raised function.
    #[arg(
        long = "cranelift-verifier",
        env = "POLYTIME_CRANELIFT_VERIFIER",
        default_value_t = crate::consts::polysrc::VERIFIER
    )]
    pub verifier: bool,

    /// Whether the ISA is asked for a stack probe on entry.
    #[arg(
        long = "cranelift-probestack",
        env = "POLYTIME_CRANELIFT_PROBESTACK",
        default_value_t = crate::consts::polysrc::PROBESTACK
    )]
    pub probestack: bool,

    /// The record index the emitted image is entered at.
    #[arg(
        long = "cranelift-entry-record",
        env = "POLYTIME_CRANELIFT_ENTRY_RECORD",
        default_value_t = crate::consts::polysrc::ENTRY_RECORD
    )]
    pub entry_record: u32,

    /// How many bytes of linear memory the emitted container declares.
    ///
    /// The header carries this and a loader reads it before any record runs,
    /// so it is a translation-time choice rather than something the runtime
    /// can settle afterwards.
    #[arg(
        long = "cranelift-memory-bytes",
        env = "POLYTIME_CRANELIFT_MEMORY_BYTES",
        default_value_t = crate::consts::polysrc::MEMORY_BYTES
    )]
    pub memory_bytes: u64,

    /// The alignment every emitted record declares.
    #[arg(
        long = "cranelift-record-alignment",
        env = "POLYTIME_CRANELIFT_RECORD_ALIGNMENT",
        default_value_t = crate::consts::polysrc::RECORD_ALIGNMENT
    )]
    pub record_alignment: u32,

    /// Bytes moved by one lowered word copy.
    #[arg(
        long = "cranelift-copy-word-bytes",
        env = "POLYTIME_CRANELIFT_COPY_WORD_BYTES",
        default_value_t = crate::consts::polysrc::COPY_WORD_BYTES
    )]
    pub copy_word_bytes: u32,

    /// The largest repeat count still raised as straight-line IR.
    ///
    /// A repeat above this is raised as a loop, so the record's length stops
    /// following its trip count.
    #[arg(
        long = "cranelift-unroll-limit",
        env = "POLYTIME_CRANELIFT_UNROLL_LIMIT",
        default_value_t = crate::consts::polysrc::UNROLL_LIMIT
    )]
    pub unroll_limit: u64,

    /// The register one record answers its result in, and passes its first
    /// argument in.
    #[arg(
        long = "cranelift-result-register",
        env = "POLYTIME_CRANELIFT_RESULT_REGISTER",
        value_parser = parse_register,
        default_value = crate::consts::polysrc::RESULT_REGISTER
    )]
    pub result_register: Register,

    /// How many registers at the top of the file the lowering keeps back.
    ///
    /// The topmost breaks a cycle between two edge moves and the one beneath
    /// it carries an immediate a PolyASM spelling wants in a register, so a
    /// record that needs neither still never allocates over them.
    #[arg(
        long = "cranelift-scratch-registers",
        env = "POLYTIME_CRANELIFT_SCRATCH_REGISTERS",
        default_value_t = crate::consts::polysrc::SCRATCH_REGISTERS
    )]
    pub scratch_registers: u8,

    /// The alias region every guest access is lowered into.
    ///
    /// Cranelift's alias analysis forwards a load only from a store it can
    /// prove reached it, and what it may prove is decided by the region an
    /// access names.
    #[arg(
        long = "cranelift-alias-region",
        env = "POLYTIME_CRANELIFT_ALIAS_REGION",
        default_value = crate::consts::polysrc::ALIAS_REGION
    )]
    pub alias_region: String,

    /// Whether a guest access is lowered as one the machine may not trap on.
    #[arg(
        long = "cranelift-notrap-accesses",
        env = "POLYTIME_CRANELIFT_NOTRAP_ACCESSES",
        default_value_t = crate::consts::polysrc::NOTRAP_ACCESSES
    )]
    pub notrap_accesses: bool,
}

impl Default for Options {
    #[inline]
    fn default() -> Self {
        Self {
            symbols: Vec::new(),
            isa: String::from(polysrc::ISA),
            opt_level: String::from(polysrc::OPT_LEVEL),
            verifier: polysrc::VERIFIER,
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
