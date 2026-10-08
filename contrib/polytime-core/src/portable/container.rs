//! The envelope a `.poly` file is, decoded without guessing.
//!
//! It reads the envelope and the section table, the pair of steps that stands
//! immediately before [`super::link`], so it lives beside the linker it feeds.

use core::fmt;

use alloc::vec::Vec;

use crate::portable::error::{At, Error, ErrorKind, Result};
use ::polyasm_format::{Header, Section, decode_container, decode_sections};

/// One verified v6 envelope with an unambiguous section-table boundary.
#[derive(Debug)]
pub struct ExecutableContainer {
    /// What the envelope declares about the image it carries.
    pub header: Header,
    /// Every section the payload resolved to.
    pub sections: Vec<Section>,
}

/// Why the section-table candidate answered no section table.
///
/// "Never read" and "read and rejected" are two different facts and both were
/// spelled `None`. A payload whose envelope declares source records cannot
/// open with a section table, so that layout is not consulted at all; a
/// payload whose envelope declares none is consulted and may still be
/// rejected. Folded together, a stop that named "both candidates answered
/// nothing" counted a layout nothing had touched as a layout that had been
/// tried and had said no, and the reader looked for a fault in bytes no
/// reader had read. Absence is an `Option`; neither of these is an absence.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SectionTableCandidate {
    /// The envelope declares source records, so its payload cannot open with
    /// a section table and this layout was never read.
    NotConsulted {
        /// How many source records the envelope declares.
        source_count: u32,
    },

    /// This layout was read through the payload and answered an error.
    Consulted {
        /// What the wire-format reader answered.
        error: ::polyasm_format::Error,
    },
}

impl fmt::Display for SectionTableCandidate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotConsulted { source_count } => write!(
                f,
                "the section-table layout was never consulted because the \
                 envelope declares {source_count} source records"
            ),
            Self::Consulted { error } => write!(
                f,
                "the section-table layout was consulted and answered {error}"
            ),
        }
    }
}

/// What both candidate layouts answered where neither answered a table.
///
/// The source-domain layout is read for every payload, so it always has a
/// stop of its own to name; the section-table layout answers whichever of
/// its two facts applies. Kept as one value because the pair is what tells a
/// producer that wrote a bad record from a producer that wrote the wrong
/// layout, and either half alone tells neither.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct NeitherCandidate {
    /// What the source-domain reader answered.
    pub source_domain: ::polyasm::Error,

    /// What the section-table layout answered, or why it was never read.
    pub section_table: SectionTableCandidate,
}

/// Which of this pass's stops answered, and what it had read.
///
/// The pass stops in four places and every one of them answered the one
/// category with no sentence, so the value a caller read said which file it
/// read and nothing of what had been rejected or by which reader. This is
/// that half, as a closed name per stop rather than a number or a string:
/// a stop that gains a cause has to be given a variant here, and the
/// compiler is what asks for it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ContainerReason {
    /// Both candidate layouts answered a section table and the two disagree.
    Conflict {
        /// How many sections the source-domain layout answered.
        source_domain_sections: usize,

        /// How many sections the section-table layout answered.
        section_table_sections: usize,
    },

    /// The envelope itself did not decode.
    Envelope {
        /// What the wire-format reader answered.
        error: ::polyasm_format::Error,
    },

    /// Neither candidate layout answered a section table.
    Neither(NeitherCandidate),

    /// The envelope decoded and declares an image that occupies no memory.
    NoMemory,
}

impl fmt::Display for ContainerReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Conflict {
                source_domain_sections,
                section_table_sections,
            } => write!(
                f,
                "both payload layouts answered and they disagree: the \
                 source-domain layout answered {source_domain_sections} \
                 sections and the section-table layout answered \
                 {section_table_sections}"
            ),
            Self::Envelope { error } => {
                write!(f, "the envelope did not decode: {error}")
            }
            Self::Neither(NeitherCandidate {
                source_domain,
                section_table,
            }) => write!(
                f,
                "neither payload layout answered a section table: the \
                 source-domain layout was stopped with {source_domain}, and \
                 {section_table}"
            ),
            Self::NoMemory => write!(
                f,
                "the envelope declares an image that occupies no memory"
            ),
        }
    }
}

/// Decodes both supported v6 payload layouts at their exact record boundary.
///
/// Source-language artifacts encode domain records before their section table.
/// Transitional Rust-target artifacts may have no domain records and start
/// directly with the section table. Each candidate must parse through the
/// exact payload end; conflicting valid candidates are rejected instead of
/// being guessed.
#[::wasm_direct_core::tracing::instrument(
    name = "decode_container",
    level = Level::INFO,
    err(Display),
)]
pub fn decode(bytes: &[u8]) -> Result<ExecutableContainer> {
    let view = match decode_container(bytes) {
        Ok(view) => view,
        Err(error) => {
            return Err(Error::in_module(ErrorKind::InvalidModule)
                .from_container(ContainerReason::Envelope { error })
                .from_origin(::core::panic::Location::caller()));
        }
    };
    let header = view.header();
    if header.memory_bytes == 0 {
        return Err(Error::in_module(ErrorKind::InvalidModule)
            .from_container(ContainerReason::NoMemory)
            .from_origin(::core::panic::Location::caller()));
    }

    // Source and function record lengths determine one exact section-table
    // boundary. The structural decoder consumes all declared records and the
    // canonical section table through EOF. Runtime linking independently
    // validates the executable section before any request can be used.
    let source_domain =
        ::polyasm::decode_structural(bytes).map(|module| module.sections);
    let section_table = match header.source_count {
        0 => decode_sections(view.payload())
            .map_err(|error| SectionTableCandidate::Consulted { error }),
        source_count => {
            Err(SectionTableCandidate::NotConsulted { source_count })
        }
    };
    let sections = match (source_domain, section_table) {
        (Ok(source_domain), Ok(section_table))
            if source_domain != section_table =>
        {
            return Err(Error::in_module(ErrorKind::InvalidModule)
                .from_container(ContainerReason::Conflict {
                    source_domain_sections: source_domain.len(),
                    section_table_sections: section_table.len(),
                })
                .from_origin(::core::panic::Location::caller()));
        }
        (Ok(source_domain), _) => source_domain,
        (Err(_), Ok(section_table)) => section_table,
        (Err(source_domain), Err(section_table)) => {
            return Err(Error::at(At {
                function: source_domain.function(),
                kind: ErrorKind::InvalidModule,
                pc: source_domain.instruction_index(),
            })
            .from_container(ContainerReason::Neither(NeitherCandidate {
                source_domain,
                section_table,
            }))
            .from_origin(::core::panic::Location::caller()));
        }
    };
    Ok(ExecutableContainer { header, sections })
}
