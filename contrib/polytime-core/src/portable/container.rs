//! The envelope of a `.poly` file, decoded at its exact record boundaries.
//!
//! It reads the envelope and the section table, the pair of steps that stands
//! immediately before [`super::link`], so it lives beside the linker it feeds.

use core::fmt;

use alloc::vec::Vec;

use crate::portable::error::{At, Error, ErrorKind, Result};
use ::polyasm_format::{
    Header, Section, SectionKind, decode_container, decode_sections, executable,
};

/// One decoded v6 envelope with one exact section-table boundary.
#[derive(Debug)]
pub struct ExecutableContainer {
    /// What the envelope declares about the image it carries.
    pub header: Header,
    /// Every section the payload resolved to.
    pub sections: Vec<Section>,
}

/// Why the section-table candidate answered no section table.
///
/// The two variants keep two facts apart: a layout the decoder skipped and a
/// layout the decoder read and stopped on. A payload whose envelope declares
/// source records opens with those records, so the decoder skips the
/// section-table layout; a payload whose envelope declares none goes through
/// that layout, which answers a table or an error. Each variant names one
/// fact about one layout, so a reader of the stop looks for a fault in
/// exactly the bytes a reader read, and `Option` stays the type of an
/// absence.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SectionTableCandidate {
    /// The envelope declares source records, so its payload opens with those
    /// records and the decoder skips this layout.
    NotConsulted {
        /// How many source records the envelope declares.
        source_count: u32,
    },

    /// The decoder reads this layout through the payload and it answers an
    /// error.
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
                "the decoder skipped the section-table layout because the \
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

    /// What the section-table layout answered, or why the decoder skipped it.
    pub section_table: SectionTableCandidate,
}

/// Which of this pass's stops answered, and what it had read.
///
/// The pass stops in five places, and each stop carries one variant here
/// beside the category: what the decoder rejected and which reader rejected
/// it. A closed name per stop, rather than a number or a string, means a
/// stop that gains a cause gains a variant here, and the compiler asks for
/// it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ContainerReason {
    /// Both candidate layouts answered a section table and the two disagree.
    Conflict {
        /// How many sections the source-domain layout answered.
        source_domain_sections: usize,

        /// How many sections the section-table layout answered.
        section_table_sections: usize,
    },

    /// The envelope itself failed to decode.
    Envelope {
        /// What the wire-format reader answered.
        error: ::polyasm_format::Error,
    },

    /// The executable section opens with a revision other than the one this
    /// reader reads, or fails to decode.
    Executable {
        /// What the wire-format reader answered, the revision it met among
        /// it.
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
                write!(f, "the envelope failed to decode: {error}")
            }
            Self::Executable { error } => {
                write!(f, "the executable section failed to decode: {error}")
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
/// A Rust-target artifact with zero source records starts directly with the
/// section table. Each candidate parses through the exact payload end, and two
/// decoded candidates that disagree stop the decode with
/// [`ContainerReason::Conflict`].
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
    // canonical section table through EOF. Runtime linking checks the
    // executable section again before any request runs.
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
    // The executable section's revision is read here, ahead of every
    // placement, so an image built for another revision stops with the
    // revision named rather than with a length read under the wrong layout.
    for section in &sections {
        if section.standardized_kind() != SectionKind::PolytimeExecutable {
            continue;
        }
        if let Err(error) = executable::check_revision(section) {
            return Err(Error::in_module(ErrorKind::InvalidModule)
                .from_container(ContainerReason::Executable { error })
                .from_origin(::core::panic::Location::caller()));
        }
    }
    Ok(ExecutableContainer { header, sections })
}
