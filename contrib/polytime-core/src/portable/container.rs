//! The envelope a `.poly` file is, decoded without guessing.
//!
//! Transplanted from `polytime-artifact`, which left the workspace. It reads
//! the envelope and the section table, which is the pair of steps that stands
//! immediately before [`super::link`], so it lives beside the linker it feeds
//! rather than in a crate of its own above it.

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
/// rejected. Folded together, a refusal that named "both candidates answered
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

    /// This layout was read through the payload and rejected it.
    Refused {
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
            Self::Refused { error } => write!(
                f,
                "the section-table layout was consulted and refused the \
                 payload with {error}"
            ),
        }
    }
}

/// What both candidate layouts answered where neither answered a table.
///
/// The source-domain layout is read for every payload, so it always has a
/// refusal of its own to name; the section-table layout answers whichever of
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

/// Which of this pass's refusals answered, and what it had read.
///
/// The pass refuses in four places and every one of them answered the one
/// category with no sentence, so the value a caller read said which file it
/// read and nothing of what had been rejected or by which reader. This is
/// that half, as a closed name per refusal rather than a number or a string:
/// a refusal that gains a cause has to be given a variant here, and the
/// compiler is what asks for it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ContainerRefusal {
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

impl fmt::Display for ContainerRefusal {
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
                 source-domain layout was refused with {source_domain}, and \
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
#[cfg_attr(feature = "tracing", ::tracing::instrument(
    name = "decode_container",
    level = tracing::Level::INFO,
    skip(bytes),
    err(Display),
))]
pub fn decode(bytes: &[u8]) -> Result<ExecutableContainer> {
    let view = match decode_container(bytes) {
        Ok(view) => view,
        Err(error) => {
            return Err(Error::in_module(ErrorKind::InvalidModule)
                .from_container(ContainerRefusal::Envelope { error })
                .from_origin(::core::panic::Location::caller()));
        }
    };
    let header = view.header();
    if header.memory_bytes == 0 {
        return Err(Error::in_module(ErrorKind::InvalidModule)
            .from_container(ContainerRefusal::NoMemory)
            .from_origin(::core::panic::Location::caller()));
    }

    // Source and function record lengths determine one exact section-table
    // boundary. The structural decoder consumes all declared records and the
    // canonical section table through EOF. Runtime linking independently
    // validates the executable section before any request can be used.
    let source_domain = ::polyasm::decode_structural(bytes)
        .map(|module| module.sections);
    let section_table = match header.source_count {
        0 => decode_sections(view.payload())
            .map_err(|error| SectionTableCandidate::Refused { error }),
        source_count => {
            Err(SectionTableCandidate::NotConsulted { source_count })
        }
    };
    let sections = match (source_domain, section_table) {
        (Ok(source_domain), Ok(section_table))
            if source_domain != section_table =>
        {
            return Err(Error::in_module(ErrorKind::InvalidModule)
                .from_container(ContainerRefusal::Conflict {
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
            .from_container(ContainerRefusal::Neither(NeitherCandidate {
                source_domain,
                section_table,
            }))
            .from_origin(::core::panic::Location::caller()));
        }
    };
    Ok(ExecutableContainer { header, sections })
}

#[cfg(test)]
mod tests {
    use alloc::{string::ToString, vec, vec::Vec};

    use polyasm::{
        ALWAYS_CAPABILITY_MASK, Definition, Function, Instruction, Module,
        polyasm_format::{
            Header,
            container::{Container, encode_container},
            executable::{
                self, AbiParam, CallingConvention, DefinedFunction,
                Function as ExecutableFunction, Image, InstructionRecord,
                InstructionStream, Linkage, Opcode, ScalarType,
            },
        },
    };

    use super::*;

    /// One source-domain body, as the fixture spells it.
    ///
    /// `params` and `registers` are both a `Vec<ValueType>` and stood two
    /// places apart in one argument list, so exchanging them built a body
    /// taking its own register file and holding its own arguments, and the
    /// module encoded.
    struct Explicit<'a> {
        /// The steps the body is.
        code: Vec<Instruction>,
        /// What the body is called.
        name: &'a str,
        /// What the body takes.
        params: Vec<::polyasm::ValueType>,
        /// The register file the body holds.
        registers: Vec<::polyasm::ValueType>,
        /// What the body answers, and nothing where it answers nothing.
        result: Option<::polyasm::ValueType>,
    }

    fn explicit_function(explicit: Explicit<'_>) -> Function {
        let Explicit {
            code,
            name,
            params,
            registers,
            result,
        } = explicit;
        let mut function = Function::defined(Definition {
            code,
            name: name.to_string(),
            params,
            registers,
            result,
        });
        assert!(function.push_always_partition(ALWAYS_CAPABILITY_MASK));
        function
    }

    fn executable_section() -> Section {
        let mut image = Image::empty(Some(0));
        image.push_function(ExecutableFunction::defined(DefinedFunction {
            alignment: 1,
            call_conv: CallingConvention::Fast,
            linkage: Linkage::Export,
            name: "entry".to_string(),
            params: Vec::new(),
            returns: vec![AbiParam::normal(ScalarType::I32)],
            relocations: Vec::new(),
            stream: InstructionStream::try_encoded(&[
                InstructionRecord {
                    advance: 2,
                    opcode: Opcode::Xone,
                    operand_offset: 1,
                    operands: vec![0],
                },
                InstructionRecord {
                    advance: 1,
                    opcode: Opcode::Ret,
                    operand_offset: 1,
                    operands: vec![],
                },
            ])
            .unwrap(),
        }));
        executable::encode(&image).unwrap()
    }

    #[test]
    fn separates_source_domain_records_from_their_section_table() {
        let mut module = Module {
            entry: Some(0),
            functions: Vec::new(),
            memory_bytes: 1,
            sections: Vec::new(),
            sources: Vec::new(),
        };
        module.push_function(explicit_function(Explicit {
            code: vec![
                Instruction {
                    opcode: ::polyasm::Opcode::Const,
                    ty: ::polyasm::ValueType::I32,
                    dst: ::polyasm::Register::named(0),
                    src0: None,
                    src1: None,
                    immediate: 1,
                },
                Instruction {
                    opcode: ::polyasm::Opcode::Return,
                    ty: ::polyasm::ValueType::I32,
                    dst: None,
                    src0: ::polyasm::Register::named(0),
                    src1: None,
                    immediate: 0,
                },
            ],
            name: "entry",
            params: Vec::new(),
            registers: vec![::polyasm::ValueType::I32],
            result: Some(::polyasm::ValueType::I32),
        }));
        module.push_section(executable_section());
        let decoded = decode(&::polyasm::encode(&module).unwrap()).unwrap();

        assert_eq!(decoded.header.function_count, 1);
        assert_eq!(decoded.sections, module.sections);
    }

    #[test]
    fn accepts_transitional_section_only_payloads_without_guessing() {
        let section = executable_section();
        let bytes = encode_container(Container {
            domain: &[],
            header: Header {
                memory_bytes: 1,
                entry: Some(0),
                function_count: 1,
                source_count: 0,
            },
            sections: ::core::slice::from_ref(&section),
        })
        .unwrap();
        let decoded = decode(&bytes).unwrap();

        assert_eq!(decoded.header.function_count, 1);
        assert_eq!(decoded.sections, [section]);
    }

    #[test]
    fn rejects_section_only_payloads_claiming_absent_sources() {
        let section = executable_section();
        let bytes = encode_container(Container {
            domain: &[],
            header: Header {
                memory_bytes: 1,
                entry: Some(0),
                function_count: 1,
                source_count: 1,
            },
            sections: ::core::slice::from_ref(&section),
        })
        .unwrap();

        assert_eq!(
            decode(&bytes).unwrap_err().kind(),
            ErrorKind::InvalidModule
        );
    }
}
