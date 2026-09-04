//! The envelope a `.poly` file is, decoded without guessing.
//!
//! Transplanted from `polytime-artifact`, which left the workspace. It reads
//! the envelope and the section table, which is the pair of steps that stands
//! immediately before [`super::link`], so it lives beside the linker it feeds
//! rather than in a crate of its own above it.

use alloc::vec::Vec;

use crate::portable::error::{Error, ErrorKind, Result};
use ::polyasm_format::{Header, Section, decode_container, decode_sections};

/// One verified v6 envelope with an unambiguous section-table boundary.
#[derive(Debug)]
pub struct ExecutableContainer {
    /// What the envelope declares about the image it carries.
    pub header: Header,
    /// Every section the payload resolved to.
    pub sections: Vec<Section>,
}

/// Decodes both supported v6 payload layouts without scanning for byte magic.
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
    let view = decode_container(bytes).map_err(|_| invalid())?;
    let header = view.header();
    if header.memory_bytes == 0 {
        return Err(invalid());
    }

    let domain = ::polyasm::decode(bytes)
        .ok()
        .map(|module| module.sections);
    let section_only = (header.source_count == 0)
        .then(|| decode_sections(view.payload()).ok())
        .flatten();
    let sections = match (domain, section_only) {
        (Some(domain), Some(section_only)) if domain != section_only => {
            return Err(invalid());
        }
        (Some(domain), _) => domain,
        (_, Some(section_only)) => section_only,
        (None, None) => return Err(invalid()),
    };
    Ok(ExecutableContainer { header, sections })
}

/// Refuses the envelope, and records which of this pass's refusals answered.
///
/// This pass refuses in five places and every one of them answers the one
/// category and names no record, so the value a caller reads says which file
/// it read and nothing of where it stopped reading. The caller's coordinate is
/// what tells a truncated envelope from a payload whose two candidate layouts
/// disagree.
#[inline]
#[track_caller]
fn invalid() -> Error {
    Error::in_module(ErrorKind::InvalidModule)
        .from_origin(::core::panic::Location::caller())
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
