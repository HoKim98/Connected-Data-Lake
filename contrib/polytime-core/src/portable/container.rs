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
        .map(|module| module.sections().to_vec());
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
    use alloc::{vec, vec::Vec};

    use polyasm::{
        ALWAYS_CAPABILITY_MASK, Function, Instruction, Module,
        polyasm_format::{
            Header, encode_container,
            executable::{
                self, AbiParam, CallingConvention,
                Function as ExecutableFunction, Image, InstructionRecord,
                InstructionStream, Linkage, Opcode, ScalarType,
            },
        },
    };

    use super::*;

    fn explicit_function(
        name: &str,
        params: Vec<::polyasm::ValueType>,
        result: Option<::polyasm::ValueType>,
        registers: Vec<::polyasm::ValueType>,
        code: Vec<Instruction>,
    ) -> Function {
        let mut function = Function::new(name, params, result, registers, code);
        assert!(function.push_always_partition(ALWAYS_CAPABILITY_MASK));
        function
    }

    fn executable_section() -> Section {
        let mut image = Image::new(Some(0));
        image.push_function(ExecutableFunction::defined(
            "entry",
            Linkage::Export,
            CallingConvention::Fast,
            Vec::new(),
            vec![AbiParam::normal(ScalarType::I32)],
            1,
            InstructionStream::new(&[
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
            Vec::new(),
        ));
        executable::encode(&image).unwrap()
    }

    #[test]
    fn separates_source_domain_records_from_their_section_table() {
        let mut module = Module::new(1);
        module.push_function(explicit_function(
            "entry",
            Vec::new(),
            Some(::polyasm::ValueType::I32),
            vec![::polyasm::ValueType::I32],
            vec![
                Instruction::constant(::polyasm::ValueType::I32, 0, 1),
                Instruction::return_(::polyasm::ValueType::I32, 0),
            ],
        ));
        module.push_section(executable_section());
        let decoded = decode(&::polyasm::encode(&module).unwrap()).unwrap();

        assert_eq!(decoded.header.function_count, 1);
        assert_eq!(decoded.sections, module.sections());
    }

    #[test]
    fn accepts_transitional_section_only_payloads_without_guessing() {
        let section = executable_section();
        let bytes = encode_container(
            Header {
                memory_bytes: 1,
                entry: Some(0),
                function_count: 1,
                source_count: 0,
            },
            &[],
            ::core::slice::from_ref(&section),
        )
        .unwrap();
        let decoded = decode(&bytes).unwrap();

        assert_eq!(decoded.header.function_count, 1);
        assert_eq!(decoded.sections, [section]);
    }

    #[test]
    fn rejects_section_only_payloads_claiming_absent_sources() {
        let section = executable_section();
        let bytes = encode_container(
            Header {
                memory_bytes: 1,
                entry: Some(0),
                function_count: 1,
                source_count: 1,
            },
            &[],
            ::core::slice::from_ref(&section),
        )
        .unwrap();

        assert_eq!(
            decode(&bytes).unwrap_err().kind(),
            ErrorKind::InvalidModule
        );
    }
}
