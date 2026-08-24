extern crate alloc;

use alloc::vec::Vec;

use polyasm_format::{Header, Section, decode_container, decode_sections};

use crate::{
    error::{Error, ErrorKind, Result},
    polyasm,
};

/// One verified v6 envelope with an unambiguous section-table boundary.
#[derive(Debug)]
pub(super) struct ExecutableContainer {
    pub(super) header: Header,
    pub(super) sections: Vec<Section>,
}

/// Decodes both supported v6 payload layouts without scanning for byte magic.
///
/// Source-language artifacts encode domain records before their section table.
/// Transitional Rust-target artifacts may have no domain records and start
/// directly with the section table. Each candidate must parse through the
/// exact payload end; conflicting valid candidates are rejected instead of
/// being guessed.
pub(super) fn decode(bytes: &[u8]) -> Result<ExecutableContainer> {
    let view = decode_container(bytes).map_err(|_| invalid())?;
    let header = view.header();
    if header.memory_pages() == 0
        || header.memory_pages() > polyasm::limits::MAX_MEMORY_PAGES
    {
        return Err(invalid());
    }

    let domain = polyasm::decode(bytes)
        .ok()
        .map(|module| module.sections().to_vec());
    let section_only = (header.source_count() == 0)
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

#[inline]
fn invalid() -> Error {
    Error::new(ErrorKind::InvalidModule, u32::MAX, u32::MAX)
}

#[cfg(test)]
mod tests {
    use alloc::{vec, vec::Vec};

    use polyasm::{
        ALWAYS_CAPABILITY_MASK, AlwaysScope, AlwaysScopeKind, Function,
        Instruction, Module,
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
        params: Vec<polyasm::ValueType>,
        result: Option<polyasm::ValueType>,
        registers: Vec<polyasm::ValueType>,
        code: Vec<Instruction>,
    ) -> Function {
        let mut function = Function::new(name, params, result, registers, code);
        function.push_always_scope(AlwaysScope::new(
            AlwaysScopeKind::Function,
            u32::MAX,
            u32::MAX,
            ALWAYS_CAPABILITY_MASK,
        ));
        let starts = polyasm::always_block_starts(&function)
            .expect("test fixture must have representable block starts");
        for (block, &start) in starts.iter().enumerate() {
            let end = starts
                .get(block + 1)
                .copied()
                .unwrap_or(function.code().len() as u32);
            let body_end = end
                - u32::from(
                    end.checked_sub(1)
                        .and_then(|pc| function.code().get(pc as usize))
                        .is_some_and(|instruction| {
                            matches!(
                                instruction.opcode,
                                polyasm::Opcode::Branch
                                    | polyasm::Opcode::BranchIf
                                    | polyasm::Opcode::PortableFallback
                                    | polyasm::Opcode::Return
                                    | polyasm::Opcode::Trap
                            )
                        }),
                );
            for pc in start..body_end {
                function.push_always_scope(AlwaysScope::new(
                    AlwaysScopeKind::Statement,
                    block as u32,
                    pc - start,
                    ALWAYS_CAPABILITY_MASK,
                ));
            }
        }
        function
    }

    fn executable_section() -> Section {
        let mut image = Image::new(0);
        image.push_function(ExecutableFunction::defined(
            "entry",
            Linkage::Export,
            CallingConvention::Fast,
            Vec::new(),
            vec![AbiParam::normal(ScalarType::I32)],
            1,
            InstructionStream::new(&[
                InstructionRecord::new(Opcode::Xone, 2, 1, vec![0]).unwrap(),
                InstructionRecord::new(Opcode::Ret, 1, 1, vec![]).unwrap(),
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
            Some(polyasm::ValueType::I32),
            vec![polyasm::ValueType::I32],
            vec![
                Instruction::constant(polyasm::ValueType::I32, 0, 1),
                Instruction::return_(polyasm::ValueType::I32, 0),
            ],
        ));
        module.push_section(executable_section());
        let decoded = decode(&polyasm::encode(&module).unwrap()).unwrap();

        assert_eq!(decoded.header.function_count(), 1);
        assert_eq!(decoded.sections, module.sections());
    }

    #[test]
    fn accepts_transitional_section_only_payloads_without_guessing() {
        let section = executable_section();
        let bytes = encode_container(
            Header::new(1, 0, 1, 0),
            &[],
            core::slice::from_ref(&section),
        )
        .unwrap();
        let decoded = decode(&bytes).unwrap();

        assert_eq!(decoded.header.function_count(), 1);
        assert_eq!(decoded.sections, [section]);
    }

    #[test]
    fn rejects_section_only_payloads_claiming_absent_sources() {
        let section = executable_section();
        let bytes = encode_container(
            Header::new(1, 0, 1, 1),
            &[],
            core::slice::from_ref(&section),
        )
        .unwrap();

        assert_eq!(
            decode(&bytes).unwrap_err().kind(),
            ErrorKind::InvalidModule
        );
    }
}
