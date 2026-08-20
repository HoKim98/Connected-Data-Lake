extern crate alloc;

use alloc::{vec, vec::Vec};
use core::ops::Range;

use polyasm_format::{
    Header, Section, SectionKind,
    pulley::{
        self, AbiParam, Image, Relocation, RelocationKind, RelocationTarget,
    },
    syscall::{self, Id},
    work::{self, Role, Table},
};

use crate::error::{Error, ErrorKind, Result};

const NULL_DATA_BYTES: u32 = 1;

#[derive(Clone, Debug)]
pub(super) struct RawFunction {
    pub(super) code: Vec<u8>,
    pub(super) params: Vec<AbiParam>,
    pub(super) record: u32,
    pub(super) returns: Vec<AbiParam>,
    pub(super) start: u32,
}

#[derive(Clone, Debug)]
pub(super) struct LinkedImage {
    pub(super) data: Vec<u8>,
    pub(super) entry: u32,
    pub(super) functions: Vec<RawFunction>,
    pub(super) imports: Vec<Id>,
    pub(super) lifecycle: Option<Table>,
    pub(super) read_only: Vec<Range<usize>>,
}

pub(super) fn link(
    sections: &[Section],
    _header: Header,
) -> Result<LinkedImage> {
    let mut pulley_section = None;
    let mut work_section = None;
    for section in sections {
        match section.standardized_kind() {
            Some(SectionKind::Pulley32) => {
                set_once(&mut pulley_section, section)?;
            }
            Some(SectionKind::WorkLifecycle) => {
                set_once(&mut work_section, section)?;
            }
            _ => {}
        }
    }
    let section = pulley_section.ok_or_else(|| invalid(u32::MAX))?;
    let image = pulley::decode(section).map_err(|_| invalid(u32::MAX))?;
    let function_count = u32::try_from(image.functions().len())
        .map_err(|_| invalid(u32::MAX))?;
    let lifecycle = work_section
        .map(work::decode)
        .transpose()
        .map_err(|_| invalid(u32::MAX))?;
    if let Some(table) = &lifecycle {
        work::verify_functions(table, function_count)
            .map_err(|_| invalid(u32::MAX))?;
        verify_work_abi(&image, table)?;
    }
    let mut linked = link_image(&image)?;
    linked.lifecycle = lifecycle;
    Ok(linked)
}

fn set_once<'a>(
    slot: &mut Option<&'a Section>,
    section: &'a Section,
) -> Result<()> {
    if slot.replace(section).is_some() {
        return Err(invalid(u32::MAX));
    }
    Ok(())
}

fn link_image(image: &Image) -> Result<LinkedImage> {
    let mut function_starts = vec![None; image.functions().len()];
    let mut code_len = 0_u32;
    for (record, function) in image.functions().iter().enumerate() {
        if !function.is_defined() {
            continue;
        }
        code_len = align(code_len, function.alignment())?;
        function_starts[record] = Some(code_len);
        code_len = code_len
            .checked_add(
                u32::try_from(function.code().len())
                    .map_err(|_| invalid(record as u32))?,
            )
            .ok_or_else(|| overflow(record as u32))?;
    }

    let mut data_starts = Vec::new();
    data_starts
        .try_reserve_exact(image.data().len())
        .map_err(|_| invalid(u32::MAX))?;
    // Pulley32 uses zero as the Rust null-pointer representation. Keep the
    // first byte unmapped from every initialized-data symbol so that a valid
    // first object can never become indistinguishable from null.
    let mut data_len = if image.data().is_empty() {
        0
    } else {
        NULL_DATA_BYTES
    };
    for (record, data) in image.data().iter().enumerate() {
        if data.is_tls() {
            return Err(invalid(record as u32));
        }
        data_len = align(data_len, data.alignment())?;
        data_starts.push(data_len);
        data_len = data_len
            .checked_add(
                u32::try_from(data.bytes().len())
                    .map_err(|_| invalid(record as u32))?,
            )
            .ok_or_else(|| overflow(record as u32))?;
    }

    let mut functions = Vec::new();
    functions
        .try_reserve_exact(image.functions().len())
        .map_err(|_| invalid(u32::MAX))?;
    for (record, function) in image.functions().iter().enumerate() {
        let Some(start) = function_starts[record] else {
            continue;
        };
        let mut code = function.code().to_vec();
        relocate(
            &mut code,
            function.relocations(),
            start,
            &function_starts,
            &data_starts,
            record as u32,
            RelocationSite::Code,
        )?;
        functions.push(RawFunction {
            code,
            params: function.params().to_vec(),
            record: record as u32,
            returns: function.returns().to_vec(),
            start,
        });
    }

    let mut data = Vec::new();
    data.try_reserve_exact(data_len as usize)
        .map_err(|_| invalid(u32::MAX))?;
    data.resize(data_len as usize, 0);
    let mut read_only = Vec::new();
    for (record, object) in image.data().iter().enumerate() {
        let start = data_starts[record];
        let start_usize = start as usize;
        let end = start_usize
            .checked_add(object.bytes().len())
            .ok_or_else(|| overflow(record as u32))?;
        data[start_usize..end].copy_from_slice(object.bytes());
        relocate(
            &mut data[start_usize..end],
            object.relocations(),
            start,
            &function_starts,
            &data_starts,
            record as u32,
            RelocationSite::Data,
        )?;
        if !object.is_writable() && start_usize != end {
            read_only.push(start_usize..end);
        }
    }

    let entry = usize::try_from(image.entry())
        .ok()
        .and_then(|record| function_starts.get(record).copied().flatten())
        .ok_or_else(|| invalid(image.entry()))?;
    let mut imports = Vec::new();
    for function in image.functions() {
        let Some(id) = function.syscall_id() else {
            continue;
        };
        let id = syscall::by_id(id)
            .map(|descriptor| descriptor.id())
            .ok_or_else(|| invalid(u32::from(id)))?;
        if !imports.contains(&id) {
            imports.push(id);
        }
    }
    imports.sort_unstable();

    Ok(LinkedImage {
        data,
        entry,
        functions,
        imports,
        lifecycle: None,
        read_only,
    })
}

fn verify_work_abi(image: &Image, table: &Table) -> Result<()> {
    use polyasm_format::pulley::{AbiExtension, AbiParam, AbiPurpose, AbiType};

    let i32 = AbiParam::normal(AbiType::I32);
    let guest_poll = AbiParam::new(
        AbiType::I8,
        AbiExtension::Unsigned,
        AbiPurpose::Normal,
        0,
    );
    verify_signature(image, table.heap_alloc(), &[i32, i32], &[i32])?;
    verify_signature(image, table.heap_dealloc(), &[i32, i32, i32], &[])?;
    for work in table.works() {
        verify_signature(image, work.function(Role::Alloc), &[i32], &[i32])?;
        verify_signature(
            image,
            work.function(Role::Start),
            &[i32],
            &[guest_poll],
        )?;
        verify_signature(
            image,
            work.function(Role::Poll),
            &[i32],
            &[guest_poll],
        )?;
        verify_signature(image, work.function(Role::Drop), &[i32], &[])?;
        verify_signature(image, work.function(Role::Dealloc), &[i32], &[])?;
    }
    Ok(())
}

fn verify_signature(
    image: &Image,
    record: u32,
    params: &[polyasm_format::pulley::AbiParam],
    returns: &[polyasm_format::pulley::AbiParam],
) -> Result<()> {
    let function = usize::try_from(record)
        .ok()
        .and_then(|record| image.functions().get(record))
        .filter(|function| function.is_defined())
        .ok_or_else(|| invalid(record))?;
    if function.params() != params || function.returns() != returns {
        return Err(invalid(record));
    }
    Ok(())
}

fn relocate(
    bytes: &mut [u8],
    relocations: &[Relocation],
    base: u32,
    function_starts: &[Option<u32>],
    data_starts: &[u32],
    record: u32,
    site: RelocationSite,
) -> Result<()> {
    let mut previous_end = 0_usize;
    for relocation in relocations {
        let offset = relocation.offset() as usize;
        let width = relocation_width(relocation.kind(), site);
        let end = offset
            .checked_add(width)
            .filter(|end| *end <= bytes.len() && offset >= previous_end)
            .ok_or_else(|| invalid(record))?;
        previous_end = end;
        let target = match relocation.target() {
            RelocationTarget::Function => function_starts
                .get(relocation.target_index() as usize)
                .copied()
                .flatten()
                .and_then(|start| start.checked_add(relocation.target_offset()))
                .map(u64::from)
                .ok_or_else(|| invalid(record))?,
            RelocationTarget::Data => data_starts
                .get(relocation.target_index() as usize)
                .copied()
                .and_then(|start| start.checked_add(relocation.target_offset()))
                .map(u64::from)
                .ok_or_else(|| invalid(record))?,
            RelocationTarget::Syscall => {
                let id = u8::try_from(relocation.target_index())
                    .ok()
                    .and_then(syscall::by_id)
                    .map(|descriptor| descriptor.id() as u8)
                    .ok_or_else(|| invalid(record))?;
                if relocation.kind() != RelocationKind::HostCallU8 {
                    return Err(invalid(record));
                }
                bytes[offset] = id;
                continue;
            }
            RelocationTarget::SelfFunctionOffset => base
                .checked_add(relocation.target_offset())
                .map(u64::from)
                .ok_or_else(|| overflow(record))?,
        };
        let target =
            add(target, relocation.addend()).ok_or_else(|| overflow(record))?;
        match relocation.kind() {
            RelocationKind::Abs4 => {
                let value = u32::try_from(target)
                    .map_err(|_| overflow(record))?
                    .to_le_bytes();
                bytes[offset..end].copy_from_slice(&value);
            }
            RelocationKind::Abs8 if width == 4 => {
                let value = u32::try_from(target)
                    .map_err(|_| overflow(record))?
                    .to_le_bytes();
                bytes[offset..end].copy_from_slice(&value);
            }
            RelocationKind::Abs8 => {
                bytes[offset..end].copy_from_slice(&target.to_le_bytes());
            }
            RelocationKind::PcRelative4 => {
                let place = base
                    .checked_add(relocation.offset())
                    .ok_or_else(|| overflow(record))?;
                let encoded =
                    i32::from_le_bytes(bytes[offset..end].try_into().unwrap());
                let relative = i128::from(target) - i128::from(place)
                    + i128::from(encoded);
                let value = i32::try_from(relative)
                    .map_err(|_| overflow(record))?
                    .to_le_bytes();
                bytes[offset..end].copy_from_slice(&value);
            }
            RelocationKind::HostCallU8 => return Err(invalid(record)),
        }
    }
    Ok(())
}

#[derive(Copy, Clone, PartialEq, Eq)]
enum RelocationSite {
    Code,
    Data,
}

const fn relocation_width(kind: RelocationKind, site: RelocationSite) -> usize {
    match (kind, site) {
        (RelocationKind::Abs4 | RelocationKind::PcRelative4, _) => 4,
        // Cranelift uses its generic Abs8 relocation for Pulley32 symbol
        // materialization even though xconst32 has a four-byte pointer field.
        (RelocationKind::Abs8, RelocationSite::Code) => 4,
        (RelocationKind::Abs8, RelocationSite::Data) => 8,
        (RelocationKind::HostCallU8, _) => 1,
    }
}

fn add(value: u64, addend: i64) -> Option<u64> {
    let value = i128::from(value).checked_add(i128::from(addend))?;
    u64::try_from(value).ok()
}

fn align(value: u32, alignment: u32) -> Result<u32> {
    let mask = alignment.checked_sub(1).ok_or_else(|| invalid(u32::MAX))?;
    value
        .checked_add(mask)
        .map(|value| value & !mask)
        .ok_or_else(|| overflow(u32::MAX))
}

#[inline]
fn invalid(record: u32) -> Error {
    Error::new(ErrorKind::InvalidModule, record, u32::MAX)
}

#[inline]
fn overflow(record: u32) -> Error {
    Error::new(ErrorKind::NumericOverflow, record, u32::MAX)
}

#[cfg(test)]
mod tests {
    use alloc::{string::ToString, vec};

    use polyasm_format::pulley::{
        AbiParam, AbiType, CallConv, Data, Function, Linkage,
    };

    use super::*;

    fn image(name: &str, addend: i64) -> Image {
        let mut image = Image::new(0);
        image.push_function(Function::defined(
            "entry",
            Linkage::Export,
            CallConv::Fast,
            vec![],
            vec![],
            1,
            vec![0; 4],
            vec![Relocation::new(
                0,
                RelocationKind::Abs4,
                RelocationTarget::SelfFunctionOffset,
                name.to_string(),
                addend,
                u32::MAX,
                0,
            )],
        ));
        image
    }

    #[test]
    fn audit_names_never_select_a_link_target() {
        let left = link_image(&image("left", 0)).unwrap();
        let right = link_image(&image("right", 0)).unwrap();

        assert_eq!(left.functions[0].code, right.functions[0].code);
    }

    #[test]
    fn relocation_overflow_fails_closed() {
        assert_eq!(
            link_image(&image("audit", i64::MAX)).unwrap_err().kind(),
            ErrorKind::NumericOverflow
        );
    }

    #[test]
    fn pc_relative_relocation_preserves_the_instruction_prefix() {
        let mut bytes = 3_i32.to_le_bytes();
        let relocation = Relocation::new(
            0,
            RelocationKind::PcRelative4,
            RelocationTarget::SelfFunctionOffset,
            "local".to_string(),
            0,
            u32::MAX,
            8,
        );

        relocate(
            &mut bytes,
            &[relocation],
            16,
            &[],
            &[],
            0,
            RelocationSite::Code,
        )
        .unwrap();

        assert_eq!(i32::from_le_bytes(bytes), 11);
    }

    #[test]
    fn pulley32_absolute_code_relocations_preserve_the_next_instruction() {
        let mut image = Image::new(0);
        image.push_function(Function::defined(
            "entry",
            Linkage::Export,
            CallConv::Fast,
            vec![],
            vec![],
            1,
            vec![70, 0, 0, 0, 0, 0, 1, 0xaa, 0xbb, 0xcc],
            vec![Relocation::new(
                2,
                RelocationKind::Abs8,
                RelocationTarget::Function,
                "target".to_string(),
                0,
                1,
                0,
            )],
        ));
        image.push_function(Function::defined(
            "target",
            Linkage::Local,
            CallConv::Fast,
            vec![],
            vec![],
            1,
            vec![1],
            vec![],
        ));
        image.push_data(Data::new(
            "pointer",
            Linkage::Local,
            1,
            true,
            false,
            vec![0; 8],
            vec![Relocation::new(
                0,
                RelocationKind::Abs8,
                RelocationTarget::Function,
                "target".to_string(),
                0,
                1,
                0,
            )],
        ));

        let linked = link_image(&image).unwrap();

        assert_eq!(
            linked.functions[0].code,
            [70, 0, 10, 0, 0, 0, 1, 0xaa, 0xbb, 0xcc]
        );
        assert_eq!(linked.data[0], 0);
        assert_eq!(&linked.data[1..], &10_u64.to_le_bytes());
    }

    #[test]
    fn initialized_data_symbols_never_alias_the_null_pointer() {
        let mut image = Image::new(0);
        image.push_function(Function::defined(
            "entry",
            Linkage::Export,
            CallConv::Fast,
            vec![],
            vec![],
            1,
            vec![0; 4],
            vec![Relocation::new(
                0,
                RelocationKind::Abs4,
                RelocationTarget::Data,
                "first",
                0,
                0,
                0,
            )],
        ));
        image.push_data(Data::new(
            "first",
            Linkage::Local,
            1,
            false,
            false,
            vec![7],
            vec![],
        ));

        let linked = link_image(&image).unwrap();

        assert_eq!(linked.functions[0].code, 1_u32.to_le_bytes());
        assert_eq!(linked.data, [0, 7]);
        assert_eq!(linked.read_only.len(), 1);
        assert_eq!(linked.read_only[0], 1..2);
    }

    #[test]
    fn domain_header_and_pulley_function_namespaces_are_independent() {
        let image = image("audit", 0);
        let section = pulley::encode(&image).unwrap();

        assert!(
            link(core::slice::from_ref(&section), Header::new(1, 1, 1, 0))
                .is_ok()
        );
        assert!(
            link(core::slice::from_ref(&section), Header::new(1, 0, 2, 0))
                .is_ok()
        );
        assert!(link(&[section], Header::new(1, 0, 1, 0)).is_ok());
    }

    #[test]
    fn link_preserves_the_encoded_parameter_signature() {
        let params = vec![
            AbiParam::normal(AbiType::F32),
            AbiParam::normal(AbiType::I32),
            AbiParam::normal(AbiType::F64),
            AbiParam::normal(AbiType::I64),
        ];
        let mut image = Image::new(0);
        image.push_function(Function::defined(
            "entry",
            Linkage::Export,
            CallConv::Fast,
            params.clone(),
            vec![AbiParam::normal(AbiType::F64)],
            1,
            vec![1],
            vec![],
        ));
        let section = pulley::encode(&image).unwrap();

        let linked = link(&[section], Header::new(1, 0, 1, 0)).unwrap();

        assert_eq!(linked.functions[0].params, params);
    }
}
