//! Canonical interchange image validation.

use crate::{
    error::{Error, ErrorKind},
    interchange::model::{
        AbiExtension, AbiParam, AbiPurpose, AbiType, AtomicInstruction, Data,
        Function, Image, Linkage, NO_ENTRY, NO_TARGET_INDEX, REGISTER_COUNT,
        Relocation, RelocationKind, RelocationTarget,
    },
    limits::{
        MAX_EXECUTABLE_DATA, MAX_EXECUTABLE_FUNCTIONS,
        MAX_EXECUTABLE_RELOCATIONS, MAX_NAME_BYTES,
    },
    result::Result,
    syscall,
};

/// Verifies canonical ordering, record consistency, and relocation bounds.
#[cfg_attr(feature = "tracing", ::tracing::instrument(
    name = "verify_interchange",
    level = tracing::Level::INFO,
    skip(image),
    err(Display),
))]
pub fn verify(image: &Image) -> Result<()> {
    if image.functions().len() > MAX_EXECUTABLE_FUNCTIONS
        || image.data().len() > MAX_EXECUTABLE_DATA
    {
        return Err(Error::module(ErrorKind::LimitExceeded));
    }
    if image.entry() != NO_ENTRY {
        let entry = usize::try_from(image.entry())
            .map_err(|_| Error::module(ErrorKind::InvalidEntry))?;
        if image
            .functions()
            .get(entry)
            .is_none_or(|function| !function.is_defined())
        {
            return Err(Error::module(ErrorKind::InvalidEntry));
        }
    }
    verify_names(image.functions().iter().map(Function::name))?;
    verify_names(image.data().iter().map(Data::name))?;
    for function in image.functions() {
        verify_name(function.name())?;
        verify_alignment(function.alignment())?;
        if function.params().len() > u16::MAX as usize
            || function.returns().len() > u16::MAX as usize
        {
            return Err(Error::module(ErrorKind::LimitExceeded));
        }
        for param in function.params().iter().chain(function.returns()) {
            verify_param(*param)?;
        }
        match function.syscall_id() {
            None if function.linkage() == Linkage::Import => {
                return Err(Error::module(ErrorKind::InvalidSection));
            }
            None => verify_relocations(
                function.code(),
                function.relocations(),
                image.functions(),
                image.data(),
                RelocationContents::FunctionCode,
            )?,
            Some(_)
                if function.linkage() != Linkage::Import
                    || !function.code().is_empty()
                    || !function.relocations().is_empty() =>
            {
                return Err(Error::module(ErrorKind::InvalidSection));
            }
            Some(id) => {
                let descriptor = syscall::by_id(id)
                    .ok_or_else(|| Error::module(ErrorKind::InvalidSection))?;
                if !syscall::matches_compiler_private(
                    descriptor,
                    function.params(),
                    function.returns(),
                ) {
                    return Err(Error::module(ErrorKind::InvalidType));
                }
            }
        }
    }
    for data in image.data() {
        verify_name(data.name())?;
        verify_alignment(data.alignment())?;
        if data.linkage() == Linkage::Import {
            return Err(Error::module(ErrorKind::InvalidSection));
        }
        verify_relocations(
            data.bytes(),
            data.relocations(),
            image.functions(),
            image.data(),
            RelocationContents::Data,
        )?;
    }
    Ok(())
}

/// Verifies the operand shape and register range of one atomic instruction.
///
/// The encoding carries no bound and no alignment, exactly as the ordinary
/// `o32` load and store carry none, so both stay with the executor. An operand
/// the operation does not name is absent from the encoding and must therefore
/// be absent here, which keeps one instruction to one encoding.
///
/// The agreement is checked in both directions. It used to be checked in one:
/// an operand the operation did not name had to be zero, which passed a store
/// carrying a stale destination of `x0` and could not notice a
/// compare-and-swap that named no destination at all, because `x0` and "none"
/// were the same byte. They are different values now, so both halves of the
/// rule can be stated.
pub fn verify_atomic(instruction: AtomicInstruction) -> Result<()> {
    let access = match instruction {
        AtomicInstruction::Access(access) => access,
        AtomicInstruction::Fence => return Ok(()),
    };
    let destination_disagrees = access.destination().is_some()
        != access.operation().names_destination();
    let source_disagrees =
        access.source().is_some() != access.operation().names_source();
    if access.base() >= REGISTER_COUNT
        || access.destination().is_some_and(|at| at >= REGISTER_COUNT)
        || access.source().is_some_and(|at| at >= REGISTER_COUNT)
        || destination_disagrees
        || source_disagrees
    {
        return Err(Error::module(ErrorKind::InvalidSection));
    }
    Ok(())
}

fn verify_alignment(alignment: u32) -> Result<()> {
    if alignment == 0 || !alignment.is_power_of_two() {
        return Err(Error::module(ErrorKind::InvalidSection));
    }
    Ok(())
}

fn verify_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > MAX_NAME_BYTES
        || name.as_bytes().contains(&0)
    {
        return Err(Error::module(ErrorKind::InvalidSection));
    }
    Ok(())
}

fn verify_names<'a>(names: impl Iterator<Item = &'a str>) -> Result<()> {
    let mut previous = None;
    for name in names {
        if previous.is_some_and(|previous| previous >= name) {
            return Err(Error::module(ErrorKind::InvalidSection));
        }
        previous = Some(name);
    }
    Ok(())
}

fn verify_param(param: AbiParam) -> Result<()> {
    let valid_struct_size = match param.purpose() {
        AbiPurpose::StructArgument => param.struct_size() != 0,
        AbiPurpose::Normal
        | AbiPurpose::StructReturn
        | AbiPurpose::VmContext => param.struct_size() == 0,
    };
    if !valid_struct_size
        || (!matches!(param.ty(), AbiType::I8 | AbiType::I16)
            && param.extension() != AbiExtension::None)
    {
        return Err(Error::module(ErrorKind::InvalidType));
    }
    Ok(())
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum RelocationContents {
    Data,
    FunctionCode,
}

fn verify_relocations(
    bytes: &[u8],
    relocations: &[Relocation],
    functions: &[Function],
    data: &[Data],
    contents: RelocationContents,
) -> Result<()> {
    if relocations.len() > MAX_EXECUTABLE_RELOCATIONS {
        return Err(Error::module(ErrorKind::LimitExceeded));
    }
    let mut previous_end = 0_usize;
    for relocation in relocations {
        verify_name_or_empty(relocation.name())?;
        let offset = usize::try_from(relocation.offset())
            .map_err(|_| Error::module(ErrorKind::InvalidSection))?;
        if offset < previous_end {
            return Err(Error::module(ErrorKind::InvalidSection));
        }
        let width = match (contents, relocation.kind()) {
            (_, RelocationKind::Abs4 | RelocationKind::PcRelative4)
            | (RelocationContents::FunctionCode, RelocationKind::Abs8) => 4,
            (RelocationContents::Data, RelocationKind::Abs8) => 8,
            (_, RelocationKind::HostCallU8) => 1,
        };
        let end = offset
            .checked_add(width)
            .filter(|end| *end <= bytes.len())
            .ok_or_else(|| Error::module(ErrorKind::InvalidSection))?;
        previous_end = end;
        match (relocation.kind(), relocation.target()) {
            (RelocationKind::HostCallU8, RelocationTarget::Syscall)
                if relocation.target_offset() == 0
                    && u8::try_from(relocation.target_index())
                        .ok()
                        .and_then(syscall::by_id)
                        .is_some()
                    && functions.iter().any(|function| {
                        function.syscall_id()
                            == Some(relocation.target_index() as u8)
                    }) => {}
            (RelocationKind::HostCallU8, _) => {
                return Err(Error::module(ErrorKind::InvalidSection));
            }
            (_, RelocationTarget::Syscall) => {
                return Err(Error::module(ErrorKind::InvalidSection));
            }
            _ => {}
        }
        let valid_target = match relocation.target() {
            RelocationTarget::Function => {
                usize::try_from(relocation.target_index())
                    .ok()
                    .and_then(|index| functions.get(index))
                    .is_some_and(|function| {
                        function.is_defined()
                            && usize::try_from(relocation.target_offset())
                                .is_ok_and(|offset| {
                                    offset <= function.code().len()
                                })
                    })
            }
            RelocationTarget::Data => {
                usize::try_from(relocation.target_index())
                    .ok()
                    .and_then(|index| data.get(index))
                    .is_some_and(|data| {
                        usize::try_from(relocation.target_offset())
                            .is_ok_and(|offset| offset <= data.bytes().len())
                    })
            }
            RelocationTarget::Syscall => true,
            RelocationTarget::SelfFunctionOffset => {
                relocation.target_index() == NO_TARGET_INDEX
                    && usize::try_from(relocation.target_offset())
                        .is_ok_and(|offset| offset <= bytes.len())
            }
        };
        if !valid_target {
            return Err(Error::module(ErrorKind::InvalidSection));
        }
    }
    Ok(())
}

pub(super) fn verify_name_or_empty(name: &str) -> Result<()> {
    if name.is_empty() {
        Ok(())
    } else {
        verify_name(name)
    }
}
