//! Canonical interchange section reader.

extern crate alloc;

use alloc::{string::String, vec::Vec};

use crate::{
    Section, SectionKind,
    error::{Error, ErrorKind},
    interchange::{
        codec::{ABI_PARAM_SIZE, RELOCATION_HEADER_SIZE},
        model::{
            ATOMIC_FENCE_OPCODE, AbiExtension, AbiParam, AbiPurpose, AbiType,
            AtomicAccess, AtomicInstruction, AtomicOperation, AtomicSpelling,
            CallConv, Data, EXTENDED_OPCODE_ESCAPE, Function,
            INTERCHANGE_VERSION, Image, Linkage, NO_SYSCALL_ID, Relocation,
            RelocationKind, RelocationTarget,
        },
        validation::{verify, verify_atomic},
    },
    limits::{
        MAX_EXECUTABLE_DATA, MAX_EXECUTABLE_FUNCTIONS,
        MAX_EXECUTABLE_RELOCATIONS,
    },
    result::Result,
};

/// Decodes a canonical interchange executable section.
#[cfg_attr(feature = "tracing", ::tracing::instrument(
    name = "decode_interchange",
    level = tracing::Level::INFO,
    skip(section),
    err(Display),
))]
pub fn decode(section: &Section) -> Result<Image> {
    if section.standardized_kind()
        != Some(SectionKind::ReservedLegacyExecutable1)
        || section.version() != INTERCHANGE_VERSION
    {
        return Err(Error::at_offset(ErrorKind::InvalidSection, 0));
    }
    let mut cursor = Cursor::new(section.contents(), 0);
    if cursor.byte()? != 4 || cursor.byte()? != 0 || cursor.u16()? != 0 {
        return Err(cursor.error(ErrorKind::InvalidSection));
    }
    let function_count = cursor.count(MAX_EXECUTABLE_FUNCTIONS)?;
    let data_count = cursor.count(MAX_EXECUTABLE_DATA)?;
    let entry = cursor.u32()?;
    let mut image = Image::new(entry);
    for _ in 0..function_count {
        image.push_function(decode_function(&mut cursor)?);
    }
    for _ in 0..data_count {
        image.push_data(decode_data(&mut cursor)?);
    }
    if cursor.remaining() != 0 {
        return Err(cursor.error(ErrorKind::TrailingData));
    }
    verify(&image)?;
    Ok(image)
}

/// Decodes one PolyASM atomic instruction.
pub fn decode_atomic(bytes: &[u8]) -> Result<AtomicInstruction> {
    let mut cursor = Cursor::new(bytes, 0);
    if cursor.byte()? != EXTENDED_OPCODE_ESCAPE {
        return Err(cursor.error(ErrorKind::InvalidSection));
    }
    let opcode = cursor.u16()?;
    let instruction = if opcode == ATOMIC_FENCE_OPCODE {
        AtomicInstruction::Fence
    } else {
        AtomicInstruction::Access(decode_access(&mut cursor, opcode)?)
    };
    if cursor.remaining() != 0 {
        return Err(cursor.error(ErrorKind::TrailingData));
    }
    verify_atomic(instruction)?;
    Ok(instruction)
}

fn decode_access(cursor: &mut Cursor<'_>, opcode: u16) -> Result<AtomicAccess> {
    let operation = AtomicOperation::from_opcode(opcode)
        .ok_or_else(|| cursor.error(ErrorKind::InvalidSection))?;
    let spelling = AtomicSpelling::from_opcode(opcode)
        .ok_or_else(|| cursor.error(ErrorKind::InvalidSection))?;
    let destination = if operation.names_destination() {
        Some(cursor.byte()?)
    } else {
        None
    };
    let base = cursor.byte()?;
    let offset = cursor.i32()?;
    let source = if operation.names_source() {
        Some(cursor.byte()?)
    } else {
        None
    };
    Ok(AtomicAccess::new(
        operation,
        spelling,
        destination,
        base,
        offset,
        source,
    ))
}

fn decode_function(cursor: &mut Cursor<'_>) -> Result<Function> {
    let name_len = cursor.u16()? as usize;
    let linkage = Linkage::from_byte(cursor.byte()?)
        .ok_or_else(|| cursor.error(ErrorKind::InvalidSection))?;
    let defined = match cursor.byte()? {
        0 => false,
        1 => true,
        _ => return Err(cursor.error(ErrorKind::InvalidSection)),
    };
    let call_conv = CallConv::from_byte(cursor.byte()?)
        .ok_or_else(|| cursor.error(ErrorKind::InvalidSection))?;
    if cursor.byte()? != 0 {
        return Err(cursor.error(ErrorKind::InvalidSection));
    }
    let param_count = cursor.u16()? as usize;
    let return_count = cursor.u16()? as usize;
    let alignment = cursor.u32()?;
    let code_len = cursor.len()?;
    let relocation_count = cursor.count(MAX_EXECUTABLE_RELOCATIONS)?;
    let syscall_id = cursor.u16()?;
    let name = cursor.string(name_len)?;
    let params = decode_params(cursor, param_count)?;
    let returns = decode_params(cursor, return_count)?;
    let code = cursor.take(code_len)?.to_vec();
    let relocations = decode_relocations(cursor, relocation_count)?;
    let syscall_id = if syscall_id == NO_SYSCALL_ID {
        None
    } else {
        Some(
            u8::try_from(syscall_id)
                .map_err(|_| cursor.error(ErrorKind::InvalidSection))?,
        )
    };
    if defined != syscall_id.is_none() {
        return Err(cursor.error(ErrorKind::InvalidSection));
    }
    Ok(Function::decoded(
        name,
        linkage,
        call_conv,
        params,
        returns,
        alignment,
        code,
        relocations,
        syscall_id,
    ))
}

fn decode_data(cursor: &mut Cursor<'_>) -> Result<Data> {
    let name_len = cursor.u16()? as usize;
    let linkage = Linkage::from_byte(cursor.byte()?)
        .ok_or_else(|| cursor.error(ErrorKind::InvalidSection))?;
    let flags = cursor.byte()?;
    if flags & !0b111 != 0 || flags & 1 == 0 {
        return Err(cursor.error(ErrorKind::InvalidSection));
    }
    let alignment = cursor.u32()?;
    let bytes_len = cursor.len()?;
    let relocation_count = cursor.count(MAX_EXECUTABLE_RELOCATIONS)?;
    let name = cursor.string(name_len)?;
    let bytes = cursor.take(bytes_len)?.to_vec();
    let relocations = decode_relocations(cursor, relocation_count)?;
    Ok(Data::new(
        name,
        linkage,
        alignment,
        flags & 2 != 0,
        flags & 4 != 0,
        bytes,
        relocations,
    ))
}

fn decode_params(
    cursor: &mut Cursor<'_>,
    count: usize,
) -> Result<Vec<AbiParam>> {
    let bytes = count
        .checked_mul(ABI_PARAM_SIZE)
        .ok_or_else(|| cursor.error(ErrorKind::LimitExceeded))?;
    if bytes > cursor.remaining() {
        return Err(cursor.error(ErrorKind::UnexpectedEnd));
    }
    let mut params = Vec::with_capacity(count);
    for _ in 0..count {
        let ty = AbiType::from_byte(cursor.byte()?)
            .ok_or_else(|| cursor.error(ErrorKind::InvalidType))?;
        let extension = AbiExtension::from_byte(cursor.byte()?)
            .ok_or_else(|| cursor.error(ErrorKind::InvalidType))?;
        let purpose = AbiPurpose::from_byte(cursor.byte()?)
            .ok_or_else(|| cursor.error(ErrorKind::InvalidType))?;
        if cursor.byte()? != 0 {
            return Err(cursor.error(ErrorKind::InvalidType));
        }
        params.push(AbiParam::new(ty, extension, purpose, cursor.u32()?));
    }
    Ok(params)
}

fn decode_relocations(
    cursor: &mut Cursor<'_>,
    count: usize,
) -> Result<Vec<Relocation>> {
    let headers = count
        .checked_mul(RELOCATION_HEADER_SIZE)
        .ok_or_else(|| cursor.error(ErrorKind::LimitExceeded))?;
    if headers > cursor.remaining() {
        return Err(cursor.error(ErrorKind::UnexpectedEnd));
    }
    let mut relocations = Vec::with_capacity(count);
    for _ in 0..count {
        let offset = cursor.u32()?;
        let kind = RelocationKind::from_byte(cursor.byte()?)
            .ok_or_else(|| cursor.error(ErrorKind::InvalidSection))?;
        let target = RelocationTarget::from_byte(cursor.byte()?)
            .ok_or_else(|| cursor.error(ErrorKind::InvalidSection))?;
        let name_len = cursor.u16()? as usize;
        let addend = cursor.i64()?;
        let target_offset = cursor.u32()?;
        let target_index = cursor.u32()?;
        let name = cursor.string(name_len)?;
        relocations.push(Relocation::new(
            offset,
            kind,
            target,
            name,
            addend,
            target_index,
            target_offset,
        ));
    }
    Ok(relocations)
}

little_endian_cursor! {
    #[derive(Copy, Clone, Debug)]
    struct Cursor {
        byte,
        count,
        i32,
        i64,
        len,
        string,
        u16,
        u32,
    }
}
