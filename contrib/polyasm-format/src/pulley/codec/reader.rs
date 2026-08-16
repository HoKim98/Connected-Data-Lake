//! Canonical Pulley32 section reader.

extern crate alloc;

use alloc::{string::String, vec::Vec};

use crate::{
    Section, SectionKind,
    error::{Error, ErrorKind},
    limits::{MAX_PULLEY_DATA, MAX_PULLEY_FUNCTIONS, MAX_PULLEY_RELOCATIONS},
    result::Result,
};

use super::super::{
    model::{
        AbiExtension, AbiParam, AbiPurpose, AbiType, CallConv, Data, Function,
        Image, Linkage, NO_SYSCALL_ID, Relocation, RelocationKind,
        RelocationTarget, VERSION,
    },
    validation::verify,
};
use super::{ABI_PARAM_SIZE, RELOCATION_HEADER_SIZE};

/// Decodes a canonical Pulley32 executable section.
pub fn decode(section: &Section) -> Result<Image> {
    if section.standardized_kind() != Some(SectionKind::Pulley32)
        || section.version() != VERSION
    {
        return Err(Error::at_offset(ErrorKind::InvalidSection, 0));
    }
    let mut cursor = Cursor::new(section.contents());
    if cursor.byte()? != 4 || cursor.byte()? != 0 || cursor.u16()? != 0 {
        return Err(cursor.error(ErrorKind::InvalidSection));
    }
    let function_count = cursor.count(MAX_PULLEY_FUNCTIONS)?;
    let data_count = cursor.count(MAX_PULLEY_DATA)?;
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
    let relocation_count = cursor.count(MAX_PULLEY_RELOCATIONS)?;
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
    Ok(Function {
        alignment,
        call_conv,
        code,
        linkage,
        name,
        params,
        relocations,
        returns,
        syscall_id,
    })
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
    let relocation_count = cursor.count(MAX_PULLEY_RELOCATIONS)?;
    let name = cursor.string(name_len)?;
    let bytes = cursor.take(bytes_len)?.to_vec();
    let relocations = decode_relocations(cursor, relocation_count)?;
    Ok(Data {
        alignment,
        bytes,
        linkage,
        name,
        relocations,
        tls: flags & 4 != 0,
        writable: flags & 2 != 0,
    })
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

#[derive(Copy, Clone, Debug)]
struct Cursor<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> Cursor<'a> {
    #[inline]
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }

    #[inline]
    fn byte(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn count(&mut self, maximum: usize) -> Result<usize> {
        let count = self.len()?;
        if count > maximum {
            return Err(self.error(ErrorKind::LimitExceeded));
        }
        Ok(count)
    }

    #[inline]
    fn error(&self, kind: ErrorKind) -> Error {
        Error::at_offset(kind, self.position.min(u32::MAX as usize) as u32)
    }

    #[inline]
    fn i64(&mut self) -> Result<i64> {
        Ok(i64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }

    fn len(&mut self) -> Result<usize> {
        usize::try_from(self.u32()?)
            .map_err(|_| self.error(ErrorKind::LimitExceeded))
    }

    #[inline]
    const fn remaining(&self) -> usize {
        self.bytes.len() - self.position
    }

    fn string(&mut self, len: usize) -> Result<String> {
        String::from_utf8(self.take(len)?.to_vec())
            .map_err(|_| self.error(ErrorKind::InvalidSection))
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        let end = self
            .position
            .checked_add(len)
            .ok_or_else(|| self.error(ErrorKind::UnexpectedEnd))?;
        let bytes = self
            .bytes
            .get(self.position..end)
            .ok_or_else(|| self.error(ErrorKind::UnexpectedEnd))?;
        self.position = end;
        Ok(bytes)
    }

    #[inline]
    fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap()))
    }

    #[inline]
    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
}
