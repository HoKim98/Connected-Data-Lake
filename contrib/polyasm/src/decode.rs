extern crate alloc;

use alloc::{string::String, vec::Vec};

use crate::{
    AlwaysScope, AlwaysScopeKind, DebugLocation, Function, Hint, HintKind,
    Instruction, Module, Opcode, Source, SourceLanguage, ValueType,
    error::{Error, ErrorKind},
    format::{ALWAYS_SCOPE_SIZE, HEADER_SIZE, HINT_SIZE, LOCATION_SIZE},
    limits::{
        MAX_ALWAYS_SCOPES, MAX_CODE, MAX_FUNCTIONS, MAX_HINTS, MAX_LOCATIONS,
        MAX_PARAMETERS, MAX_REGISTERS, MAX_SOURCE_BYTES, MAX_SOURCES,
    },
    result::Result,
    verify,
};
use polyasm_format::{decode_container, decode_sections};

/// A strict `.poly` bytecode decoder.
#[derive(Copy, Clone, Debug)]
pub struct Decoder<'a> {
    bytes: &'a [u8],
}

impl<'a> Decoder<'a> {
    /// Creates a decoder for one complete `.poly` container.
    #[inline]
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }

    /// Decodes and verifies the module.
    pub fn decode(self) -> Result<Module> {
        let container = decode_container(self.bytes)?;
        let header = container.header();
        let memory_pages = header.memory_pages();
        let entry = header.entry();
        let function_count = usize::try_from(header.function_count())
            .map_err(|_| Error::at_offset(ErrorKind::LimitExceeded, 28))?;
        let source_count = usize::try_from(header.source_count())
            .map_err(|_| Error::at_offset(ErrorKind::LimitExceeded, 32))?;
        if function_count > MAX_FUNCTIONS || source_count > MAX_SOURCES {
            return Err(Error::at_offset(ErrorKind::LimitExceeded, 28));
        }
        let mut cursor = Cursor::new(container.payload(), HEADER_SIZE);
        let mut module = Module::new(memory_pages);
        module.set_entry(entry);

        for _ in 0..source_count {
            let language = SourceLanguage::from_byte(cursor.byte()?)
                .ok_or_else(|| cursor.error(ErrorKind::InvalidSource))?;
            if cursor.byte()? != 0 {
                return Err(cursor.error(ErrorKind::InvalidSource));
            }
            let path_len = cursor.u16()? as usize;
            let contents_len = usize::try_from(cursor.u32()?)
                .map_err(|_| cursor.error(ErrorKind::LimitExceeded))?;
            if contents_len > MAX_SOURCE_BYTES {
                return Err(cursor.error(ErrorKind::LimitExceeded));
            }
            let path = String::from_utf8(cursor.take(path_len)?.to_vec())
                .map_err(|_| cursor.error(ErrorKind::InvalidSource))?;
            let contents = cursor.take(contents_len)?.to_vec();
            module.push_source(Source::new(language, path, contents));
        }
        for _ in 0..function_count {
            module.push_function(decode_function(&mut cursor)?);
        }
        let section_bytes = cursor.take(cursor.remaining())?;
        for section in decode_sections(section_bytes)? {
            module.push_section(section);
        }

        verify(&module)?;
        Ok(module)
    }
}

/// Decodes and verifies one complete `.poly` container.
#[inline]
pub fn decode(bytes: &[u8]) -> Result<Module> {
    Decoder::new(bytes).decode()
}

fn decode_function(cursor: &mut Cursor<'_>) -> Result<Function> {
    let name_len = cursor.u16()? as usize;
    let param_count = cursor.u16()? as usize;
    let result = match cursor.byte()? {
        u8::MAX => None,
        value => Some(
            ValueType::from_byte(value)
                .ok_or_else(|| cursor.error(ErrorKind::InvalidType))?,
        ),
    };
    if cursor.byte()? != 0 {
        return Err(cursor.error(ErrorKind::InvalidInstruction));
    }
    let register_count = cursor.u16()? as usize;
    let code_count = usize::try_from(cursor.u32()?)
        .map_err(|_| cursor.error(ErrorKind::LimitExceeded))?;
    let always_scope_count = usize::try_from(cursor.u32()?)
        .map_err(|_| cursor.error(ErrorKind::LimitExceeded))?;
    let hint_count = usize::try_from(cursor.u32()?)
        .map_err(|_| cursor.error(ErrorKind::LimitExceeded))?;
    let location_count = usize::try_from(cursor.u32()?)
        .map_err(|_| cursor.error(ErrorKind::LimitExceeded))?;
    let source = match cursor.u32()? {
        u32::MAX => None,
        value => Some(value),
    };

    if always_scope_count > MAX_ALWAYS_SCOPES
        || code_count > MAX_CODE
        || hint_count > MAX_HINTS
        || location_count > MAX_LOCATIONS
        || param_count > MAX_PARAMETERS
        || register_count > MAX_REGISTERS
    {
        return Err(cursor.error(ErrorKind::LimitExceeded));
    }
    let required = function_body_size(
        name_len,
        param_count,
        register_count,
        code_count,
        always_scope_count,
        hint_count,
        location_count,
    )
    .ok_or_else(|| cursor.error(ErrorKind::LimitExceeded))?;
    if required > cursor.remaining() {
        return Err(cursor.error(ErrorKind::UnexpectedEnd));
    }
    let name = String::from_utf8(cursor.take(name_len)?.to_vec())
        .map_err(|_| cursor.error(ErrorKind::InvalidInstruction))?;
    let params = decode_types(cursor, param_count)?;
    let registers = decode_types(cursor, register_count)?;

    let mut code = Vec::with_capacity(code_count);
    for _ in 0..code_count {
        let opcode = Opcode::from_byte(cursor.byte()?)
            .ok_or_else(|| cursor.error(ErrorKind::InvalidInstruction))?;
        let ty = ValueType::from_byte(cursor.byte()?)
            .ok_or_else(|| cursor.error(ErrorKind::InvalidType))?;
        let dst = cursor.u16()?;
        let src0 = cursor.u16()?;
        let src1 = cursor.u16()?;
        let immediate = cursor.i64()?;
        code.push(Instruction::new(opcode, ty, dst, src0, src1, immediate));
    }

    let mut function = Function::new(name, params, result, registers, code);
    function.set_source(source);
    for _ in 0..always_scope_count {
        let kind = AlwaysScopeKind::from_byte(cursor.byte()?)
            .ok_or_else(|| cursor.error(ErrorKind::InvalidProof))?;
        if cursor.take(3)? != [0; 3] {
            return Err(cursor.error(ErrorKind::InvalidProof));
        }
        let block = cursor.u32()?;
        let instruction = cursor.u32()?;
        let capabilities = cursor.u32()?;
        function.push_always_scope(AlwaysScope::new(
            kind,
            block,
            instruction,
            capabilities,
        ));
    }
    for _ in 0..hint_count {
        let kind = HintKind::from_byte(cursor.byte()?)
            .ok_or_else(|| cursor.error(ErrorKind::InvalidHint))?;
        if cursor.take(3)? != [0; 3] {
            return Err(cursor.error(ErrorKind::InvalidHint));
        }
        let start = cursor.u32()?;
        let end = cursor.u32()?;
        let value = cursor.u64()?;
        function.push_hint(Hint::new(kind, start, end, value));
    }
    for _ in 0..location_count {
        let pc = cursor.u32()?;
        let source = cursor.u32()?;
        let line = cursor.u32()?;
        let column = cursor.u32()?;
        function.push_location(DebugLocation::new(pc, source, line, column));
    }
    Ok(function)
}

fn function_body_size(
    name: usize,
    params: usize,
    registers: usize,
    code: usize,
    always_scopes: usize,
    hints: usize,
    locations: usize,
) -> Option<usize> {
    let code = code.checked_mul(crate::INSTRUCTION_SIZE)?;
    let always_scopes = always_scopes.checked_mul(ALWAYS_SCOPE_SIZE)?;
    let hints = hints.checked_mul(HINT_SIZE)?;
    let locations = locations.checked_mul(LOCATION_SIZE)?;
    name.checked_add(params)?
        .checked_add(registers)?
        .checked_add(code)?
        .checked_add(always_scopes)?
        .checked_add(hints)?
        .checked_add(locations)
}

fn decode_types(
    cursor: &mut Cursor<'_>,
    count: usize,
) -> Result<Vec<ValueType>> {
    let mut types = Vec::with_capacity(count);
    for _ in 0..count {
        types.push(
            ValueType::from_byte(cursor.byte()?)
                .ok_or_else(|| cursor.error(ErrorKind::InvalidType))?,
        );
    }
    Ok(types)
}

#[derive(Copy, Clone, Debug)]
struct Cursor<'a> {
    base: usize,
    bytes: &'a [u8],
    position: usize,
}

impl<'a> Cursor<'a> {
    #[inline]
    const fn new(bytes: &'a [u8], base: usize) -> Self {
        Self {
            base,
            bytes,
            position: 0,
        }
    }

    #[inline]
    fn byte(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    #[inline]
    fn error(&self, kind: ErrorKind) -> Error {
        Error::at_offset(kind, self.position().min(u32::MAX as usize) as u32)
    }

    #[inline]
    fn i64(&mut self) -> Result<i64> {
        Ok(i64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }

    #[inline]
    const fn position(&self) -> usize {
        self.base + self.position
    }

    #[inline]
    const fn remaining(&self) -> usize {
        self.bytes.len() - self.position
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

    #[inline]
    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
}

#[cfg(test)]
mod tests {
    extern crate alloc;

    use alloc::vec;

    use super::*;
    use crate::{Function, Instruction, encode};
    use polyasm_format::checksum;

    #[test]
    fn rejects_limit_and_impossible_body_before_allocation() {
        let mut module = Module::new(1);
        module.push_function(Function::new(
            "empty",
            vec![],
            None,
            vec![],
            vec![Instruction::return_void()],
        ));
        let mut bytes = encode(&module).unwrap();
        bytes[44..48].copy_from_slice(&(MAX_CODE as u32 + 1).to_le_bytes());
        let payload_checksum = checksum(&bytes[HEADER_SIZE..]);
        bytes[12..20].copy_from_slice(&payload_checksum.to_le_bytes());
        assert_eq!(
            decode(&bytes).unwrap_err().kind(),
            ErrorKind::LimitExceeded
        );

        bytes[44..48].copy_from_slice(&(MAX_CODE as u32).to_le_bytes());
        let payload_checksum = checksum(&bytes[HEADER_SIZE..]);
        bytes[12..20].copy_from_slice(&payload_checksum.to_le_bytes());
        assert_eq!(
            decode(&bytes).unwrap_err().kind(),
            ErrorKind::UnexpectedEnd
        );
    }
}
