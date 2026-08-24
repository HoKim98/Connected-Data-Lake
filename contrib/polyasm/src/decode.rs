extern crate alloc;

use alloc::{string::String, vec::Vec};

use polyasm_format::{decode_container, decode_sections, little_endian_cursor};

use crate::{
    AlwaysScope, AlwaysScopeKind, DebugLocation, DebugProjection, DebugRange,
    DebugScope, DebugVariable, Function, Hint, HintKind, Instruction, Module,
    Opcode, Source, SourceLanguage, ValueType,
    error::{Error, ErrorKind},
    format::{
        ALWAYS_SCOPE_SIZE, DEBUG_PROJECTION_SIZE, DEBUG_RANGE_SIZE,
        DEBUG_SCOPE_SIZE, DEBUG_VARIABLE_HEADER_SIZE, HEADER_SIZE, HINT_SIZE,
        LOCATION_SIZE,
    },
    limits::{
        MAX_ALWAYS_SCOPES, MAX_CODE, MAX_DEBUG_PROJECTIONS, MAX_DEBUG_RANGES,
        MAX_DEBUG_SCOPES, MAX_DEBUG_VARIABLES, MAX_FUNCTIONS, MAX_HINTS,
        MAX_LOCATIONS, MAX_PARAMETERS, MAX_REGISTERS, MAX_SOURCE_BYTES,
        MAX_SOURCES,
    },
    result::Result,
    verify,
};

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
    let debug_scope_count = usize::try_from(cursor.u32()?)
        .map_err(|_| cursor.error(ErrorKind::LimitExceeded))?;
    let debug_variable_count = usize::try_from(cursor.u32()?)
        .map_err(|_| cursor.error(ErrorKind::LimitExceeded))?;

    if always_scope_count > MAX_ALWAYS_SCOPES
        || code_count > MAX_CODE
        || debug_scope_count > MAX_DEBUG_SCOPES
        || debug_variable_count > MAX_DEBUG_VARIABLES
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
        debug_scope_count,
        debug_variable_count,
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
    for _ in 0..debug_scope_count {
        let parent = match cursor.u32()? {
            u32::MAX => None,
            value => Some(value),
        };
        function.push_debug_scope(DebugScope::new(parent));
    }
    for _ in 0..debug_variable_count {
        let name_len = cursor.u16()? as usize;
        let projection_count = cursor.u16()? as usize;
        let range_count = cursor.u16()? as usize;
        let register = match cursor.u16()? {
            u16::MAX => None,
            value => Some(value),
        };
        let scope = cursor.u32()?;
        let local = cursor.u32()?;
        if cursor.u32()? != 0
            || projection_count > MAX_DEBUG_PROJECTIONS
            || range_count > MAX_DEBUG_RANGES
        {
            return Err(cursor.error(ErrorKind::InvalidDebugInfo));
        }
        let dynamic_size = name_len
            .checked_add(
                projection_count
                    .checked_mul(DEBUG_PROJECTION_SIZE)
                    .ok_or_else(|| cursor.error(ErrorKind::LimitExceeded))?,
            )
            .and_then(|size| {
                size.checked_add(range_count.checked_mul(DEBUG_RANGE_SIZE)?)
            })
            .ok_or_else(|| cursor.error(ErrorKind::LimitExceeded))?;
        if dynamic_size > cursor.remaining() {
            return Err(cursor.error(ErrorKind::UnexpectedEnd));
        }
        let name = String::from_utf8(cursor.take(name_len)?.to_vec())
            .map_err(|_| cursor.error(ErrorKind::InvalidDebugInfo))?;
        let mut projections = Vec::with_capacity(projection_count);
        for _ in 0..projection_count {
            projections.push(decode_debug_projection(cursor)?);
        }
        let mut ranges = Vec::with_capacity(range_count);
        for _ in 0..range_count {
            ranges.push(DebugRange::new(cursor.u32()?, cursor.u32()?));
        }
        function.push_debug_variable(DebugVariable::new(
            name,
            scope,
            local,
            register,
            projections,
            ranges,
        ));
    }
    Ok(function)
}

fn decode_debug_projection(cursor: &mut Cursor<'_>) -> Result<DebugProjection> {
    let tag = cursor.byte()?;
    let flags = cursor.byte()?;
    let reserved0 = cursor.u16()?;
    let value0 = cursor.u32()?;
    let value1 = cursor.u32()?;
    let reserved1 = cursor.u32()?;
    if reserved0 != 0 || reserved1 != 0 {
        return Err(cursor.error(ErrorKind::InvalidDebugInfo));
    }
    let projection = match (tag, flags, value0, value1) {
        (0, 0, 0, 0) => DebugProjection::Deref,
        (1, 0, field, 0) => DebugProjection::Field(field),
        (2, 0, local, 0) => DebugProjection::Index(local),
        (3, 0 | 1, offset, min_length) => DebugProjection::ConstantIndex {
            from_end: flags != 0,
            min_length,
            offset,
        },
        (4, 0 | 1, from, to) => DebugProjection::Subslice {
            from,
            from_end: flags != 0,
            to,
        },
        (5, 0, variant, 0) => DebugProjection::Downcast(variant),
        (6, 0, 0, 0) => DebugProjection::OpaqueCast,
        (7, 0, 0, 0) => DebugProjection::UnwrapUnsafeBinder,
        _ => return Err(cursor.error(ErrorKind::InvalidDebugInfo)),
    };
    Ok(projection)
}

fn function_body_size(
    name: usize,
    params: usize,
    registers: usize,
    code: usize,
    always_scopes: usize,
    hints: usize,
    locations: usize,
    debug_scopes: usize,
    debug_variables: usize,
) -> Option<usize> {
    let code = code.checked_mul(crate::INSTRUCTION_SIZE)?;
    let always_scopes = always_scopes.checked_mul(ALWAYS_SCOPE_SIZE)?;
    let hints = hints.checked_mul(HINT_SIZE)?;
    let locations = locations.checked_mul(LOCATION_SIZE)?;
    let debug_scopes = debug_scopes.checked_mul(DEBUG_SCOPE_SIZE)?;
    let debug_variables =
        debug_variables.checked_mul(DEBUG_VARIABLE_HEADER_SIZE)?;
    name.checked_add(params)?
        .checked_add(registers)?
        .checked_add(code)?
        .checked_add(always_scopes)?
        .checked_add(hints)?
        .checked_add(locations)?
        .checked_add(debug_scopes)?
        .checked_add(debug_variables)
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

little_endian_cursor! {
    #[derive(Copy, Clone, Debug)]
    struct Cursor {
        byte,
        i64,
        u16,
        u32,
        u64,
    }
}

#[cfg(test)]
mod tests {
    extern crate alloc;

    use alloc::vec;

    use super::*;
    use crate::{
        DebugProjection, DebugRange, DebugScope, DebugVariable, Function,
        Instruction, encode,
    };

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
        let code_len = HEADER_SIZE + 8..HEADER_SIZE + 12;
        bytes[code_len.clone()]
            .copy_from_slice(&(MAX_CODE as u32 + 1).to_le_bytes());
        assert_eq!(
            decode(&bytes).unwrap_err().kind(),
            ErrorKind::LimitExceeded
        );

        bytes[code_len].copy_from_slice(&(MAX_CODE as u32).to_le_bytes());
        assert_eq!(
            decode(&bytes).unwrap_err().kind(),
            ErrorKind::UnexpectedEnd
        );
    }

    #[test]
    fn rejects_noncanonical_debug_projection_records() {
        let mut module = Module::new(1);
        let mut function = Function::new(
            "debug",
            vec![],
            None,
            vec![],
            vec![Instruction::return_void()],
        );
        function.push_debug_scope(DebugScope::new(None));
        function.push_debug_variable(DebugVariable::new(
            "x",
            0,
            0,
            None,
            vec![DebugProjection::Deref],
            vec![DebugRange::new(0, 1)],
        ));
        module.push_function(function);
        let bytes = encode(&module).unwrap();
        assert_eq!(
            &bytes[HEADER_SIZE + 28..HEADER_SIZE + 32],
            &1_u32.to_le_bytes()
        );
        assert_eq!(
            &bytes[HEADER_SIZE + 32..HEADER_SIZE + 36],
            &1_u32.to_le_bytes()
        );
        let projection = HEADER_SIZE
            + crate::format::FUNCTION_HEADER_SIZE
            + "debug".len()
            + crate::INSTRUCTION_SIZE
            + DEBUG_SCOPE_SIZE
            + DEBUG_VARIABLE_HEADER_SIZE
            + "x".len();

        let mut unknown_tag = bytes.clone();
        unknown_tag[projection] = 8;
        assert_eq!(
            decode(&unknown_tag).unwrap_err().kind(),
            ErrorKind::InvalidDebugInfo
        );

        let mut reserved = bytes;
        reserved[projection + 2] = 1;
        assert_eq!(
            decode(&reserved).unwrap_err().kind(),
            ErrorKind::InvalidDebugInfo
        );
    }
}
