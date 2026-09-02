extern crate alloc;

use alloc::{string::String, vec::Vec};

use polyasm_format::{decode_container, decode_sections, little_endian_cursor};

use crate::verify;
use polyasm_format::record::{
    NO_PARENT_SCOPE, NO_REGISTER, NO_RESULT_TYPE, NO_SCOPE_SITE, NO_SOURCE,
};

use crate::{
    AlwaysScope, AlwaysScopeKind, DebugLocation, DebugProjection, DebugRange,
    DebugScope, DebugVariable, Function, Hint, HintKind, Instruction, Module,
    Opcode, Source, SourceLanguage, ValueType,
    error::{Error, ErrorKind},
    format::{
        ALWAYS_SCOPE_SIZE, CONTAINER_HEADER_SIZE, DEBUG_PROJECTION_SIZE,
        DEBUG_RANGE_SIZE, DEBUG_SCOPE_SIZE, DEBUG_VARIABLE_HEADER_SIZE,
        HINT_SIZE, LOCATION_SIZE,
    },
    limits::{
        MAX_ALWAYS_SCOPES, MAX_CODE, MAX_DEBUG_PROJECTIONS, MAX_DEBUG_RANGES,
        MAX_DEBUG_SCOPES, MAX_DEBUG_VARIABLES, MAX_FUNCTIONS, MAX_HINTS,
        MAX_LOCATIONS, MAX_PARAMETERS, MAX_REGISTERS, MAX_SOURCE_BYTES,
        MAX_SOURCES,
    },
    result::Result,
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
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "decode_module",
        level = tracing::Level::INFO,
        skip(self),
        err(Display),
    ))]
    pub fn decode(self) -> Result<Module> {
        let container = decode_container(self.bytes)?;
        let header = container.header();
        let memory_bytes = header.memory_bytes();
        let entry = header.entry();
        let function_count = usize::try_from(header.function_count())
            .map_err(|_| Error::at_offset(ErrorKind::LimitExceeded, 28))?;
        let source_count = usize::try_from(header.source_count())
            .map_err(|_| Error::at_offset(ErrorKind::LimitExceeded, 32))?;
        if function_count > MAX_FUNCTIONS || source_count > MAX_SOURCES {
            return Err(Error::at_offset(ErrorKind::LimitExceeded, 28));
        }
        let mut cursor =
            Cursor::new(container.payload(), CONTAINER_HEADER_SIZE);
        let mut module = Module::new(memory_bytes);
        module.set_entry(entry);

        for _ in 0..source_count {
            let language = SourceLanguage::from_byte(cursor.byte()?)
                .ok_or_else(|| cursor.error(ErrorKind::InvalidSource))?;
            if cursor.byte()? != 0 {
                return Err(cursor.error(ErrorKind::InvalidSource));
            }
            let path_len = usize::from(cursor.u16()?);
            let contents_len = usize::try_from(cursor.u32()?)
                .map_err(|_| cursor.error(ErrorKind::LimitExceeded))?;
            if contents_len > MAX_SOURCE_BYTES {
                return Err(cursor.error(ErrorKind::LimitExceeded));
            }
            let path = String::from_utf8(cursor.take(path_len)?.to_vec())
                .map_err(|_| cursor.error(ErrorKind::InvalidSource))?;
            let contents = cursor.take(contents_len)?.to_vec();
            module
                .push_source(Source::new(language, path, contents))
                .ok_or_else(|| cursor.error(ErrorKind::LimitExceeded))?;
        }
        for _ in 0..function_count {
            module
                .push_function(decode_function(&mut cursor)?)
                .ok_or_else(|| cursor.error(ErrorKind::LimitExceeded))?;
        }
        let section_bytes = cursor.take(cursor.remaining())?;
        for section in decode_sections(section_bytes)? {
            module
                .push_section(section)
                .ok_or_else(|| cursor.error(ErrorKind::LimitExceeded))?;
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

/// Reads one function's header and body out of the container.
///
/// Every count is read before anything is allocated for it, and the reserved
/// byte after the result type must be zero: a container that sets it is from a
/// newer format whose fields this decoder would misread, so it is rejected
/// rather than ignored. [`NO_RESULT_TYPE`] is the encoding for "no result",
/// which is why it is checked before the type table is consulted.
fn decode_function(cursor: &mut Cursor<'_>) -> Result<Function> {
    let name_len = usize::from(cursor.u16()?);
    let param_count = usize::from(cursor.u16()?);
    let result = match cursor.byte()? {
        NO_RESULT_TYPE => None,
        value => Some(
            ValueType::from_byte(value)
                .ok_or_else(|| cursor.error(ErrorKind::InvalidType))?,
        ),
    };
    if cursor.byte()? != 0 {
        return Err(cursor.error(ErrorKind::InvalidInstruction));
    }
    let register_count = usize::from(cursor.u16()?);
    let code_count = usize::try_from(cursor.u32()?)
        .map_err(|_| cursor.error(ErrorKind::LimitExceeded))?;
    let always_scope_count = usize::try_from(cursor.u32()?)
        .map_err(|_| cursor.error(ErrorKind::LimitExceeded))?;
    let hint_count = usize::try_from(cursor.u32()?)
        .map_err(|_| cursor.error(ErrorKind::LimitExceeded))?;
    let location_count = usize::try_from(cursor.u32()?)
        .map_err(|_| cursor.error(ErrorKind::LimitExceeded))?;
    let source = match cursor.u32()? {
        NO_SOURCE => None,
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
    let required = function_body_size(&[
        (name_len, 1),
        (param_count, 1),
        (register_count, 1),
        (code_count, crate::INSTRUCTION_SIZE),
        (always_scope_count, ALWAYS_SCOPE_SIZE),
        (hint_count, HINT_SIZE),
        (location_count, LOCATION_SIZE),
        (debug_scope_count, DEBUG_SCOPE_SIZE),
        (debug_variable_count, DEBUG_VARIABLE_HEADER_SIZE),
    ])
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
        let block = match cursor.u32()? {
            NO_SCOPE_SITE => None,
            value => Some(value),
        };
        let instruction = match cursor.u32()? {
            NO_SCOPE_SITE => None,
            value => Some(value),
        };
        let capabilities = cursor.u32()?;
        function.push_always_scope(AlwaysScope::decoded(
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
            NO_PARENT_SCOPE => None,
            value => Some(value),
        };
        function.push_debug_scope(DebugScope::new(parent));
    }
    for _ in 0..debug_variable_count {
        let name_len = usize::from(cursor.u16()?);
        let projection_count = usize::from(cursor.u16()?);
        let range_count = usize::from(cursor.u16()?);
        let register = match cursor.u16()? {
            NO_REGISTER => None,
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

/// Reads one debug projection, refusing every non-canonical spelling of it.
///
/// The two reserved fields must be zero and each tag admits exactly the flag
/// and value combinations its variant uses, a `Deref` carrying a field number,
/// for instance, is rejected rather than having the extra value dropped. That
/// strictness is what makes the encoding round-trip: if two byte sequences
/// decoded to the same projection, re-encoding would not reproduce the input
/// and a container's bytes would stop being its identity.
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

/// Sums `count * stride` over every `(count, stride)` section, returning
/// [`None`] when any product or the running total overflows.
fn function_body_size(sections: &[(usize, usize)]) -> Option<usize> {
    let mut size = 0_usize;
    for &(count, stride) in sections {
        size = size.checked_add(count.checked_mul(stride)?)?;
    }
    Some(size)
}

/// Reads `count` value types, refusing any byte that names none.
///
/// `with_capacity` is safe here only because the caller has already checked
/// `count` against the format's limits; this function is never handed a count
/// straight out of the container.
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
    /// The little-endian reader every field of the container is read through.
    ///
    /// Declared through the shared macro rather than written out, so the
    /// decoders in this crate and in `polyasm-format` cannot disagree about
    /// byte order or about how a short read is reported. The accessor list is
    /// exactly the widths this decoder uses, naming one it does not use would
    /// compile a reader that nothing checks.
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

    /// The allocation is the attack: a container that declares a body larger
    /// than the bytes it carries must be refused from the declared counts
    /// alone, before anything is reserved for it. A decoder that allocated
    /// first and discovered the truncation afterwards would be a memory
    /// bomb with a valid header.
    /// The code count that is exactly the limit, in the header's own width.
    ///
    /// The limit is declared as a `usize` because it bounds a slice, and the
    /// header field is a `u32`, so the two meet here in the one place a test
    /// writes a count into a header.
    fn over_code_limit() -> u32 {
        u32::try_from(MAX_CODE).expect("the code limit fits the header field")
    }

    #[test]
    fn rejects_limit_and_impossible_body_before_allocation() {
        let mut module = Module::new(1);
        let _ = module.push_function(Function::new(
            "empty",
            vec![],
            None,
            vec![],
            vec![Instruction::return_void()],
        ));
        let mut bytes = encode(&module).unwrap();
        let code_len = CONTAINER_HEADER_SIZE + 8..CONTAINER_HEADER_SIZE + 12;
        bytes[code_len.clone()]
            .copy_from_slice(&(over_code_limit() + 1).to_le_bytes());
        assert_eq!(
            decode(&bytes).unwrap_err().kind(),
            ErrorKind::LimitExceeded
        );

        bytes[code_len].copy_from_slice(&over_code_limit().to_le_bytes());
        assert_eq!(
            decode(&bytes).unwrap_err().kind(),
            ErrorKind::UnexpectedEnd
        );
    }

    /// Pins the strictness of the projection decoder: reserved bytes and unused
    /// value fields must be zero, so that a projection has exactly one byte
    /// spelling and re-encoding reproduces the input.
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
        let _ = module.push_function(function);
        let bytes = encode(&module).unwrap();
        assert_eq!(
            &bytes[CONTAINER_HEADER_SIZE + 28..CONTAINER_HEADER_SIZE + 32],
            &1_u32.to_le_bytes()
        );
        assert_eq!(
            &bytes[CONTAINER_HEADER_SIZE + 32..CONTAINER_HEADER_SIZE + 36],
            &1_u32.to_le_bytes()
        );
        let projection = CONTAINER_HEADER_SIZE
            + crate::format::RECORD_FUNCTION_HEADER_BYTES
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
