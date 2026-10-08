extern crate alloc;

use alloc::{string::String, vec::Vec};

use polyasm_format::{decode_container, decode_sections, little_endian_cursor};

use crate::verify;
use polyasm_format::record::{
    NO_PARENT_SCOPE, NO_RESULT_TYPE, NO_SCOPE_SITE, NO_SOURCE,
};

use crate::{
    AlwaysScope, AlwaysScopeKind, DebugLocation, DebugProjection, DebugRange,
    DebugScope, DebugVariable, Definition, Function, Hint, HintKind,
    Instruction, Module, Opcode, Register, Source, SourceLanguage, ValueType,
    error::{Error, ErrorKind},
    format::{
        ALWAYS_SCOPE_SIZE, CONTAINER_HEADER_SIZE, DEBUG_PROJECTION_SIZE,
        DEBUG_RANGE_SIZE, DEBUG_SCOPE_SIZE, DEBUG_VARIABLE_HEADER_SIZE,
        HINT_SIZE, LOCATION_SIZE,
    },
    result::Result,
};

/// A strict `.poly` bytecode decoder.
#[derive(Copy, Clone, Debug)]
pub struct Decoder<'a> {
    /// One complete `.poly` container, magic through section table.
    pub bytes: &'a [u8],
}

impl Decoder<'_> {
    /// Decodes and verifies the module.
    #[::wasm_direct_core::tracing::instrument(
        name = "decode_module",
        level = Level::INFO,
        skip(self),
        err(Display),
    )]
    pub fn decode(self) -> Result<Module> {
        let module = self.decode_structural()?;
        verify(&module)?;
        Ok(module)
    }

    /// Decodes every source record, function record, and canonical section
    /// table through the declared payload end. Semantic verification is a
    /// separate pass so an executable consumer can validate its own image
    /// even when its source-domain verifier uses another executable revision.
    pub fn decode_structural(self) -> Result<Module> {
        let container = decode_container(self.bytes)?;
        let header = container.header();
        let memory_bytes = header.memory_bytes;
        let entry = header.entry;
        let function_count = usize::try_from(header.function_count)
            .map_err(|_| Error::at_offset(ErrorKind::LimitExceeded, 28))?;
        let source_count = usize::try_from(header.source_count)
            .map_err(|_| Error::at_offset(ErrorKind::LimitExceeded, 32))?;
        let mut cursor = Cursor {
            base: CONTAINER_HEADER_SIZE,
            bytes: container.payload(),
            position: 0,
        };
        let mut module = Module {
            entry,
            functions: Vec::new(),
            memory_bytes,
            sections: Vec::new(),
            sources: Vec::new(),
        };

        for _ in 0..source_count {
            let language = SourceLanguage::from_byte(cursor.byte()?)
                .ok_or_else(|| cursor.error(ErrorKind::InvalidSource))?;
            if cursor.byte()? != 0 {
                return Err(cursor.error(ErrorKind::InvalidSource));
            }
            let path_len = usize::from(cursor.u16()?);
            let contents_len = usize::try_from(cursor.u32()?)
                .map_err(|_| cursor.error(ErrorKind::LimitExceeded))?;
            let path = String::from_utf8(cursor.take(path_len)?.to_vec())
                .map_err(|_| cursor.error(ErrorKind::InvalidSource))?;
            let contents = cursor.take(contents_len)?.to_vec();
            module
                .push_source(Source {
                    contents,
                    language,
                    path,
                })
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

        Ok(module)
    }
}

/// Decodes and verifies one complete `.poly` container.
#[inline]
pub fn decode(bytes: &[u8]) -> Result<Module> {
    Decoder { bytes }.decode()
}

/// Decodes the complete source-domain layout and exact section boundary.
#[inline]
pub fn decode_structural(bytes: &[u8]) -> Result<Module> {
    Decoder { bytes }.decode_structural()
}

/// Reads one function's header and body out of the container.
///
/// Every count is read before anything is allocated for it, and the reserved
/// byte after the result type must be zero: a container that sets it is from a
/// newer format whose fields this decoder would misread, so the decoder stops
/// on it. [`NO_RESULT_TYPE`] is the encoding for "no result",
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
        let dst = Register::named(cursor.u16()?);
        let src0 = Register::named(cursor.u16()?);
        let src1 = Register::named(cursor.u16()?);
        let immediate = cursor.i64()?;
        code.push(Instruction {
            opcode,
            ty,
            dst,
            src0,
            src1,
            immediate,
        });
    }

    let mut function = Function::defined(Definition {
        code,
        name,
        params,
        registers,
        result,
    });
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
        function.push_always_scope(AlwaysScope {
            block,
            capabilities,
            instruction,
            kind,
        });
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
        function.push_hint(Hint {
            end,
            kind,
            start,
            value,
        });
    }
    for _ in 0..location_count {
        let pc = cursor.u32()?;
        let source = cursor.u32()?;
        let line = cursor.u32()?;
        let column = cursor.u32()?;
        function.push_location(DebugLocation {
            column,
            line,
            pc,
            source,
        });
    }
    for _ in 0..debug_scope_count {
        let parent = match cursor.u32()? {
            NO_PARENT_SCOPE => None,
            value => Some(value),
        };
        function.push_debug_scope(DebugScope { parent });
    }
    for _ in 0..debug_variable_count {
        let name_len = usize::from(cursor.u16()?);
        let projection_count = usize::from(cursor.u16()?);
        let range_count = usize::from(cursor.u16()?);
        let register = Register::named(cursor.u16()?);
        let scope = cursor.u32()?;
        let local = cursor.u32()?;
        if cursor.u32()? != 0 {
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
            let start = cursor.u32()?;
            let end = cursor.u32()?;
            ranges.push(DebugRange { end, start });
        }
        function.push_debug_variable(DebugVariable {
            local,
            name,
            projections,
            ranges,
            register,
            scope,
        });
    }
    Ok(function)
}

/// Reads one debug projection, and stops on every non-canonical spelling of
/// it.
///
/// The two reserved fields must be zero and each tag admits exactly the flag
/// and value combinations its variant uses, a `Deref` carrying a field number,
/// for instance, stops the decode instead of dropping the extra value. That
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

/// Reads `count` value types, and stops on any byte that names none.
///
/// `with_capacity` is safe here only because the caller checks `count`
/// against the format's limits; this function is never handed a count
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
