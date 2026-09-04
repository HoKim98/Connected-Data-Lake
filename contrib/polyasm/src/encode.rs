extern crate alloc;

use alloc::vec::Vec;

use polyasm_format::{
    Container, Header, encode_container, little_endian_writer,
};

use crate::verify;
use polyasm_format::record::{
    NO_PARENT_SCOPE, NO_RESULT_TYPE, NO_SCOPE_SITE, NO_SOURCE,
};

use crate::{
    DebugProjection, Function, INSTRUCTION_SIZE, Module, Register, ValueType,
    error::{Error, ErrorKind},
    format::{
        ALWAYS_SCOPE_SIZE, DEBUG_PROJECTION_SIZE, DEBUG_RANGE_SIZE,
        DEBUG_SCOPE_SIZE, DEBUG_VARIABLE_HEADER_SIZE, HINT_SIZE, LOCATION_SIZE,
        RECORD_FUNCTION_HEADER_BYTES, SOURCE_HEADER_SIZE,
    },
    result::Result,
};

/// A deterministic `.poly` encoder.
#[derive(Copy, Clone, Debug, Default)]
pub struct Encoder;

impl Encoder {
    /// Encodes a verified module.
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "encode_module",
        level = tracing::Level::INFO,
        skip(self, module),
        err(Display),
    ))]
    pub fn encode(&self, module: &Module) -> Result<Vec<u8>> {
        verify(module)?;

        let mut payload = Writer::default();
        for source in &module.sources {
            let path_len = u16::try_from(source.path.len())
                .map_err(|_| Error::module(ErrorKind::LimitExceeded))?;
            let contents_len = u32::try_from(source.contents.len())
                .map_err(|_| Error::module(ErrorKind::LimitExceeded))?;

            let start = payload.0.len();
            payload.byte(source.language.to_byte());
            payload.byte(0);
            payload.u16(path_len);
            payload.u32(contents_len);
            if payload.0.len().checked_sub(start) != Some(SOURCE_HEADER_SIZE) {
                return Err(Error::module(ErrorKind::InvalidSection));
            }
            payload.bytes(source.path.as_bytes());
            payload.bytes(&source.contents);
        }
        for function in &module.functions {
            encode_function(&mut payload, function)?;
        }
        let function_count = u32::try_from(module.functions.len())
            .map_err(|_| Error::module(ErrorKind::LimitExceeded))?;
        let source_count = u32::try_from(module.sources.len())
            .map_err(|_| Error::module(ErrorKind::LimitExceeded))?;
        let header = Header {
            entry: module.entry,
            function_count,
            memory_bytes: module.memory_bytes,
            source_count,
        };
        Ok(encode_container(Container {
            domain: &payload.0,
            header,
            sections: &module.sections,
        })?)
    }
}

/// Encodes a module into deterministic `.poly` bytes.
#[inline]
pub fn encode(module: &Module) -> Result<Vec<u8>> {
    Encoder.encode(module)
}

/// Writes one function's header and body.
///
/// Every count is narrowed with a checked conversion and a failure is
/// `LimitExceeded`, not a truncated field: a function with more registers than
/// the header can name must fail to encode rather than encode to a container
/// that decodes as a smaller function.
fn encode_function(writer: &mut Writer, function: &Function) -> Result<()> {
    let name_len = u16::try_from(function.name().len())
        .map_err(|_| Error::module(ErrorKind::LimitExceeded))?;
    let param_count = u16::try_from(function.params().len())
        .map_err(|_| Error::module(ErrorKind::LimitExceeded))?;
    let register_count = u16::try_from(function.registers().len())
        .map_err(|_| Error::module(ErrorKind::LimitExceeded))?;
    let code_count = u32::try_from(function.code().len())
        .map_err(|_| Error::module(ErrorKind::LimitExceeded))?;
    let always_scope_count = u32::try_from(function.always_scopes().len())
        .map_err(|_| Error::module(ErrorKind::LimitExceeded))?;
    let hint_count = u32::try_from(function.hints().len())
        .map_err(|_| Error::module(ErrorKind::LimitExceeded))?;
    let location_count = u32::try_from(function.locations().len())
        .map_err(|_| Error::module(ErrorKind::LimitExceeded))?;
    let debug_scope_count = u32::try_from(function.debug_scopes().len())
        .map_err(|_| Error::module(ErrorKind::LimitExceeded))?;
    let debug_variable_count = u32::try_from(function.debug_variables().len())
        .map_err(|_| Error::module(ErrorKind::LimitExceeded))?;

    let start = writer.0.len();
    writer.u16(name_len);
    writer.u16(param_count);
    writer.byte(function.result().map_or(NO_RESULT_TYPE, ValueType::to_byte));
    writer.byte(0);
    writer.u16(register_count);
    writer.u32(code_count);
    writer.u32(always_scope_count);
    writer.u32(hint_count);
    writer.u32(location_count);
    writer.u32(function.source().unwrap_or(NO_SOURCE));
    writer.u32(debug_scope_count);
    writer.u32(debug_variable_count);
    if writer.0.len().checked_sub(start) != Some(RECORD_FUNCTION_HEADER_BYTES) {
        return Err(Error::module(ErrorKind::InvalidSection));
    }
    writer.bytes(function.name().as_bytes());
    for &ty in function.params() {
        writer.byte(ty.to_byte());
    }
    for &ty in function.registers() {
        writer.byte(ty.to_byte());
    }
    for instruction in function.code() {
        let start = writer.0.len();
        writer.byte(instruction.opcode.to_byte());
        writer.byte(instruction.ty.to_byte());
        writer.u16(Register::spelling(instruction.dst));
        writer.u16(Register::spelling(instruction.src0));
        writer.u16(Register::spelling(instruction.src1));
        writer.i64(instruction.immediate);
        if writer.0.len().checked_sub(start) != Some(INSTRUCTION_SIZE) {
            return Err(Error::module(ErrorKind::InvalidSection));
        }
    }
    for scope in function.always_scopes() {
        let start = writer.0.len();
        writer.byte(scope.kind.to_byte());
        writer.bytes(&[0; 3]);
        writer.u32(scope.block.unwrap_or(NO_SCOPE_SITE));
        writer.u32(scope.instruction.unwrap_or(NO_SCOPE_SITE));
        writer.u32(scope.capabilities);
        if writer.0.len().checked_sub(start) != Some(ALWAYS_SCOPE_SIZE) {
            return Err(Error::module(ErrorKind::InvalidSection));
        }
    }
    for hint in function.hints() {
        let start = writer.0.len();
        writer.byte(hint.kind.to_byte());
        writer.bytes(&[0; 3]);
        writer.u32(hint.start);
        writer.u32(hint.end);
        writer.u64(hint.value);
        if writer.0.len().checked_sub(start) != Some(HINT_SIZE) {
            return Err(Error::module(ErrorKind::InvalidSection));
        }
    }
    for location in function.locations() {
        let start = writer.0.len();
        writer.u32(location.pc);
        writer.u32(location.source);
        writer.u32(location.line);
        writer.u32(location.column);
        if writer.0.len().checked_sub(start) != Some(LOCATION_SIZE) {
            return Err(Error::module(ErrorKind::InvalidSection));
        }
    }
    for scope in function.debug_scopes() {
        let start = writer.0.len();
        writer.u32(scope.parent.unwrap_or(NO_PARENT_SCOPE));
        if writer.0.len().checked_sub(start) != Some(DEBUG_SCOPE_SIZE) {
            return Err(Error::module(ErrorKind::InvalidSection));
        }
    }
    for variable in function.debug_variables() {
        let name_len = u16::try_from(variable.name.len())
            .map_err(|_| Error::module(ErrorKind::LimitExceeded))?;
        let projection_count = u16::try_from(variable.projections.len())
            .map_err(|_| Error::module(ErrorKind::LimitExceeded))?;
        let range_count = u16::try_from(variable.ranges.len())
            .map_err(|_| Error::module(ErrorKind::LimitExceeded))?;
        let start = writer.0.len();
        writer.u16(name_len);
        writer.u16(projection_count);
        writer.u16(range_count);
        writer.u16(Register::spelling(variable.register));
        writer.u32(variable.scope);
        writer.u32(variable.local);
        writer.u32(0);
        if writer.0.len().checked_sub(start) != Some(DEBUG_VARIABLE_HEADER_SIZE)
        {
            return Err(Error::module(ErrorKind::InvalidSection));
        }
        writer.bytes(variable.name.as_bytes());
        for projection in &variable.projections {
            encode_debug_projection(writer, projection)?;
        }
        for range in &variable.ranges {
            let start = writer.0.len();
            writer.u32(range.start);
            writer.u32(range.end);
            if writer.0.len().checked_sub(start) != Some(DEBUG_RANGE_SIZE) {
                return Err(Error::module(ErrorKind::InvalidSection));
            }
        }
    }
    Ok(())
}

/// Writes one debug projection into its fixed-size record.
///
/// Unused fields are written as explicit zeros rather than skipped, because the
/// record is fixed-width and the decoder refuses a nonzero there. The written
/// length is checked against `DEBUG_PROJECTION_SIZE` before the record is
/// accepted, the two are used by different code paths and nothing else would
/// catch them diverging.
fn encode_debug_projection(
    writer: &mut Writer,
    projection: &DebugProjection,
) -> Result<()> {
    let (tag, flags, value0, value1) = match projection {
        DebugProjection::Deref => (0, 0, 0, 0),
        DebugProjection::Field(field) => (1, 0, *field, 0),
        DebugProjection::Index(local) => (2, 0, *local, 0),
        DebugProjection::ConstantIndex {
            from_end,
            min_length,
            offset,
        } => (3, u8::from(*from_end), *offset, *min_length),
        DebugProjection::Subslice { from, from_end, to } => {
            (4, u8::from(*from_end), *from, *to)
        }
        DebugProjection::Downcast(variant) => (5, 0, *variant, 0),
        DebugProjection::OpaqueCast => (6, 0, 0, 0),
        DebugProjection::UnwrapUnsafeBinder => (7, 0, 0, 0),
    };
    let start = writer.0.len();
    writer.byte(tag);
    writer.byte(flags);
    writer.u16(0);
    writer.u32(value0);
    writer.u32(value1);
    writer.u32(0);
    if writer.0.len().checked_sub(start) != Some(DEBUG_PROJECTION_SIZE) {
        return Err(Error::module(ErrorKind::InvalidSection));
    }
    Ok(())
}

little_endian_writer! {
    /// The little-endian writer every field of the container is written through.
    ///
    /// The mirror of the decoder's cursor and declared through the matching macro,
    /// so the two cannot disagree about byte order. The accessor list matches the
    /// widths this encoder writes.
    #[derive(Debug, Default)]
    struct Writer {
        byte,
        i64,
        u16,
        u32,
        u64,
    }
}
