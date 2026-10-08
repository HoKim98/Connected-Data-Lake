//! The deterministic `.poly` encoder.

use alloc::vec::Vec;

use polyasm_format::{
    Container, Header, encode_container, little_endian_writer,
    record::{NO_PARENT_SCOPE, NO_RESULT_TYPE, NO_SCOPE_SITE, NO_SOURCE},
};

use crate::{
    DebugProjection, Function, INSTRUCTION_SIZE, Module, Register, ValueType,
    error::{Error, ErrorKind},
    format::{
        ALWAYS_SCOPE_SIZE, DEBUG_PROJECTION_SIZE, DEBUG_RANGE_SIZE,
        DEBUG_SCOPE_SIZE, DEBUG_VARIABLE_HEADER_SIZE, HINT_SIZE, LOCATION_SIZE,
        RECORD_FUNCTION_HEADER_BYTES, SOURCE_HEADER_SIZE, narrow,
    },
    result::Result,
    verify,
};

/// A deterministic `.poly` encoder.
#[derive(Copy, Clone, Debug, Default)]
pub struct Encoder;

impl Encoder {
    /// Encodes a verified module.
    #[cfg_attr(feature = "tracing", ::wasm_direct_core::tracing::instrument(
        name = "encode_module",
        level = Level::INFO,
        skip(self, module),
        err(Display),
    ))]
    pub fn encode(&self, module: &Module) -> Result<Vec<u8>> {
        verify(module)?;
        self.encode_structural(module)
    }

    /// Encodes every source record, function record and section of a module
    /// as it stands, with semantic verification left to a separate pass.
    ///
    /// The mirror of [`crate::Decoder::decode_structural`]: a producer that
    /// holds its own admission rules, the compiler's final link among them,
    /// writes its module through the same records every reader reads.
    #[cfg_attr(feature = "tracing", ::wasm_direct_core::tracing::instrument(
        name = "encode_module_structural",
        level = Level::INFO,
        skip(self, module),
        err(Display),
    ))]
    pub fn encode_structural(&self, module: &Module) -> Result<Vec<u8>> {
        let mut payload = Writer::default();
        for source in &module.sources {
            let path_len = narrow::<u16>(source.path.len())?;
            let contents_len = narrow::<u32>(source.contents.len())?;

            payload.record(SOURCE_HEADER_SIZE, |record| {
                record.byte(source.language.to_byte());
                record.byte(0);
                record.u16(path_len);
                record.u32(contents_len);
            })?;
            payload.bytes(source.path.as_bytes());
            payload.bytes(&source.contents);
        }
        for function in &module.functions {
            encode_function(&mut payload, function)?;
        }
        let function_count = narrow::<u32>(module.functions.len())?;
        let source_count = narrow::<u32>(module.sources.len())?;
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
    let name_len = narrow::<u16>(function.name().len())?;
    let param_count = narrow::<u16>(function.params().len())?;
    let register_count = narrow::<u16>(function.registers().len())?;
    let code_count = narrow::<u32>(function.code().len())?;
    let always_scope_count = narrow::<u32>(function.always_scopes().len())?;
    let hint_count = narrow::<u32>(function.hints().len())?;
    let location_count = narrow::<u32>(function.locations().len())?;
    let debug_scope_count = narrow::<u32>(function.debug_scopes().len())?;
    let debug_variable_count = narrow::<u32>(function.debug_variables().len())?;

    writer.record(RECORD_FUNCTION_HEADER_BYTES, |record| {
        record.u16(name_len);
        record.u16(param_count);
        record
            .byte(function.result().map_or(NO_RESULT_TYPE, ValueType::to_byte));
        record.byte(0);
        record.u16(register_count);
        record.u32(code_count);
        record.u32(always_scope_count);
        record.u32(hint_count);
        record.u32(location_count);
        record.u32(function.source().unwrap_or(NO_SOURCE));
        record.u32(debug_scope_count);
        record.u32(debug_variable_count);
    })?;
    writer.bytes(function.name().as_bytes());
    for &ty in function.params() {
        writer.byte(ty.to_byte());
    }
    for &ty in function.registers() {
        writer.byte(ty.to_byte());
    }
    for instruction in function.code() {
        writer.record(INSTRUCTION_SIZE, |record| {
            record.byte(instruction.opcode.to_byte());
            record.byte(instruction.ty.to_byte());
            record.u16(Register::spelling(instruction.dst));
            record.u16(Register::spelling(instruction.src0));
            record.u16(Register::spelling(instruction.src1));
            record.i64(instruction.immediate);
        })?;
    }
    for scope in function.always_scopes() {
        writer.record(ALWAYS_SCOPE_SIZE, |record| {
            record.byte(scope.kind.to_byte());
            record.bytes(&[0; 3]);
            record.u32(scope.block.unwrap_or(NO_SCOPE_SITE));
            record.u32(scope.instruction.unwrap_or(NO_SCOPE_SITE));
            record.u32(scope.capabilities);
        })?;
    }
    for hint in function.hints() {
        writer.record(HINT_SIZE, |record| {
            record.byte(hint.kind.to_byte());
            record.bytes(&[0; 3]);
            record.u32(hint.start);
            record.u32(hint.end);
            record.u64(hint.value);
        })?;
    }
    for location in function.locations() {
        writer.record(LOCATION_SIZE, |record| {
            record.u32(location.pc);
            record.u32(location.source);
            record.u32(location.line);
            record.u32(location.column);
        })?;
    }
    for scope in function.debug_scopes() {
        writer.record(DEBUG_SCOPE_SIZE, |record| {
            record.u32(scope.parent.unwrap_or(NO_PARENT_SCOPE));
        })?;
    }
    for variable in function.debug_variables() {
        let name_len = narrow::<u16>(variable.name.len())?;
        let projection_count = narrow::<u16>(variable.projections.len())?;
        let range_count = narrow::<u16>(variable.ranges.len())?;
        writer.record(DEBUG_VARIABLE_HEADER_SIZE, |record| {
            record.u16(name_len);
            record.u16(projection_count);
            record.u16(range_count);
            record.u16(Register::spelling(variable.register));
            record.u32(variable.scope);
            record.u32(variable.local);
            record.u32(0);
        })?;
        writer.bytes(variable.name.as_bytes());
        for projection in &variable.projections {
            encode_debug_projection(writer, projection)?;
        }
        for range in &variable.ranges {
            writer.record(DEBUG_RANGE_SIZE, |record| {
                record.u32(range.start);
                record.u32(range.end);
            })?;
        }
    }
    Ok(())
}

/// Writes one debug projection into its fixed-size record.
///
/// Unused fields are written as explicit zeros, because the record is
/// fixed-width and the decoder stops on a nonzero there. The written length
/// meets `DEBUG_PROJECTION_SIZE` before the record stands.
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
    writer.record(DEBUG_PROJECTION_SIZE, |record| {
        record.byte(tag);
        record.byte(flags);
        record.u16(0);
        record.u32(value0);
        record.u32(value1);
        record.u32(0);
    })
}

impl Writer {
    /// Writes one fixed-size record, and stops with `InvalidSection` when the
    /// bytes `write` appends depart from the record's declared `size`.
    fn record(
        &mut self,
        size: usize,
        write: impl FnOnce(&mut Self),
    ) -> Result<()> {
        let start = self.0.len();
        write(self);
        if self.0.len().checked_sub(start) == Some(size) {
            Ok(())
        } else {
            Err(Error::module(ErrorKind::InvalidSection))
        }
    }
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
