extern crate alloc;

use alloc::vec::Vec;

use crate::{
    Function, INSTRUCTION_SIZE, Module,
    error::{Error, ErrorKind},
    format::{
        ALWAYS_SCOPE_SIZE, FUNCTION_HEADER_SIZE, HINT_SIZE, LOCATION_SIZE,
        SOURCE_HEADER_SIZE,
    },
    result::Result,
    verify,
};
use polyasm_format::{Header, encode_container};

/// A deterministic `.poly` encoder.
#[derive(Copy, Clone, Debug, Default)]
pub struct Encoder;

impl Encoder {
    /// Encodes a verified module.
    pub fn encode(&self, module: &Module) -> Result<Vec<u8>> {
        verify(module)?;

        let mut payload = Writer::default();
        for source in module.sources() {
            let path_len = u16::try_from(source.path().len())
                .map_err(|_| Error::module(ErrorKind::LimitExceeded))?;
            let contents_len = u32::try_from(source.contents().len())
                .map_err(|_| Error::module(ErrorKind::LimitExceeded))?;

            let start = payload.0.len();
            payload.byte(source.language() as u8);
            payload.byte(0);
            payload.u16(path_len);
            payload.u32(contents_len);
            debug_assert_eq!(payload.0.len() - start, SOURCE_HEADER_SIZE);
            payload.bytes(source.path().as_bytes());
            payload.bytes(source.contents());
        }
        for function in module.functions() {
            encode_function(&mut payload, function)?;
        }
        let function_count = u32::try_from(module.functions().len())
            .map_err(|_| Error::module(ErrorKind::LimitExceeded))?;
        let source_count = u32::try_from(module.sources().len())
            .map_err(|_| Error::module(ErrorKind::LimitExceeded))?;
        let header = Header::new(
            module.memory_pages(),
            module.entry(),
            function_count,
            source_count,
        );
        Ok(encode_container(header, &payload.0, module.sections())?)
    }
}

/// Encodes a module into deterministic `.poly` bytes.
#[inline]
pub fn encode(module: &Module) -> Result<Vec<u8>> {
    Encoder.encode(module)
}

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

    let start = writer.0.len();
    writer.u16(name_len);
    writer.u16(param_count);
    writer.byte(function.result().map_or(u8::MAX, |ty| ty as u8));
    writer.byte(0);
    writer.u16(register_count);
    writer.u32(code_count);
    writer.u32(always_scope_count);
    writer.u32(hint_count);
    writer.u32(location_count);
    writer.u32(function.source().unwrap_or(u32::MAX));
    debug_assert_eq!(writer.0.len() - start, FUNCTION_HEADER_SIZE);
    writer.bytes(function.name().as_bytes());
    for &ty in function.params() {
        writer.byte(ty as u8);
    }
    for &ty in function.registers() {
        writer.byte(ty as u8);
    }
    for instruction in function.code() {
        let start = writer.0.len();
        writer.byte(instruction.opcode as u8);
        writer.byte(instruction.ty as u8);
        writer.u16(instruction.dst);
        writer.u16(instruction.src0);
        writer.u16(instruction.src1);
        writer.i64(instruction.immediate);
        debug_assert_eq!(writer.0.len() - start, INSTRUCTION_SIZE);
    }
    for scope in function.always_scopes() {
        let start = writer.0.len();
        writer.byte(scope.kind() as u8);
        writer.bytes(&[0; 3]);
        writer.u32(scope.block());
        writer.u32(scope.instruction());
        writer.u32(scope.capabilities());
        debug_assert_eq!(writer.0.len() - start, ALWAYS_SCOPE_SIZE);
    }
    for hint in function.hints() {
        let start = writer.0.len();
        writer.byte(hint.kind as u8);
        writer.bytes(&[0; 3]);
        writer.u32(hint.start);
        writer.u32(hint.end);
        writer.u64(hint.value);
        debug_assert_eq!(writer.0.len() - start, HINT_SIZE);
    }
    for location in function.locations() {
        let start = writer.0.len();
        writer.u32(location.pc);
        writer.u32(location.source);
        writer.u32(location.line);
        writer.u32(location.column);
        debug_assert_eq!(writer.0.len() - start, LOCATION_SIZE);
    }
    Ok(())
}

#[derive(Debug, Default)]
struct Writer(Vec<u8>);

impl Writer {
    #[inline]
    fn byte(&mut self, value: u8) {
        self.0.push(value)
    }

    #[inline]
    fn bytes(&mut self, value: &[u8]) {
        self.0.extend_from_slice(value)
    }

    #[inline]
    fn i64(&mut self, value: i64) {
        self.bytes(&value.to_le_bytes())
    }

    #[inline]
    fn u16(&mut self, value: u16) {
        self.bytes(&value.to_le_bytes())
    }

    #[inline]
    fn u32(&mut self, value: u32) {
        self.bytes(&value.to_le_bytes())
    }

    #[inline]
    fn u64(&mut self, value: u64) {
        self.bytes(&value.to_le_bytes())
    }
}
