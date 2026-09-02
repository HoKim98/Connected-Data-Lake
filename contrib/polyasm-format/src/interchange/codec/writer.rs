//! Canonical interchange section writer.

extern crate alloc;

use alloc::vec::Vec;

use crate::{
    Section, SectionKind,
    error::{Error, ErrorKind},
    interchange::{
        codec::{
            ABI_PARAM_SIZE, DATA_HEADER_SIZE, FUNCTION_HEADER_SIZE,
            INTERCHANGE_HEADER_SIZE, RELOCATION_HEADER_SIZE,
        },
        model::{
            AbiParam, AtomicInstruction, Data, EXTENDED_OPCODE_ESCAPE,
            Function, INTERCHANGE_VERSION, Image, NO_SYSCALL_ID, Relocation,
        },
        validation::{verify, verify_atomic, verify_name_or_empty},
    },
    limits::MAX_SECTION_BYTES,
    result::Result,
};

/// Encodes a canonical interchange executable section.
#[cfg_attr(feature = "tracing", ::tracing::instrument(
    name = "encode_interchange",
    level = tracing::Level::INFO,
    skip(image),
    err(Display),
))]
pub fn encode(image: &Image) -> Result<Section> {
    verify(image)?;
    let function_count = u32::try_from(image.functions().len())
        .map_err(|_| Error::module(ErrorKind::LimitExceeded))?;
    let data_count = u32::try_from(image.data().len())
        .map_err(|_| Error::module(ErrorKind::LimitExceeded))?;
    let mut writer = Writer::default();
    writer.byte(4);
    writer.byte(0);
    writer.u16(0);
    writer.u32(function_count);
    writer.u32(data_count);
    writer.u32(image.entry());
    if writer.0.len() != INTERCHANGE_HEADER_SIZE {
        return Err(Error::module(ErrorKind::InvalidSection));
    }
    for function in image.functions() {
        encode_function(&mut writer, function)?;
    }
    for data in image.data() {
        encode_data(&mut writer, data)?;
    }
    if writer.0.len() > MAX_SECTION_BYTES {
        return Err(Error::module(ErrorKind::LimitExceeded));
    }
    Ok(Section::standardized(
        SectionKind::ReservedLegacyExecutable1,
        INTERCHANGE_VERSION,
        writer.0,
    ))
}

/// Encodes one PolyASM atomic instruction.
pub fn encode_atomic(instruction: AtomicInstruction) -> Result<Vec<u8>> {
    verify_atomic(instruction)?;
    let mut writer = Writer::default();
    writer.byte(EXTENDED_OPCODE_ESCAPE);
    writer.u16(instruction.opcode());
    if let AtomicInstruction::Access(access) = instruction {
        if let Some(destination) = access.destination() {
            writer.byte(destination);
        }
        writer.byte(access.base());
        writer.i32(access.offset());
        if let Some(source) = access.source() {
            writer.byte(source);
        }
    }
    if writer.0.len() != instruction.encoded_len() {
        return Err(Error::module(ErrorKind::InvalidSection));
    }
    Ok(writer.0)
}

fn encode_function(writer: &mut Writer, function: &Function) -> Result<()> {
    let name_len = writer.name_len(function.name())?;
    let param_count = writer.u16_len(function.params().len())?;
    let return_count = writer.u16_len(function.returns().len())?;
    let code_len = writer.u32_len(function.code().len())?;
    let relocation_count = writer.u32_len(function.relocations().len())?;
    let start = writer.0.len();
    writer.u16(name_len);
    writer.byte(function.linkage() as u8);
    writer.byte(u8::from(function.is_defined()));
    writer.byte(function.call_conv() as u8);
    writer.byte(0);
    writer.u16(param_count);
    writer.u16(return_count);
    writer.u32(function.alignment());
    writer.u32(code_len);
    writer.u32(relocation_count);
    writer.u16(function.syscall_id().map_or(NO_SYSCALL_ID, u16::from));
    if writer.0.len().checked_sub(start) != Some(FUNCTION_HEADER_SIZE) {
        return Err(Error::module(ErrorKind::InvalidSection));
    }
    writer.bytes(function.name().as_bytes());
    for param in function.params().iter().chain(function.returns()) {
        encode_param(writer, *param)?;
    }
    writer.bytes(function.code());
    for relocation in function.relocations() {
        encode_relocation(writer, relocation)?;
    }
    Ok(())
}

fn encode_data(writer: &mut Writer, data: &Data) -> Result<()> {
    let name_len = writer.name_len(data.name())?;
    let bytes_len = writer.u32_len(data.bytes().len())?;
    let relocation_count = writer.u32_len(data.relocations().len())?;
    let flags = 1
        | (u8::from(data.is_writable()) << 1)
        | (u8::from(data.is_tls()) << 2);
    let start = writer.0.len();
    writer.u16(name_len);
    writer.byte(data.linkage() as u8);
    writer.byte(flags);
    writer.u32(data.alignment());
    writer.u32(bytes_len);
    writer.u32(relocation_count);
    if writer.0.len().checked_sub(start) != Some(DATA_HEADER_SIZE) {
        return Err(Error::module(ErrorKind::InvalidSection));
    }
    writer.bytes(data.name().as_bytes());
    writer.bytes(data.bytes());
    for relocation in data.relocations() {
        encode_relocation(writer, relocation)?;
    }
    Ok(())
}

fn encode_param(writer: &mut Writer, param: AbiParam) -> Result<()> {
    let start = writer.0.len();
    writer.byte(param.ty() as u8);
    writer.byte(param.extension() as u8);
    writer.byte(param.purpose() as u8);
    writer.byte(0);
    writer.u32(param.struct_size());
    if writer.0.len().checked_sub(start) != Some(ABI_PARAM_SIZE) {
        return Err(Error::module(ErrorKind::InvalidSection));
    }
    Ok(())
}

fn encode_relocation(
    writer: &mut Writer,
    relocation: &Relocation,
) -> Result<()> {
    let name_len = writer.name_len(relocation.name())?;
    let start = writer.0.len();
    writer.u32(relocation.offset());
    writer.byte(relocation.kind() as u8);
    writer.byte(relocation.target() as u8);
    writer.u16(name_len);
    writer.i64(relocation.addend());
    writer.u32(relocation.target_offset());
    writer.u32(relocation.target_index());
    if writer.0.len().checked_sub(start) != Some(RELOCATION_HEADER_SIZE) {
        return Err(Error::module(ErrorKind::InvalidSection));
    }
    writer.bytes(relocation.name().as_bytes());
    Ok(())
}

little_endian_writer! {
    #[derive(Debug, Default)]
    struct Writer {
        byte,
        i32,
        i64,
        u16,
        u32,
    }
}

impl Writer {
    #[inline]
    fn name_len(&self, name: &str) -> Result<u16> {
        verify_name_or_empty(name)?;
        u16::try_from(name.len())
            .map_err(|_| Error::module(ErrorKind::LimitExceeded))
    }

    #[inline]
    fn u16_len(&self, len: usize) -> Result<u16> {
        u16::try_from(len).map_err(|_| Error::module(ErrorKind::LimitExceeded))
    }

    #[inline]
    fn u32_len(&self, len: usize) -> Result<u32> {
        u32::try_from(len).map_err(|_| Error::module(ErrorKind::LimitExceeded))
    }
}
