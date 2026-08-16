//! Prelinked PIC native executable sections for 64-bit tier-one hosts.

extern crate alloc;

use alloc::vec::Vec;

use crate::{
    Section, SectionKind,
    error::{Error, ErrorKind},
    limits::MAX_SECTION_BYTES,
    result::Result,
    syscall,
};

/// Native section-local format version.
pub const VERSION: u16 = 1;

/// Native entry and syscall-context ABI version.
pub const ABI_VERSION: u16 = 1;

/// Byte offset of the fixed guest-memory base in the entry context.
pub const CONTEXT_MEMORY_BASE: u32 = 0;

/// Byte offset of the fixed guest-memory length in the entry context.
pub const CONTEXT_MEMORY_LEN: u32 = 8;

/// Byte offset of the fixed initialized-data base in the entry context.
pub const CONTEXT_DATA_BASE: u32 = 16;

/// Byte offset of the fixed initialized-data length in the entry context.
pub const CONTEXT_DATA_LEN: u32 = 24;

/// Byte offset of the fixed stack base in the entry context.
pub const CONTEXT_STACK_BASE: u32 = 32;

/// Byte offset of the fixed stack length in the entry context.
pub const CONTEXT_STACK_LEN: u32 = 40;

/// Byte offset of the single numeric syscall thunk address.
pub const CONTEXT_SYSCALL_THUNK: u32 = 48;

/// Byte offset of runtime-private host state passed back to the thunk.
pub const CONTEXT_HOST_STATE: u32 = 56;

/// Exact byte size of the 64-bit native entry context.
pub const CONTEXT_SIZE: u32 = 64;

const HEADER_SIZE: usize = 32;

/// One supported native instruction set.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Architecture {
    X86_64,
    Aarch64,
    Riscv64,
}

impl Architecture {
    /// Returns the native section kind for this instruction set.
    #[inline]
    pub const fn section_kind(self) -> SectionKind {
        match self {
            Self::X86_64 => SectionKind::NativeX86_64,
            Self::Aarch64 => SectionKind::NativeAarch64,
            Self::Riscv64 => SectionKind::NativeRiscv64,
        }
    }

    /// Decodes a native section kind.
    #[inline]
    pub const fn from_section_kind(kind: SectionKind) -> Option<Self> {
        match kind {
            SectionKind::NativeX86_64 => Some(Self::X86_64),
            SectionKind::NativeAarch64 => Some(Self::Aarch64),
            SectionKind::NativeRiscv64 => Some(Self::Riscv64),
            SectionKind::Pulley32 | SectionKind::WorkLifecycle => None,
        }
    }

    /// Returns the current tier-one host instruction set.
    #[inline]
    pub const fn current() -> Option<Self> {
        #[cfg(target_arch = "x86_64")]
        {
            return Some(Self::X86_64);
        }
        #[cfg(target_arch = "aarch64")]
        {
            return Some(Self::Aarch64);
        }
        #[cfg(target_arch = "riscv64")]
        {
            return Some(Self::Riscv64);
        }
        #[allow(unreachable_code)]
        None
    }
}

/// Prelinked position-independent native code and initialized data.
///
/// The entry point has ABI `unsafe extern "C" fn(context: *mut u8) -> u64`.
/// Code invokes the one context syscall thunk as
/// `unsafe extern "C" fn(host_state: u64, id: u32, args: *mut u64,
/// args_len: u32) -> u64`. All internal code/data references are resolved by
/// the compiler before serialization; this section intentionally has no
/// runtime symbol or relocation table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Image {
    architecture: Architecture,
    code: Vec<u8>,
    code_alignment: u32,
    data: Vec<u8>,
    data_alignment: u32,
    entry_offset: u32,
    syscalls: Vec<u8>,
}

impl Image {
    /// Creates a prelinked PIC native image.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        architecture: Architecture,
        entry_offset: u32,
        code_alignment: u32,
        data_alignment: u32,
        code: Vec<u8>,
        data: Vec<u8>,
        syscalls: Vec<u8>,
    ) -> Self {
        Self {
            architecture,
            code,
            code_alignment,
            data,
            data_alignment,
            entry_offset,
            syscalls,
        }
    }

    /// Returns the instruction set.
    #[inline]
    pub const fn architecture(&self) -> Architecture {
        self.architecture
    }

    /// Returns prelinked PIC code bytes.
    #[inline]
    pub fn code(&self) -> &[u8] {
        &self.code
    }

    /// Returns required code alignment.
    #[inline]
    pub const fn code_alignment(&self) -> u32 {
        self.code_alignment
    }

    /// Returns initialized data bytes.
    #[inline]
    pub fn data(&self) -> &[u8] {
        &self.data
    }

    /// Returns required data alignment.
    #[inline]
    pub const fn data_alignment(&self) -> u32 {
        self.data_alignment
    }

    /// Returns the entry offset in `code`.
    #[inline]
    pub const fn entry_offset(&self) -> u32 {
        self.entry_offset
    }

    /// Returns sorted numeric syscall IDs required by this image.
    #[inline]
    pub fn syscalls(&self) -> &[u8] {
        &self.syscalls
    }
}

/// Encodes one prelinked PIC native section.
pub fn encode(image: &Image) -> Result<Section> {
    verify(image)?;
    let code_len = u32::try_from(image.code.len())
        .map_err(|_| Error::module(ErrorKind::LimitExceeded))?;
    let data_len = u32::try_from(image.data.len())
        .map_err(|_| Error::module(ErrorKind::LimitExceeded))?;
    let syscall_count = u16::try_from(image.syscalls.len())
        .map_err(|_| Error::module(ErrorKind::LimitExceeded))?;
    let capacity = HEADER_SIZE
        .checked_add(image.syscalls.len())
        .and_then(|len| len.checked_add(image.code.len()))
        .and_then(|len| len.checked_add(image.data.len()))
        .filter(|len| *len <= MAX_SECTION_BYTES)
        .ok_or_else(|| Error::module(ErrorKind::LimitExceeded))?;
    let mut writer = Writer::with_capacity(capacity)?;
    writer.byte(8);
    writer.byte(0);
    writer.u16(0);
    writer.u16(ABI_VERSION);
    writer.u16(0);
    writer.u32(image.entry_offset);
    writer.u32(image.code_alignment);
    writer.u32(code_len);
    writer.u32(image.data_alignment);
    writer.u32(data_len);
    writer.u16(syscall_count);
    writer.u16(0);
    debug_assert_eq!(writer.0.len(), HEADER_SIZE);
    writer.bytes(&image.syscalls);
    writer.bytes(&image.code);
    writer.bytes(&image.data);
    Ok(Section::standardized(
        image.architecture.section_kind(),
        VERSION,
        writer.0,
    ))
}

/// Decodes one prelinked PIC native section.
pub fn decode(section: &Section) -> Result<Image> {
    let architecture = section
        .standardized_kind()
        .and_then(Architecture::from_section_kind)
        .filter(|_| section.version() == VERSION)
        .ok_or_else(|| Error::at_offset(ErrorKind::InvalidSection, 0))?;
    let mut cursor = Cursor::new(section.contents());
    if cursor.byte()? != 8
        || cursor.byte()? != 0
        || cursor.u16()? != 0
        || cursor.u16()? != ABI_VERSION
        || cursor.u16()? != 0
    {
        return Err(cursor.error(ErrorKind::InvalidSection));
    }
    let entry_offset = cursor.u32()?;
    let code_alignment = cursor.u32()?;
    let code_len = cursor.len()?;
    let data_alignment = cursor.u32()?;
    let data_len = cursor.len()?;
    let syscall_count = cursor.u16()? as usize;
    if cursor.u16()? != 0 {
        return Err(cursor.error(ErrorKind::InvalidSection));
    }
    let syscalls = cursor.take(syscall_count)?.to_vec();
    let code = cursor.take(code_len)?.to_vec();
    let data = cursor.take(data_len)?.to_vec();
    if cursor.remaining() != 0 {
        return Err(cursor.error(ErrorKind::TrailingData));
    }
    let image = Image::new(
        architecture,
        entry_offset,
        code_alignment,
        data_alignment,
        code,
        data,
        syscalls,
    );
    verify(&image)?;
    Ok(image)
}

/// Verifies entry, alignment, size, and static syscall admission metadata.
pub fn verify(image: &Image) -> Result<()> {
    verify_alignment(image.code_alignment)?;
    verify_alignment(image.data_alignment)?;
    let entry = usize::try_from(image.entry_offset)
        .map_err(|_| Error::module(ErrorKind::InvalidEntry))?;
    if image.code.is_empty() || entry >= image.code.len() {
        return Err(Error::module(ErrorKind::InvalidEntry));
    }
    let total = HEADER_SIZE
        .checked_add(image.syscalls.len())
        .and_then(|len| len.checked_add(image.code.len()))
        .and_then(|len| len.checked_add(image.data.len()))
        .filter(|len| *len <= MAX_SECTION_BYTES)
        .ok_or_else(|| Error::module(ErrorKind::LimitExceeded))?;
    let _ = total;
    let mut previous = None;
    for &id in &image.syscalls {
        if syscall::by_id(id).is_none()
            || previous.is_some_and(|previous| previous >= id)
        {
            return Err(Error::module(ErrorKind::InvalidSection));
        }
        previous = Some(id);
    }
    Ok(())
}

fn verify_alignment(alignment: u32) -> Result<()> {
    if alignment == 0 || !alignment.is_power_of_two() || alignment > 65_536 {
        return Err(Error::module(ErrorKind::InvalidSection));
    }
    Ok(())
}

#[derive(Debug)]
struct Writer(Vec<u8>);

impl Writer {
    fn with_capacity(capacity: usize) -> Result<Self> {
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(capacity)
            .map_err(|_| Error::module(ErrorKind::LimitExceeded))?;
        Ok(Self(bytes))
    }

    #[inline]
    fn byte(&mut self, value: u8) {
        self.0.push(value)
    }

    #[inline]
    fn bytes(&mut self, bytes: &[u8]) {
        self.0.extend_from_slice(bytes)
    }

    #[inline]
    fn u16(&mut self, value: u16) {
        self.bytes(&value.to_le_bytes())
    }

    #[inline]
    fn u32(&mut self, value: u32) {
        self.bytes(&value.to_le_bytes())
    }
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

    #[inline]
    fn error(&self, kind: ErrorKind) -> Error {
        Error::at_offset(kind, self.position.min(u32::MAX as usize) as u32)
    }

    fn len(&mut self) -> Result<usize> {
        usize::try_from(self.u32()?)
            .map_err(|_| self.error(ErrorKind::LimitExceeded))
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
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;

    #[test]
    fn pic_native_image_round_trips_without_relocations() {
        let image = Image::new(
            Architecture::X86_64,
            0,
            16,
            8,
            vec![0xc3],
            vec![1, 2],
            vec![0, 112],
        );
        let section = encode(&image).unwrap();

        assert_eq!(decode(&section).unwrap(), image);
        assert_eq!(section.kind(), SectionKind::NativeX86_64 as u16);
    }

    #[test]
    fn unknown_and_duplicate_syscalls_fail_closed() {
        let image = Image::new(
            Architecture::Aarch64,
            0,
            4,
            4,
            vec![0; 4],
            vec![],
            vec![255],
        );
        assert_eq!(
            verify(&image).unwrap_err().kind(),
            ErrorKind::InvalidSection
        );

        let image = Image::new(
            Architecture::Riscv64,
            0,
            4,
            4,
            vec![0; 4],
            vec![],
            vec![1, 1],
        );
        assert_eq!(
            verify(&image).unwrap_err().kind(),
            ErrorKind::InvalidSection
        );
    }
}
