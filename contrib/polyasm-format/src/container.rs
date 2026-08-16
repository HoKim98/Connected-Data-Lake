//! Canonical v5 `.poly` container envelope and section-table codec.

extern crate alloc;

use alloc::vec::Vec;

use crate::{
    FORMAT_VERSION, HAS_SECTIONS, MAGIC, Section, checksum,
    error::{Error, ErrorKind},
    limits::{MAX_PAYLOAD_BYTES, MAX_SECTION_BYTES, MAX_SECTIONS},
    result::Result,
};

/// Fixed byte size of a v5 container header.
pub const HEADER_SIZE: usize = 36;

/// Fixed byte size of one section-table record header.
pub const SECTION_HEADER_SIZE: usize = 16;

/// Domain-independent fields in a v5 `.poly` header.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Header {
    entry: u32,
    function_count: u32,
    memory_pages: u32,
    source_count: u32,
}

impl Header {
    /// Creates a header for one domain payload and canonical section table.
    #[inline]
    pub const fn new(
        memory_pages: u32,
        entry: u32,
        function_count: u32,
        source_count: u32,
    ) -> Self {
        Self {
            entry,
            function_count,
            memory_pages,
            source_count,
        }
    }

    /// Returns the domain entry index.
    #[inline]
    pub const fn entry(self) -> u32 {
        self.entry
    }

    /// Returns the number of domain function records.
    #[inline]
    pub const fn function_count(self) -> u32 {
        self.function_count
    }

    /// Returns the fixed guest-memory page count.
    #[inline]
    pub const fn memory_pages(self) -> u32 {
        self.memory_pages
    }

    /// Returns the number of source records.
    #[inline]
    pub const fn source_count(self) -> u32 {
        self.source_count
    }
}

/// A verified container header and its complete payload bytes.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct View<'a> {
    header: Header,
    payload: &'a [u8],
}

impl<'a> View<'a> {
    /// Returns the verified header.
    #[inline]
    pub const fn header(self) -> Header {
        self.header
    }

    /// Returns domain records followed by the canonical section table.
    #[inline]
    pub const fn payload(self) -> &'a [u8] {
        self.payload
    }
}

/// Encodes a full v5 container around domain-specific record bytes.
pub fn encode_container(
    header: Header,
    domain: &[u8],
    sections: &[Section],
) -> Result<Vec<u8>> {
    let section_table = encode_sections(sections)?;
    let payload_len = domain
        .len()
        .checked_add(section_table.len())
        .filter(|len| *len <= MAX_PAYLOAD_BYTES)
        .ok_or_else(|| Error::module(ErrorKind::LimitExceeded))?;
    let payload_len = u32::try_from(payload_len)
        .map_err(|_| Error::module(ErrorKind::LimitExceeded))?;
    let mut payload = Vec::new();
    payload
        .try_reserve_exact(payload_len as usize)
        .map_err(|_| Error::module(ErrorKind::LimitExceeded))?;
    payload.extend_from_slice(domain);
    payload.extend_from_slice(&section_table);

    let mut output = Writer::with_capacity(
        HEADER_SIZE
            .checked_add(payload.len())
            .ok_or_else(|| Error::module(ErrorKind::LimitExceeded))?,
    )?;
    output.bytes(&MAGIC);
    output.u16(FORMAT_VERSION);
    output.u16(HAS_SECTIONS);
    output.u32(payload_len);
    output.u64(checksum(&payload));
    output.u32(header.memory_pages);
    output.u32(header.entry);
    output.u32(header.function_count);
    output.u32(header.source_count);
    debug_assert_eq!(output.0.len(), HEADER_SIZE);
    output.bytes(&payload);
    Ok(output.0)
}

/// Decodes and checksums a full v5 container envelope.
pub fn decode_container(bytes: &[u8]) -> Result<View<'_>> {
    let mut cursor = Cursor::new(bytes, 0);
    if cursor.take(4)? != MAGIC {
        return Err(Error::at_offset(ErrorKind::InvalidMagic, 0));
    }
    if cursor.u16()? != FORMAT_VERSION {
        return Err(Error::at_offset(ErrorKind::UnsupportedVersion, 4));
    }
    if cursor.u16()? != HAS_SECTIONS {
        return Err(Error::at_offset(ErrorKind::InvalidHeader, 6));
    }
    let payload_len = cursor.len()?;
    let expected_checksum = cursor.u64()?;
    let header =
        Header::new(cursor.u32()?, cursor.u32()?, cursor.u32()?, cursor.u32()?);
    debug_assert_eq!(cursor.position(), HEADER_SIZE);
    let payload = cursor.take(payload_len)?;
    if cursor.remaining() != 0 {
        return Err(cursor.error(ErrorKind::TrailingData));
    }
    if checksum(payload) != expected_checksum {
        return Err(Error::at_offset(
            ErrorKind::ChecksumMismatch,
            HEADER_SIZE as u32,
        ));
    }
    Ok(View { header, payload })
}

/// Encodes a canonical section table, including its leading count.
pub fn encode_sections(sections: &[Section]) -> Result<Vec<u8>> {
    if sections.len() > MAX_SECTIONS {
        return Err(Error::module(ErrorKind::LimitExceeded));
    }
    let mut writer = Writer::default();
    writer.u32(
        u32::try_from(sections.len())
            .map_err(|_| Error::module(ErrorKind::LimitExceeded))?,
    );
    for section in sections {
        if section.contents().len() > MAX_SECTION_BYTES {
            return Err(Error::module(ErrorKind::LimitExceeded));
        }
        let len = u32::try_from(section.contents().len())
            .map_err(|_| Error::module(ErrorKind::LimitExceeded))?;
        let start = writer.0.len();
        writer.u16(section.kind());
        writer.u16(section.version());
        writer.u32(len);
        writer.u64(checksum(section.contents()));
        debug_assert_eq!(writer.0.len() - start, SECTION_HEADER_SIZE);
        writer.bytes(section.contents());
    }
    Ok(writer.0)
}

/// Decodes a canonical section table through its exact end.
pub fn decode_sections(bytes: &[u8]) -> Result<Vec<Section>> {
    let mut cursor = Cursor::new(bytes, 0);
    let section_count = cursor.count(MAX_SECTIONS)?;
    let mut sections = Vec::new();
    sections
        .try_reserve_exact(section_count)
        .map_err(|_| cursor.error(ErrorKind::LimitExceeded))?;
    for _ in 0..section_count {
        let kind = cursor.u16()?;
        let version = cursor.u16()?;
        let len = cursor.len()?;
        if len > MAX_SECTION_BYTES {
            return Err(cursor.error(ErrorKind::LimitExceeded));
        }
        let expected_checksum = cursor.u64()?;
        let contents_offset = cursor.position();
        let contents = cursor.take(len)?;
        if checksum(contents) != expected_checksum {
            return Err(Error::at_offset(
                ErrorKind::ChecksumMismatch,
                contents_offset.min(u32::MAX as usize) as u32,
            ));
        }
        sections.push(Section::new(kind, version, contents.to_vec()));
    }
    if cursor.remaining() != 0 {
        return Err(cursor.error(ErrorKind::TrailingData));
    }
    Ok(sections)
}

#[derive(Debug, Default)]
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

    #[inline]
    fn u64(&mut self, value: u64) {
        self.bytes(&value.to_le_bytes())
    }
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

    fn count(&mut self, maximum: usize) -> Result<usize> {
        let count = self.len()?;
        if count > maximum {
            return Err(self.error(ErrorKind::LimitExceeded));
        }
        Ok(count)
    }

    #[inline]
    fn error(&self, kind: ErrorKind) -> Error {
        Error::at_offset(kind, self.position().min(u32::MAX as usize) as u32)
    }

    fn len(&mut self) -> Result<usize> {
        usize::try_from(self.u32()?)
            .map_err(|_| self.error(ErrorKind::LimitExceeded))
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
    use super::*;
    use crate::SectionKind;

    fn sections() -> [Section; 2] {
        [
            Section::standardized(SectionKind::Pulley32, 1, [1, 2, 3]),
            Section::new(0x8000, 9, [4, 5]),
        ]
    }

    #[test]
    fn full_container_and_unknown_sections_round_trip() {
        let header = Header::new(2, 3, 4, 5);
        let bytes = encode_container(header, &[7, 8], &sections()).unwrap();
        let view = decode_container(&bytes).unwrap();

        assert_eq!(view.header(), header);
        assert_eq!(&view.payload()[..2], [7, 8]);
        assert_eq!(decode_sections(&view.payload()[2..]).unwrap(), sections());
        assert_eq!(&bytes[..4], b"POLY");
        assert_eq!(&bytes[4..6], &FORMAT_VERSION.to_le_bytes());
        assert_eq!(&bytes[6..8], &HAS_SECTIONS.to_le_bytes());
    }

    #[test]
    fn corruption_and_trailing_bytes_fail_closed() {
        let mut bytes =
            encode_container(Header::new(1, 0, 0, 0), &[], &[]).unwrap();
        bytes[HEADER_SIZE] ^= 1;
        assert_eq!(
            decode_container(&bytes).unwrap_err().kind(),
            ErrorKind::ChecksumMismatch
        );

        let mut bytes = encode_sections(&sections()).unwrap();
        bytes.push(0);
        assert_eq!(
            decode_sections(&bytes).unwrap_err().kind(),
            ErrorKind::TrailingData
        );
    }
}
