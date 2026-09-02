//! Canonical v6 `.poly` container envelope and section-table codec.

extern crate alloc;

use alloc::vec::Vec;

pub use crate::consts::{
    CONTAINER_HEADER_SIZE, NO_ENTRY, SECTION_HEADER_SIZE,
};
use crate::{
    FORMAT_VERSION, HAS_SECTIONS, POLY_MAGIC, Section,
    error::{Error, ErrorKind},
    limits::{MAX_PAYLOAD_BYTES, MAX_SECTION_BYTES, MAX_SECTIONS},
    result::Result,
};

/// Domain-independent fields in a v6 `.poly` header.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Header {
    entry: Option<u32>,
    function_count: u32,
    memory_pages: u32,
    source_count: u32,
}

impl Header {
    /// Creates a header for one domain payload and canonical section table.
    #[inline]
    pub const fn new(
        memory_pages: u32,
        entry: Option<u32>,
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

    /// Answers the record a run begins at, absent where the image names no
    /// entry.
    ///
    /// An `Option` rather than the wire's reserved ordinal: [`NO_ENTRY`] is
    /// the **encoding's** spelling of absence and this is the decoded side of
    /// it, so a reader here cannot forget the comparison and treat the
    /// reserved value as a record ordinal it can index by.
    #[inline]
    pub const fn entry(self) -> Option<u32> {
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

/// Encodes a full v6 container around domain-specific record bytes.
#[cfg_attr(feature = "tracing", ::tracing::instrument(
    name = "encode_container",
    level = tracing::Level::INFO,
    skip(header, domain, sections),
    err(Display),
))]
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
        CONTAINER_HEADER_SIZE
            .checked_add(payload.len())
            .ok_or_else(|| Error::module(ErrorKind::LimitExceeded))?,
    )?;
    output.bytes(&POLY_MAGIC);
    output.u16(FORMAT_VERSION);
    output.u16(HAS_SECTIONS);
    output.u32(payload_len);
    output.u32(header.memory_pages);
    output.u32(header.entry.unwrap_or(NO_ENTRY));
    output.u32(header.function_count);
    output.u32(header.source_count);
    if output.0.len() != CONTAINER_HEADER_SIZE {
        return Err(Error::module(ErrorKind::InvalidSection));
    }
    output.bytes(&payload);
    Ok(output.0)
}

/// Decodes and structurally validates a full v6 container envelope.
#[cfg_attr(feature = "tracing", ::tracing::instrument(
    name = "decode_container",
    level = tracing::Level::INFO,
    skip(bytes),
    err(Display),
))]
pub fn decode_container(bytes: &[u8]) -> Result<View<'_>> {
    let mut cursor = Cursor::new(bytes, 0);
    if cursor.take(4)? != POLY_MAGIC {
        return Err(Error::at_offset(ErrorKind::InvalidMagic, 0));
    }
    if cursor.u16()? != FORMAT_VERSION {
        return Err(Error::at_offset(ErrorKind::UnsupportedVersion, 4));
    }
    if cursor.u16()? != HAS_SECTIONS {
        return Err(Error::at_offset(ErrorKind::InvalidHeader, 6));
    }
    let payload_len = cursor.len()?;
    let memory_pages = cursor.u32()?;
    let entry = cursor.u32()?;
    let header = Header::new(
        memory_pages,
        (entry != NO_ENTRY).then_some(entry),
        cursor.u32()?,
        cursor.u32()?,
    );
    if cursor.position() != CONTAINER_HEADER_SIZE {
        return Err(Error::module(ErrorKind::InvalidSection));
    }
    let payload = cursor.take(payload_len)?;
    if cursor.remaining() != 0 {
        return Err(cursor.error(ErrorKind::TrailingData));
    }
    Ok(View { header, payload })
}

/// Encodes a canonical section table, including its leading count.
#[cfg_attr(feature = "tracing", ::tracing::instrument(
    name = "encode_sections",
    level = tracing::Level::INFO,
    skip(sections),
    err(Display),
))]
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
        if writer.0.len().checked_sub(start) != Some(SECTION_HEADER_SIZE) {
            return Err(Error::module(ErrorKind::InvalidSection));
        }
        writer.bytes(section.contents());
    }
    Ok(writer.0)
}

/// Decodes a canonical section table through its exact end.
#[cfg_attr(feature = "tracing", ::tracing::instrument(
    name = "decode_sections",
    level = tracing::Level::INFO,
    skip(bytes),
    err(Display),
))]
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
        let contents = cursor.take(len)?;
        sections.push(Section::new(kind, version, contents.to_vec()));
    }
    if cursor.remaining() != 0 {
        return Err(cursor.error(ErrorKind::TrailingData));
    }
    Ok(sections)
}

little_endian_writer! {
    #[derive(Debug, Default)]
    struct Writer {
        u16,
        u32,
        with_capacity,
    }
}

little_endian_cursor! {
    #[derive(Copy, Clone, Debug)]
    struct Cursor {
        count,
        len,
        u16,
        u32,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SectionKind;

    fn sections() -> [Section; 2] {
        [
            Section::standardized(
                SectionKind::ReservedLegacyExecutable1,
                1,
                [1, 2, 3],
            ),
            Section::new(0x8000, 9, [4, 5]),
        ]
    }

    #[test]
    fn full_container_and_unknown_sections_round_trip() {
        let header = Header::new(2, Some(3), 4, 5);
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
    fn truncated_and_trailing_bytes_fail_closed() {
        let bytes =
            encode_container(Header::new(1, Some(0), 0, 0), &[], &sections())
            .unwrap();
        assert_eq!(
            decode_container(&bytes[..bytes.len() - 1])
                .unwrap_err()
                .kind(),
            ErrorKind::UnexpectedEnd
        );

        let mut bytes = encode_sections(&sections()).unwrap();
        bytes.push(0);
        assert_eq!(
            decode_sections(&bytes).unwrap_err().kind(),
            ErrorKind::TrailingData
        );
    }
}
