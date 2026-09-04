//! The `.poly` container envelope and section-table codec.
//!
//! The envelope carries no version. There is one encoding of this format and
//! this is its reader, so a number saying which encoding to expect could only
//! ever say what every reader assumes; the magic is what tells a
//! reader it is holding a `.poly` at all, and that is a different question.

extern crate alloc;

use alloc::vec::Vec;

pub use crate::consts::{CONTAINER_HEADER_SIZE, NO_ENTRY, SECTION_HEADER_SIZE};
use crate::{
    POLY_MAGIC, Section, SectionKind,
    error::{Error, ErrorKind},
    result::Result,
};

/// Domain-independent fields in a `.poly` header.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
/// **The fields are public and there is no constructor.**
/// `function_count` and `source_count` were adjacent `u32` parameters of a
/// `Header::new`, so a call with them the wrong way round compiled and wrote
/// a header whose two counts had changed places — a container every reader
/// then walked with the wrong number of records and the wrong number of
/// sources, and both walks are well-formed.
pub struct Header {
    /// The record a run begins at, absent where the image names no entry.
    ///
    /// An `Option` rather than the wire's reserved ordinal: [`NO_ENTRY`] is
    /// the **encoding's** spelling of absence and this is the decoded side of
    /// it, so a reader here cannot forget the comparison and treat the
    /// reserved value as a record ordinal it can index by.
    pub entry: Option<u32>,

    /// How many domain function records the container holds.
    pub function_count: u32,

    /// The whole of one guest's linear memory, in bytes.
    ///
    /// A length and never an address. Guests run one to a thread and each one
    /// maps its own memory of this length, so the image publishes how much a
    /// guest gets and stays silent about where any of them sits. An address
    /// here would name one mapping for every thread at once, and every thread
    /// but one would read another guest's bytes.
    ///
    /// Bytes and not pages, and fixed: the linker decides how much memory a
    /// program has and nothing grows it afterwards, so this is the one upper
    /// bound every access is checked against. A page count would be a second
    /// unit for the same fact, and the record a verifier or an FPGA synthesis
    /// reads cannot express a memory that grows anyway.
    pub memory_bytes: u64,

    /// How many source records the container holds.
    pub source_count: u32,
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

/// What one container is written out of.
///
/// Three fields and not three arguments. The domain records and the section
/// table are both spans of the payload, they arrived as two slices side by
/// side, and a call that handed them over the other way round wrote a
/// container whose header counts are right and whose payload is inside out.
/// Named, the compiler holds the caller to which is which.
#[derive(Copy, Clone, Debug)]
pub struct Container<'a> {
    /// The domain-specific record bytes the payload opens with.
    pub domain: &'a [u8],

    /// The counts and the entry the envelope declares.
    pub header: Header,

    /// The canonical section table the payload closes with.
    pub sections: &'a [Section],
}

/// Encodes a full container around domain-specific record bytes.
#[cfg_attr(feature = "tracing", ::tracing::instrument(
    name = "encode_container",
    level = tracing::Level::INFO,
    skip(container),
    err(Display),
))]
pub fn encode_container(container: Container<'_>) -> Result<Vec<u8>> {
    let Container {
        domain,
        header,
        sections,
    } = container;
    let section_table = encode_sections(sections)?;
    let payload_len = domain
        .len()
        .checked_add(section_table.len())
        .ok_or_else(|| Error::module(ErrorKind::LimitExceeded))?;
    let payload_len = u32::try_from(payload_len)
        .map_err(|_| Error::module(ErrorKind::LimitExceeded))?;
    let mut payload = Vec::new();
    let reserved = usize::try_from(payload_len)
        .map_err(|_| Error::module(ErrorKind::LimitExceeded))?;
    payload
        .try_reserve_exact(reserved)
        .map_err(|_| Error::module(ErrorKind::LimitExceeded))?;
    payload.extend_from_slice(domain);
    payload.extend_from_slice(&section_table);

    let mut output = Writer::with_capacity(
        CONTAINER_HEADER_SIZE
            .checked_add(payload.len())
            .ok_or_else(|| Error::module(ErrorKind::LimitExceeded))?,
    )?;
    output.bytes(&POLY_MAGIC);
    output.u32(payload_len);
    output.u64(header.memory_bytes);
    output.u32(header.entry.unwrap_or(NO_ENTRY));
    output.u32(header.function_count);
    output.u32(header.source_count);
    if output.0.len() != CONTAINER_HEADER_SIZE {
        return Err(Error::module(ErrorKind::InvalidSection));
    }
    output.bytes(&payload);
    Ok(output.0)
}

/// Decodes and structurally validates a full container envelope.
#[cfg_attr(feature = "tracing", ::tracing::instrument(
    name = "decode_container",
    level = tracing::Level::INFO,
    skip(bytes),
    err(Display),
))]
pub fn decode_container(bytes: &[u8]) -> Result<View<'_>> {
    let mut cursor = Cursor {
        base: 0,
        bytes,
        position: 0,
    };
    if cursor.take(POLY_MAGIC.len())? != POLY_MAGIC {
        return Err(Error::at_offset(ErrorKind::InvalidMagic, 0));
    }
    let payload_len = cursor.len()?;
    let memory_bytes = cursor.u64()?;
    let entry = cursor.u32()?;
    let function_count = cursor.u32()?;
    let source_count = cursor.u32()?;
    let header = Header {
        entry: (entry != NO_ENTRY).then_some(entry),
        function_count,
        memory_bytes,
        source_count,
    };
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
    let mut writer = Writer::default();
    writer.u32(
        u32::try_from(sections.len())
            .map_err(|_| Error::module(ErrorKind::LimitExceeded))?,
    );
    for section in sections {
        let len = u32::try_from(section.contents().len())
            .map_err(|_| Error::module(ErrorKind::LimitExceeded))?;
        let start = writer.0.len();
        writer.u16(section.kind());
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
    let mut cursor = Cursor {
        base: 0,
        bytes,
        position: 0,
    };
    let section_count = cursor.count(SECTION_HEADER_SIZE)?;
    let mut sections = Vec::new();
    sections
        .try_reserve_exact(section_count)
        .map_err(|_| cursor.error(ErrorKind::LimitExceeded))?;
    for _ in 0..section_count {
        let kind = cursor.u16()?;
        let Some(kind) = SectionKind::from_number(kind) else {
            return Err(cursor.error(ErrorKind::InvalidSection));
        };
        let len = cursor.len()?;
        let contents = cursor.take(len)?;
        sections.push(Section::standardized(kind, contents.to_vec()));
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
        u64,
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
        u64,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SectionKind;

    fn sections() -> [Section; 2] {
        [
            Section::standardized(SectionKind::WorkLifecycle, [1, 2, 3]),
            Section::standardized(SectionKind::NativeX86_64, [4, 5]),
        ]
    }

    #[test]
    fn full_container_and_its_section_table_round_trip() {
        let header = Header {
            entry: Some(3),
            function_count: 4,
            memory_bytes: 2,
            source_count: 5,
        };
        let bytes = encode_container(Container {
            domain: &[7, 8],
            header,
            sections: &sections(),
        })
        .unwrap();
        let view = decode_container(&bytes).unwrap();

        assert_eq!(view.header(), header);
        assert_eq!(&view.payload()[..2], [7, 8]);
        assert_eq!(decode_sections(&view.payload()[2..]).unwrap(), sections());
        assert_eq!(&bytes[..4], b"POLY");
    }

    #[test]
    fn a_section_number_nothing_names_is_refused() {
        let mut bytes = encode_sections(&sections()).unwrap();
        bytes[4..6].copy_from_slice(&0x8000_u16.to_le_bytes());

        assert_eq!(
            decode_sections(&bytes).unwrap_err().kind(),
            ErrorKind::InvalidSection
        );
    }

    #[test]
    fn truncated_and_trailing_bytes_fail_closed() {
        let bytes = encode_container(Container {
            domain: &[],
            header: Header {
                entry: Some(0),
                function_count: 0,
                memory_bytes: 1,
                source_count: 0,
            },
            sections: &sections(),
        })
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
