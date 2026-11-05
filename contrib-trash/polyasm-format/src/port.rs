//! The width-unfixed image and the fixed-width images it ports into.
//!
//! `polyasm-unknown-unknown` leaves the pointer width to the machine an image
//! lands on. A Rust body fixes every layout at compile time, so the toolchain
//! compiles the crate once per width and the image carries every compilation
//! whole: one [`SectionKind::Port`] section per pointer width, each holding a
//! complete `.poly` container of that width. Porting the image to a width
//! answers the container of that width, which is the image a
//! `polyasm32-unknown-unknown` or `polyasm64-unknown-unknown` build of the
//! same crate answers, so every stage after the port reads a fixed-width
//! image and keeps its own rules.
//!
//! A port section opens with one byte, the width in bits, followed by the
//! container. The envelope around the ports declares the widest memory of
//! its ports, leaves the entry to each port and holds port sections alone,
//! ordered by width.

extern crate alloc;

use alloc::vec::Vec;

use crate::{
    CONTAINER_HEADER_SIZE, Container, Header, POLY_MAGIC, Section, SectionKind,
    container::{decode_container, encode_container},
    error::{Error, ErrorKind},
    result::Result,
    syscall::PointerWidth,
};

/// One fixed-width image a width-unfixed image carries.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Port<'a> {
    /// The pointer width every address of the image is spelled at.
    pub width: PointerWidth,

    /// The complete `.poly` container compiled at that width.
    pub image: &'a [u8],
}

/// Bundles fixed-width images into one width-unfixed image.
///
/// Each image is a complete fixed-width container, each width appears once,
/// and the bundle orders the ports by width so one set of images bundles to
/// one sequence of bytes whichever order the producer hands them over in.
pub fn bundle(ports: &[Port<'_>]) -> Result<Vec<u8>> {
    let mut ordered = ports.to_vec();
    ordered.sort_by_key(|port| port.width);
    let mut memory_bytes = 0_u64;
    let mut sections = Vec::with_capacity(ordered.len());
    for (index, port) in ordered.iter().enumerate() {
        if ordered
            .get(index + 1)
            .is_some_and(|next| next.width == port.width)
        {
            return Err(Error::module(ErrorKind::InvalidSection));
        }
        if !self::ported(port.image)?.is_empty() {
            return Err(Error::module(ErrorKind::InvalidSection));
        }
        let header = decode_container(port.image)?.header();
        memory_bytes = memory_bytes.max(header.memory_bytes);
        let mut contents = Vec::new();
        contents
            .try_reserve_exact(port.image.len().saturating_add(1))
            .map_err(|_| Error::module(ErrorKind::LimitExceeded))?;
        contents.push(u8::from(port.width));
        contents.extend_from_slice(port.image);
        sections.push(Section::standardized(SectionKind::Port, contents));
    }
    if sections.is_empty() {
        return Err(Error::module(ErrorKind::InvalidSection));
    }
    encode_container(Container {
        domain: &[],
        header: Header {
            entry: None,
            function_count: 0,
            memory_bytes,
            source_count: 0,
        },
        sections: &sections,
    })
}

/// One companion image a command line names as `<bits>=<path>`.
///
/// A width-unfixed crate compiles once per pointer width, and the second
/// compilation names the first one's image this way; [`paired`] then writes
/// the two as one bundle.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Companion<'a> {
    /// Where the companion image is read from.
    pub path: &'a str,

    /// The pointer width the companion image is compiled at.
    pub width: PointerWidth,
}

impl<'a> Companion<'a> {
    /// Reads one `<bits>=<path>` spelling, and answers `None` for a spelling
    /// missing `=` or with bits outside the PolyASM widths 32 and 64.
    #[must_use]
    pub fn named(spelled: &'a str) -> Option<Self> {
        let (bits, path) = spelled.split_once('=')?;
        let width = PointerWidth::try_from(bits.parse::<u8>().ok()?).ok()?;
        Some(Self { path, width })
    }
}

/// Bundles one compilation's image with its companion's, one port per width.
///
/// The one bundling both compiler lanes run when a width-unfixed crate
/// publishes its second width: the image this compilation answers at its own
/// width beside the image the companion compilation answered at the other.
pub fn paired(own: Port<'_>, companion: Port<'_>) -> Result<Vec<u8>> {
    self::bundle(&[own, companion])
}

/// Answers every fixed-width image a width-unfixed image carries, ordered by
/// width, and an empty list for a fixed-width image.
///
/// A width-unfixed image is an envelope of zero function and source records
/// whose payload is a section table of port sections alone, which is what
/// [`bundle`] writes. Every other container is a fixed-width image: its
/// payload opens with its own records, and the stages that read it decode
/// those. Each answered image is a slice of `bytes`, so asking costs one walk
/// of the section table and copies zero bytes.
pub fn ported(bytes: &[u8]) -> Result<Vec<Port<'_>>> {
    let view = decode_container(bytes)?;
    let header = view.header();
    if header.source_count != 0 || header.function_count != 0 {
        return Ok(Vec::new());
    }
    Ok(self::port_table(view.payload()).unwrap_or_default())
}

/// Reads one payload as a table of port sections, and answers the ports
/// where every section of a complete table is one.
fn port_table(payload: &[u8]) -> Option<Vec<Port<'_>>> {
    let mut cursor = Cursor {
        base: CONTAINER_HEADER_SIZE,
        bytes: payload,
        position: 0,
    };
    let count = cursor.u32().ok()?;
    let mut ports = Vec::new();
    for _ in 0..count {
        let kind = cursor.u16().ok()?;
        let len = cursor.len().ok()?;
        let contents = cursor.take(len).ok()?;
        if SectionKind::from_number(kind) != Some(SectionKind::Port) {
            return None;
        }
        let (&bits, image) = contents.split_first()?;
        let width = PointerWidth::try_from(bits).ok()?;
        if image.get(..POLY_MAGIC.len()) != Some(POLY_MAGIC.as_slice()) {
            return None;
        }
        ports.push(Port { width, image });
    }
    (cursor.remaining() == 0).then_some(ports)
}

/// Ports one image to the pointer width of the machine instance it lands on.
///
/// A width-unfixed image answers its port of that width. A fixed-width image
/// answers itself whole, and its own width governs every stage after this
/// one.
pub fn port(bytes: &[u8], width: PointerWidth) -> Result<&[u8]> {
    let ports = self::ported(bytes)?;
    if ports.is_empty() {
        return Ok(bytes);
    }
    ports
        .into_iter()
        .find(|port| port.width == width)
        .map(|port| port.image)
        .ok_or_else(|| Error::module(ErrorKind::InvalidType))
}

crate::little_endian_cursor! {
    #[derive(Copy, Clone, Debug)]
    struct Cursor {
        len,
        u16,
        u32,
    }
}
