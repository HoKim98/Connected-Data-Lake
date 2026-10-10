//! Failures of the canonical wire-format codecs.

use core::fmt;

/// A canonical PolyASM wire-format failure category.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ErrorKind {
    /// The entry record names a record the image leaves undefined.
    InvalidEntry,
    /// A header field holds a value the format leaves unassigned.
    InvalidHeader,
    /// The magic bytes name another format.
    InvalidMagic,
    /// A section holds bytes its kind leaves undefined.
    InvalidSection,
    /// A type tag names a type the format leaves undefined.
    InvalidType,
    /// A count or a length exceeds the field that carries it.
    LimitExceeded,
    /// Bytes follow the last structure the image declares.
    TrailingData,
    /// The image ends inside a structure it declares.
    UnexpectedEnd,
}

/// A location-aware wire-format error.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Error {
    kind: ErrorKind,
    magic: Option<[u8; 4]>,
    offset: Option<u32>,
}

impl Error {
    /// Creates a decoding error at `offset`.
    #[inline]
    pub const fn at_offset(kind: ErrorKind, offset: u32) -> Self {
        Self {
            kind,
            magic: None,
            offset: Some(offset),
        }
    }

    /// Creates a section-level error.
    #[inline]
    pub const fn module(kind: ErrorKind) -> Self {
        Self {
            kind,
            magic: None,
            offset: None,
        }
    }

    /// Returns this error with the opening bytes a reader found recorded on
    /// it.
    ///
    /// A section that opens with another format's magic names that format,
    /// so the reader states which one it met and the producer rebuilds the
    /// image for the format this reader reads.
    #[inline]
    pub const fn with_magic(self, magic: [u8; 4]) -> Self {
        Self {
            magic: Some(magic),
            ..self
        }
    }

    /// Returns the failure category.
    #[inline]
    pub const fn kind(&self) -> ErrorKind {
        self.kind
    }

    /// Returns the opening bytes a reader found where it read another
    /// format's magic, when it recorded them.
    #[inline]
    pub const fn magic(&self) -> Option<[u8; 4]> {
        self.magic
    }

    /// Returns the failing byte offset, when known.
    #[inline]
    pub const fn offset(&self) -> Option<u32> {
        self.offset
    }
}

impl ::core::error::Error for Error {}

impl fmt::Display for Error {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PolyASM wire {:?}", self.kind)?;
        if let Some(offset) = self.offset {
            write!(f, " at byte {offset}")?;
        }
        match self.magic {
            None => Ok(()),
            Some(crate::consts::PXE2_MAGIC) => write!(
                f,
                ": the section holds a PXE2 executable, the revision ahead of \
                 PXE3; this reader reads PXE3, whose header states the image's \
                 pointer width, so rebuild the image with the current PolyASM \
                 toolchain"
            ),
            Some(magic) => write!(
                f,
                ": the section opens with \"{}\" and this reader reads PXE3",
                magic.escape_ascii()
            ),
        }
    }
}
