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
    offset: Option<u32>,
}

impl Error {
    /// Creates a decoding error at `offset`.
    #[inline]
    pub const fn at_offset(kind: ErrorKind, offset: u32) -> Self {
        Self {
            kind,
            offset: Some(offset),
        }
    }

    /// Creates a section-level error.
    #[inline]
    pub const fn module(kind: ErrorKind) -> Self {
        Self { kind, offset: None }
    }

    /// Returns the failure category.
    #[inline]
    pub const fn kind(&self) -> ErrorKind {
        self.kind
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
        Ok(())
    }
}
