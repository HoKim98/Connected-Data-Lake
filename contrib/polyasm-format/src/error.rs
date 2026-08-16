use core::fmt;

/// A canonical PolyASM wire-format failure category.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ErrorKind {
    ChecksumMismatch,
    InvalidEntry,
    InvalidHeader,
    InvalidMagic,
    InvalidSection,
    InvalidType,
    LimitExceeded,
    TrailingData,
    UnexpectedEnd,
    UnsupportedVersion,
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

impl core::error::Error for Error {}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PolyASM wire {:?}", self.kind)?;
        if let Some(offset) = self.offset {
            write!(f, " at byte {offset}")?;
        }
        Ok(())
    }
}
