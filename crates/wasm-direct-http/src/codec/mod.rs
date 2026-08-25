use alloc::string::{String, ToString};
use core::fmt;

use wasm_direct_core::error::Error as CoreError;

#[cfg(feature = "serde-urlencoded")]
pub(super) mod form;
#[cfg(feature = "serde-xml")]
pub(super) mod xml;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(super) enum ErrorKind {
    InvalidData,
    #[cfg(feature = "serde-xml")]
    UnexpectedEof,
    #[cfg(feature = "serde-xml")]
    Unsupported,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Error {
    kind: ErrorKind,
    message: String,
}

impl Error {
    #[inline]
    pub(super) fn invalid(message: impl fmt::Display) -> Self {
        Self::new(ErrorKind::InvalidData, message)
    }

    #[inline]
    #[cfg(feature = "serde-xml")]
    pub(super) fn unexpected_eof(message: impl fmt::Display) -> Self {
        Self::new(ErrorKind::UnexpectedEof, message)
    }

    #[inline]
    #[cfg(feature = "serde-xml")]
    pub(super) fn unsupported(message: impl fmt::Display) -> Self {
        Self::new(ErrorKind::Unsupported, message)
    }

    #[inline]
    fn new(kind: ErrorKind, message: impl fmt::Display) -> Self {
        Self {
            kind,
            message: message.to_string(),
        }
    }

    #[inline]
    #[cfg(feature = "serde-xml")]
    pub(super) fn into_core(self) -> CoreError {
        match self.kind {
            ErrorKind::InvalidData => {
                CoreError::InvalidData(format_args!("{}", self.message))
            }
            #[cfg(feature = "serde-xml")]
            ErrorKind::UnexpectedEof => {
                CoreError::UnexpectedEof(format_args!("{}", self.message))
            }
            #[cfg(feature = "serde-xml")]
            ErrorKind::Unsupported => {
                CoreError::Unsupported(format_args!("{}", self.message))
            }
        }
    }

    #[inline]
    #[cfg(feature = "serde-urlencoded")]
    pub(super) fn into_query_core(self) -> CoreError {
        CoreError::InvalidInput(format_args!("{}", self.message))
    }
}

impl fmt::Display for Error {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.message.fmt(f)
    }
}

impl ::core::error::Error for Error {}

impl ::serde::de::Error for Error {
    #[inline]
    fn custom<T>(message: T) -> Self
    where
        T: fmt::Display,
    {
        Self::invalid(message)
    }
}

impl ::serde::ser::Error for Error {
    #[inline]
    fn custom<T>(message: T) -> Self
    where
        T: fmt::Display,
    {
        Self::invalid(message)
    }
}
