//! The error of polylogy-control: the core error kind plus the sentence that
//! names the function, file or lease the failure concerns.
//!
//! A guest build drops the core error's message, so every
//! failure here keeps its words in the value and the works print them.

use alloc::{format, string::String};
use core::fmt;

use wasm_direct_core::error::{Error, ErrorKind};

/// A failure with its kind and its words.
#[derive(Clone, Debug)]
pub struct Fault {
    kind: ErrorKind,
    message: String,
}

/// The result of every polylogy-control operation.
pub type Result<T, E = Fault> = core::result::Result<T, E>;

impl Fault {
    /// A failure of one kind with its words.
    pub const fn new(kind: ErrorKind, message: String) -> Self {
        Self { kind, message }
    }

    /// The core error kind.
    pub const fn kind(&self) -> &ErrorKind {
        &self.kind
    }

    /// The words of the failure.
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for Fault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}: {}", self.kind, self.message)
    }
}

impl From<Error> for Fault {
    fn from(error: Error) -> Self {
        Self {
            kind: *error.kind(),
            message: format!("{error}"),
        }
    }
}

impl From<ErrorKind> for Fault {
    fn from(kind: ErrorKind) -> Self {
        Error::from_kind(kind).into()
    }
}

impl From<::serde_json::Error> for Fault {
    fn from(error: ::serde_json::Error) -> Self {
        Self {
            kind: ErrorKind::InvalidData,
            message: format!("JSON: {error}"),
        }
    }
}

impl From<alloc::string::FromUtf8Error> for Fault {
    fn from(error: alloc::string::FromUtf8Error) -> Self {
        Self {
            kind: ErrorKind::InvalidData,
            message: format!("UTF-8: {error}"),
        }
    }
}

impl From<Fault> for Error {
    fn from(fault: Fault) -> Self {
        Self::from_kind(fault.kind)
    }
}

/// Returns a [`Fault`] of one kind with formatted words.
macro_rules! bail {
    ($kind:ident, $($arg:tt)*) => {
        return ::core::result::Result::Err($crate::fault::Fault::new(
            ::wasm_direct_core::error::ErrorKind::$kind,
            ::alloc::format!($($arg)*),
        ))
    };
}

pub(crate) use bail;
