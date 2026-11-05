//! The error of discovery and architecture identity.

use core::fmt;

/// A discovery or identity failure.
#[derive(Debug)]
pub enum Error {
    /// A value outside its format.
    Invalid(&'static str),
    /// A device or attribute the host lacks.
    Unavailable(&'static str),
    /// A file of the host that stops with an I/O error.
    #[cfg(feature = "std")]
    Io {
        path: std::path::PathBuf,
        source: std::io::Error,
    },
}

/// A result whose error is [`Error`].
pub type Result<T> = core::result::Result<T, Error>;

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(detail) | Self::Unavailable(detail) => {
                f.write_str(detail)
            }
            #[cfg(feature = "std")]
            Self::Io { path, source } => {
                write!(f, "{}: {source}", path.display())
            }
        }
    }
}

impl core::error::Error for Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            #[cfg(feature = "std")]
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}
