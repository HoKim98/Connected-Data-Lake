use core::fmt;
#[derive(Debug)]
pub enum Error {
    Invalid(&'static str),
    Unavailable(&'static str),
    #[cfg(feature = "std")]
    Io {
        path: std::path::PathBuf,
        source: std::io::Error,
    },
}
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
