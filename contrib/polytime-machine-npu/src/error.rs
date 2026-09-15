use core::fmt;
#[derive(Debug)]
pub enum Error {
    Invalid(&'static str),
    Unavailable(&'static str),
    BufferTooSmall {
        required: usize,
        available: usize,
    },
    #[cfg(all(feature = "linux", target_os = "linux"))]
    Mapping(wasm_direct_core::error::Error),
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
            #[cfg(all(feature = "linux", target_os = "linux"))]
            Self::Mapping(source) => write!(f, "NPU mapping: {source}"),
            Self::Invalid(detail) | Self::Unavailable(detail) => {
                f.write_str(detail)
            }
            Self::BufferTooSmall {
                required,
                available,
            } => write!(f, "need {required} bytes, have {available}"),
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
            #[cfg(all(feature = "linux", target_os = "linux"))]
            Self::Mapping(source) => Some(source),
            #[cfg(feature = "std")]
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}
