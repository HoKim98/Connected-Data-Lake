#[cfg(feature = "std")]
mod io {
    use core::{convert::Infallible, str::Utf8Error};
    use std::{
        io::{self, RawOsError},
        string::{FromUtf8Error, ToString},
    };

    use crate::bindings::core::error::{Error, ErrorKind, IoErrorKind};

    macro_rules! impl_io_error_kind {
        (
            $( $kind:ident , )*
        ) => {
            impl const From<io::ErrorKind> for IoErrorKind {
                fn from(value: io::ErrorKind) -> Self {
                    match value {
                        $(
                            io::ErrorKind::$kind => IoErrorKind::$kind,
                        )*
                        _ => IoErrorKind::Other,
                    }
                }
            }

            impl const From<IoErrorKind> for io::ErrorKind {
                fn from(value: IoErrorKind) -> Self {
                    match value {
                        $(
                            IoErrorKind::$kind => io::ErrorKind::$kind,
                        )*
                    }
                }
            }
        };
    }

    impl_io_error_kind!(
        NotFound,
        PermissionDenied,
        ConnectionRefused,
        ConnectionReset,
        HostUnreachable,
        NetworkUnreachable,
        ConnectionAborted,
        NotConnected,
        AddrInUse,
        AddrNotAvailable,
        NetworkDown,
        BrokenPipe,
        AlreadyExists,
        WouldBlock,
        NotADirectory,
        IsADirectory,
        DirectoryNotEmpty,
        ReadOnlyFilesystem,
        FilesystemLoop,
        StaleNetworkFileHandle,
        InvalidInput,
        InvalidData,
        TimedOut,
        WriteZero,
        StorageFull,
        NotSeekable,
        QuotaExceeded,
        FileTooLarge,
        ResourceBusy,
        ExecutableFileBusy,
        Deadlock,
        CrossesDevices,
        TooManyLinks,
        InvalidFilename,
        ArgumentListTooLong,
        Interrupted,
        Unsupported,
        UnexpectedEof,
        OutOfMemory,
        Other,
    );

    impl IoErrorKind {
        pub const fn code(&self) -> Option<i32> {
            match self {
                Self::NotFound => Some(2),
                Self::PermissionDenied => Some(13),
                Self::ConnectionRefused => Some(111),
                Self::ConnectionReset => Some(104),
                Self::ConnectionAborted => Some(103),
                Self::NotConnected => Some(107),
                Self::AddrInUse => Some(98),
                Self::AddrNotAvailable => Some(99),
                Self::BrokenPipe => Some(32),
                Self::AlreadyExists => Some(17),
                Self::WouldBlock => Some(11),
                Self::InvalidInput => Some(22),
                Self::InvalidData => Some(84),
                Self::TimedOut => Some(110),
                Self::WriteZero => Some(28),
                Self::Interrupted => Some(4),
                Self::Other => Some(1),
                Self::UnexpectedEof => Some(100),
                _ => None,
            }
        }
    }

    impl ErrorKind {
        pub const fn code(&self) -> Option<i32> {
            match self {
                Self::Io(kind) => kind.code(),
                _ => None,
            }
        }
    }

    impl const From<io::ErrorKind> for ErrorKind {
        #[inline]
        fn from(value: io::ErrorKind) -> Self {
            Self::Io(value.into())
        }
    }

    impl const From<ErrorKind> for io::ErrorKind {
        #[inline]
        fn from(value: ErrorKind) -> Self {
            match value {
                ErrorKind::Io(kind) => kind.into(),
                ErrorKind::Http(_) => io::ErrorKind::Other,
            }
        }
    }

    impl const From<Infallible> for Error {
        #[inline]
        fn from(value: Infallible) -> Self {
            match value {}
        }
    }

    impl From<FromUtf8Error> for Error {
        fn from(value: FromUtf8Error) -> Self {
            Self {
                kind: ErrorKind::Io(IoErrorKind::InvalidData),
                message: Some(value.to_string()),
            }
        }
    }

    impl From<io::Error> for Error {
        #[inline]
        fn from(value: io::Error) -> Self {
            (&value).into()
        }
    }

    impl From<&io::Error> for Error {
        #[inline]
        fn from(value: &io::Error) -> Self {
            Self {
                kind: value.kind().into(),
                message: Some(value.to_string()),
            }
        }
    }

    impl From<Utf8Error> for Error {
        fn from(value: Utf8Error) -> Self {
            Self {
                kind: ErrorKind::Io(IoErrorKind::InvalidData),
                message: Some(value.to_string()),
            }
        }
    }

    impl From<Error> for io::Error {
        #[inline]
        fn from(value: Error) -> Self {
            let Error { kind, message } = value;
            let kind: io::ErrorKind = kind.into();
            let error = match message {
                Some(message) => message,
                None => kind.to_string(),
            };
            Self::new(kind, error)
        }
    }

    impl Error {
        /// Creates a new instance of an [`Error`] from a particular OS error code.
        ///
        pub fn from_raw_os_error(code: RawOsError) -> Self {
            io::Error::from_raw_os_error(code).into()
        }
    }
}
