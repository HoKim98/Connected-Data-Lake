#[cfg(feature = "alloc")]
#[doc(hidden)]
pub extern crate alloc as __alloc;
#[doc(hidden)]
pub extern crate core as __core;
#[cfg(feature = "std")]
extern crate std;

use core::fmt;

use zerocopy::{Immutable, IntoBytes, KnownLayout, TryFromBytes};

/// Answers that a build owning no writer leaves the words unsaid.
///
/// The third branch of every message here is a configuration that reaches
/// neither `tracing` nor `std`, and such a build holds nothing that can
/// carry an [`fmt::Arguments`] anywhere. Naming that branch keeps the fact
/// where the reader looks for it: the message is not dropped by accident at
/// the call site, the configuration gives it zero printers, and the two
/// branches above are the ones that do print. A `let _ =` in this place says
/// neither, and said neither for every `bail!` in the tree.
#[cfg(all(not(feature = "tracing"), not(feature = "std")))]
#[inline(always)]
fn unsaid(_msg: fmt::Arguments<'_>) {}

/// Answers that a build owning no writer leaves the cause unsaid.
///
/// Every `From` impl here writes the source error through `tracing` and holds
/// no second printer, so a build without that feature owns a value with
/// nowhere to go. Taking it by name says which value ends where: the
/// configuration gives it zero writers, and the branch above is the one that
/// prints. The value drops at the end of this call, the same place the
/// conversion drops it.
///
/// The guest runtimes under `dylib` answer their trap paths the same way, so
/// they name their unwritten error here too.
#[cfg(not(feature = "tracing"))]
#[inline(always)]
pub(crate) fn unsaid_error<E>(_error: E) {}

macro_rules! define_error_kind {
    (
        builtins: { $(
            $(#[$meta:meta])*
            $kind:ident = $libc:ident == $value:expr
        ),* $(,)? },
    ) => {
        #[derive(
            Copy,
            Debug,
            Hash,
            KnownLayout,
            Immutable,
            TryFromBytes,
            IntoBytes,
        )]
        #[derive_const(
            Clone,
            PartialEq,
            Eq,
            PartialOrd,
            Ord,
        )]
        #[repr(u8)]
        pub enum ErrorKind {
            $( $(#[$meta])* $kind ),*
        }

        #[cfg(feature = "std")]
        const impl From<ErrorKind> for std::io::ErrorKind {
            #[inline]
            fn from(kind: ErrorKind) -> Self {
                match kind {
                    $( ErrorKind::$kind => Self::$kind , )*
                }
            }
        }

        #[cfg(feature = "std")]
        const impl From<std::io::ErrorKind> for ErrorKind {
            #[inline]
            fn from(kind: std::io::ErrorKind) -> Self {
                match kind {
                    $( std::io::ErrorKind::$kind => Self::$kind , )*
                    _ => Self::Other,
                }
            }
        }

        #[cfg(feature = "std")]
        impl ErrorKind {
            #[inline]
            const fn as_raw_os_error(&self) -> u8 {
                match self { $(
                    Self::$kind => {
                        #[cfg(all(
                            feature = "sys",
                            not(target_os = "none"),
                            not(target_os = "unknown"),
                            unix,
                        ))]
                        const _: () = debug_assert!(::libc::$libc == $value);
                        $value
                    },
                )* }
            }
        }

        #[cfg(all(not(feature = "std"), feature = "sys", target_os = "linux"))]
        impl Error {
            /// Converts Linux errno without linking the standard library.
            pub fn from_raw_os_error(code: i32) -> Self {
                // Some semantic categories share an errno in the wire table.
                // Prefer the category used by the operating-system API.
                if code == ::libc::EINVAL {
                    return ErrorKind::InvalidInput.into();
                }
                if code == ::libc::EACCES {
                    return ErrorKind::PermissionDenied.into();
                }
                if code == ::libc::EOPNOTSUPP {
                    return ErrorKind::Unsupported.into();
                }
                $(if code == ::libc::$libc {
                    return ErrorKind::$kind.into();
                })*
                ErrorKind::Other.into()
            }

            /// Reads the calling thread's errno before another syscall runs.
            pub fn last_os_error() -> Self {
                // SAFETY: libc returns a live thread-local errno pointer.
                Self::from_raw_os_error(unsafe { *::libc::__errno_location() })
            }
        }

        impl Error { $(
            #[expect(
                non_snake_case,
                reason = "the constructor is named after the kind it answers"
            )]
            #[doc = concat!("Creates a new `", stringify!($kind), "` [`Error`].")]
            ///
            /// The value keeps a category and the words go to the log, so the
            /// place that raised it travels with them: `#[track_caller]` reads
            /// the site the caller wrote rather than this one line every kind
            /// shares.
            $(#[$meta])*
            #[track_caller]
            pub fn $kind(msg: __core::fmt::Arguments<'_>) -> Self {
                cfg_select! {
                    feature = "tracing" => {
                        ::tracing::warn!(
                            "{msg}, raised at {}",
                            __core::panic::Location::caller(),
                        );
                    },
                    all(not(feature = "tracing"), feature = "std") => {
                        std::eprintln!(
                            "{msg}, raised at {}",
                            __core::panic::Location::caller(),
                        );
                    },
                    _ => unsaid(msg),
                }

                Self::from_kind(ErrorKind::$kind)
            }
        )* }
    };
}

define_error_kind! {
    builtins: {
        /// A socket address takes zero binds because the address is in use
        /// elsewhere.
        ///
        AddrInUse = EADDRINUSE == 98,

        /// A nonexistent interface is requested or the requested address is not
        /// local.
        ///
        AddrNotAvailable = EADDRNOTAVAIL == 99,

        /// An entity of that name exists, often a file.
        ///
        AlreadyExists = EEXIST == 17,

        /// Program argument list too long.
        ///
        /// When trying to run an external program, a system or process limit on the size of the
        /// arguments would be exceeded.
        ///
        ArgumentListTooLong = E2BIG == 7,

        /// The operation failed because a pipe is closed.
        ///
        BrokenPipe = EPIPE == 32,

        /// The connection is aborted (terminated) by the remote server.
        ///
        ConnectionAborted = ECONNABORTED == 103,

        /// The remote server turns the connection away.
        ///
        ConnectionRefused = ECONNREFUSED == 111,

        /// The connection is reset by the remote server.
        ///
        ConnectionReset = ECONNRESET == 104,

        /// Cross-device or cross-filesystem (hard) link or rename.
        ///
        CrossesDevices = EXDEV == 18,

        /// Deadlock (avoided).
        ///
        /// A file locking operation would result in deadlock.  This situation is typically detected, if
        /// at all, on a best-effort basis.
        ///
        Deadlock = EDEADLK == 35,

        /// A non-empty directory is specified where an empty directory is expected.
        ///
        DirectoryNotEmpty = ENOTEMPTY == 39,

        /// Executable file is busy.
        ///
        /// An attempt is made to write to a file which is also in use as a running program.  (Not all
        /// operating systems detect this situation.)
        ///
        ExecutableFileBusy = ETXTBSY == 26,

        /// File larger than allowed or supported.
        ///
        /// This might arise from a hard limit of the underlying filesystem or file access API, or from
        /// an administratively imposed resource limitation.  Simple disk full, and out of quota, have
        /// their own errors.
        ///
        FileTooLarge = EFBIG == 27,

        /// Loop in the filesystem or IO subsystem; often, too many levels of symbolic links.
        ///
        /// There is a loop (or excessively long chain) resolving a filesystem object
        /// or file IO object.
        ///
        /// On Unix this is usually the result of a symbolic link loop; or, of exceeding the
        /// system-specific limit on the depth of symlink traversal.
        ///
        // FilesystemLoop = ELOOP == 40,

        /// The remote host is not reachable.
        ///
        HostUnreachable = EHOSTUNREACH == 113,

        /// The operation is partially successful and needs to be checked
        /// afterwards due to not blocking.
        ///
        // InProgress = EINPROGRESS == 115,

        /// This operation is interrupted.
        ///
        /// Interrupted operations can typically be retried.
        ///
        Interrupted = EINTR == 4,

        /// Data not valid for the operation are encountered.
        ///
        /// Unlike [`InvalidInput`], this typically means that the operation
        /// parameters are valid, however the error is caused by malformed
        /// input data.
        ///
        /// For example, a function that reads a file into a string will error with
        /// `InvalidData` if the file's contents are not valid UTF-8.
        ///
        /// [`InvalidInput`]: ErrorKind::InvalidInput
        ///
        InvalidData = EINVAL == 22,

        /// A filename is invalid.
        ///
        /// This error can also occur if a length limit for a name is exceeded.
        ///
        InvalidFilename = ENAMETOOLONG == 36,

        /// A parameter is incorrect.
        ///
        InvalidInput = EINVAL == 22,

        /// The filesystem object is, unexpectedly, a directory.
        ///
        /// A directory is specified when a non-directory is expected.
        ///
        IsADirectory = EISDIR == 21,

        /// The system's networking is down.
        ///
        NetworkDown = ENETDOWN == 100,

        /// The network containing the remote host is not reachable.
        ///
        NetworkUnreachable = ENETUNREACH == 101,

        /// A filesystem object is, unexpectedly, not a directory.
        ///
        /// For example, a filesystem path is specified where one of the intermediate directory
        /// components is, in fact, a plain file.
        ///
        NotADirectory = ENOTDIR == 20,

        /// The network operation failed because it is not connected yet.
        ///
        NotConnected = ENOTCONN == 107,

        /// An entity is not found, often a file.
        ///
        NotFound = ENOENT == 2,

        /// Seek on unseekable file.
        ///
        /// Seeking is attempted on an open file handle which is not suitable for seeking - for
        /// example, on Unix, a named pipe opened with `File::open`.
        ///
        NotSeekable = ESPIPE == 29,

        // "Unusual" error kinds which do not correspond simply to (sets
        // of) OS error codes, should be added just above this comment.
        // `Other` and `Uncategorized` should remain at the end:
        //
        /// A custom error that does not fall under any other I/O error kind.
        ///
        /// This serves to construct your own [`Error`]s that do not match any
        /// [`ErrorKind`].
        ///
        /// This [`ErrorKind`] is not used by the standard library.
        ///
        /// Errors from the standard library that do not fall under any of the I/O
        /// error kinds cannot be `match`ed on, and will only match a wildcard (`_`) pattern.
        /// New [`ErrorKind`]s can arrive in the future for some of those.
        ///
        Other = EINVAL == 22,

        /// An operation could not be completed, because it failed
        /// to allocate enough memory.
        ///
        OutOfMemory = ENOMEM == 12,

        /// The operation lacked the necessary privileges to complete.
        ///
        PermissionDenied = EPERM == 1,

        /// Filesystem quota or some other kind of quota is exceeded.
        ///
        QuotaExceeded = EDQUOT == 122,

        /// The filesystem or storage medium is read-only, but a write operation is attempted.
        ///
        ReadOnlyFilesystem = EROFS == 30,

        /// Resource is busy.
        ///
        ResourceBusy = EBUSY == 16,

        /// Stale network file handle.
        ///
        /// With some network filesystems, notably NFS, an open file (or directory) can be invalidated
        /// by problems with the network or server.
        ///
        StaleNetworkFileHandle = ESTALE == 116,

        /// The underlying storage (typically, a filesystem) is full.
        ///
        /// This does not include out of quota errors.
        ///
        StorageFull = ENOSPC == 28,

        /// The I/O operation's timeout expired, causing it to be canceled.
        ///
        TimedOut = ETIMEDOUT == 110,

        /// Too many (hard) links to the same filesystem object.
        ///
        /// The filesystem does not support making so many hardlinks to the same file.
        ///
        TooManyLinks = EMLINK == 31,

        // ErrorKinds which are primarily categorisations for OS error
        // codes should be added above.
        //
        /// An error returned when an operation could not be completed because an
        /// "end of file" is reached prematurely.
        ///
        /// This typically means that an operation could only succeed if it read a
        /// particular number of bytes but only a smaller number of bytes could be
        /// read.
        ///
        UnexpectedEof = EPIPE == 32,

        /// This operation is unsupported on this platform.
        ///
        /// This means that the operation can never succeed.
        ///
        Unsupported = ENOSYS == 38,

        /// The operation needs to block to complete, but the blocking operation is
        /// requested to not occur.
        ///
        WouldBlock = EAGAIN == 11,

        /// An error returned when an operation could not be completed because a
        /// call to [`write`] returned [`Ok(0)`].
        ///
        /// This typically means that an operation could only succeed if it wrote a
        /// particular number of bytes but only a smaller number of bytes could be
        /// written.
        ///
        /// [`write`]: __core::io::Write::write
        /// [`Ok(0)`]: __core::result::Result::Ok
        ///
        WriteZero = EPIPE == 32,
    },
}

impl fmt::Display for ErrorKind {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.as_str().fmt(f)
    }
}

impl ErrorKind {
    const fn as_str(&self) -> &'static str {
        use ErrorKind::*;
        match *self {
            // tidy-alphabetical-start
            AddrInUse => "address in use",
            AddrNotAvailable => "address not available",
            AlreadyExists => "entity exists",
            ArgumentListTooLong => "argument list too long",
            BrokenPipe => "broken pipe",
            ConnectionAborted => "connection aborted",
            ConnectionRefused => "connection refused",
            ConnectionReset => "connection reset",
            CrossesDevices => "cross-device link or rename",
            Deadlock => "deadlock",
            DirectoryNotEmpty => "directory not empty",
            ExecutableFileBusy => "executable file busy",
            FileTooLarge => "file too large",
            // FilesystemLoop => "filesystem loop or indirection limit (e.g.
            // symlink loop)",
            HostUnreachable => "host unreachable",
            // InProgress => "in progress",
            Interrupted => "operation interrupted",
            InvalidData => "invalid data",
            InvalidFilename => "invalid filename",
            InvalidInput => "invalid input parameter",
            IsADirectory => "is a directory",
            NetworkDown => "network down",
            NetworkUnreachable => "network unreachable",
            NotADirectory => "not a directory",
            NotConnected => "not connected",
            NotFound => "entity not found",
            NotSeekable => "seek on unseekable file",
            Other => "other error",
            OutOfMemory => "out of memory",
            PermissionDenied => "permission denied",
            QuotaExceeded => "quota exceeded",
            ReadOnlyFilesystem => "read-only filesystem or storage medium",
            ResourceBusy => "resource busy",
            StaleNetworkFileHandle => "stale network file handle",
            StorageFull => "no storage space",
            TimedOut => "timed out",
            TooManyLinks => "too many links",
            // Uncategorized => "uncategorized error",
            UnexpectedEof => "unexpected end of file",
            Unsupported => "unsupported",
            WouldBlock => "operation would block",
            WriteZero => "write zero",
            // tidy-alphabetical-end
        }
    }
}

#[derive(Clone, Debug)]
pub struct Error {
    kind: ErrorKind,
}

impl fmt::Display for Error {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.kind.fmt(f)
    }
}

impl __core::error::Error for Error {}

impl Error {
    #[inline]
    pub const fn from_kind(kind: ErrorKind) -> Self {
        Self { kind }
    }

    #[cfg(feature = "std")]
    #[inline]
    pub fn from_raw_os_error(code: i32) -> Self {
        std::io::Error::from_raw_os_error(code).into()
    }

    #[cfg(feature = "std")]
    #[inline]
    pub fn last_os_error() -> Self {
        std::io::Error::last_os_error().into()
    }

    #[inline]
    pub const fn kind(&self) -> &ErrorKind {
        &self.kind
    }
}

#[cfg(feature = "std")]
const impl From<Error> for std::io::RawOsError {
    #[inline]
    fn from(error: Error) -> std::io::RawOsError {
        (&error).into()
    }
}

#[cfg(feature = "std")]
const impl From<&Error> for std::io::RawOsError {
    #[inline]
    fn from(error: &Error) -> std::io::RawOsError {
        error.kind().into()
    }
}

#[cfg(feature = "std")]
const impl From<ErrorKind> for std::io::RawOsError {
    #[inline]
    fn from(kind: ErrorKind) -> std::io::RawOsError {
        (&kind).into()
    }
}

#[cfg(feature = "std")]
const impl From<&ErrorKind> for std::io::RawOsError {
    #[inline]
    fn from(kind: &ErrorKind) -> std::io::RawOsError {
        kind.as_raw_os_error().into()
    }
}

#[cfg(feature = "std")]
impl From<std::io::RawOsError> for Error {
    #[inline]
    fn from(code: std::io::RawOsError) -> Error {
        Error::from_raw_os_error(code)
    }
}

const impl From<!> for Error {
    #[inline]
    fn from(kind: !) -> Self {
        kind
    }
}

const impl From<ErrorKind> for Error {
    #[inline]
    fn from(kind: ErrorKind) -> Self {
        Self::from_kind(kind)
    }
}

impl From<::core::alloc::LayoutError> for Error {
    #[inline]
    #[track_caller]
    fn from(_: ::core::alloc::LayoutError) -> Self {
        #[cfg(feature = "tracing")]
        ::tracing::warn!(
            "invalid memory layout, raised at {}",
            ::core::panic::Location::caller(),
        );

        Self::from_kind(ErrorKind::InvalidInput)
    }
}

impl From<::core::ffi::FromBytesWithNulError> for Error {
    #[inline]
    #[track_caller]
    fn from(error: ::core::ffi::FromBytesWithNulError) -> Self {
        #[cfg(feature = "tracing")]
        ::tracing::warn!(
            "{error}, raised at {}",
            ::core::panic::Location::caller(),
        );
        #[cfg(not(feature = "tracing"))]
        unsaid_error(error);

        Self::from_kind(ErrorKind::InvalidInput)
    }
}

impl From<::core::net::AddrParseError> for Error {
    #[inline]
    #[track_caller]
    fn from(error: ::core::net::AddrParseError) -> Self {
        #[cfg(feature = "tracing")]
        ::tracing::warn!(
            "{error}, raised at {}",
            ::core::panic::Location::caller(),
        );
        #[cfg(not(feature = "tracing"))]
        unsaid_error(error);

        Self::from_kind(ErrorKind::InvalidInput)
    }
}

impl From<::core::str::Utf8Error> for Error {
    #[inline]
    #[track_caller]
    fn from(error: ::core::str::Utf8Error) -> Self {
        #[cfg(feature = "tracing")]
        ::tracing::warn!(
            "{error}, raised at {}",
            ::core::panic::Location::caller(),
        );
        #[cfg(not(feature = "tracing"))]
        unsaid_error(error);

        Self::from_kind(ErrorKind::InvalidInput)
    }
}

impl From<::jiff::Error> for Error {
    #[inline]
    #[track_caller]
    fn from(error: ::jiff::Error) -> Self {
        #[cfg(feature = "tracing")]
        ::tracing::warn!(
            "{error}, raised at {}",
            ::core::panic::Location::caller(),
        );
        #[cfg(not(feature = "tracing"))]
        unsaid_error(error);

        Self::from_kind(ErrorKind::InvalidInput)
    }
}

#[cfg(feature = "alloc")]
impl From<__alloc::ffi::NulError> for Error {
    #[inline]
    #[track_caller]
    fn from(error: __alloc::ffi::NulError) -> Self {
        #[cfg(feature = "tracing")]
        ::tracing::warn!(
            "{error}, raised at {}",
            ::core::panic::Location::caller(),
        );
        #[cfg(not(feature = "tracing"))]
        unsaid_error(error);

        Self::from_kind(ErrorKind::InvalidInput)
    }
}

#[cfg(feature = "alloc")]
impl From<__alloc::string::FromUtf8Error> for Error {
    #[inline]
    #[track_caller]
    fn from(error: __alloc::string::FromUtf8Error) -> Self {
        #[cfg(feature = "tracing")]
        ::tracing::warn!(
            "{error}, raised at {}",
            ::core::panic::Location::caller(),
        );
        #[cfg(not(feature = "tracing"))]
        unsaid_error(error);

        Self::from_kind(ErrorKind::InvalidData)
    }
}

#[cfg(feature = "anyhow")]
impl From<::anyhow::Error> for Error {
    #[inline]
    #[track_caller]
    fn from(error: ::anyhow::Error) -> Self {
        #[cfg(feature = "tracing")]
        ::tracing::warn!(
            "{error}, raised at {}",
            ::core::panic::Location::caller(),
        );
        #[cfg(not(feature = "tracing"))]
        unsaid_error(error);

        Self::from_kind(ErrorKind::Other)
    }
}

#[cfg(feature = "object")]
impl From<::object::Error> for Error {
    #[inline]
    #[track_caller]
    fn from(error: ::object::Error) -> Self {
        #[cfg(feature = "tracing")]
        ::tracing::warn!(
            "{error}, raised at {}",
            ::core::panic::Location::caller(),
        );
        #[cfg(not(feature = "tracing"))]
        unsaid_error(error);

        Self::from_kind(ErrorKind::Other)
    }
}

#[cfg(feature = "regex")]
impl From<::regex::Error> for Error {
    #[inline]
    #[track_caller]
    fn from(error: ::regex::Error) -> Self {
        #[cfg(feature = "tracing")]
        ::tracing::warn!(
            "{error}, raised at {}",
            ::core::panic::Location::caller(),
        );
        #[cfg(not(feature = "tracing"))]
        unsaid_error(error);

        Self::from_kind(ErrorKind::Other)
    }
}

#[cfg(feature = "serde-json")]
impl From<::serde_json::Error> for Error {
    fn from(error: ::serde_json::Error) -> Self {
        #[cfg(feature = "tracing")]
        ::tracing::warn!("{error}");

        use serde_json::error::Category;
        let kind = match error.classify() {
            Category::Io => {
                cfg_select! {
                    feature = "std" => error.io_error_kind().unwrap().into(),
                    _ => unreachable!(), // infallible
                }
            }
            Category::Data | Category::Syntax => ErrorKind::InvalidData,
            Category::Eof => ErrorKind::UnexpectedEof,
        };

        Self::from_kind(kind)
    }
}

#[cfg(feature = "serde-urlencoded")]
impl From<::serde_urlencoded::de::Error> for Error {
    #[inline]
    #[track_caller]
    fn from(error: ::serde_urlencoded::de::Error) -> Self {
        #[cfg(feature = "tracing")]
        ::tracing::warn!(
            "{error}, raised at {}",
            ::core::panic::Location::caller(),
        );
        #[cfg(not(feature = "tracing"))]
        unsaid_error(error);

        Self::from_kind(ErrorKind::InvalidInput)
    }
}

#[cfg(feature = "serde-urlencoded")]
impl From<::serde_urlencoded::ser::Error> for Error {
    #[inline]
    #[track_caller]
    fn from(error: ::serde_urlencoded::ser::Error) -> Self {
        #[cfg(feature = "tracing")]
        ::tracing::warn!(
            "{error}, raised at {}",
            ::core::panic::Location::caller(),
        );
        #[cfg(not(feature = "tracing"))]
        unsaid_error(error);

        Self::from_kind(ErrorKind::InvalidData)
    }
}

#[cfg(feature = "serde-xml")]
impl From<::quick_xml::DeError> for Error {
    fn from(error: ::quick_xml::DeError) -> Self {
        #[cfg(feature = "tracing")]
        ::tracing::warn!("{error}");

        let kind = match error {
            ::quick_xml::DeError::InvalidXml(ref error) => match error {
                ::quick_xml::Error::Io(error) => return (&**error).into(),
                _ => ErrorKind::InvalidData,
            },
            ::quick_xml::DeError::Custom(_)
            | ::quick_xml::DeError::KeyNotRead
            | ::quick_xml::DeError::UnexpectedStart(_) => {
                ErrorKind::InvalidData
            }
            ::quick_xml::DeError::TooManyEvents(_) => ErrorKind::ResourceBusy,
            ::quick_xml::DeError::UnexpectedEof => ErrorKind::UnexpectedEof,
        };

        Self::from_kind(kind)
    }
}

#[cfg(feature = "serde-xml")]
impl From<::quick_xml::SeError> for Error {
    fn from(error: ::quick_xml::SeError) -> Self {
        #[cfg(feature = "tracing")]
        ::tracing::warn!("{error}");

        let kind = match error {
            ::quick_xml::SeError::Io(ref error) => {
                return (&**error).into();
            }
            ::quick_xml::SeError::Custom(_)
            | ::quick_xml::SeError::Fmt(_)
            | ::quick_xml::SeError::NonEncodable(_) => ErrorKind::InvalidData,
            ::quick_xml::SeError::Unsupported(_) => ErrorKind::Unsupported,
        };

        Self::from_kind(kind)
    }
}

#[cfg(feature = "std")]
impl From<std::io::Error> for Error {
    #[inline]
    fn from(error: std::io::Error) -> Self {
        (&error).into()
    }
}

#[cfg(feature = "std")]
impl From<&std::io::Error> for Error {
    #[inline]
    #[track_caller]
    fn from(error: &std::io::Error) -> Self {
        #[cfg(feature = "tracing")]
        ::tracing::warn!(
            "{error}, raised at {}",
            ::core::panic::Location::caller(),
        );

        Self::from_kind(error.kind().into())
    }
}

#[cfg(feature = "wamr")]
impl From<::wamr::RuntimeError> for Error {
    #[inline]
    #[track_caller]
    fn from(error: ::wamr::RuntimeError) -> Self {
        #[cfg(feature = "tracing")]
        ::tracing::warn!(
            "{error}, raised at {}",
            ::core::panic::Location::caller(),
        );
        #[cfg(not(feature = "tracing"))]
        unsaid_error(error);

        Self::from_kind(ErrorKind::Other)
    }
}

#[cfg(feature = "wasmer")]
impl From<::wasmer::ExportError> for Error {
    #[inline]
    #[track_caller]
    fn from(error: ::wasmer::ExportError) -> Self {
        #[cfg(feature = "tracing")]
        ::tracing::warn!(
            "{error}, raised at {}",
            ::core::panic::Location::caller(),
        );
        #[cfg(not(feature = "tracing"))]
        unsaid_error(error);

        Self::from_kind(ErrorKind::Other)
    }
}

#[cfg(feature = "wasmer")]
impl From<::wasmer::InstantiationError> for Error {
    #[inline]
    #[track_caller]
    fn from(error: ::wasmer::InstantiationError) -> Self {
        #[cfg(feature = "tracing")]
        ::tracing::warn!(
            "{error}, raised at {}",
            ::core::panic::Location::caller(),
        );
        #[cfg(not(feature = "tracing"))]
        unsaid_error(error);

        Self::from_kind(ErrorKind::Other)
    }
}

#[cfg(feature = "wasmer")]
impl From<::wasmer::IoCompileError> for Error {
    #[inline]
    #[track_caller]
    fn from(error: ::wasmer::IoCompileError) -> Self {
        #[cfg(feature = "tracing")]
        ::tracing::warn!(
            "{error}, raised at {}",
            ::core::panic::Location::caller(),
        );
        #[cfg(not(feature = "tracing"))]
        unsaid_error(error);

        Self::from_kind(ErrorKind::Other)
    }
}

#[cfg(feature = "wasmer")]
impl From<::wasmer::MemoryError> for Error {
    #[inline]
    #[track_caller]
    fn from(error: ::wasmer::MemoryError) -> Self {
        #[cfg(feature = "tracing")]
        ::tracing::warn!(
            "{error}, raised at {}",
            ::core::panic::Location::caller(),
        );
        #[cfg(not(feature = "tracing"))]
        unsaid_error(error);

        Self::from_kind(ErrorKind::Other)
    }
}

#[cfg(feature = "wasmer")]
impl From<::wasmer::RuntimeError> for Error {
    #[inline]
    #[track_caller]
    fn from(error: ::wasmer::RuntimeError) -> Self {
        #[cfg(feature = "tracing")]
        ::tracing::warn!(
            "{error}, raised at {}",
            ::core::panic::Location::caller(),
        );
        #[cfg(not(feature = "tracing"))]
        unsaid_error(error);

        Self::from_kind(ErrorKind::Other)
    }
}

#[cfg(feature = "wasmtime")]
impl From<::wasmtime::Error> for Error {
    #[inline]
    #[track_caller]
    fn from(error: ::wasmtime::Error) -> Self {
        #[cfg(feature = "tracing")]
        ::tracing::warn!(
            "{error}, raised at {}",
            ::core::panic::Location::caller(),
        );
        #[cfg(not(feature = "tracing"))]
        unsaid_error(error);

        Self::from_kind(ErrorKind::Other)
    }
}

#[cfg(feature = "edma-tokio")]
impl From<::tokio::task::JoinError> for Error {
    #[inline]
    #[track_caller]
    fn from(error: ::tokio::task::JoinError) -> Self {
        #[cfg(feature = "tracing")]
        ::tracing::warn!(
            "{error}, raised at {}",
            ::core::panic::Location::caller(),
        );
        #[cfg(not(feature = "tracing"))]
        unsaid_error(error);

        Self::from_kind(ErrorKind::Other)
    }
}

/// Creates an [`Error`] with given `kind` and `message`.
pub macro error {
    ($kind:ident $(,)?) => {
        $crate::error::Error::from_kind(
            $crate::error::ErrorKind::$kind
        )
    },
    ($kind:ident, $err:expr $(,)?) => {
        $crate::error::Error::$kind(
            $crate::error::__core::format_args!($err)
        )
    },
    ($kind:ident, $fmt:expr, $($arg:tt)*) => {
        $crate::error::Error::$kind(
            $crate::error::__core::format_args!($fmt, $($arg)*)
        )
    },
}

/// Breaks the procedure with given [`Error`].
pub macro bail {
    ($kind:ident $(,)?) => {
        return $crate::error::__core::result::Result::Err(
            $crate::error::error!($kind)
        )
    },
    ($kind:ident, $err:expr $(,)?) => {
        return $crate::error::__core::result::Result::Err(
            $crate::error::error!($kind, $err)
        )
    },
    ($kind:ident, $fmt:expr, $($arg:tt)*) => {
        return $crate::error::__core::result::Result::Err(
            $crate::error::error!($kind, $fmt, $($arg)*)
        )
    },
}
