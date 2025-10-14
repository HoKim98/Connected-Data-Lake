use core::fmt;

use crate::bindings::{
    core::error::{ErrorKind, IoErrorKind},
    proto::http::{Method, StatusCode},
};

impl fmt::Display for Method {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.as_str().fmt(f)
    }
}

impl Method {
    pub const fn as_str(&self) -> &str {
        match self {
            Method::Delete => "DELETE",
            Method::Get => "GET",
            Method::Head => "HEAD",
            Method::Options => "OPTIONS",
            Method::Patch => "PATCH",
            Method::Post => "POST",
            Method::Put => "PUT",
        }
    }
}

impl const From<StatusCode> for u32 {
    #[inline]
    fn from(value: StatusCode) -> Self {
        match value {
            StatusCode::Ok => 200,
            StatusCode::Empty => 204,
            StatusCode::BadRequest => 400,
            StatusCode::Unauthorized => 401,
            StatusCode::Forbidden => 403,
            StatusCode::NotFound => 404,
            StatusCode::Conflict => 409,
            StatusCode::ContentTooLarge => 413,
            StatusCode::TooManyRequests => 429,
            StatusCode::InternalServerError => 500,
            StatusCode::NotImplemented => 501,
            StatusCode::BadGateway => 502,
            StatusCode::GatewayTimeout => 504,
            StatusCode::InsufficientStorage => 507,
            StatusCode::LoopDetected => 508,
        }
    }
}

impl const From<IoErrorKind> for StatusCode {
    #[inline]
    fn from(value: IoErrorKind) -> Self {
        match value {
            IoErrorKind::NotFound => StatusCode::NotFound,
            IoErrorKind::PermissionDenied => StatusCode::Forbidden,
            IoErrorKind::ConnectionRefused => StatusCode::Forbidden,
            IoErrorKind::ConnectionReset => StatusCode::InternalServerError,
            IoErrorKind::HostUnreachable => StatusCode::BadGateway,
            IoErrorKind::NetworkUnreachable => StatusCode::BadGateway,
            IoErrorKind::ConnectionAborted => StatusCode::BadGateway,
            IoErrorKind::NotConnected => StatusCode::BadGateway,
            IoErrorKind::AddrInUse => StatusCode::BadGateway,
            IoErrorKind::AddrNotAvailable => StatusCode::BadGateway,
            IoErrorKind::NetworkDown => StatusCode::BadGateway,
            IoErrorKind::BrokenPipe => StatusCode::InternalServerError,
            IoErrorKind::AlreadyExists => StatusCode::BadRequest,
            IoErrorKind::WouldBlock => StatusCode::InternalServerError,
            IoErrorKind::NotADirectory => StatusCode::BadRequest,
            IoErrorKind::IsADirectory => StatusCode::BadRequest,
            IoErrorKind::DirectoryNotEmpty => StatusCode::BadRequest,
            IoErrorKind::ReadOnlyFilesystem => StatusCode::BadRequest,
            IoErrorKind::FilesystemLoop => StatusCode::LoopDetected,
            IoErrorKind::StaleNetworkFileHandle => StatusCode::InternalServerError,
            IoErrorKind::InvalidInput => StatusCode::BadRequest,
            IoErrorKind::InvalidData => StatusCode::BadRequest,
            IoErrorKind::TimedOut => StatusCode::GatewayTimeout,
            IoErrorKind::WriteZero => StatusCode::BadRequest,
            IoErrorKind::StorageFull => StatusCode::InsufficientStorage,
            IoErrorKind::NotSeekable => StatusCode::InternalServerError,
            IoErrorKind::QuotaExceeded => StatusCode::TooManyRequests,
            IoErrorKind::FileTooLarge => StatusCode::ContentTooLarge,
            IoErrorKind::ResourceBusy => StatusCode::Conflict,
            IoErrorKind::ExecutableFileBusy => StatusCode::Conflict,
            IoErrorKind::Deadlock => StatusCode::LoopDetected,
            IoErrorKind::CrossesDevices => StatusCode::InternalServerError,
            IoErrorKind::TooManyLinks => StatusCode::InsufficientStorage,
            IoErrorKind::InvalidFilename => StatusCode::BadRequest,
            IoErrorKind::ArgumentListTooLong => StatusCode::BadRequest,
            IoErrorKind::Interrupted => StatusCode::InternalServerError,
            IoErrorKind::Unsupported => StatusCode::NotImplemented,
            IoErrorKind::UnexpectedEof => StatusCode::InternalServerError,
            IoErrorKind::OutOfMemory => StatusCode::InternalServerError,
            IoErrorKind::Other => StatusCode::InternalServerError,
        }
    }
}

impl const From<ErrorKind> for StatusCode {
    #[inline]
    fn from(value: ErrorKind) -> Self {
        match value {
            ErrorKind::Io(error) => error.into(),
            ErrorKind::Http(error) => error,
        }
    }
}
