use alloc::{string::String, string::ToString};
use core::fmt;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error(String);

impl Error {
    #[inline]
    pub fn message(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl ::core::error::Error for Error {}

impl fmt::Display for Error {
    #[inline]
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(output)
    }
}

macro_rules! error_from {
    ($($error:path),+ $(,)?) => { $(
        impl From<$error> for Error {
            #[inline]
            fn from(error: $error) -> Self {
                Self(error.to_string())
            }
        }
    )+ };
}

error_from!(
    ::polyasm::Error,
    ::polytime_compiler::Error,
    ::polytime_runtime::Error,
    ::wasm_direct_core::error::Error,
);

pub type Result<T> = ::core::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wraps_text_and_typed_errors() {
        assert_eq!(Error::message("invalid").to_string(), "invalid");
        let error =
            ::polyasm::Error::module(::polyasm::ErrorKind::InvalidEntry);
        assert!(Error::from(error).to_string().contains("InvalidEntry"));
    }
}
