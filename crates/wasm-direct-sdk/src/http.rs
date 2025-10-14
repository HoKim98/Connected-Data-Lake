
#[cfg(feature = "serde-urlencoded")]
use serde::de::DeserializeOwned;
#[cfg(feature = "serde-urlencoded")]
use wasm_direct_bindgen_sdk::bindings::core::error::{Error, ErrorKind, IoErrorKind};
use wasm_direct_bindgen_sdk::bindings::proto::http::Request;

pub trait RequestExt {
    #[cfg(feature = "serde-urlencoded")]
    fn query<T>(&self) -> Result<T, Error>
    where
        T: DeserializeOwned;
}

impl RequestExt for Request {
    #[cfg(feature = "serde-urlencoded")]
    fn query<T>(&self) -> Result<T, Error>
    where
        T: DeserializeOwned,
    {
        let input = self.query_string().unwrap_or_default();
        ::serde_urlencoded::from_str(&input).map_err(|error| {
            let kind = ErrorKind::Io(IoErrorKind::InvalidInput);
            let message = Some(::std::format!("Invalid query: {error}"));
            Error { kind, message }
        })
    }
}
