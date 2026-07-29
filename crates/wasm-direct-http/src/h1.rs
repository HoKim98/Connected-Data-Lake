use core::mem;

use wasm_direct_core::primitive::Primitive;

use crate::{
    DEFAULT_HOST, HttpBuf, HttpBufSlice, HttpHeader, HttpMethod, HttpScheme,
    HttpTransferEncoding, HttpVersion, MAX_HEADERS,
};

/// A simple HTTP/1.1 state specification.
#[derive(Debug)]
#[repr(C)]
pub struct Http1Spec<T = usize> {
    // headers
    pub(crate) headers: [HttpHeader<T>; MAX_HEADERS],
    pub(crate) headers_length: T,
    pub(crate) content_length: u64,
    pub(crate) host: HttpBufSlice<T>,
    pub(crate) path: HttpBufSlice<T>,
    // metadata
    pub(crate) method: HttpMethod,
    pub(crate) scheme: HttpScheme,
    pub(crate) version: HttpVersion,
    // body
    pub(crate) chunk_mode: HttpTransferEncoding,
    pub(crate) payload_offset: T,
    pub(crate) payload_used: u64,
}

const impl<T> Default for Http1Spec<T>
where
    T: [const] Primitive,
{
    #[inline]
    fn default() -> Self {
        Self {
            // headers
            headers: unsafe { mem::MaybeUninit::zeroed().assume_init() },
            headers_length: T::ZERO,
            content_length: 0,
            host: Default::default(),
            path: Default::default(),
            // metadata
            method: Default::default(),
            scheme: Default::default(),
            version: Default::default(),
            // body
            chunk_mode: Default::default(),
            payload_offset: T::ZERO,
            payload_used: 0,
        }
    }
}

impl<T> Http1Spec<T> {
    /// Returns a `content-length` header value.
    #[inline]
    pub(crate) const fn content_length(&self) -> u64 {
        self.content_length
    }

    /// Returns an HTTP host.
    #[inline]
    pub(crate) const fn host<'a>(&self, buf: &'a HttpBuf<T>) -> &'a str
    where
        T: [const] Primitive,
    {
        // SAFETY: The host data must be valid ASCII-US.
        let s = unsafe { self.host.get_str(buf) };
        s.unwrap_or(DEFAULT_HOST)
    }

    /// Returns a path, including the query string.
    #[inline]
    pub(crate) const fn path<'a>(&self, buf: &'a HttpBuf<T>) -> &'a str
    where
        T: [const] Primitive,
    {
        // SAFETY: The path data must be valid ASCII-US.
        let s = unsafe { self.path.get_str(buf) };
        s.unwrap_or_default()
    }

    #[inline]
    pub(crate) const fn payload_remaining(&self) -> u64 {
        self.content_length().saturating_sub(self.payload_used())
    }

    #[inline]
    const fn payload_used(&self) -> u64 {
        self.payload_used
    }
}
