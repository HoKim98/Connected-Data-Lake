//! The connection one served request arrives on.
//!
//! # What the gateway hands this container
//!
//! `crates/wasm-direct/src/gateway.rs` enters the record `rpc::http` with one
//! parameter: the address of a `wasm_direct_http::LazyHttpHandle<T>`, where
//! `T` is the container's own pointer width. On the PolyASM lane the gateway
//! allocates that object inside this guest's heap with `alloc_uninit`, writes
//! `LazyHttpHandle::default()` into it once, and before every request copies
//! the server's parsed exchange into it with `clone_from`. On the native lane
//! the gateway hands the record a `wasm_direct_http::HttpHandle`, which is a
//! `&'static mut` to the server's own exchange. Both are one address of one
//! object of the same shape, so this module reads that shape and the record
//! takes its parameter as `usize`.
//!
//! # The shape at that address
//!
//! `LazyHttpHandle<T>` is `#[repr(transparent)]` over the private
//! `HttpState<T, Http1Spec<T>>` of `crates/wasm-direct-http/src/lib.rs`, laid
//! out `#[repr(C)]`:
//!
//! | Field | Type | What it carries |
//! | --- | --- | --- |
//! | `buf.slice` | `[u8; 65536]` | every byte the server received for this exchange |
//! | `buf.len` | `T` | how many of those bytes are filled |
//! | `fd` | `i32` | the socket the exchange rides, `-1` once broken |
//! | `spec.headers` | `[{ {T,T}, {T,T} }; 128]` | name and value spans into `buf.slice` |
//! | `spec.headers_length` | `T` | headers the parse recorded |
//! | `spec.content_length` | `u64` | the `content-length` the request declared |
//! | `spec.host` | `{T,T}` | a span into `buf.slice` |
//! | `spec.path` | `{T,T}` | a span into `buf.slice` |
//! | `spec.method` | `u8` | the method the parse read |
//! | `spec.scheme` | `u8` | the scheme the parse read |
//! | `spec.version` | `u8` | the HTTP version the parse read |
//! | `spec.chunk_mode` | `{bool}` | whether the body is chunk-framed |
//! | `spec.payload_offset` | `T` | where the body begins inside `buf.slice` |
//! | `spec.payload_used` | `u64` | body bytes already consumed |
//!
//! `HttpState` carries two number formatters after `spec`; a reader that stops
//! at `spec` reads every offset above, because `#[repr(C)]` places a field
//! from the fields before it alone. [`State`] therefore mirrors the prefix and
//! nothing further, with the same field types in the same order, so this
//! container's own target rules lay it out exactly as the crate that wrote it
//! laid out the object.
//!
//! # What a record must read and write
//!
//! The server has already received the head and whatever body bytes arrived
//! with it: they stand in `buf.slice[payload_offset..buf.len]`. The rest of
//! the body, `content_length - payload_used` bytes, is still in the socket and
//! is read through `wasm_direct_core::builtins::socket::recv`. Nothing renders
//! a reply for this record: the record writes the whole HTTP/1.1 response,
//! status line and headers and body, onto `fd` through
//! `wasm_direct_core::builtins::socket::send_exact`, and answers `Ok`. The
//! server then parses the next request off the same descriptor, so a response
//! carrying an exact `content-length` leaves the connection usable and a body
//! left unread in the socket would be parsed as the next request. This module
//! consumes the declared body on every path, including the refused ones.

use alloc::vec::Vec;
use core::{mem::offset_of, ptr};

use wasm_direct_core::{builtins, fd::RawFd};

use crate::serving::Refusal;

/// Bytes one parsed exchange buffers, which is `CHUNK_SIZE` of
/// `crates/wasm-direct-http/src/lib.rs`.
const BUFFER: usize = 1 << 16;

/// Headers one parse records, which is `MAX_HEADERS` of
/// `crates/wasm-direct-http/src/lib.rs`.
const HEADERS: usize = 128;

/// Bytes one request body occupies at most.
///
/// A body is read into this container's own heap, and `content_length` is the
/// peer's number, so the bound is stated here rather than trusted from the
/// wire. A request that declares more is refused before a byte is reserved.
pub const MAX_BODY: usize = 1 << 20;

/// The descriptor value a broken connection carries.
const BROKEN: RawFd = -1;

/// One span into the exchange buffer.
#[derive(Copy, Clone)]
#[repr(C)]
struct Span {
    ptr: usize,
    len: usize,
}

/// One recorded header, as two spans into the exchange buffer.
#[derive(Copy, Clone)]
#[repr(C)]
struct Header {
    name: Span,
    value: Span,
}

/// The bytes one exchange received and how many of them are filled.
#[repr(C)]
struct Buffer {
    slice: [u8; BUFFER],
    len: usize,
}

/// Whether the body is chunk-framed.
#[derive(Copy, Clone)]
#[repr(C)]
struct Framing {
    chunked: bool,
}

/// What the HTTP/1.1 parse recorded about one exchange.
#[repr(C)]
struct Exchange {
    headers: [Header; HEADERS],
    headers_length: usize,
    content_length: u64,
    host: Span,
    path: Span,
    method: u8,
    scheme: u8,
    version: u8,
    chunked: Framing,
    payload_offset: usize,
    payload_used: u64,
}

/// The prefix of `HttpState` every offset above is read from.
#[repr(C)]
struct State {
    buf: Buffer,
    fd: RawFd,
    exchange: Exchange,
}

/// One connection a served request arrives on.
pub struct Connection {
    state: *mut State,
}

impl Connection {
    /// The connection standing at the address the gateway entered this record
    /// with, and nothing where that address is null.
    ///
    /// # Safety
    ///
    /// `address` is the value the host passed as this record's one parameter,
    /// which is the address of a `LazyHttpHandle` the host initialised and
    /// keeps alive for the whole call.
    #[inline]
    pub const unsafe fn open(address: usize) -> Option<Self> {
        if address == 0 {
            return None;
        }
        Some(Self {
            state: ptr::with_exposed_provenance_mut(address),
        })
    }

    /// The socket this exchange rides.
    #[inline]
    pub fn descriptor(&self) -> RawFd {
        // SAFETY: `open` refused a null address, and the host keeps the
        // object alive for the whole call.
        unsafe { (*self.state).fd }
    }

    /// The path the request named, as the parse recorded it.
    ///
    /// The span is an offset into the exchange buffer, so a span whose end
    /// runs past the filled bytes answers nothing rather than reading further.
    pub fn path(&self) -> Option<&str> {
        // SAFETY: `open` refused a null address, and the host keeps the
        // object alive for the whole call.
        let state = unsafe { &*self.state };
        let start = state.exchange.path.ptr;
        let end = start.checked_add(state.exchange.path.len)?;
        if start == 0 || end > state.buf.len || state.buf.len > BUFFER {
            return None;
        }
        core::str::from_utf8(state.buf.slice.get(start..end)?).ok()
    }

    /// The whole request body, refusals and all.
    ///
    /// The cached bytes are taken from the exchange buffer first, exactly as
    /// `HttpState::take_payload` takes them, and the declared remainder is
    /// read off the socket. A chunk-framed body is refused rather than
    /// half-read, because the framing belongs to the crate that parsed the
    /// head and this container answers what it can read whole.
    pub async fn body(&mut self) -> Result<Vec<u8>, Refusal> {
        // SAFETY: `open` refused a null address, and the host keeps the
        // object alive for the whole call. Nothing else holds this object
        // while this record runs.
        let state = unsafe { &mut *self.state };
        if state.fd == BROKEN {
            return Err(Refusal::ConnectionBroken);
        }
        if state.exchange.chunked.chunked {
            return Err(Refusal::BodyUnreadable);
        }
        let declared = usize::try_from(state.exchange.content_length)
            .unwrap_or(usize::MAX);
        if declared > MAX_BODY {
            return Err(Refusal::BodyTooLarge);
        }
        let offset = state.exchange.payload_offset;
        let filled = state.buf.len;
        if offset > filled || filled > BUFFER {
            return Err(Refusal::BodyUnreadable);
        }
        let cached = state
            .buf
            .slice
            .get(offset..filled)
            .ok_or(Refusal::BodyUnreadable)?;
        let mut body = Vec::new();
        if body.try_reserve_exact(declared.max(cached.len())).is_err() {
            return Err(Refusal::BodyTooLarge);
        }
        body.extend_from_slice(cached);
        let taken = u64::try_from(cached.len()).unwrap_or(u64::MAX);
        state.buf.len = offset;
        state.exchange.payload_used =
            state.exchange.payload_used.saturating_add(taken);
        let remaining = state
            .exchange
            .content_length
            .saturating_sub(state.exchange.payload_used);
        if remaining == 0 {
            return Ok(body);
        }
        let read = match builtins::socket::recv(
            state.fd, &mut body, remaining, false,
        )
        .await
        {
            Ok(read) => read,
            Err(_) => {
                state.fd = BROKEN;
                return Err(Refusal::BodyUnreadable);
            }
        };
        if read < remaining {
            state.fd = BROKEN;
            return Err(Refusal::BodyUnreadable);
        }
        state.exchange.payload_used =
            state.exchange.payload_used.saturating_add(read);
        Ok(body)
    }

    /// Writes one whole HTTP/1.1 response onto this connection.
    ///
    /// The record renders the wire form itself, because the type that renders
    /// one on the host side is private to `wasm-direct-http` and this
    /// container holds `wasm-direct-core` alone.
    pub async fn answer(&mut self, wire: &[u8]) -> Result<(), Refusal> {
        // SAFETY: `open` refused a null address, and the host keeps the
        // object alive for the whole call.
        let state = unsafe { &mut *self.state };
        if state.fd == BROKEN {
            return Err(Refusal::ConnectionBroken);
        }
        match builtins::socket::send_exact(wire, state.fd).await {
            Ok(()) => Ok(()),
            Err(_) => {
                state.fd = BROKEN;
                Err(Refusal::ConnectionBroken)
            }
        }
    }
}

/// The mirror places every field where the crate that wrote the object
/// places it.
///
/// This is read at compile time and on every target this container is built
/// for, because that is where the question lives: the host lays the object
/// out under its own rules and this container reads it under its own, and a
/// target whose `u64` alignment differed would move both the same way only if
/// the field list is the same field list. Stating the offsets as numbers
/// would answer for one target; stating them as the sums of the fields before
/// them answers for every target that compiles this.
const _: () = {
    assert!(offset_of!(Buffer, slice) == 0);
    assert!(offset_of!(Buffer, len) == BUFFER);
    assert!(size_of::<Span>() == 2 * size_of::<usize>());
    assert!(size_of::<Header>() == 2 * size_of::<Span>());
    assert!(offset_of!(State, buf) == 0);
    assert!(offset_of!(State, fd) == size_of::<Buffer>());
    assert!(offset_of!(State, exchange) >= size_of::<Buffer>() + 4);
    assert!(offset_of!(State, exchange) % align_of::<Exchange>() == 0);
    assert!(offset_of!(Exchange, headers) == 0);
    assert!(
        offset_of!(Exchange, headers_length) == HEADERS * size_of::<Header>()
    );
    assert!(
        offset_of!(Exchange, content_length)
            >= offset_of!(Exchange, headers_length) + size_of::<usize>()
    );
    assert!(offset_of!(Exchange, host) < offset_of!(Exchange, path));
    assert!(offset_of!(Exchange, path) < offset_of!(Exchange, method));
    assert!(offset_of!(Exchange, method) + 1 == offset_of!(Exchange, scheme));
    assert!(offset_of!(Exchange, scheme) + 1 == offset_of!(Exchange, version));
    assert!(offset_of!(Exchange, version) + 1 == offset_of!(Exchange, chunked));
    assert!(
        offset_of!(Exchange, payload_offset)
            < offset_of!(Exchange, payload_used)
    );
};
