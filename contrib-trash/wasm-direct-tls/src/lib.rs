//! An https client for guests.
//!
//! The framework gives the guest a plaintext TCP socket as its whole network
//! surface. This crate puts TLS 1.2 and 1.3 on that socket, resolves names over
//! TCP DNS, and frames HTTP/1.1 on the encrypted stream, so a guest reaches an
//! https endpoint through its own socket and eDMA interface alone. The
//! resolver configuration and the trust bundle come from host reads; the
//! same source builds for PolyASM guests and, with `std`, for the host.
#![cfg_attr(feature = "works", feature(type_alias_impl_trait))]
#![feature(decl_macro)]
#![no_std]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

mod client;
mod consts;
mod dns;
mod handshake;
mod host;
mod identity;
mod record;
mod schedule;
#[cfg(feature = "works")]
mod works;
pub mod websocket;
pub mod x25519;
mod x509;

pub use self::client::{
    Connection, Credentials, Halt, Request, Response, request, request_bounded,
    request_with_credentials, resolve,
};
