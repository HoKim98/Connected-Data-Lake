//! S3 API models shared by the gateway, the S3 services and the HTTP codecs.
//!
//! The `serde` feature derives the S3 XML field names on every model.

#![no_std]

extern crate alloc;

pub mod api;
pub mod user;
