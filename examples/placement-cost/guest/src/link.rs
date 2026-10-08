//! Length-prefixed frames over one TCP connection, counted in both
//! directions.
//!
//! Each frame is its length as a little-endian `u64` and its bytes. A
//! response frame opens with one tag byte. [`Traffic`] counts the bytes of
//! every frame a [`Link`] sends and receives, length prefixes included, so a
//! measurement reads what crossed the wire.

use alloc::{string::String, vec, vec::Vec};
use std::{
    io::{Read, Write},
    net::{TcpStream, ToSocketAddrs},
};

use ::serde::{Deserialize, Serialize};
use ::wasm_direct_core::{
    error::bail, primitive::U64Primitive, result::Result,
};

use crate::consts::link::{
    FRAME_LIMIT, PREFIX_BYTES, SOCKET_TIMEOUT, TAG_FAILURE,
};

/// The bytes one link sent and received.
#[derive(
    Copy,
    Clone,
    Debug,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
)]
pub struct Traffic {
    /// Bytes sent, length prefixes included.
    pub sent: u64,
    /// Bytes received, length prefixes included.
    pub received: u64,
}

impl Traffic {
    /// Adds `other` to this count.
    #[inline]
    pub const fn add(&mut self, other: Self) {
        self.sent = self.sent.saturating_add(other.sent);
        self.received = self.received.saturating_add(other.received);
    }
}

/// One TCP connection carrying frames.
#[derive(Debug)]
pub struct Link {
    stream: TcpStream,
    traffic: Traffic,
}

impl Link {
    /// Opens a link to `address`.
    pub fn connect(address: impl ToSocketAddrs) -> Result<Self> {
        Self::over(TcpStream::connect(address)?)
    }

    /// Answers the link over an accepted connection.
    pub fn over(stream: TcpStream) -> Result<Self> {
        stream.set_nodelay(true)?;
        stream.set_read_timeout(Some(SOCKET_TIMEOUT))?;
        stream.set_write_timeout(Some(SOCKET_TIMEOUT))?;
        Ok(Self {
            stream,
            traffic: Traffic::default(),
        })
    }

    /// Answers the bytes this link carried.
    #[inline]
    pub const fn traffic(&self) -> Traffic {
        self.traffic
    }

    /// Sends one frame.
    pub fn send(&mut self, bytes: &[u8]) -> Result<()> {
        if bytes.len() > FRAME_LIMIT {
            bail!(FileTooLarge, "a frame of {} bytes", bytes.len())
        }
        let length = bytes.len().to_u64();
        self.stream.write_all(&length.to_le_bytes())?;
        self.stream.write_all(bytes)?;
        self.traffic.sent = self
            .traffic
            .sent
            .saturating_add(PREFIX_BYTES)
            .saturating_add(length);
        Ok(())
    }

    /// Sends one frame of `tag` followed by `payload`.
    pub fn respond(&mut self, tag: u8, payload: &[u8]) -> Result<()> {
        let mut frame = Vec::with_capacity(payload.len().saturating_add(1));
        frame.push(tag);
        frame.extend_from_slice(payload);
        self.send(&frame)
    }

    /// Receives one frame of at most `limit` bytes.
    pub fn receive(&mut self, limit: usize) -> Result<Vec<u8>> {
        let mut length = [0; 8];
        self.stream.read_exact(&mut length)?;
        let length = u64::from_le_bytes(length);
        let Some(size) = usize::try_from(length)
            .ok()
            .filter(|&size| size <= limit.min(FRAME_LIMIT))
        else {
            bail!(FileTooLarge, "a frame of {length} bytes over {limit}")
        };
        let mut bytes = vec![0; size];
        self.stream.read_exact(&mut bytes)?;
        self.traffic.received = self
            .traffic
            .received
            .saturating_add(PREFIX_BYTES)
            .saturating_add(length);
        Ok(bytes)
    }

    /// Receives one response frame; a failure frame answers the error it
    /// carries.
    pub fn response(&mut self, limit: usize) -> Result<Response> {
        let frame = self.receive(limit)?;
        let Some(&tag) = frame.first() else {
            bail!(InvalidData, "an empty response")
        };
        if tag == TAG_FAILURE {
            let message = String::from_utf8_lossy(&frame[1..]);
            bail!(Other, "the source answers: {message}")
        }
        Ok(Response { tag, frame })
    }
}

/// One response frame: its tag and its payload.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Response {
    tag: u8,
    frame: Vec<u8>,
}

impl Response {
    /// Answers the tag.
    #[inline]
    pub const fn tag(&self) -> u8 {
        self.tag
    }

    /// Answers the payload after the tag.
    #[inline]
    pub fn payload(&self) -> &[u8] {
        self.frame.get(1..).unwrap_or_default()
    }
}

/// Reads the little-endian word at `at` of `bytes`.
pub(crate) fn word_at(bytes: &[u8], at: usize) -> Result<u64> {
    let Some(word) = bytes
        .get(at..at.saturating_add(8))
        .and_then(|word| <[u8; 8]>::try_from(word).ok())
    else {
        bail!(UnexpectedEof, "a word at {at} of {} bytes", bytes.len())
    };
    Ok(u64::from_le_bytes(word))
}
