//! Bounded controller exchanges on an authenticated WebSocket connection.

use alloc::vec::Vec;
use wasm_direct_core::{
    error::{ErrorKind, bail},
    result::Result,
};
use wasm_direct_tls::websocket::{Receiver, Sender};

pub const PROTOCOL: &[u8] = b"controller-v1";
pub const REPORT: u16 = 0;
pub const EVENTS: u16 = 1;
const HEADER: usize = 8;
const PART: usize = 1 << 20;
const LIMIT: usize = 32 << 20;

pub struct Message {
    pub kind: u16,
    pub bytes: Vec<u8>,
}

pub async fn send(sender: Sender<'_>, kind: u16, bytes: &[u8]) -> Result<()> {
    if bytes.len() > LIMIT {
        bail!(InvalidInput, "controller message exceeds its bound");
    }
    // The first frame carries the operation/status, two reserved bytes,
    // the full byte count, and the first part of the existing JSON body.
    // Later frames retain the same exchange until that count is complete.
    let count = bytes.len().min(PART);
    let mut first = Vec::with_capacity(HEADER + count);
    first.extend_from_slice(&kind.to_le_bytes());
    first.extend_from_slice(&[0; 2]);
    first.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    first.extend_from_slice(&bytes[..count]);
    sender.send(false, &first).await?;
    for part in bytes[count..].chunks(PART) {
        sender.send(false, part).await?;
    }
    Ok(())
}

pub async fn receive(receiver: &mut Receiver<'_>) -> Result<Option<Message>> {
    let Some(first) = receiver.recv_limit(HEADER + PART).await? else {
        return Ok(None);
    };
    if first.text || first.bytes.len() < HEADER || first.bytes[2..4] != [0; 2] {
        bail!(InvalidData, "invalid controller message header");
    }
    let kind = u16::from_le_bytes([first.bytes[0], first.bytes[1]]);
    let length = u32::from_le_bytes([
        first.bytes[4],
        first.bytes[5],
        first.bytes[6],
        first.bytes[7],
    ]) as usize;
    if length > LIMIT || first.bytes.len() - HEADER > length {
        bail!(InvalidData, "invalid controller message length");
    }
    let mut bytes = Vec::with_capacity(length);
    bytes.extend_from_slice(&first.bytes[HEADER..]);
    while bytes.len() < length {
        let part = receiver
            .recv_limit((length - bytes.len()).min(PART))
            .await?
            .ok_or(ErrorKind::UnexpectedEof)?;
        if part.text || part.bytes.is_empty() {
            bail!(InvalidData, "invalid controller message part");
        }
        bytes.extend_from_slice(&part.bytes);
    }
    Ok(Some(Message { kind, bytes }))
}

pub fn status(kind: &ErrorKind) -> u16 {
    match kind {
        ErrorKind::PermissionDenied => 401,
        ErrorKind::AlreadyExists | ErrorKind::WouldBlock => 409,
        ErrorKind::NotFound => 404,
        ErrorKind::InvalidData | ErrorKind::InvalidInput => 400,
        ErrorKind::TimedOut => 504,
        _ => 500,
    }
}
