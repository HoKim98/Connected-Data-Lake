//! A DNS client over TCP.
//!
//! `wasm-direct-core` exposes TCP only, so the guest asks the resolver over
//! TCP with the two byte length prefix of RFC 7766.

use alloc::{string::String, vec::Vec};
use core::net::{Ipv4Addr, SocketAddr};

use wasm_direct_core::{
    builtins,
    error::{bail, error},
    fd::AsRawFd,
    result::Result,
};

use crate::client::{recv_exact, send_all};

/// The resolver configuration read by every query.
const RESOLV_CONF: &str = "/etc/resolv.conf";

/// The resolver port.
pub(crate) const PORT: u16 = 53;

/// Reads the first IPv4 `nameserver` line of the resolver configuration.
pub(crate) async fn nameserver() -> Result<Ipv4Addr> {
    let bytes = crate::host::read(RESOLV_CONF).await?;
    let text = String::from_utf8(bytes)?;
    text.lines()
        .filter_map(|line| line.split_once("nameserver"))
        .filter(|(prefix, _)| prefix.trim().is_empty())
        .find_map(|(_, value)| value.trim().parse::<Ipv4Addr>().ok())
        .ok_or_else(|| error!(NotFound, "no IPv4 nameserver is configured"))
}

/// Appends a name in the label form a question takes.
fn append_name(message: &mut Vec<u8>, host: &str) -> Result<()> {
    for label in host.split('.') {
        let length = u8::try_from(label.len()).unwrap_or(u8::MAX);
        if length == 0 || length > 63 {
            bail!(InvalidInput, "the host name has an unusable label");
        }
        message.push(length);
        message.extend_from_slice(label.as_bytes());
    }
    message.push(0);
    Ok(())
}

/// Skips a name, following its compression pointers.
fn skip_name(message: &[u8], mut offset: usize) -> Result<usize> {
    loop {
        let length = *message
            .get(offset)
            .ok_or_else(|| error!(InvalidData, "the answer ended in a name"))?;
        match length {
            0 => return Ok(offset + 1),
            length if length & 0xc0 == 0xc0 => return Ok(offset + 2),
            length if length & 0xc0 == 0 => offset += 1 + usize::from(length),
            _ => bail!(InvalidData, "the answer has an unusable label"),
        }
    }
}

/// Reads a big endian `u16`.
fn u16_at(message: &[u8], offset: usize) -> Result<u16> {
    let bytes = message
        .get(offset..offset + 2)
        .ok_or_else(|| error!(InvalidData, "the answer is too short"))?;
    Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
}

/// Reads the first A record of an answer.
pub(crate) fn first_address(message: &[u8], id: u16) -> Result<Ipv4Addr> {
    if u16_at(message, 0)? != id {
        bail!(InvalidData, "the answer does not match the question");
    }
    let flags = u16_at(message, 2)?;
    if flags & 0x8000 == 0 {
        bail!(InvalidData, "the resolver did not answer");
    }
    match flags & 0x000f {
        0 => (),
        3 => bail!(NotFound, "the resolver does not know the name"),
        code => bail!(HostUnreachable, "the resolver refused with code {code}"),
    }
    let questions = u16_at(message, 4)?;
    let answers = u16_at(message, 6)?;

    let mut offset = 12;
    for _ in 0..questions {
        offset = skip_name(message, offset)? + 4;
    }
    for _ in 0..answers {
        offset = skip_name(message, offset)?;
        let kind = u16_at(message, offset)?;
        let length = usize::from(u16_at(message, offset + 8)?);
        let data = message
            .get(offset + 10..offset + 10 + length)
            .ok_or_else(|| error!(InvalidData, "the answer is truncated"))?;
        if kind == 1 && length == 4 {
            let address = Ipv4Addr::new(data[0], data[1], data[2], data[3]);
            return Ok(address);
        }
        offset += 10 + length;
    }
    bail!(NotFound, "the answer carries no address")
}

/// The resolver's answer length a reply prefix announces, inside
/// `12..=8192` bytes.
pub(crate) fn answer_length(header: &[u8]) -> Result<usize> {
    let length = usize::from(u16::from_be_bytes([header[0], header[1]]));
    if !(12..=8192).contains(&length) {
        bail!(InvalidData, "the answer has an unusable length");
    }
    Ok(length)
}

/// One A question for `host` with its two byte length prefix, and the
/// random id the answer echoes.
pub(crate) async fn question(host: &str) -> Result<(u16, Vec<u8>)> {
    let mut id = [0; 2];
    builtins::clock::fill_random(&mut id).await?;
    let id = u16::from_be_bytes(id);

    let mut message = Vec::with_capacity(64);
    message.extend_from_slice(&[0, 0]);
    message.extend_from_slice(&id.to_be_bytes());
    message.extend_from_slice(&0x0100_u16.to_be_bytes());
    message.extend_from_slice(&1_u16.to_be_bytes());
    message.extend_from_slice(&[0; 6]);
    append_name(&mut message, host)?;
    message.extend_from_slice(&1_u16.to_be_bytes());
    message.extend_from_slice(&1_u16.to_be_bytes());
    let length = u16::try_from(message.len() - 2).map_err(|_| error!(InvalidInput, "the question is too long"))?;
    message[..2].copy_from_slice(&length.to_be_bytes());
    Ok((id, message))
}

/// Asks the resolver for the addresses of a name.
async fn query(resolver: Ipv4Addr, host: &str) -> Result<Ipv4Addr> {
    let (id, message) = question(host).await?;
    let socket =
        builtins::socket::connect_tcp(SocketAddr::from((resolver, PORT)))
            .await?;
    let fd = socket.as_raw_fd();
    let answer = async {
        send_all(fd, &message).await?;
        let mut header = Vec::with_capacity(2);
        recv_exact(fd, &mut header, 2).await?;
        let length = answer_length(&header)?;
        let mut body = Vec::with_capacity(length);
        recv_exact(fd, &mut body, length).await?;
        first_address(&body, id)
    }
    .await;
    let closed = socket.close().await;
    let answer = answer?;
    closed?;
    Ok(answer)
}

/// Resolves a name to one IPv4 address.
pub async fn resolve(host: &str) -> Result<Ipv4Addr> {
    if let Ok(address) = host.parse::<Ipv4Addr>() {
        return Ok(address);
    }
    if host.is_empty() || host.len() > 253 {
        bail!(InvalidInput, "the host name has an unusable length");
    }
    query(nameserver().await?, host).await
}
