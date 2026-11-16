//! A DNS client over TCP.
//!
//! `wasm-direct-core` exposes TCP only, so the guest asks the resolver over
//! TCP with the two byte length prefix of RFC 7766.

use alloc::{string::String, vec::Vec};
use core::net::Ipv4Addr;

use wasm_direct_core::{
    builtins,
    error::{bail, error},
    result::Result,
};

pub(crate) use crate::consts::dns::PORT;
use crate::consts::dns::RESOLV_CONF;

/// Reads the first IPv4 `nameserver` line of the resolver configuration.
pub(crate) async fn nameserver() -> Result<Ipv4Addr> {
    cfg_select! {
        windows => {
            use windows_sys::Win32::NetworkManagement::IpHelper::{
                FIXED_INFO_W2KSP1, GetNetworkParams,
            };
            let mut size = 0u32;
            // SAFETY: the first call only returns the byte count; the second
            // writes into owned storage aligned to 8 bytes, retained while its
            // list is read.
            unsafe {
                GetNetworkParams(core::ptr::null_mut(), &mut size);
                let mut storage = alloc::vec![0u64; usize::try_from(size).unwrap_or(0).div_ceil(8)];
                let parameters =
                    storage.as_mut_ptr().cast::<FIXED_INFO_W2KSP1>();
                if size == 0 || GetNetworkParams(parameters, &mut size) != 0 {
                    bail!(
                        NotFound,
                        "Windows reported zero DNS server configuration"
                    );
                }
                let mut entry =
                    core::ptr::addr_of!((*parameters).DnsServerList);
                while !entry.is_null() {
                    let address = core::ffi::CStr::from_ptr(
                        (*entry).IpAddress.String.as_ptr(),
                    );
                    if let Ok(address) = address.to_str()?.parse::<Ipv4Addr>() {
                        return Ok(address);
                    }
                    entry = (*entry).Next;
                }
            }
            bail!(NotFound, "Windows reported zero IPv4 DNS servers");
        }
        _ => {
            let bytes = crate::host::read(RESOLV_CONF).await?;
            let text = String::from_utf8(bytes)?;
            text.lines()
                .filter_map(|line| line.split_once("nameserver"))
                .filter(|(prefix, _)| prefix.trim().is_empty())
                .find_map(|(_, value)| value.trim().parse::<Ipv4Addr>().ok())
                .ok_or_else(|| {
                    error!(
                        NotFound,
                        "the resolver configuration requires an IPv4 nameserver"
                    )
                })
        }
    }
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
        bail!(InvalidData, "the answer carries another question id");
    }
    let flags = u16_at(message, 2)?;
    if flags & 0x8000 == 0 {
        bail!(
            InvalidData,
            "the resolver sent a query in place of an answer"
        );
    }
    match flags & 0x000f {
        0 => (),
        3 => bail!(NotFound, "the resolver answers NXDOMAIN for the name"),
        code => bail!(HostUnreachable, "the resolver answers code {code}"),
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
    bail!(NotFound, "the answer holds zero A records")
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
    let length = u16::try_from(message.len() - 2)
        .map_err(|_| error!(InvalidInput, "the question is too long"))?;
    message[..2].copy_from_slice(&length.to_be_bytes());
    Ok((id, message))
}
