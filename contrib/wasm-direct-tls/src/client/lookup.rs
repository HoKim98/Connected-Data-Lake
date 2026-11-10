//! Name resolution over TCP DNS (RFC 7766) that a halt ends early: the
//! resolver connection, the question and both answer receives each give way
//! to the halt, and the resolver socket is closed explicitly. The question
//! and the answer parsing come from [`crate::dns`].

use alloc::vec::Vec;
use core::net::{Ipv4Addr, SocketAddr};

use wasm_direct_core::{builtins, error::bail, fd::AsRawFd, result::Result};

use crate::dns::{PORT, answer_length, first_address, nameserver, question};

use super::{Halt, close, connect_halting, recv_exact};

/// Resolves a name to one IPv4 address, or answers `Ok(None)` when `halt`
/// ends the lookup first.
pub(super) async fn resolve(
    host: &str,
    halt: &dyn Halt,
) -> Result<Option<Ipv4Addr>> {
    if let Ok(address) = host.parse::<Ipv4Addr>() {
        return Ok(Some(address));
    }
    if host.is_empty() || host.len() > 253 {
        bail!(InvalidInput, "the host name has an unusable length");
    }
    cfg_select! {
        all(feature = "std", windows) => {{
            use std::net::ToSocketAddrs;
            if halt.halted() {
                return Ok(None);
            }
            // Native hosts use Windows' active resolver configuration. Guest
            // builds retain the TCP DNS path below.
            return (host, 0)
                .to_socket_addrs()?
                .find_map(|address| match address.ip() {
                    core::net::IpAddr::V4(address) => Some(address),
                    _ => None,
                })
                .map(Some)
                .ok_or_else(|| {
                    wasm_direct_core::error::ErrorKind::HostUnreachable.into()
                });
        }}
        _ => {{
            let resolver = nameserver().await?;
            let (id, message) = question(host).await?;
            let Some(socket) =
                connect_halting(SocketAddr::from((resolver, PORT)), halt)
                    .await?
            else {
                return Ok(None);
            };
            let fd = socket.as_raw_fd();
            let answer = async {
                builtins::socket::send_exact(&message, fd).await?;
                let mut header = Vec::with_capacity(2);
                if !recv_exact(fd, &mut header, 2, Some(halt)).await? {
                    return Ok(None);
                }
                let length = answer_length(&header)?;
                let mut body = Vec::with_capacity(length);
                if !recv_exact(fd, &mut body, length, Some(halt)).await? {
                    return Ok(None);
                }
                first_address(&body, id).map(Some)
            }
            .await;
            close(socket, answer).await
        }}
    }
}
