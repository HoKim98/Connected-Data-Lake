//! Linux kernel device, link, address and route events end the kept sysfs
//! reads.

mod consts;

use super::Command;
use crate::{
    discovery::Kept,
    task::{LocalJoinHandle, spawn_local},
};
use alloc::vec::Vec;
use wasm_direct_core::{
    builtins,
    error::Error,
    fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
    pipe::TypedTx,
    result::Result,
};

pub(super) struct Events {
    listeners: Vec<(RawFd, LocalJoinHandle<()>)>,
}

// 교시: "작업이 없으면 스케줄러가 CPU를 할당하지 않고"
// One kernel event names the kept reads it ends: a link or address event and a
// net uevent the route table and the interfaces (their reading renews the
// network part of the device walk), a route event the route table, a block
// uevent the block inventory, and a uevent under the trees and subsystems the
// device walk reads the device walk.
#[derive(Clone, Copy, Default)]
pub(super) struct Named {
    devices: bool,
    topology: bool,
    blocks: bool,
    interfaces: bool,
}

impl Named {
    pub(super) fn end(
        self,
        (devices, topology, blocks, interfaces, _): &mut Kept,
    ) {
        if self.devices {
            *devices = None;
        }
        if self.topology {
            *topology = None;
        }
        if self.blocks {
            *blocks = None;
        }
        if self.interfaces {
            *interfaces = None;
        }
    }

    fn read(protocol: i32, bytes: &[u8]) -> Self {
        let mut named = Self::default();
        if protocol == libc::NETLINK_ROUTE {
            let mut rest = bytes;
            while rest.len() >= consts::HEADER {
                let length =
                    u32::from_ne_bytes([rest[0], rest[1], rest[2], rest[3]])
                        as usize;
                let kind = u16::from_ne_bytes([rest[4], rest[5]]);
                named.topology = true;
                named.interfaces |= consts::LINKS.contains(&kind)
                    || consts::ADDRESSES.contains(&kind);
                rest = &rest[length
                    .next_multiple_of(4)
                    .clamp(consts::HEADER, rest.len())..];
            }
            return named;
        }
        for field in bytes.split(|byte| *byte == 0) {
            if let Some(path) = field.strip_prefix(consts::DEVPATH) {
                named.devices |=
                    consts::WALKED.iter().any(|tree| path.starts_with(tree));
            }
            if let Some(subsystem) = field.strip_prefix(consts::SUBSYSTEM) {
                named.devices |= consts::SUBSYSTEMS.contains(&subsystem);
                named.blocks |= subsystem == consts::BLOCK;
                named.topology |= subsystem == consts::NET;
                named.interfaces |= subsystem == consts::NET;
            }
        }
        named
    }
}

impl Events {
    // 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데, 작업이
    // 없으면 스케줄러가 CPU를 할당하지 않고"
    // One task per kernel Netlink family awaits its events through eDMA recv
    // and reports each one to the native owner.
    pub(super) async fn open(changed: TypedTx<Command, RawFd>) -> Result<Self> {
        let mut events = Self {
            listeners: Vec::new(),
        };
        for (protocol, groups) in consts::FAMILIES {
            match listen(protocol, groups).await {
                Ok(socket) => {
                    let fd = socket.as_raw_fd();
                    events.listeners.push((
                        fd,
                        spawn_local(watch(socket, protocol, changed)),
                    ));
                }
                Err(error) => {
                    events.close().await;
                    return Err(error);
                }
            }
        }
        Ok(events)
    }

    // The kernel acknowledges one no-op request on each socket, which ends
    // its listener at the receive it awaits.
    pub(super) async fn close(self) {
        let mut stop = Vec::with_capacity(consts::HEADER);
        stop.extend_from_slice(&(consts::HEADER as u32).to_ne_bytes());
        stop.extend_from_slice(&(libc::NLMSG_NOOP as u16).to_ne_bytes());
        stop.extend_from_slice(
            &((libc::NLM_F_REQUEST | libc::NLM_F_ACK) as u16).to_ne_bytes(),
        );
        stop.extend_from_slice(&consts::SEQUENCE.to_ne_bytes());
        stop.extend_from_slice(&0u32.to_ne_bytes());
        for (fd, _) in &self.listeners {
            let _ = builtins::socket::send_exact(stop.as_slice(), *fd).await;
        }
        for (_, listener) in self.listeners {
            listener.await;
        }
    }
}

async fn listen(protocol: i32, groups: u32) -> Result<OwnedFd> {
    // SAFETY: Netlink socket construction has no borrowed memory.
    let raw = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            protocol,
        )
    };
    if raw < 0 {
        return Err(Error::last_os_error());
    }
    // SAFETY: The new descriptor has one owner until its eDMA close.
    let socket: OwnedFd = unsafe { FromRawFd::from_raw_fd(raw)? };
    // SAFETY: Zero initializes the complete native kernel address.
    let mut address: libc::sockaddr_nl = unsafe { core::mem::zeroed() };
    address.nl_family = libc::AF_NETLINK as u16;
    address.nl_groups = groups;
    let length = core::mem::size_of_val(&address) as libc::socklen_t;
    // SAFETY: The address remains live for the native socket bootstrap.
    let bound = unsafe { libc::bind(raw, (&raw const address).cast(), length) };
    address.nl_groups = 0;
    // SAFETY: The address remains live for the native socket bootstrap.
    if bound != 0
        || unsafe { libc::connect(raw, (&raw const address).cast(), length) }
            != 0
    {
        let error = Error::last_os_error();
        let _ = socket.close().await;
        return Err(error);
    }
    Ok(socket)
}

async fn watch(
    socket: OwnedFd,
    protocol: i32,
    changed: TypedTx<Command, RawFd>,
) {
    let fd = socket.as_raw_fd();
    let alive = loop {
        let mut bytes = Vec::with_capacity(consts::DATAGRAM);
        if builtins::socket::recv(fd, &mut bytes, consts::DATAGRAM as u64, true)
            .await
            .is_err()
        {
            break false;
        }
        if stopped(&bytes) {
            break true;
        }
        let named = Named::read(protocol, &bytes);
        if (named.devices || named.topology || named.blocks || named.interfaces)
            && changed.send(Command::Changed(Some(named))).await.is_err()
        {
            break true;
        }
    };
    if !alive {
        let _ = changed.send(Command::Changed(None)).await;
    }
    let _ = socket.close().await;
}

// The kernel answers the stop request with an error message carrying zero
// and the request sequence; uevent text and route events carry neither.
fn stopped(bytes: &[u8]) -> bool {
    bytes.len() >= consts::HEADER
        && u16::from_ne_bytes([bytes[4], bytes[5]]) == libc::NLMSG_ERROR as u16
        && u32::from_ne_bytes([bytes[8], bytes[9], bytes[10], bytes[11]])
            == consts::SEQUENCE
}
