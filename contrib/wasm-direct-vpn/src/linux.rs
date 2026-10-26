//! Linux WireGuard configuration uses generic and route Netlink messages.

use super::{Options, Peer};
use alloc::{ffi::CString, vec, vec::Vec};
use core::net::Ipv4Addr;
use wasm_direct_core::{
    builtins,
    error::{Error, ErrorKind, bail},
    fd::{AsRawFd, FromRawFd, OwnedFd},
    result::Result,
};

pub(super) struct Interface {
    index: u32,
    family: u16,
}

// 교시: "NVMe-over-WebSocket 과 FS-over-WebSocket 은 로컬 장치에 대한
// 벤치마킹 시 각각 H/W 성능과 드라이버 성능을 거의 동일하게 최대한 낼 수
// 있어야 한다." The kernel owns encrypted packet transmission and queues.
impl Interface {
    pub(super) async fn open(
        name: &str,
        key: &[u8; 32],
        port: u16,
        address: Ipv4Addr,
        options: Options,
    ) -> Result<(Self, [u8; 32], u16)> {
        let name = CString::new(name).map_err(|_| ErrorKind::InvalidInput)?;
        if name.as_bytes().len() >= 16 {
            bail!(InvalidInput, "interface name exceeds Linux IFNAMSIZ")
        }
        let mut message = vec![0; 16];
        attribute(&mut message, 3, name.as_bytes_with_nul());
        let mut kind = Vec::new();
        attribute(&mut kind, 1, b"wireguard\0");
        attribute(&mut message, 18 | 0x8000, &kind);
        match exchange(libc::NETLINK_ROUTE, 16, 0x600, &message).await {
            Ok(_) => (),
            Err(error) if *error.kind() == ErrorKind::AlreadyExists => (),
            Err(error) => return Err(error),
        }
        // SAFETY: The NUL-terminated interface name remains live for this
        // query.
        let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
        if index == 0 {
            return Err(Error::last_os_error());
        }
        let mut query = vec![3, 1, 0, 0];
        attribute(&mut query, 2, b"wireguard\0");
        let replies = exchange(libc::NETLINK_GENERIC, 16, 0, &query).await?;
        let family = replies
            .iter()
            .find_map(|(_, body)| {
                attributes(body.get(4..)?).find_map(|(kind, value)| {
                    (kind == 1 && value.len() == 2)
                        .then(|| u16::from_ne_bytes([value[0], value[1]]))
                })
            })
            .ok_or(ErrorKind::InvalidData)?;
        let native = Self { index, family };
        let result = async {
            let mut message = native.device(1);
            attribute(&mut message, 3, key);
            attribute(&mut message, 6, &port.to_ne_bytes());
            exchange(libc::NETLINK_GENERIC, family, 0, &message).await?;
            let mut message = link(index);
            message[8..12].copy_from_slice(&1u32.to_ne_bytes());
            message[12..16].copy_from_slice(&1u32.to_ne_bytes());
            attribute(&mut message, 4, &options.mtu.to_ne_bytes());
            exchange(libc::NETLINK_ROUTE, 16, 0, &message).await?;
            let mut message = vec![libc::AF_INET as u8, 32, 0, 0];
            message.extend_from_slice(&index.to_ne_bytes());
            attribute(&mut message, 1, &address.octets());
            attribute(&mut message, 2, &address.octets());
            match exchange(libc::NETLINK_ROUTE, 20, 0x600, &message).await {
                Ok(_) => (),
                Err(error) if *error.kind() == ErrorKind::AlreadyExists => (),
                Err(error) => return Err(error),
            }
            // 교시: "VPN 명세를 준수하라."
            // WG_CMD_GET_DEVICE returns a multipart dump ending in NLMSG_DONE.
            let replies = exchange(
                libc::NETLINK_GENERIC,
                family,
                libc::NLM_F_DUMP as u16,
                &native.device(0),
            )
            .await?;
            let mut public_key = None;
            let mut actual_port = None;
            for (_, message) in replies {
                for (kind, value) in
                    attributes(message.get(4..).ok_or(ErrorKind::InvalidData)?)
                {
                    if kind == 4 {
                        public_key = value.try_into().ok()
                    }
                    if kind == 6 && value.len() == 2 {
                        actual_port =
                            Some(u16::from_ne_bytes([value[0], value[1]]))
                    }
                }
            }
            Ok((
                public_key.ok_or(ErrorKind::InvalidData)?,
                actual_port.ok_or(ErrorKind::InvalidData)?,
            ))
        }
        .await;
        match result {
            Ok((key, port)) => Ok((native, key, port)),
            Err(error) => {
                let _ = native.close().await;
                Err(error)
            }
        }
    }

    fn device(&self, command: u8) -> Vec<u8> {
        let mut message = vec![command, 1, 0, 0];
        attribute(&mut message, 1, &self.index.to_ne_bytes());
        message
    }

    // 교시: "반드시 홀펀칭해 고성능 VPN 을 뚫어 사용하라고 했다."
    pub(super) async fn connect(
        &self,
        peer: &Peer,
        options: Options,
    ) -> Result<()> {
        let mut message = self.device(1);
        let mut values = Vec::new();
        attribute(&mut values, 1, &peer.public_key);
        attribute(&mut values, 2, &options.preshared_key.unwrap_or([0; 32]));
        attribute(&mut values, 3, &2u32.to_ne_bytes());
        let mut endpoint = [0; 16];
        endpoint[..2].copy_from_slice(&(libc::AF_INET as u16).to_ne_bytes());
        endpoint[2..4].copy_from_slice(&peer.endpoint.port().to_be_bytes());
        endpoint[4..8].copy_from_slice(&peer.endpoint.ip().octets());
        attribute(&mut values, 4, &endpoint);
        attribute(&mut values, 5, &options.keepalive.to_ne_bytes());
        let mut address = Vec::new();
        attribute(&mut address, 1, &(libc::AF_INET as u16).to_ne_bytes());
        attribute(&mut address, 2, &peer.address.octets());
        attribute(&mut address, 3, &[32]);
        let mut addresses = Vec::new();
        attribute(&mut addresses, 1 | 0x8000, &address);
        attribute(&mut values, 9 | 0x8000, &addresses);
        let mut peers = Vec::new();
        attribute(&mut peers, 1 | 0x8000, &values);
        attribute(&mut message, 8 | 0x8000, &peers);
        exchange(libc::NETLINK_GENERIC, self.family, 0, &message).await?;
        let mut message =
            vec![libc::AF_INET as u8, 32, 0, 0, 254, 4, 253, 1, 0, 0, 0, 0];
        attribute(&mut message, 1, &peer.address.octets());
        attribute(&mut message, 4, &self.index.to_ne_bytes());
        exchange(libc::NETLINK_ROUTE, 24, 0x500, &message).await?;
        Ok(())
    }

    // 교시: "암호화 등 각종 옵션은 모두 사용자가 선택할 수 있어야 하고"
    pub(super) async fn configure(&self, mtu: u32) -> Result<()> {
        let mut message = link(self.index);
        attribute(&mut message, 4, &mtu.to_ne_bytes());
        exchange(libc::NETLINK_ROUTE, 16, 0, &message).await?;
        Ok(())
    }

    // 교시: "VPN 명세를 준수하라." WGPEER_F_UPDATE_ONLY preserves
    // the endpoint, allowed addresses and established transport keypairs.
    pub(super) async fn configure_peer(
        &self,
        public_key: &[u8; 32],
        options: Options,
    ) -> Result<()> {
        let mut message = self.device(1);
        let mut values = Vec::new();
        attribute(&mut values, 1, public_key);
        attribute(&mut values, 2, &options.preshared_key.unwrap_or([0; 32]));
        attribute(&mut values, 3, &4u32.to_ne_bytes());
        attribute(&mut values, 5, &options.keepalive.to_ne_bytes());
        let mut peers = Vec::new();
        attribute(&mut peers, 1 | 0x8000, &values);
        attribute(&mut message, 8 | 0x8000, &peers);
        let result =
            exchange(libc::NETLINK_GENERIC, self.family, 0, &message).await;
        message.fill(0);
        peers.fill(0);
        values.fill(0);
        result?;
        Ok(())
    }

    pub(super) async fn close(self) -> Result<()> {
        exchange(libc::NETLINK_ROUTE, 17, 0, &link(self.index)).await?;
        Ok(())
    }
}

fn link(index: u32) -> Vec<u8> {
    let mut message = vec![0; 16];
    message[4..8].copy_from_slice(&index.to_ne_bytes());
    message
}

fn attribute(message: &mut Vec<u8>, kind: u16, bytes: &[u8]) {
    let length = bytes.len() + 4;
    message.extend_from_slice(&(length as u16).to_ne_bytes());
    message.extend_from_slice(&kind.to_ne_bytes());
    message.extend_from_slice(bytes);
    message.resize(message.len() + ((4 - length % 4) % 4), 0);
}

fn attributes(mut bytes: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    core::iter::from_fn(move || {
        if bytes.len() < 4 {
            return None;
        }
        let length = usize::from(u16::from_ne_bytes([bytes[0], bytes[1]]));
        let kind = u16::from_ne_bytes([bytes[2], bytes[3]]) & 0x3fff;
        if length < 4 || length > bytes.len() {
            bytes = &[];
            return None;
        }
        let value = &bytes[4..length];
        bytes = bytes.get((length + 3) & !3..).unwrap_or_default();
        Some((kind, value))
    })
}

// 교시: "항상 io-uring 엔진을 사용하라." Socket construction has no
// asynchronous operation; every Netlink request and reply uses core eDMA.
async fn exchange(
    protocol: i32,
    kind: u16,
    flags: u16,
    body: &[u8],
) -> Result<Vec<(u16, Vec<u8>)>> {
    // SAFETY: Native socket bootstrap has no pointers or borrowed buffers.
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
    // SAFETY: The newly opened socket transfers to one owned descriptor.
    let socket: OwnedFd = unsafe { FromRawFd::from_raw_fd(raw)? };
    let result = async {
        let mut address: libc::sockaddr_nl = unsafe { core::mem::zeroed() };
        address.nl_family = libc::AF_NETLINK as u16;
        // SAFETY: The complete native sockaddr names the kernel Netlink peer.
        if unsafe {
            libc::connect(
                raw,
                (&raw const address).cast(),
                core::mem::size_of_val(&address) as libc::socklen_t,
            )
        } != 0
        {
            return Err(Error::last_os_error());
        }
        let mut message = Vec::with_capacity(body.len() + 16);
        message.extend_from_slice(&((body.len() + 16) as u32).to_ne_bytes());
        message.extend_from_slice(&kind.to_ne_bytes());
        message.extend_from_slice(&(flags | 5).to_ne_bytes());
        message.extend_from_slice(&1u32.to_ne_bytes());
        message.extend_from_slice(&0u32.to_ne_bytes());
        message.extend_from_slice(body);
        builtins::socket::send_exact(message.as_slice(), socket.as_raw_fd())
            .await?;
        let mut replies = Vec::new();
        loop {
            let mut bytes = Vec::with_capacity(1 << 20);
            // 교시: "항상 io-uring 엔진을 사용하라."
            // One Netlink datagram is one completion; the capacity is not an
            // exact stream length for core's repeated receive operation.
            builtins::socket::recv(
                socket.as_raw_fd(),
                &mut bytes,
                1 << 20,
                true,
            )
            .await?;
            let mut at = 0;
            while at + 16 <= bytes.len() {
                let length =
                    u32::from_ne_bytes(bytes[at..at + 4].try_into().unwrap())
                        as usize;
                let kind = u16::from_ne_bytes(
                    bytes[at + 4..at + 6].try_into().unwrap(),
                );
                if length < 16 || at + length > bytes.len() {
                    bail!(InvalidData, "invalid Netlink message size")
                }
                let value = &bytes[at + 16..at + length];
                if kind == 2 {
                    let error = i32::from_ne_bytes(
                        value
                            .get(..4)
                            .ok_or(ErrorKind::InvalidData)?
                            .try_into()
                            .unwrap(),
                    );
                    return if error == 0 {
                        Ok(replies)
                    } else {
                        Err(Error::from_raw_os_error(-error))
                    };
                }
                if kind == 3 {
                    // 교시: "VPN 명세를 준수하라."
                    let error = i32::from_ne_bytes(
                        value
                            .get(..4)
                            .ok_or(ErrorKind::InvalidData)?
                            .try_into()
                            .unwrap(),
                    );
                    return if error == 0 {
                        Ok(replies)
                    } else {
                        Err(Error::from_raw_os_error(-error))
                    };
                }
                replies.push((kind, value.to_vec()));
                at += (length + 3) & !3;
            }
        }
    }
    .await;
    socket.close().await?;
    result
}
