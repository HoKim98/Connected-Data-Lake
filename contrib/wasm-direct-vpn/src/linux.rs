//! Linux WireGuard configuration uses generic and route Netlink messages.

mod namespace;

use super::{Options, Peer};
use crate::consts::linux::*;
use alloc::{ffi::CString, vec, vec::Vec};
use core::ffi::CStr;
use core::net::Ipv4Addr;
use namespace::Namespace;
use wasm_direct_core::{
    builtins,
    error::{Error, ErrorKind, bail},
    fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
    result::Result,
};

pub(super) struct Interface {
    index: u32,
    host_index: u32,
    inner_index: u32,
    family: u16,
    namespace: Namespace,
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
        let namespace = Namespace::open().await?;
        // 교시: "VPN 설정은 컨트롤러 종료나 재부팅 혹은 컨테이너
        // 재시작 시 휘발되도록 보장되어야 한다."
        // The source Netlink socket supplies WireGuard's UDP namespace.
        // Its device belongs to the descriptor-owned namespace at creation.
        let mut message = vec![0; LINK_INFO_BYTES];
        attribute(&mut message, LINK_NAME, INNER_WIREGUARD.to_bytes_with_nul());
        attribute(
            &mut message,
            LINK_NETNS_FD,
            &(namespace.descriptor.as_raw_fd() as i32).to_ne_bytes(),
        );
        let mut kind = Vec::new();
        attribute(&mut kind, INFO_KIND, b"wireguard\0");
        attribute(&mut message, LINK_INFO | NESTED, &kind);
        exchange(libc::NETLINK_ROUTE, 16, CREATE_EXCLUSIVE, &message).await?;
        let index = namespace_index(&namespace, INNER_WIREGUARD).await?;
        let mut peer = vec![0; LINK_INFO_BYTES];
        attribute(&mut peer, LINK_NAME, INNER_LINK.to_bytes_with_nul());
        attribute(
            &mut peer,
            LINK_NETNS_FD,
            &(namespace.descriptor.as_raw_fd() as i32).to_ne_bytes(),
        );
        let mut data = Vec::new();
        attribute(&mut data, VETH_PEER | NESTED, &peer);
        let mut info = Vec::new();
        attribute(&mut info, INFO_KIND, b"veth\0");
        attribute(&mut info, INFO_DATA | NESTED, &data);
        let mut message = vec![0; LINK_INFO_BYTES];
        attribute(&mut message, LINK_NAME, name.as_bytes_with_nul());
        attribute(&mut message, LINK_INFO | NESTED, &info);
        exchange(libc::NETLINK_ROUTE, 16, CREATE_EXCLUSIVE, &message).await?;
        let host_index = self::host_index(&name).await?;
        let inner_index = namespace_index(&namespace, INNER_LINK).await?;
        let family = self::family(&namespace).await?;
        let native = Self {
            index,
            host_index,
            inner_index,
            family,
            namespace,
        };
        let result = async {
            let mut message = native.device(1);
            attribute(&mut message, 3, key);
            attribute(&mut message, 6, &port.to_ne_bytes());
            native.namespace.generic(family, 0, &message).await?;
            for index in [index, inner_index] {
                native
                    .namespace
                    .route(16, 0, &up(index, options.mtu))
                    .await?;
            }
            exchange(libc::NETLINK_ROUTE, 16, 0, &up(host_index, options.mtu))
                .await?;
            native
                .namespace
                .route(
                    20,
                    CREATE_EXCLUSIVE,
                    &address_message(inner_index, GATEWAY),
                )
                .await?;
            native
                .namespace
                .route(24, CREATE_EXCLUSIVE, &route(inner_index, address, None))
                .await?;
            exchange(
                libc::NETLINK_ROUTE,
                20,
                CREATE_EXCLUSIVE,
                &address_message(host_index, address),
            )
            .await?;
            native.state().await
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

    // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지
    // 않게 하는 것을 포함한다."
    // The successor takes the predecessor's namespace with its WireGuard
    // device, key, port, peers, addresses and routes as they stand.
    pub(super) fn hold(path: &str) -> Result<i32> {
        let path = CString::new(path).map_err(|_| ErrorKind::InvalidInput)?;
        Namespace::hold(&path)
    }

    pub(super) async fn adopt(
        name: &str,
        held: i32,
    ) -> Result<(Self, [u8; 32], u16)> {
        let name = CString::new(name).map_err(|_| ErrorKind::InvalidInput)?;
        let namespace = Namespace::adopt(held).await?;
        let adopted = async {
            Ok((
                namespace_index(&namespace, INNER_WIREGUARD).await?,
                self::host_index(&name).await?,
                namespace_index(&namespace, INNER_LINK).await?,
                self::family(&namespace).await?,
            ))
        }
        .await;
        let (index, host_index, inner_index, family) = match adopted {
            Ok(indices) => indices,
            Err(error) => {
                let _ = namespace.close().await;
                return Err(error);
            }
        };
        let native = Self {
            index,
            host_index,
            inner_index,
            family,
            namespace,
        };
        match native.state().await {
            Ok((key, port)) => Ok((native, key, port)),
            Err(error) => {
                let _ = native.namespace.close().await;
                Err(error)
            }
        }
    }

    // 교시: "VPN 명세를 준수하라."
    // WG_CMD_GET_DEVICE returns a multipart dump ending in NLMSG_DONE.
    async fn state(&self) -> Result<([u8; 32], u16)> {
        let replies = self
            .namespace
            .generic(self.family, libc::NLM_F_DUMP as u16, &self.device(0))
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
                    actual_port = Some(u16::from_ne_bytes([value[0], value[1]]))
                }
            }
        }
        Ok((
            public_key.ok_or(ErrorKind::InvalidData)?,
            actual_port.ok_or(ErrorKind::InvalidData)?,
        ))
    }

    // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지
    // 않게 하는 것을 포함한다."
    // The namespace descriptor a successor opens through procfs.
    pub(super) fn namespace(&self) -> RawFd {
        self.namespace.descriptor.as_raw_fd()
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
        self.namespace.generic(self.family, 0, &message).await?;
        self.namespace
            .route(24, CREATE_REPLACE, &route(self.index, peer.address, None))
            .await?;
        exchange(
            libc::NETLINK_ROUTE,
            24,
            CREATE_REPLACE,
            &route(self.host_index, peer.address, Some(GATEWAY)),
        )
        .await?;
        Ok(())
    }

    // 교시: "암호화 등 각종 옵션은 모두 사용자가 선택할 수 있어야 하고"
    pub(super) async fn configure(&self, mtu: u32) -> Result<()> {
        for index in [self.index, self.inner_index] {
            self.namespace.route(16, 0, &up(index, mtu)).await?;
        }
        exchange(libc::NETLINK_ROUTE, 16, 0, &up(self.host_index, mtu)).await?;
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
        let result = self.namespace.generic(self.family, 0, &message).await;
        message.fill(0);
        peers.fill(0);
        values.fill(0);
        result?;
        Ok(())
    }

    pub(super) async fn close(self) -> Result<()> {
        let removed =
            self.namespace.route(17, 0, &link(self.inner_index)).await;
        let wireguard = self.namespace.route(17, 0, &link(self.index)).await;
        let closed = self.namespace.close().await;
        removed.and(wireguard).map(|_| ()).and(closed)
    }

    // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지
    // 않게 하는 것을 포함한다."
    // A handed tunnel keeps its devices for the successor that holds the
    // namespace; this resident releases its descriptors alone.
    pub(super) async fn leave(self) -> Result<()> {
        self.namespace.close().await
    }
}

async fn family(namespace: &Namespace) -> Result<u16> {
    let mut query = vec![3, 1, 0, 0];
    attribute(&mut query, 2, b"wireguard\0");
    let replies = namespace.generic(16, 0, &query).await?;
    replies
        .iter()
        .find_map(|(_, body)| {
            attributes(body.get(4..)?).find_map(|(kind, value)| {
                (kind == 1 && value.len() == 2)
                    .then(|| u16::from_ne_bytes([value[0], value[1]]))
            })
        })
        .ok_or(ErrorKind::InvalidData.into())
}

async fn host_index(name: &CStr) -> Result<u32> {
    let mut message = vec![0; LINK_INFO_BYTES];
    attribute(&mut message, LINK_NAME, name.to_bytes_with_nul());
    index_reply(exchange(libc::NETLINK_ROUTE, 18, 0, &message).await?)
}

async fn namespace_index(namespace: &Namespace, name: &CStr) -> Result<u32> {
    let mut message = vec![0; LINK_INFO_BYTES];
    attribute(&mut message, LINK_NAME, name.to_bytes_with_nul());
    index_reply(namespace.route(18, 0, &message).await?)
}

fn index_reply(replies: Vec<(u16, Vec<u8>)>) -> Result<u32> {
    replies
        .iter()
        .find_map(|(_, value)| {
            value
                .get(4..8)
                .and_then(|bytes| bytes.try_into().ok())
                .map(u32::from_ne_bytes)
        })
        .ok_or(ErrorKind::NotFound.into())
}

fn up(index: u32, mtu: u32) -> Vec<u8> {
    let mut message = link(index);
    message[8..12].copy_from_slice(&1u32.to_ne_bytes());
    message[12..16].copy_from_slice(&1u32.to_ne_bytes());
    attribute(&mut message, LINK_MTU, &mtu.to_ne_bytes());
    message
}

fn address_message(index: u32, address: Ipv4Addr) -> Vec<u8> {
    let mut message = vec![libc::AF_INET as u8, HOST_PREFIX, 0, 0];
    message.extend_from_slice(&index.to_ne_bytes());
    attribute(&mut message, 1, &address.octets());
    attribute(&mut message, 2, &address.octets());
    message
}

fn route(index: u32, address: Ipv4Addr, gateway: Option<Ipv4Addr>) -> Vec<u8> {
    let mut message = vec![
        libc::AF_INET as u8,
        HOST_PREFIX,
        0,
        0,
        ROUTE_TABLE,
        ROUTE_PROTOCOL,
        if gateway.is_some() {
            0
        } else {
            ROUTE_LINK_SCOPE
        },
        ROUTE_UNICAST,
    ];
    message.extend_from_slice(
        &if gateway.is_some() { ROUTE_ON_LINK } else { 0 }.to_ne_bytes(),
    );
    attribute(&mut message, 1, &address.octets());
    attribute(&mut message, 4, &index.to_ne_bytes());
    if let Some(gateway) = gateway {
        attribute(&mut message, 5, &gateway.octets());
    }
    message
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
    let socket = socket(protocol)?;
    let result = exchange_on(socket.as_raw_fd(), kind, flags, body).await;
    let closed = socket.close().await;
    closed?;
    result
}

fn socket(protocol: i32) -> Result<OwnedFd> {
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
    Ok(socket)
}

async fn exchange_on(
    socket: RawFd,
    kind: u16,
    flags: u16,
    body: &[u8],
) -> Result<Vec<(u16, Vec<u8>)>> {
    let mut message = Vec::with_capacity(body.len() + LINK_INFO_BYTES);
    message.extend_from_slice(&((body.len() + 16) as u32).to_ne_bytes());
    message.extend_from_slice(&kind.to_ne_bytes());
    message.extend_from_slice(&(flags | 5).to_ne_bytes());
    message.extend_from_slice(&1u32.to_ne_bytes());
    message.extend_from_slice(&0u32.to_ne_bytes());
    message.extend_from_slice(body);
    builtins::socket::send_exact(message.as_slice(), socket).await?;
    let mut replies = Vec::new();
    loop {
        let mut bytes = Vec::with_capacity(NETLINK_BYTES);
        // 교시: "항상 io-uring 엔진을 사용하라."
        // One Netlink datagram is one completion; the capacity is not an
        // exact stream length for core's repeated receive operation.
        builtins::socket::recv(socket, &mut bytes, NETLINK_BYTES as u64, true)
            .await?;
        let mut at = 0;
        while at + 16 <= bytes.len() {
            let length =
                u32::from_ne_bytes(bytes[at..at + 4].try_into().unwrap())
                    as usize;
            let kind =
                u16::from_ne_bytes(bytes[at + 4..at + 6].try_into().unwrap());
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
