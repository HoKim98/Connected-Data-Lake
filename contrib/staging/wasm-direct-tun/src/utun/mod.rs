//! The virtual interface of a tunnel on macOS.

mod consts;

use alloc::{string::String, vec::Vec};
use core::{
    ffi::{c_uint, c_ulong},
    net::{Ipv4Addr, SocketAddr},
    str,
};

use wasm_direct_core::{
    builtins,
    error::{Error, ErrorKind, bail},
    fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
    primitive::U64Primitive,
    result::Result,
};

use crate::os::macos::{connect, getsockopt, if_nametoindex, ioctl, socket};

use self::consts::{
    ADD_ADDRESS, ADDRESS_AT, ADDRESSES, ADDRESSES_AT, ALIAS, ANY, BITS,
    CLOSE_ON_EXEC, CONTROL, CONTROL_ADDRESS, CONTROL_LENGTH, CONTROL_NAME,
    DATAGRAM, DESTINATION_AT, FLAGS_AT, GET_FLAGS, GET_INFO, HEAD, ID_AT,
    INDEX_AT, INET, INET_FAMILY, INET_HEAD, INET_LENGTH, INET6_HEAD, INFO,
    INFO_NAME_AT, INTERFACE_NAME, IP_AT, LINK, LINK_FAMILY, LINK_LENGTH,
    MASK_AT, MESSAGE, MESSAGE_HEAD, MESSAGE_LENGTH, MTU_AT, NAME, NAME_LENGTH,
    NONBLOCK, NONBLOCKING, PACKET, PREFIX, RAW, REQUEST, ROUTE, ROUTE_ADD,
    ROUTE_CHANGE, ROUTE_FLAGS, ROUTE_FLAGS_AT, ROUTE_PROTOCOL, SET_FLAGS,
    SET_MTU, SYSTEM, SYSTEM_CONTROL, SYSTEM_FAMILY, UNIT_AT, UP, VERSION_SHIFT,
    VERSION6,
};

// 교시: "원격 리소스 간 직접 연결이 불가능한 경우, 반드시 홀펀칭해 고성능 VPN
// 을 뚫어 사용하라고 했다." and "모든 I/O 와 프로세스 작업은 오직 eDMA 를
// 통해서만 가능하고, 예외는 없다."
/// The virtual interface of a tunnel on macOS: a utun interface of the kernel
/// control `com.apple.net.utun_control` whose every IP packet leaves the
/// kernel through one eDMA read of its control socket and enters it through
/// one eDMA write, each behind the four bytes of its address family, the way
/// a network controller hands each frame through one descriptor of its
/// ring. While no packet comes the one read waits in the kqueue kind of
/// wasm-direct-core, so an interface at rest spends zero CPU; the interface
/// stands while its socket stays open and leaves with its close.
pub struct Tun {
    control: OwnedFd,
    name: String,
}

/// The socket of the interface, which a controller hands its successor.
impl AsRawFd for Tun {
    fn as_raw_fd(&self) -> RawFd {
        self.control.as_raw_fd()
    }
}

impl Tun {
    /// Makes a new utun interface: `utun%d` takes the first free number and
    /// `utun<number>` that number; any other name answers `InvalidInput`,
    /// and a step the kernel declines answers its error after the socket
    /// closes.
    pub async fn open(name: &str) -> Result<Self> {
        let unit = match name.strip_prefix(PREFIX) {
            Some(ANY) => Some(0),
            Some(number) => number
                .parse::<u32>()
                .ok()
                .and_then(|number| number.checked_add(1)),
            None => None,
        };
        let Some(unit) = unit else {
            bail!(InvalidInput, "a tunnel name {name} beside utun%d");
        };
        // SAFETY: socket(2) takes three plain values.
        let fd = unsafe { socket(SYSTEM, DATAGRAM, CONTROL) };
        if fd < 0 {
            return Err(Error::last_os_error());
        }
        // SAFETY: socket(2) answered an open descriptor that `control` owns
        // from here on.
        let control = unsafe { OwnedFd::from_raw_fd(fd)? };
        match Self::attach(fd, unit) {
            Ok(name) => Ok(Self { control, name }),
            Err(error) => control.close().await.and(Err(error)),
        }
    }

    /// The name the kernel gave the interface.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Gives the interface the IPv4 `address` in a network of `prefix` bits,
    /// sets it up and adds the route of that network through it, so the
    /// kernel routes that network through the interface; a prefix beyond 32
    /// bits answers `InvalidInput`.
    pub async fn address(&self, address: Ipv4Addr, prefix: u8) -> Result<()> {
        let Some(host) = BITS.checked_sub(u32::from(prefix)) else {
            bail!(InvalidInput, "a prefix of {prefix} bits");
        };
        let mask = Ipv4Addr::from_bits(u32::MAX.checked_shl(host).unwrap_or(0));
        let any = SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0));
        let socket = builtins::socket::bind_udp(any).await?;
        let fd = socket.as_raw_fd();
        let mut alias = [0; ALIAS];
        alias[..self.name.len()].copy_from_slice(self.name.as_bytes());
        let parts = [(ADDRESS_AT, address), (DESTINATION_AT, address)];
        for (at, value) in parts.into_iter().chain([(MASK_AT, mask)]) {
            alias[at..at + INET].copy_from_slice(&Self::inet(value));
        }
        let set = Self::control(fd, ADD_ADDRESS, &mut alias).and_then(|()| {
            let mut request = [0; REQUEST];
            request[..self.name.len()].copy_from_slice(self.name.as_bytes());
            Self::control(fd, GET_FLAGS, &mut request)?;
            let flags = [request[FLAGS_AT], request[FLAGS_AT + 1]];
            let flags = u16::from_ne_bytes(flags) | UP;
            request[FLAGS_AT..FLAGS_AT + 2]
                .copy_from_slice(&flags.to_ne_bytes());
            Self::control(fd, SET_FLAGS, &mut request)
        });
        socket.close().await.and(set)?;
        let network = Ipv4Addr::from_bits(address.to_bits() & mask.to_bits());
        let mut name = Vec::from(self.name.as_bytes());
        name.push(0);
        // SAFETY: `name` holds the name of the interface with its closing
        // NUL and lives through the call.
        let index = unsafe { if_nametoindex(name.as_ptr().cast()) };
        match u16::try_from(index) {
            Ok(0) => Err(Error::last_os_error()),
            Ok(index) => Self::route(network, index, mask).await,
            Err(_) => bail!(InvalidData, "an interface index of {index}"),
        }
    }

    // 교시: "암호화 등 각종 옵션은 모두 사용자가 선택할 수 있어야 하고"
    /// Gives the interface the MTU of `mtu` bytes, the largest packet the
    /// kernel routes through it whole.
    pub async fn mtu(&self, mtu: u32) -> Result<()> {
        let any = SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0));
        let socket = builtins::socket::bind_udp(any).await?;
        let fd = socket.as_raw_fd();
        let mut request = [0; REQUEST];
        request[..self.name.len()].copy_from_slice(self.name.as_bytes());
        request[MTU_AT..MTU_AT + 4].copy_from_slice(&mtu.to_ne_bytes());
        let set = Self::control(fd, SET_MTU, &mut request);
        socket.close().await.and(set)
    }

    /// Reads the next packet the kernel routes through the interface into
    /// `packet`, which the read clears first, without its head: one eDMA
    /// read, complete at its first progress, since each read of the socket
    /// answers one packet.
    pub async fn receive(&self, packet: &mut Vec<u8>) -> Result<()> {
        packet.clear();
        let fd = self.control.as_raw_fd();
        builtins::pipe::read(fd, packet, PACKET, true).await?;
        packet.drain(..HEAD.min(packet.len()));
        Ok(())
    }

    /// Hands the IP packet `packet` to the kernel as one that arrived on the
    /// interface, behind the head of its version: one eDMA write.
    pub async fn send(&self, packet: &[u8]) -> Result<()> {
        let head = match packet.first().map(|byte| byte >> VERSION_SHIFT) {
            Some(VERSION6) => INET6_HEAD,
            _ => INET_HEAD,
        };
        let mut framed = Vec::with_capacity(HEAD + packet.len());
        framed.extend_from_slice(&head);
        framed.extend_from_slice(packet);
        let fd = self.control.as_raw_fd();
        let count = framed.len().to_u64();
        builtins::pipe::write(&framed[..], fd, count, false)
            .await
            .map(drop)
    }

    /// Closes the socket, which ends the interface and its routes.
    pub async fn close(self) -> Result<()> {
        self.control.close().await
    }

    /// Marks the kernel control socket `fd` to close at each exec, connects
    /// it to the utun control at `unit`, names the interface it made and
    /// makes its reads answer `EAGAIN`.
    fn attach(fd: RawFd, unit: u32) -> Result<String> {
        Self::control(fd, CLOSE_ON_EXEC, &mut [])?;
        let mut info = [0; INFO];
        info[INFO_NAME_AT..INFO_NAME_AT + CONTROL_NAME.len()]
            .copy_from_slice(CONTROL_NAME);
        Self::control(fd, GET_INFO, &mut info)?;
        let mut address = [0; CONTROL_ADDRESS];
        address[..2].copy_from_slice(&[CONTROL_LENGTH, SYSTEM_FAMILY]);
        address[2..ID_AT].copy_from_slice(&SYSTEM_CONTROL.to_ne_bytes());
        address[ID_AT..UNIT_AT].copy_from_slice(&info[..INFO_NAME_AT]);
        address[UNIT_AT..UNIT_AT + 4].copy_from_slice(&unit.to_ne_bytes());
        let length = c_uint::from(CONTROL_LENGTH);
        // SAFETY: `address` holds the bytes of one `struct sockaddr_ctl` and
        // lives through the call.
        if unsafe { connect(fd, address.as_ptr().cast(), length) } < 0 {
            return Err(Error::last_os_error());
        }
        let mut name = [0; NAME];
        let mut length = c_uint::from(NAME_LENGTH);
        let value = name.as_mut_ptr().cast();
        // SAFETY: `name` holds `length` bytes, and both live through the
        // call.
        let named = unsafe {
            getsockopt(fd, CONTROL, INTERFACE_NAME, value, &raw mut length)
        };
        if named < 0 {
            return Err(Error::last_os_error());
        }
        let mut on = NONBLOCKING.to_ne_bytes();
        Self::control(fd, NONBLOCK, &mut on)?;
        let name = name.split(|byte| *byte == 0).next();
        match str::from_utf8(name.unwrap_or_default()) {
            Ok(name) => Ok(String::from(name)),
            Err(_) => bail!(InvalidData, "an interface name outside UTF-8"),
        }
    }

    // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지 않게
    // 하는 것을 포함한다."
    /// Adds the route of the IPv4 `network` of `mask` through the interface
    /// of `index` with one message of a routing socket, its gateway the
    /// `struct sockaddr_dl` of that index, since a gateway at an address
    /// that two interfaces hold names the first of them: one eDMA write,
    /// which answers the error of the kernel when it declines the route; a
    /// route of the network that another interface holds, such as the one of
    /// the controller before an update, moves to this interface through one
    /// more write that changes it.
    async fn route(
        network: Ipv4Addr,
        index: u16,
        mask: Ipv4Addr,
    ) -> Result<()> {
        let mut message = [0; MESSAGE];
        message[..2].copy_from_slice(&MESSAGE_LENGTH.to_ne_bytes());
        message[2..4].copy_from_slice(&ROUTE_ADD);
        message[ROUTE_FLAGS_AT..ADDRESSES_AT]
            .copy_from_slice(&ROUTE_FLAGS.to_ne_bytes());
        message[ADDRESSES_AT..ADDRESSES_AT + 4]
            .copy_from_slice(&ADDRESSES.to_ne_bytes());
        let (destination, parts) = message[MESSAGE_HEAD..].split_at_mut(INET);
        let (gateway, netmask) = parts.split_at_mut(LINK);
        destination.copy_from_slice(&Self::inet(network));
        gateway.copy_from_slice(&Self::link(index));
        netmask.copy_from_slice(&Self::inet(mask));
        // SAFETY: socket(2) takes three plain values.
        let fd = unsafe { socket(ROUTE, RAW, ROUTE_PROTOCOL) };
        if fd < 0 {
            return Err(Error::last_os_error());
        }
        // SAFETY: socket(2) answered an open descriptor that `routing` owns
        // from here on.
        let routing = unsafe { OwnedFd::from_raw_fd(fd)? };
        let count = message.len().to_u64();
        let added = builtins::pipe::write(&message[..], fd, count, false).await;
        let added = match added {
            Err(error) if *error.kind() == ErrorKind::AlreadyExists => {
                message[2..4].copy_from_slice(&ROUTE_CHANGE);
                builtins::pipe::write(&message[..], fd, count, false).await
            }
            added => added,
        };
        routing.close().await.and(added.map(drop))
    }

    /// The bytes of a `struct sockaddr_in` of the IPv4 `address`.
    fn inet(address: Ipv4Addr) -> [u8; INET] {
        let mut inet = [0; INET];
        inet[..2].copy_from_slice(&[INET_LENGTH, INET_FAMILY]);
        inet[IP_AT..IP_AT + 4].copy_from_slice(&address.octets());
        inet
    }

    /// The bytes of a `struct sockaddr_dl` of the interface of `index`.
    fn link(index: u16) -> [u8; LINK] {
        let mut link = [0; LINK];
        link[..2].copy_from_slice(&[LINK_LENGTH, LINK_FAMILY]);
        link[INDEX_AT..INDEX_AT + 2].copy_from_slice(&index.to_ne_bytes());
        link
    }

    /// Runs the request `code` of ioctl(2) on `fd` with the bytes of the
    /// structure it names; a failure answers the error of the kernel.
    fn control(fd: RawFd, code: c_ulong, request: &mut [u8]) -> Result<()> {
        // SAFETY: `request` holds the bytes of the structure `code` names
        // and lives through the call.
        if unsafe { ioctl(fd, code, request.as_mut_ptr()) } < 0 {
            return Err(Error::last_os_error());
        }
        Ok(())
    }
}

#[cfg(test)]
mod cases {
    use alloc::vec::Vec;
    use core::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

    use wasm_direct_core::{
        RuntimeBuilder, builtins, default::TryDefault, error::ErrorKind,
        fd::AsRawFd,
    };

    use super::{
        Tun,
        consts::{GET_FLAGS, GET_INFO, INFO, NAME, REQUEST},
    };

    /// The name of the interface of the case.
    const TUNNEL: &str = "utun%d";

    /// A name beside `utun%d` and `utun<n>`, the only names of the driver.
    const BESIDE: &str = "pond0";

    /// A name whose unit runs one past the last the driver counts.
    const PAST: &str = "utun4294967295";

    /// A prefix one bit past the 32 bits of an IPv4 address.
    const WIDE: u8 = 33;

    /// The address of the interface of the case, in the network RFC 2544
    /// keeps for the benchmarks of network devices.
    const LOCAL: Ipv4Addr = Ipv4Addr::new(198, 18, 17, 1);

    /// The address of the peer of the case behind the interface.
    const PEER: Ipv4Addr = Ipv4Addr::new(198, 18, 17, 2);

    /// The bits of the network of the case.
    const PREFIX: u8 = 24;

    /// The port of both ends of the case.
    const PORT: u16 = 17_340;

    /// The data of each datagram of the case.
    const PAYLOAD: &[u8] = b"pond";

    /// The bytes of an IPv4 header without options (RFC 791) and of a UDP
    /// header (RFC 768).
    const HEADERS: [usize; 2] = [20, 8];

    /// The protocol number of UDP in an IPv4 header.
    const UDP: u8 = 17;

    /// The IPv4 datagram of UDP from `from` to `to` carrying `payload`, its
    /// header checksum computed (RFC 791 clause 3.1) and its UDP checksum
    /// zero, which names a datagram sent without one (RFC 768).
    fn datagram(
        from: SocketAddrV4,
        to: SocketAddrV4,
        payload: &[u8],
    ) -> Vec<u8> {
        let [ip, udp] = HEADERS;
        let total = u16::try_from(ip + udp + payload.len()).unwrap();
        let mut packet = Vec::from([0x45, 0]);
        packet.extend_from_slice(&total.to_be_bytes());
        packet.extend_from_slice(&[0, 0, 0x40, 0, 64, UDP, 0, 0]);
        packet.extend_from_slice(&from.ip().octets());
        packet.extend_from_slice(&to.ip().octets());
        let words = packet.as_chunks::<2>().0.iter();
        let sum: u32 =
            words.map(|word| u32::from(u16::from_be_bytes(*word))).sum();
        let sum = (sum & 0xFFFF) + (sum >> 16);
        let sum = u16::try_from((sum & 0xFFFF) + (sum >> 16)).unwrap();
        packet[10..12].copy_from_slice(&(!sum).to_be_bytes());
        let length = u16::try_from(udp + payload.len()).unwrap();
        packet.extend_from_slice(&from.port().to_be_bytes());
        packet.extend_from_slice(&to.port().to_be_bytes());
        packet.extend_from_slice(&length.to_be_bytes());
        packet.extend_from_slice(&[0, 0]);
        packet.extend_from_slice(payload);
        packet
    }

    /// The control work of wasm-direct-core answers `Unsupported` for
    /// `CTLIOCGINFO` on macOS, the ground of the os items; an interface of
    /// the case opens, takes its address and the route of its network,
    /// carries a datagram of a local socket to the peer out as one packet
    /// and a packet of the peer in to a local socket, a second interface takes
    /// the same address and the route of the same network, so the next
    /// datagram to the peer leaves through the second interface, and each
    /// leaves with its close.
    #[test]
    fn packets_both_ways() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        runtime.block_on(async {
            let any = SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0));
            let socket = builtins::socket::bind_udp(any).await.unwrap();
            let code = u32::try_from(GET_INFO).unwrap();
            let (request, mut answer) = ([0; INFO], [0; INFO]);
            let fd = socket.as_raw_fd();
            let ground =
                builtins::fs::device_control(fd, code, &request, &mut answer)
                    .await;
            socket.close().await.unwrap();
            assert_eq!(*ground.unwrap_err().kind(), ErrorKind::Unsupported);

            let tun = Tun::open(TUNNEL).await.unwrap();
            assert!(tun.name().starts_with("utun"));
            for name in [BESIDE, PAST] {
                let named = Tun::open(name).await.err().unwrap();
                assert_eq!(*named.kind(), ErrorKind::InvalidInput);
            }
            let wide = tun.address(LOCAL, WIDE).await.unwrap_err();
            assert_eq!(*wide.kind(), ErrorKind::InvalidInput);
            tun.address(LOCAL, PREFIX).await.unwrap();
            let peer = SocketAddrV4::new(PEER, PORT);
            let local = SocketAddrV4::new(LOCAL, PORT);
            let out = builtins::socket::connect_udp(SocketAddr::V4(peer))
                .await
                .unwrap();
            let sent = builtins::socket::send_exact(
                Vec::from(PAYLOAD),
                out.as_raw_fd(),
            )
            .await;
            out.close().await.unwrap();
            sent.unwrap();
            let mut packet = Vec::new();
            loop {
                tun.receive(&mut packet).await.unwrap();
                if packet.first().map(|byte| byte >> 4) == Some(4)
                    && packet.get(16..20) == Some(&PEER.octets())
                {
                    break;
                }
            }
            let [ip, udp] = HEADERS;
            assert_eq!(packet[9], UDP);
            assert_eq!(&packet[ip + udp..], PAYLOAD);

            let bound = builtins::socket::bind_udp(SocketAddr::V4(local))
                .await
                .unwrap();
            tun.send(&datagram(peer, local, PAYLOAD)).await.unwrap();
            let mut received = Vec::<u8>::new();
            let read = builtins::socket::recv(
                bound.as_raw_fd(),
                &mut received,
                64,
                true,
            )
            .await;
            bound.close().await.unwrap();
            let next = Tun::open(TUNNEL).await.unwrap();
            next.address(LOCAL, PREFIX).await.unwrap();
            let out = builtins::socket::connect_udp(SocketAddr::V4(peer))
                .await
                .unwrap();
            let sent = builtins::socket::send_exact(
                Vec::from(PAYLOAD),
                out.as_raw_fd(),
            )
            .await;
            out.close().await.unwrap();
            sent.unwrap();
            loop {
                next.receive(&mut packet).await.unwrap();
                if packet.get(16..20) == Some(&PEER.octets()) {
                    break;
                }
            }
            next.close().await.unwrap();
            let mut gone = [0; REQUEST];
            gone[..tun.name().len()].copy_from_slice(tun.name().as_bytes());
            assert!(tun.name().len() < NAME);
            tun.close().await.unwrap();
            read.unwrap();
            assert_eq!(received, PAYLOAD);
            let socket = builtins::socket::bind_udp(any).await.unwrap();
            let flags = Tun::control(socket.as_raw_fd(), GET_FLAGS, &mut gone);
            socket.close().await.unwrap();
            assert!(flags.is_err());
        })
    }
}
