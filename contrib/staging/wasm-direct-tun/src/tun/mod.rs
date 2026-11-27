//! The virtual interface of a tunnel on Linux.

mod consts;

use alloc::{string::String, vec::Vec};
use core::{
    net::{Ipv4Addr, SocketAddr},
    str,
};

use wasm_direct_core::{
    builtins,
    error::{Error, bail},
    fd::{AsRawFd, OwnedFd, RawFd},
    fs::FileOptions,
    path::PathBuf,
    primitive::U64Primitive,
    result::Result,
};

use crate::os::linux::{Request, ioctl};

use self::consts::{
    ADDRESS_AT, BITS, DEVICE, FLAGS_AT, GET_FLAGS, INET, IP_AT, MODE, MTU_AT,
    NAME, PACKET, REQUEST, SET_ADDRESS, SET_FLAGS, SET_INTERFACE, SET_MTU,
    SET_NETMASK, UP,
};

// 교시: "원격 리소스 간 직접 연결이 불가능한 경우, 반드시 홀펀칭해 고성능 VPN
// 을 뚫어 사용하라고 했다." and "모든 I/O 와 프로세스 작업은 오직 eDMA 를
// 통해서만 가능하고, 예외는 없다."
/// The virtual interface of a tunnel on Linux: a layer 3 interface of the
/// TUN driver whose every IP packet leaves the kernel through one eDMA read
/// of the descriptor of /dev/net/tun and enters it through one eDMA write,
/// the way a network controller hands each frame through one descriptor of
/// its ring. While no packet comes the one read waits in the eDMA kind of
/// wasm-direct-core, so an interface at rest spends zero CPU; the interface
/// stands while its descriptor stays open and leaves with its close.
pub struct Tun {
    device: OwnedFd,
    name: String,
}

/// The descriptor of the interface, which a controller hands its successor.
impl AsRawFd for Tun {
    fn as_raw_fd(&self) -> RawFd {
        self.device.as_raw_fd()
    }
}

impl Tun {
    /// Opens /dev/net/tun and attaches it to a new interface named `name`,
    /// where `%d` stands for the first free number; a name of 16 bytes or
    /// more answers `InvalidInput`, and an attach the kernel declines
    /// answers its error after the device closes.
    pub async fn open(name: &str) -> Result<Self> {
        let mut request = Self::request(name)?;
        request[FLAGS_AT..FLAGS_AT + 2].copy_from_slice(&MODE.to_ne_bytes());
        let path = PathBuf::try_from(DEVICE)?;
        let options = FileOptions::default().read_write();
        let device = builtins::fs::open_file(&path, options).await?;
        let fd = device.as_raw_fd();
        let named = Self::control(fd, SET_INTERFACE, &mut request)
            .and_then(|()| Self::named(&request));
        match named {
            Ok(name) => Ok(Self { device, name }),
            Err(error) => device.close().await.and(Err(error)),
        }
    }

    /// The name the kernel gave the interface.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Gives the interface the IPv4 `address` in a network of `prefix` bits
    /// and sets it up, so the kernel routes that network through it; a
    /// prefix beyond 32 bits answers `InvalidInput`.
    pub async fn address(&self, address: Ipv4Addr, prefix: u8) -> Result<()> {
        let Some(host) = BITS.checked_sub(u32::from(prefix)) else {
            bail!(InvalidInput, "a prefix of {prefix} bits");
        };
        let mask = Ipv4Addr::from_bits(u32::MAX.checked_shl(host).unwrap_or(0));
        let any = SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0));
        let socket = builtins::socket::bind_udp(any).await?;
        let fd = socket.as_raw_fd();
        let set = [(SET_ADDRESS, address), (SET_NETMASK, mask)]
            .into_iter()
            .try_for_each(|(code, value)| {
                let mut request = Self::request(&self.name)?;
                request[ADDRESS_AT..ADDRESS_AT + 2]
                    .copy_from_slice(&INET.to_ne_bytes());
                request[IP_AT..IP_AT + 4].copy_from_slice(&value.octets());
                Self::control(fd, code, &mut request)
            })
            .and_then(|()| {
                let mut request = Self::request(&self.name)?;
                Self::control(fd, GET_FLAGS, &mut request)?;
                let flags = [request[FLAGS_AT], request[FLAGS_AT + 1]];
                let flags = u16::from_ne_bytes(flags) | UP;
                request[FLAGS_AT..FLAGS_AT + 2]
                    .copy_from_slice(&flags.to_ne_bytes());
                Self::control(fd, SET_FLAGS, &mut request)
            });
        socket.close().await.and(set)
    }

    // 교시: "암호화 등 각종 옵션은 모두 사용자가 선택할 수 있어야 하고"
    /// Gives the interface the MTU of `mtu` bytes, the largest packet the
    /// kernel routes through it whole.
    pub async fn mtu(&self, mtu: u32) -> Result<()> {
        let any = SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0));
        let socket = builtins::socket::bind_udp(any).await?;
        let fd = socket.as_raw_fd();
        let set = Self::request(&self.name).and_then(|mut request| {
            request[MTU_AT..MTU_AT + 4].copy_from_slice(&mtu.to_ne_bytes());
            Self::control(fd, SET_MTU, &mut request)
        });
        socket.close().await.and(set)
    }

    /// Reads the next packet the kernel routes through the interface into
    /// `packet`, which the read clears first: one eDMA read, complete at its
    /// first progress, since each read of the device answers one packet.
    pub async fn receive(&self, packet: &mut Vec<u8>) -> Result<()> {
        packet.clear();
        let fd = self.device.as_raw_fd();
        builtins::pipe::read(fd, packet, PACKET, true)
            .await
            .map(drop)
    }

    /// Hands the IP packet `packet` to the kernel as one that arrived on the
    /// interface: one eDMA write.
    pub async fn send(&self, packet: &[u8]) -> Result<()> {
        let fd = self.device.as_raw_fd();
        let count = packet.len().to_u64();
        builtins::pipe::write(packet, fd, count, false)
            .await
            .map(drop)
    }

    /// Closes the device, which ends the interface.
    pub async fn close(self) -> Result<()> {
        self.device.close().await
    }

    /// The bytes of a `struct ifreq` that names the interface `name`, every
    /// other byte zero; a name of `NAME` bytes or more answers
    /// `InvalidInput`.
    fn request(name: &str) -> Result<[u8; REQUEST]> {
        if name.len() >= NAME {
            bail!(InvalidInput, "an interface name of {} bytes", name.len());
        }
        let mut request = [0; REQUEST];
        request[..name.len()].copy_from_slice(name.as_bytes());
        Ok(request)
    }

    /// The name of the interface `request` holds, up to its NUL.
    fn named(request: &[u8; REQUEST]) -> Result<String> {
        let name = request[..NAME].split(|byte| *byte == 0).next();
        match str::from_utf8(name.unwrap_or_default()) {
            Ok(name) => Ok(String::from(name)),
            Err(_) => bail!(InvalidData, "an interface name outside UTF-8"),
        }
    }

    /// Runs the request `code` of ioctl(2) on `fd` with `request`; a failure
    /// answers the error of the kernel.
    fn control(
        fd: RawFd,
        code: Request,
        request: &mut [u8; REQUEST],
    ) -> Result<()> {
        // SAFETY: `request` holds the bytes of one `struct ifreq` and lives
        // through the call.
        if unsafe { ioctl(fd, code, request.as_mut_ptr()) } < 0 {
            return Err(Error::last_os_error());
        }
        Ok(())
    }
}

#[cfg(test)]
mod cases {
    use alloc::{format, vec::Vec};
    use core::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

    use wasm_direct_core::{
        RuntimeBuilder, builtins, default::TryDefault, error::ErrorKind,
        fd::AsRawFd, fs::FileOptions, path::PathBuf,
    };

    use super::{
        Tun,
        consts::{DEVICE, REQUEST, SET_INTERFACE},
    };

    /// The name of the interface of the case.
    const NAME: &str = "pondcase%d";

    /// A name of 16 bytes, one past the longest the kernel takes.
    const LONG: &str = "pondcase-sixteen";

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
    /// `TUNSETIFF` on Linux, the ground of the os item; an interface of the
    /// case opens, takes its address, carries a datagram of a local socket
    /// to the peer out as one packet and a packet of the peer in to a local
    /// socket, and leaves with its close.
    #[test]
    fn packets_both_ways() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        runtime.block_on(async {
            let path = PathBuf::try_from(DEVICE).unwrap();
            let options = FileOptions::default().read_write();
            let device = builtins::fs::open_file(&path, options).await.unwrap();
            let code = u32::try_from(SET_INTERFACE).unwrap();
            let (request, mut answer) = ([0; REQUEST], [0; REQUEST]);
            let fd = device.as_raw_fd();
            let ground =
                builtins::fs::device_control(fd, code, &request, &mut answer)
                    .await;
            device.close().await.unwrap();
            assert_eq!(*ground.unwrap_err().kind(), ErrorKind::Unsupported);

            let tun = Tun::open(NAME).await.unwrap();
            assert!(tun.name().starts_with("pondcase"));
            let long = Tun::open(LONG).await.err().unwrap();
            assert_eq!(*long.kind(), ErrorKind::InvalidInput);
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
            let interface = format!("/sys/class/net/{}", tun.name());
            tun.close().await.unwrap();
            read.unwrap();
            assert_eq!(received, PAYLOAD);
            let interface = PathBuf::try_from(interface).unwrap();
            let gone = builtins::fs::statx(&interface).await;
            assert_eq!(*gone.unwrap_err().kind(), ErrorKind::NotFound);
        })
    }
}
