//! The virtual interface of a tunnel on Windows.

mod consts;

use alloc::{format, string::String, vec::Vec};
use core::{
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    pin::pin,
};

use wasm_direct_core::{
    builtins,
    error::bail,
    fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd},
    fs::FileOptions,
    futures::future::{Either, select},
    path::PathBuf,
    primitive::U64Primitive,
    result::Result,
};

use crate::os::windows::{
    AddressRow, ConvertInterfaceAliasToLuid, ConvertInterfaceLuidToGuid,
    GetIpInterfaceEntry, GetUnicastIpAddressEntry, InterfaceRow,
    SetIpInterfaceEntry,
};

use self::consts::{
    BITS, CONFIG_DHCP, CONFIG_TUN, CONNECTED, CONTROL, DENIED, DIRECTORY,
    HEADER, INET, LEASE, LONGEST, PACKET, PAUSE, PREFERRED, PROBES, PROOFS,
    SET_MEDIA, SUFFIX, TAIL, WITNESS,
};

/// The version of IPv4 in the high nibble of the first byte of its header
/// (RFC 791 clause 3.1).
const IPV4: u8 = 4;

/// The protocol of UDP in an IPv4 header (RFC 768).
const UDP: u8 = 17;

/// The byte of the protocol in an IPv4 header (RFC 791 clause 3.1).
const PROTOCOL_AT: usize = 9;

/// The bytes of the destination address in an IPv4 header (RFC 791 clause
/// 3.1).
const DESTINATION_AT: core::ops::Range<usize> = 16..20;

/// The bytes of one word of the header length of IPv4 (RFC 791 clause 3.1).
const WORD: usize = 4;

/// The offset of the destination port in a UDP header (RFC 768).
const PORT_AT: usize = 2;

// 교시: "원격 리소스 간 직접 연결이 불가능한 경우, 반드시 홀펀칭해 고성능 VPN
// 을 뚫어 사용하라고 했다." and "모든 I/O 와 프로세스 작업은 오직 eDMA 를
// 통해서만 가능하고, 예외는 없다."
/// The virtual interface of a tunnel on Windows: a layer 3 interface of the
/// TAP-Windows6 driver whose every IP packet leaves the kernel through one
/// eDMA read of its device and enters it through one eDMA write, both on the
/// completion port of the eDMA kind of wasm-direct-core, the way the TUN
/// driver hands them on Linux. While no packet comes the one read waits on
/// that port, so an interface at rest spends zero CPU; the driver admits a
/// process of the user without elevation, and the interface carries packets
/// while its device stays open, its media disconnected by the close.
pub struct Tun {
    device: OwnedFd,
    luid: u64,
    name: String,
}

/// The device of the interface, which a controller hands its successor.
impl AsRawFd for Tun {
    fn as_raw_fd(&self) -> RawFd {
        self.device.as_raw_fd()
    }
}

impl Tun {
    /// Opens the device of the interface of the driver that Windows names
    /// `name`; a name that contains a NUL byte answers `InvalidInput`, since
    /// Windows reads the name up to its first NUL, a name no interface
    /// carries answers `NotFound`, and an interface of another driver
    /// answers the error of its open.
    pub async fn open(name: &str) -> Result<Self> {
        if name.as_bytes().contains(&0) {
            bail!(InvalidInput, "interface name contains a NUL byte");
        }
        let alias = name.encode_utf16().chain([0]).collect::<Vec<_>>();
        let mut luid = 0;
        // SAFETY: `alias` holds the name with its NUL and `luid` names the
        // slot the call writes; both live through the call.
        let named =
            unsafe { ConvertInterfaceAliasToLuid(alias.as_ptr(), &mut luid) };
        if named != 0 {
            bail!(NotFound, "interface {name:?}, status {named}");
        }
        let mut guid = [0; 16];
        // SAFETY: `luid` holds the identifier the call reads and `guid` the
        // 16 bytes it writes; both live through the call.
        let found = unsafe { ConvertInterfaceLuidToGuid(&luid, &mut guid) };
        if found != 0 {
            bail!(NotFound, "interface {name:?}, status {found}");
        }
        // The first three fields of a GUID stand little-endian in its bytes
        // and big-endian in its text.
        guid[..4].reverse();
        guid[4..6].reverse();
        guid[6..8].reverse();
        let guid = u128::from_be_bytes(guid);
        let (first, second) = (guid >> 96, (guid >> 80) & 0xFFFF);
        let (third, fourth) = ((guid >> 64) & 0xFFFF, (guid >> 48) & 0xFFFF);
        let node = guid & 0xFFFF_FFFF_FFFF;
        let path = format!(
            "{DIRECTORY}{{{first:08X}-{second:04X}-{third:04X}-{fourth:04X}-\
             {node:012X}}}{SUFFIX}"
        );
        let path = PathBuf::try_from(path)?;
        let options = FileOptions::default().read_write();
        let device = builtins::fs::open_file(&path, options).await?;
        let name = String::from(name);
        Ok(Self { device, luid, name })
    }

    // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지
    // 않게 하는 것을 포함한다."
    /// Takes the device `fd` of the interface `name` that another process
    /// opened and copied into this one through `builtins::fs::adopt`: the
    /// copy names the very device, whose media stays connected and whose
    /// address stands while any of its handles stays open, so the interface
    /// carries packets on at once; a name no interface carries answers
    /// `NotFound` and leaves `fd` to the caller.
    pub async fn adopt(name: &str, fd: RawFd) -> Result<Self> {
        if name.as_bytes().contains(&0) {
            bail!(InvalidInput, "interface name contains a NUL byte");
        }
        let alias = name.encode_utf16().chain([0]).collect::<Vec<_>>();
        let mut luid = 0;
        // SAFETY: `alias` holds the name with its NUL and `luid` names the
        // slot the call writes; both live through the call.
        let named =
            unsafe { ConvertInterfaceAliasToLuid(alias.as_ptr(), &mut luid) };
        if named != 0 {
            bail!(NotFound, "interface {name:?}, status {named}");
        }
        let fd = builtins::fs::adopt(fd).await?;
        // SAFETY: `fd` names the device this process holds alone from here.
        let device = unsafe { OwnedFd::from_raw_fd(fd)? };
        let name = String::from(name);
        Ok(Self { device, luid, name })
    }

    /// The name Windows gives the interface.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Gives the interface the IPv4 `address` in a network of `prefix` bits
    /// and connects its media: the driver carries the packets of that
    /// network as a layer 3 interface and answers the DHCP client of Windows
    /// with that address, the server of those answers at the last host
    /// address of the network or at the one before it when the interface
    /// holds the last, so Windows routes that network through the interface
    /// once it takes the lease. It answers once Windows holds the address on
    /// this interface in the preferred state in the row Windows makes for the
    /// lease of this open, its creation stamp other than that of the row the
    /// interface held before the requests, read through the IP helper every
    /// `PAUSE` of one eDMA sleep, so the address stands at the answer as it
    /// does on Linux and macOS: Windows removes the row a former open left
    /// within tens of milliseconds of the media and makes a new one at the
    /// lease, and a socket bound to the removed row receives nothing, so
    /// that row counts for nothing whatever its lease. Windows then drops the
    /// packets that reach a socket bound on the address through the first
    /// few hundred milliseconds of the row, the transport endpoint unfound,
    /// so the answer waits further on the witness: a socket bound on the
    /// address at the port `WITNESS` takes one eDMA receive while the device
    /// writes a datagram from that port of the server to it every `PAUSE`
    /// of one eDMA sleep, and the first datagram the socket takes answers.
    /// A lease Windows leaves untaken through `PROBES` pauses answers
    /// `TimedOut` with the last status and state, so does a witness that
    /// takes zero datagrams through `PROBES` writes, and a prefix beyond 30
    /// bits answers `InvalidInput`.
    pub async fn address(&self, address: Ipv4Addr, prefix: u8) -> Result<()> {
        if prefix > LONGEST {
            bail!(InvalidInput, "a prefix of {prefix} bits");
        }
        let host = BITS - u32::from(prefix);
        let mask = u32::MAX.checked_shl(host).unwrap_or(0);
        let network = address.to_bits() & mask;
        let last = (network | !mask) - 1;
        let server = if last == address.to_bits() {
            last - 1
        } else {
            last
        };
        let mut tun = [0; 12];
        let parts = [address.to_bits(), network, mask];
        for (bytes, part) in tun.as_chunks_mut::<4>().0.iter_mut().zip(parts) {
            *bytes = part.to_be_bytes();
        }
        let mut dhcp = [0; 16];
        let parts = [address.to_bits(), mask, server];
        for (bytes, part) in dhcp.as_chunks_mut::<4>().0.iter_mut().zip(parts) {
            *bytes = part.to_be_bytes();
        }
        dhcp[12..].copy_from_slice(&LEASE.to_ne_bytes());
        let media = CONNECTED.to_ne_bytes();
        let fd = self.device.as_raw_fd();
        let requests = [
            (CONFIG_TUN, &tun[..]),
            (CONFIG_DHCP, &dhcp[..]),
            (SET_MEDIA, &media[..]),
        ];
        let mut row = AddressRow {
            family: INET,
            address: address.octets(),
            luid: self.luid,
            ..AddressRow::default()
        };
        // SAFETY: `row` names the address and the interface the call reads
        // and holds the 80 bytes it writes; it lives through the call.
        let former = unsafe { GetUnicastIpAddressEntry(&mut row) };
        let former = (former == 0).then_some(row.created);
        for (code, request) in requests {
            let mut answer = [0; 16];
            let answer = &mut answer[..request.len()];
            let answered =
                pin!(builtins::fs::device_control(fd, code, request, answer));
            let bound = pin!(builtins::time::sleep(CONTROL));
            match select(answered, bound).await {
                Either::Left((answered, _)) => answered?,
                Either::Right((slept, _)) => {
                    slept?;
                    bail!(
                        TimedOut,
                        "request {code:#010x} of the device: zero answer \
                         within {CONTROL:?}"
                    );
                }
            };
        }
        let mut probes = 0;
        loop {
            // SAFETY: `row` names the address and the interface the call
            // reads and holds the 80 bytes it writes; it lives through the
            // call.
            let found = unsafe { GetUnicastIpAddressEntry(&mut row) };
            if found == 0 && row.dad == PREFERRED && Some(row.created) != former
            {
                break;
            }
            if probes == PROBES {
                bail!(
                    TimedOut,
                    "address {address}: {found}, state {}",
                    row.dad
                );
            }
            probes += 1;
            builtins::time::sleep(PAUSE).await?;
        }
        self.witness(address, server, PROBES).await
    }

    // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지
    // 않게 하는 것을 포함한다."
    /// Proves that a device taken through `adopt` carries packets both ways
    /// for the address `address` of a `prefix`-bit network: the witness of
    /// `address` takes a datagram the device writes, and the device reads a
    /// datagram a socket of this host sends to the server at the port
    /// `WITNESS`, which Windows routes through the interface, each within
    /// `PROOFS` pauses. One read of the device stands submitted through the
    /// probes, a new one only after one completes, and a datagram proves the
    /// read only when its mark names a probe sent after that read stood
    /// submitted, so the read completes through the completion port of this
    /// process: the device answers a read synchronously from the packets it
    /// holds, which skips the port (`SetFileCompletionNotificationModes`),
    /// and a probe read that way proves nothing of the port. The read stays
    /// through every pause, since a dropped read waits for its cancel, which
    /// the adapter of DataPond-ARM completes at the next packet alone. It
    /// answers the packets other than probes and those toward the server that
    /// the device read meanwhile,
    /// in their order, for the caller to carry on. Either way that stays
    /// silent answers `TimedOut`, and a prefix beyond 30 bits `InvalidInput`.
    pub async fn proven(
        &self,
        address: Ipv4Addr,
        prefix: u8,
    ) -> Result<Vec<Vec<u8>>> {
        if prefix > LONGEST {
            bail!(InvalidInput, "a prefix of {prefix} bits");
        }
        let host = BITS - u32::from(prefix);
        let mask = u32::MAX.checked_shl(host).unwrap_or(0);
        let last = ((address.to_bits() & mask) | !mask) - 1;
        let server = if last == address.to_bits() {
            last - 1
        } else {
            last
        };
        self.witness(address, server, PROOFS).await?;
        let to = SocketAddrV4::new(Ipv4Addr::from_bits(server), WITNESS);
        let sender = builtins::socket::connect_udp(SocketAddr::V4(to)).await?;
        let read = async {
            let mut read = pin!(self.taken());
            let mut since = 0;
            let mut held = Vec::new();
            for probe in 0..PROOFS {
                let mut tail = Vec::from(TAIL);
                tail.push(probe.to_le_bytes()[0]);
                let fd = sender.as_raw_fd();
                let sent = pin!(async {
                    builtins::socket::send_exact(tail, fd).await?;
                    builtins::time::sleep(PAUSE).await
                });
                match select(read.as_mut(), sent).await {
                    Either::Left((taken, _)) => {
                        let packet = taken?;
                        let marks = probe - since;
                        let first = since.to_le_bytes()[0];
                        let marked = packet.last().is_some_and(|mark| {
                            marks <= usize::from(u8::MAX)
                                && usize::from(mark.wrapping_sub(first))
                                    <= marks
                        });
                        let probed = carries(&packet, to);
                        if probed && marked {
                            return Ok(held);
                        }
                        // A packet toward the server, the driver itself,
                        // stays here: no peer of the network takes it.
                        let destination = packet.get(DESTINATION_AT);
                        let served = destination == Some(&to.ip().octets()[..]);
                        if !probed && !served {
                            held.push(packet);
                        }
                        read.set(self.taken());
                        since = probe + 1;
                    }
                    Either::Right((slept, _)) => slept?,
                }
            }
            // One datagram more completes the read ahead of its drop, whose
            // cancel the adapter of DataPond-ARM completes at the next
            // packet alone.
            let fd = sender.as_raw_fd();
            builtins::socket::send_exact(Vec::from(TAIL), fd).await?;
            bail!(
                TimedOut,
                "address {address}: the device read zero datagrams"
            )
        };
        let read = read.await;
        sender.close().await.and(read)
    }

    /// Writes a datagram from the port `WITNESS` of `server` to the witness
    /// of `address` every `PAUSE` and answers once the witness takes one,
    /// within `writes` writes.
    async fn witness(
        &self,
        address: Ipv4Addr,
        server: u32,
        writes: usize,
    ) -> Result<()> {
        let from = SocketAddrV4::new(Ipv4Addr::from_bits(server), WITNESS);
        let to = SocketAddrV4::new(address, WITNESS);
        let witness = builtins::socket::bind_udp(SocketAddr::V4(to)).await?;
        let packet = datagram(from, to);
        let mut received = Vec::<u8>::new();
        let fd = witness.as_raw_fd();
        let taken = async {
            let read = builtins::socket::recv(fd, &mut received, PACKET, true);
            let mut read = pin!(read);
            for _ in 0..writes {
                self.send(&packet).await?;
                let pause = pin!(builtins::time::sleep(PAUSE));
                if let Either::Left((read, _)) =
                    select(read.as_mut(), pause).await
                {
                    return read.map(drop);
                }
            }
            bail!(
                TimedOut,
                "address {address}: the witness took zero datagrams"
            )
        };
        let taken = taken.await;
        witness.close().await.and(taken)
    }

    // 교시: "암호화 등 각종 옵션은 모두 사용자가 선택할 수 있어야 하고"
    /// Gives the IPv4 interface of the interface the MTU of `mtu` bytes, the
    /// largest packet Windows routes through it whole: its row read and
    /// written again with that MTU through the IP helper, a row that already
    /// carries it left as it stands, since the write asks the rights of an
    /// administrator that the limited token of the resident lacks; a failure
    /// answers its status.
    pub async fn mtu(&self, mtu: u32) -> Result<()> {
        let mut row = InterfaceRow {
            family: INET,
            luid: self.luid,
            ..InterfaceRow::default()
        };
        // SAFETY: `row` names the family and the interface the call reads
        // and holds the 168 bytes it writes; it lives through the call.
        let read = unsafe { GetIpInterfaceEntry(&mut row) };
        if read != 0 {
            bail!(Other, "the IPv4 interface: {read}");
        }
        if row.mtu == mtu {
            return Ok(());
        }
        row.mtu = mtu;
        row.site_prefix = 0;
        // SAFETY: `row` holds the 168 bytes of the row just read with its
        // MTU and lives through the call.
        let written = unsafe { SetIpInterfaceEntry(&mut row) };
        if written == DENIED {
            bail!(PermissionDenied, "the MTU of {mtu} bytes: {written}");
        }
        if written != 0 {
            bail!(Other, "the MTU of {mtu} bytes: {written}");
        }
        Ok(())
    }

    /// Reads the next packet Windows routes through the interface into
    /// `packet`, which the read clears first: one eDMA read, complete at its
    /// first progress, since each read of the device answers one packet.
    pub async fn receive(&self, packet: &mut Vec<u8>) -> Result<()> {
        packet.clear();
        let fd = self.device.as_raw_fd();
        builtins::pipe::read(fd, packet, PACKET, true)
            .await
            .map(drop)
    }

    /// [`Self::receive`] into a packet of its own, which it answers.
    async fn taken(&self) -> Result<Vec<u8>> {
        let mut packet = Vec::new();
        self.receive(&mut packet).await.map(|()| packet)
    }

    /// Hands the IP packet `packet` to Windows as one that arrived on the
    /// interface: one eDMA write.
    pub async fn send(&self, packet: &[u8]) -> Result<()> {
        let fd = self.device.as_raw_fd();
        let count = packet.len().to_u64();
        builtins::pipe::write(packet, fd, count, false)
            .await
            .map(drop)
    }

    // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지
    // 않게 하는 것을 포함한다."
    /// Answers the handle of the device and leaves it open, so the media of
    /// the interface stays connected and its address stands for a successor
    /// in this process, which takes it through `adopt`; the caller holds
    /// zero read of the device pending, since Windows binds an open device
    /// to another completion port only with none.
    pub fn into_raw(self) -> RawFd {
        self.device.into_raw_fd()
    }

    /// Closes the device, which disconnects the media of the interface; the
    /// interface stands for the next open.
    pub async fn close(self) -> Result<()> {
        self.device.close().await
    }
}

/// Whether `packet` is an IPv4 datagram of UDP to `to`: version 4, protocol
/// 17 and the destination address and port of `to` past a header of the
/// length its first byte names (RFC 791 clause 3.1, RFC 768).
fn carries(packet: &[u8], to: SocketAddrV4) -> bool {
    let Some(&first) = packet.first() else {
        return false;
    };
    let header = usize::from(first & 0x0F) * WORD;
    let port = packet.get(header + PORT_AT..header + PORT_AT + 2);
    first >> 4 == IPV4
        && packet.get(PROTOCOL_AT) == Some(&UDP)
        && packet.get(DESTINATION_AT) == Some(&to.ip().octets()[..])
        && port == Some(&to.port().to_be_bytes()[..])
}

/// The IPv4 datagram of UDP of the witness from `from` to `to`, its header
/// checksum the complement of the sum of its words folded to 16 bits (RFC 791
/// clause 3.1).
fn datagram(from: SocketAddrV4, to: SocketAddrV4) -> Vec<u8> {
    let mut packet = Vec::from(HEADER);
    packet.extend_from_slice(&from.ip().octets());
    packet.extend_from_slice(&to.ip().octets());
    let words = packet.as_chunks::<2>().0.iter();
    let sum: u32 = words.map(|word| u32::from(u16::from_be_bytes(*word))).sum();
    let sum = (sum & 0xFFFF) + (sum >> 16);
    let [_, _, high, low] = ((sum & 0xFFFF) + (sum >> 16)).to_be_bytes();
    packet[10..12].copy_from_slice(&[!high, !low]);
    packet.extend_from_slice(&from.port().to_be_bytes());
    packet.extend_from_slice(&to.port().to_be_bytes());
    packet.extend_from_slice(&TAIL);
    packet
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
        consts::{DIRECTORY, SUFFIX},
        datagram,
    };

    /// The name of the interface of the case, the name the installer gives
    /// the interface of the driver.
    const NAME: &str = "Data Pond";

    /// A name no interface of Windows holds.
    const ABSENT: &str = "Data Pond absent";

    /// The name of the interface of the case with a NUL byte past it, which
    /// Windows would read as that name.
    const NULLED: &str = "Data Pond\0absent";

    /// A prefix one bit past the 30 bits that leave the interface and the
    /// server of its leases two host addresses.
    const WIDE: u8 = 31;

    /// The address of the interface of the case, in the shared address space
    /// of RFC 6598, `100.64.0.0/10`, between whose addresses the inbound rule
    /// `DataPond` of the installer admits every packet, the datagrams of the
    /// witness among them.
    const LOCAL: Ipv4Addr = Ipv4Addr::new(100, 64, 17, 1);

    /// The address of the peer of the case behind the interface.
    const PEER: Ipv4Addr = Ipv4Addr::new(100, 64, 17, 2);

    /// The bits of the network of the case.
    const PREFIX: u8 = 24;

    /// The port of the peer of the case.
    const PORT: u16 = 17_340;

    /// The data of each datagram of the case.
    const PAYLOAD: &[u8] = b"pond";

    /// The bytes of an IPv4 header without options (RFC 791) and of a UDP
    /// header (RFC 768).
    const HEADERS: [usize; 2] = [20, 8];

    /// The protocol number of UDP in an IPv4 header.
    const UDP: u8 = 17;

    /// The eDMA open of the device under the name of the interface answers
    /// `NotFound`, the ground of the os items; the interface `NAME` of the
    /// case opens, takes its address, carries a datagram of a local socket
    /// to the peer out as one packet and the answer of the peer in to that
    /// socket, the answer of a flow the socket opened, which the firewall of
    /// Windows admits, and leaves the network with its close.
    #[test]
    fn packets_both_ways() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        runtime.block_on(async {
            let path = format!("{DIRECTORY}{NAME}{SUFFIX}");
            let path = PathBuf::try_from(path).unwrap();
            let options = FileOptions::default().read_write();
            let ground = builtins::fs::open_file(&path, options).await;
            assert_eq!(*ground.unwrap_err().kind(), ErrorKind::NotFound);

            let tun = Tun::open(NAME).await.unwrap();
            assert_eq!(tun.name(), NAME);
            let absent = Tun::open(ABSENT).await.err().unwrap();
            assert_eq!(*absent.kind(), ErrorKind::NotFound);
            let nulled = Tun::open(NULLED).await.err().unwrap();
            assert_eq!(*nulled.kind(), ErrorKind::InvalidInput);
            let wide = tun.address(LOCAL, WIDE).await.unwrap_err();
            assert_eq!(*wide.kind(), ErrorKind::InvalidInput);
            tun.address(LOCAL, PREFIX).await.unwrap();
            let local = SocketAddr::from((LOCAL, 0));
            let bound = builtins::socket::bind_udp(local).await.unwrap();
            bound.close().await.unwrap();

            let peer = SocketAddrV4::new(PEER, PORT);
            let out = builtins::socket::connect_udp(SocketAddr::V4(peer))
                .await
                .unwrap();
            builtins::socket::send_exact(Vec::from(PAYLOAD), out.as_raw_fd())
                .await
                .unwrap();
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
            let port = u16::from_be_bytes([packet[ip], packet[ip + 1]]);

            let back = SocketAddrV4::new(LOCAL, port);
            tun.send(&datagram(peer, back)).await.unwrap();
            let mut received = Vec::<u8>::new();
            let read = builtins::socket::recv(
                out.as_raw_fd(),
                &mut received,
                64,
                true,
            )
            .await;
            out.close().await.unwrap();
            tun.close().await.unwrap();
            read.unwrap();
            assert_eq!(received, PAYLOAD);
        })
    }
}
