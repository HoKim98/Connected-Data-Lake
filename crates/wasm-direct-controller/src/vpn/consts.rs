//! The virtual private network of the account.

use core::{
    net::Ipv4Addr,
    ops::{Range, RangeInclusive},
    time::Duration,
};

/// The bytes of a `sockaddr_in` of the platform (RFC 3493 clause 3.4).
pub(super) const ADDRESS: usize = 16;

/// The bytes of a `sockaddr_in` as its `socklen_t`.
pub(super) const ADDRESS_LENGTH: u32 = 16;

/// The answers the pipe of one request holds: its one answer.
pub(super) const ANSWER: i32 = 1;

// 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지 않게
// 하는 것을 포함한다."
/// The wait between two binds of the endpoint while `PORT` and `SPARE` both
/// stand held, by the controller before this one and by a controller that
/// starts beside this one, as the two starts of one install of the macOS
/// package do; the one that hands the stop first frees its port.
pub(super) const BUSY: Duration = Duration::from_millis(250);

/// The binds of the endpoint at most while `PORT` and `SPARE` both stand
/// held: 30 s of `BUSY`.
pub(super) const BUSY_BINDS: u32 = 120;

// 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지 않게
// 하는 것을 포함한다."
/// The time the owner carries the packets of the interface on after its
/// stop, so the end of each connection that an owner stopped ahead of it
/// closed, such as a viewer of the remote desktop, reaches its peer.
pub(super) const DRAIN: Duration = Duration::from_millis(500);

/// The header that names the media type of a body (RFC 9110 clause 8.3).
pub(super) const CONTENT_TYPE: &str = "content-type";

/// The checksum in a TCP header (RFC 9293 clause 3.1).
pub(super) const CHECKSUM_AT: usize = 16;

/// The bytes of a control packet of the network: its kind, whose first four
/// bits name version 0 apart from an IPv4 packet, then the four bytes of the
/// address and the two big-endian bytes of the port of the endpoint it
/// names.
pub(super) const CONTROL: usize = 7;

/// The separator of the groups of the UUID form of a key (RFC 9562 clause
/// 4).
pub(super) const DASH: char = '-';

/// The kind of the option that ends the options of a TCP header (RFC 9293
/// clause 3.1).
pub(super) const END: u8 = 0;

/// The flags in a TCP header (RFC 9293 clause 3.1).
pub(super) const FLAGS_AT: usize = 13;

/// The bytes of an IPv4 header and a TCP header without options, which a
/// segment of an MTU leaves to its data (RFC 9293 clause 3.7.1).
pub(super) const HEADS: u32 = 40;

/// The destination address in an IPv4 header (RFC 791 clause 3.1).
pub(super) const DESTINATION: Range<usize> = 16..20;

/// The environment value of the switch of the subsystem.
pub(super) const ENV: &str = "WASM_DIRECT_CONTROLLER_VPN";

/// The header in which the gateway in front of the relay appends the
/// address each request came from, the last entry of its list.
pub(super) const FORWARDED: &str = "x-forwarded-for";

/// The method of each request to the relay that reads.
pub(super) const GET: &str = "GET";

/// The radix of the digits of a key.
pub(super) const HEX: u32 = 16;

/// The addresses of the machines in the network of the account: every
/// address of the network past its first one, the address of the network,
/// and short of its last one, its broadcast (RFC 919).
pub(super) const HOSTS: u32 = (u32::MAX >> PREFIX) - 1;

/// The switch of the subsystem, `--vpn`.
pub(super) const ID: &str = "vpn";

/// The media type of a record and of its answer (RFC 8259 clause 11).
pub(super) const JSON: &str = "application/json";

// 교시: "암호화 등 각종 옵션은 모두 사용자가 선택할 수 있어야 하고"
/// The seconds between the keepalives of each pair until the operator
/// chooses others, the persistent keepalive of WireGuard that holds the
/// mapping of an address translation open.
pub(super) const KEEPALIVE: u16 = 25;

/// The bytes of an X25519 public key (RFC 7748 clause 6.1).
pub(super) const KEY: usize = 32;

/// The separator of the entries of a header list (RFC 9110 clause 5.6.1).
pub(super) const LIST: char = ',';

/// The bits of the length of an IPv4 header in its first byte, in words
/// (RFC 791 clause 3.1).
pub(super) const LOW: u8 = 0x0F;

/// The kind of the option of the maximum segment size of a TCP header (RFC
/// 9293 clause 3.1).
pub(super) const MSS: u8 = 2;

// 교시: "암호화 등 각종 옵션은 모두 사용자가 선택할 수 있어야 하고"
/// The MTU of the interface in bytes until the operator chooses another,
/// the default of WireGuard, which leaves each sealed packet with its UDP
/// and IPv4 heads inside a link of 1500 bytes.
pub(super) const MTU: u32 = 1_420;

/// The MTUs of the interface the operator chooses from: the least an IPv4
/// host takes (RFC 791 clause 3.1) up to a jumbo frame.
pub(super) const MTUS: RangeInclusive<u32> = 576..=9_000;

/// The network of the account in the shared address space of RFC 6598
/// clause 7, kept apart from every public route.
pub(super) const NETWORK: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 0);

/// The bytes of the nonce of ChaCha20-Poly1305 (RFC 8439 clause 2.8) at the
/// head of each datagram: the address of its sender and its counter.
pub(super) const NONCE: usize = 12;

/// The kind of the option of a TCP header that pads the others (RFC 9293
/// clause 3.1).
pub(super) const NOOP: u8 = 1;

/// The length of a TCP header in its upper four bits, in words (RFC 9293
/// clause 3.1).
pub(super) const OFFSET_AT: usize = 12;

/// The bytes one eDMA recv of the endpoint takes at most: the largest IPv4
/// packet (RFC 791 clause 3.1).
pub(super) const PACKET: u64 = 65_535;

/// The route of the rendezvous on the local HTTP owner of a controller
/// behind its key at the relay.
pub(super) const PATH: &str = "/v1/vpn";

/// The maximum time public address observation can delay known peers.
pub(super) const PUBLIC_ADDRESS_WAIT: Duration = Duration::from_secs(8);

/// The maximum time one peer can hold the sequential rendezvous queue.
pub(super) const RENDEZVOUS_WAIT: Duration = Duration::from_secs(8);

/// The TCP port of the HTTP owner of every machine at its address in the
/// network of the account, the port of the local HTTP owner.
pub(super) const PEERS: u16 = 17_832;

/// The UDP port the endpoint of every machine stands at, the port of
/// WireGuard.
pub(super) const PORT: u16 = 51_820;

// 교시: "원격 리소스 간 직접 연결이 불가능한 경우, 반드시 홀펀칭해 고성능 VPN
// 을 뚫어 사용하라고 했다." The STUN Binding uses the VPN UDP socket itself.
// Its XOR-MAPPED-ADDRESS is advertised first as a server-reflexive candidate
// for the peer to punch (RFC 8489 §14.2 and ICE, RFC 8445 §5.1.1.2).
// https://www.rfc-editor.org/rfc/rfc8489.html#section-14.2
// https://www.rfc-editor.org/rfc/rfc8445.html#section-5.1.1.2
/// The bytes of a STUN message header (RFC 8489 clause 5).
pub(super) const STUN_HEADER_BYTES: usize = 20;
/// The method and class bytes of a STUN Binding request.
pub(super) const STUN_BINDING_REQUEST: [u8; 2] = [0, 1];
/// The method and class bytes of a STUN Binding success response.
pub(super) const STUN_BINDING_SUCCESS: [u8; 2] = [1, 1];
/// The magic cookie of a STUN message (RFC 8489 clause 5).
pub(super) const STUN_COOKIE: [u8; 4] = [0x21, 0x12, 0xa4, 0x42];
/// The attribute type of XOR-MAPPED-ADDRESS (RFC 8489 clause 14.2).
pub(super) const STUN_XOR_MAPPED_ADDRESS: u16 = 0x20;
/// The bytes of a STUN attribute header, the alignment of its value.
pub(super) const STUN_ATTRIBUTE_BYTES: usize = 4;
/// The bytes of an IPv4 XOR-MAPPED-ADDRESS value.
pub(super) const STUN_IPV4_ADDRESS_BYTES: usize = 8;
/// The family byte of an IPv4 STUN address.
pub(super) const STUN_IPV4_FAMILY: u8 = 1;
/// The seconds one STUN Binding exchange waits for its response.
pub(super) const STUN_WAIT: Duration = Duration::from_secs(2);

/// The method of each request to the relay that hands it a record.
pub(super) const POST: &str = "POST";

/// The bits of the network of the account (RFC 6598 clause 7).
pub(super) const PREFIX: u8 = 10;

/// The route of the count of the pairs of this machine on the local HTTP
/// owner, the count of the VPN connections of the status bar of the VS Code
/// extension.
pub(super) const PAIRS: &str = "^/v1/vpn/pairs$";

// 교시: "암호화 등 각종 옵션은 모두 사용자가 선택할 수 있어야 하고"
/// The cipher that seals each datagram of a pair, the protocol the console
/// shows for the network.
pub(super) const PROTOCOL: &str = "ChaCha20-Poly1305";

/// The kind of the control packet each side of a pair sends to each
/// endpoint of the other, naming the endpoint it goes to.
/// Both sides send overlapping rounds during rendezvous so their NAT
/// mappings can admit the other's datagrams. See [Ford, Srisuresh, and
/// Kegel, USENIX ATC 2005, §3.4](https://bford.info/pub/net/p2pnat/).
pub(super) const PUNCH: u8 = 0;

/// The protocol in an IPv4 header (RFC 791 clause 3.1).
pub(super) const PROTOCOL_AT: usize = 9;

/// The messages the pipe of the VPN owner holds at once (the worker pipe of
/// wasm-direct-core `thread::pool` holds 64 signals).
pub(super) const QUEUE: i32 = 64;

/// The kind of the control packet that answers a punch to each endpoint of
/// its sender, naming the endpoint of this machine the punch reached.
pub(super) const REACHED: u8 = 1;

/// The route of the relay ahead of the key of a controller and the route of
/// its local HTTP owner (`REMOTE`, `src/consts.rs:47`).
pub(super) const REMOTE: &str = "/remote/";

// 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지 않게
// 하는 것을 포함한다."
/// The opens of the device again at most after an address that timed out:
/// DataPond-ARM left a request of its device unanswered right after the
/// handovers of releases 529 and 530, and a device opened again answers.
pub(super) const REOPENS: u32 = 3;

/// The route of the rendezvous of the network on the local HTTP owner.
pub(super) const ROUTE: &str = "^/v1/vpn$";

/// The bytes of the address of the sender at the head of a nonce, an IPv4
/// address (RFC 791 clause 3.1).
pub(super) const SENDER: usize = 4;

/// The source address in an IPv4 header (RFC 791 clause 3.1).
pub(super) const SOURCE: Range<usize> = 12..16;

/// The bytes of a TCP header without options (RFC 9293 clause 3.1).
pub(super) const SEGMENT: usize = 20;

/// The UDP port the endpoint of a machine stands at while the controller
/// before it holds `PORT` through its handover.
pub(super) const SPARE: u16 = 51_821;

/// The count of punches a pair sends without an answer before the pair leaves
/// and its peer is asked for a record again.
pub(super) const STALE: u64 = 8;
/// Milliseconds without an authenticated peer datagram before it is offline.
pub(super) const HEARTBEAT_TIMEOUT: i64 = 90_000;

// 교시: "암호화 등 각종 옵션은 모두 사용자가 선택할 수 있어야 하고"
/// The route of the options and the pairs of the network on the local HTTP
/// owner: `GET` answers them and `POST` chooses the options.
pub(super) const STATE: &str = "^/v1/vpn/state$";

/// The flag of a TCP segment that opens a connection (RFC 9293 clause 3.1).
pub(super) const SYN: u8 = 0x02;

/// The protocol number of TCP in an IPv4 header (RFC 9293 clause 3.1).
pub(super) const TCP: u8 = 6;

/// The version of an IPv4 header in its first four bits (RFC 791 clause
/// 3.1).
pub(super) const VERSION: u8 = 4;

/// The UDP port of the datagram that wakes the read the interface holds at
/// a handover, toward the neighbour address of this machine in the network
/// (the discard service, RFC 863), so the close of the interface ends at
/// once: the adapter of DataPond-ARM held its close 18 to 20 s, up to the
/// next packet of the network past the cancel of its read.
#[cfg(target_os = "windows")]
pub(super) const WAKE: u16 = 9;

// 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지 않게
// 하는 것을 포함한다."
/// The time the owner waits at a handover for the read the wake completes,
/// so no completion of that read reaches the completion port of a
/// successor in this process that adopts the device: a read dropped at the
/// wake reached the port of the successor, whose runtime wrote into the
/// entry of the engine before (DataPond-VM 9224, RtlRbRemoveNode at
/// 12:37:35Z) while the engine before waited for it at its drop (3476 under
/// page heap).
#[cfg(target_os = "windows")]
pub(super) const WOKEN: Duration = Duration::from_millis(500);

// 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지 않게
// 하는 것을 포함한다."
/// The wakes the owner sends at a handover, one each `WOKEN`, until the read
/// of the interface completes: the adapter of DataPond-ARM completes that
/// read at a packet alone.
#[cfg(target_os = "windows")]
pub(super) const WAKES: u32 = 10;

// 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지 않게
// 하는 것을 포함한다."
/// The bytes of one word of the lengths of an IPv4 or TCP header (RFC 791
/// clause 3.1).
pub(super) const WORD: usize = 4;

cfg_select! {
    target_os = "linux" => {
        /// The send of a datagram that answers `EAGAIN` at once when the
        /// socket holds no room for it (`MSG_DONTWAIT` of
        /// /usr/include/x86_64-linux-gnu/bits/socket.h).
        pub(super) const DONTWAIT: i32 = 0x40;

        /// The first two bytes of a `sockaddr_in` of Linux: `AF_INET` as
        /// its `sa_family_t` (/usr/include/netinet/in.h).
        pub(super) const FAMILY: [u8; 2] = 2_u16.to_ne_bytes();

        /// The routing trie of the kernel, whose host leaves name the local
        /// addresses of the machine (proc_net(5)).
        pub(super) const FIB_TRIE: &str = "/proc/net/fib_trie";

        /// The head of a leaf of the routing trie, before its address.
        pub(super) const LEAF: &str = "|-- ";

        /// The end of a line of the routing trie.
        pub(super) const LINE: u8 = b'\n';

        /// The line under a leaf of the routing trie that names it a local
        /// address of the machine.
        pub(super) const LOCAL: &str = "/32 host LOCAL";

        /// The name of the interface of the network, the first free number
        /// in place of `%d`.
        pub(super) const NAME: &str = "pond%d";

        /// The bytes of one eDMA read of the routing trie: one page.
        pub(super) const PAGE: u64 = 4_096;
    }
    target_os = "macos" => {
        /// The send of a datagram that answers `EAGAIN` at once when the
        /// socket holds no room for it (`MSG_DONTWAIT` of the sys/socket.h
        /// of the macOS SDK).
        pub(super) const DONTWAIT: i32 = 0x80;

        /// The first two bytes of a `sockaddr_in` of macOS: its length
        /// `sin_len` and `AF_INET` (the netinet/in.h of the macOS SDK).
        pub(super) const FAMILY: [u8; 2] = [16, 2];

        /// `AF_INET`, the family byte of a `sockaddr` of macOS that names an
        /// IPv4 address (the sys/socket.h of the macOS SDK).
        pub(super) const INET: u8 = 2;

        /// The name of the interface of the network, the first free utun
        /// number in place of `%d`.
        pub(super) const NAME: &str = "utun%d";
    }
    target_os = "windows" => {
        /// The send of a datagram under zero flags: the endpoint itself
        /// answers `WSAEWOULDBLOCK` at once while it holds no room for it,
        /// through `NONBLOCK`.
        pub(super) const DONTWAIT: i32 = 0;

        /// The first two bytes of a `sockaddr_in` of Windows: `AF_INET` as
        /// its `ADDRESS_FAMILY` (the ws2def.h of the Windows SDK).
        pub(super) const FAMILY: [u8; 2] = 2_u16.to_ne_bytes();

        /// The answer of GetIpAddrTable for a table larger than its buffer
        /// (`ERROR_INSUFFICIENT_BUFFER` of the winerror.h of the Windows
        /// SDK).
        pub(super) const MORE: u32 = 122;

        /// The name of the interface of the network: the interface of the
        /// TAP-Windows6 driver that the installer makes.
        pub(super) const NAME: &str = "Data Pond";

        /// The request of ioctlsocket that makes a socket answer
        /// `WSAEWOULDBLOCK` in place of a wait (`FIONBIO` of the winsock2.h
        /// of the Windows SDK, `_IOW('f', 126, u_long)`).
        pub(super) const NONBLOCK: i32 = 0x8004_667E_u32.cast_signed();

        /// The 32-bit words of a row of the table of IPv4 addresses, its
        /// address first (`MIB_IPADDRROW` of the ipmib.h of the Windows SDK).
        pub(super) const ROW: usize = 6;

        /// The 32-bit words ahead of the first row of that table: its count
        /// of rows (`dwNumEntries`).
        pub(super) const ROWS_AT: usize = 1;
    }
}
