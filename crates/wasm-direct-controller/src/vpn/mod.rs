//! The virtual private network of the account.
//!
//! When STUN is configured, the VPN sends Binding requests from its data
//! socket. It advertises the IPv4 address and UDP port observed by the STUN
//! server as the server-reflexive candidate at the head of the list
//! ([RFC 8489 §14.2] for XOR-MAPPED-ADDRESS, [RFC 8445 §5.1.1.2] for
//! candidate gathering).
//! The account relay exchanges candidates and peer keys. The responder
//! starts sending authenticated UDP PUNCH messages before replying over the
//! relay, and the initiator starts on receipt of that reply. Bounded retries
//! let the two sides' outbound sends overlap and open a direct path through
//! their NATs ([RFC 5128 §3.3.1], [Ford, Srisuresh, and Kegel, §3.4]).
//! The controller adapts ICE connectivity checks ([RFC 8445 §7]) to its
//! pair-authenticated PUNCH exchange. The initiator can hold one early
//! datagram until the relay answer supplies the peer key. For datagrams
//! outside the advertised on-link path, the controller learns the peer's
//! direct endpoint from the authenticated datagram's source IPv4 address
//! and UDP port. This applies ICE's peer-reflexive learning principle
//! ([RFC 8445 §7.3.1.3]) when the peer-facing NAT mapping differs from
//! the one reported by STUN.
//!
//! [RFC 8489 §14.2]: https://www.rfc-editor.org/rfc/rfc8489.html#section-14.2
//! [RFC 8445 §5.1.1.2]: https://www.rfc-editor.org/rfc/rfc8445.html#section-5.1.1.2
//! [RFC 8445 §7]: https://www.rfc-editor.org/rfc/rfc8445.html#section-7
//! [RFC 8445 §7.3.1.3]: https://www.rfc-editor.org/rfc/rfc8445.html#section-7.3.1.3
//! [RFC 5128 §3.3.1]: https://www.rfc-editor.org/rfc/rfc5128.html#section-3.3.1
//! [Ford, Srisuresh, and Kegel, §3.4]: https://www.usenix.org/legacy/events/usenix05/tech/general/full_papers/ford/ford_html/#SECTION00034000000000000000

mod consts;
mod echo;

use alloc::{
    boxed::Box,
    collections::{BTreeMap, BTreeSet},
    format,
    string::String,
    vec::Vec,
};
use core::{
    future::{Future, pending},
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    ops::Range,
    pin::pin,
    time::Duration,
};

use ring::{
    aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey},
    agreement::{
        EphemeralPrivateKey, UnparsedPublicKey, X25519, agree_ephemeral,
    },
    rand::{SecureRandom, SystemRandom},
};
use serde::{Deserialize, Serialize};
use wasm_direct_console::user::User;
use wasm_direct_core::{
    builtins::{clock, pipe, socket, time},
    clap::{Arg, ArgAction, ArgMatches, Command},
    digest::{Context, SHA256},
    error::{Error, ErrorKind, bail},
    fd::{AsRawFd, OwnedFd, RawFd},
    future::spawn_local,
    futures::{
        StreamExt,
        future::{Either, Fuse, FusedFuture, FutureExt, select},
        stream::FuturesUnordered,
    },
    path::PathBuf,
    pipe::{TypedPipe2, TypedRx, TypedTx},
    result::Result,
    serde::{BytesDeserialize, BytesSerialize},
};
use wasm_direct_host::host::Host;
use wasm_direct_http::{HttpHandle, HttpMethod, HttpResponse};
use wasm_direct_tls::trust::Trust;

use crate::{
    http::Http,
    relay::Relay,
    settings::{Settings, VpnOptions},
};

use self::consts::{
    ADDRESS, ADDRESS_LENGTH, ANSWER, BUSY, BUSY_BINDS, CHECKSUM_AT,
    CONTENT_TYPE, CONTROL, DASH, DESTINATION, DONTWAIT, DRAIN, END, ENV,
    FAMILY, FLAGS_AT, FORWARDED, GET, HEADS, HEARTBEAT_TIMEOUT, HEX, HOSTS, ID,
    JSON, KEEPALIVE, KEY, LIST, LOW, MSS, MTU, MTUS, NAME, NETWORK, NONCE,
    NOOP, OFFSET_AT, PACKET, PAIRS, PATH, PEERS, PORT, POST, PREFIX, PROTOCOL,
    PROTOCOL_AT, PUBLIC_ADDRESS_WAIT, PUNCH, QUEUE, REACHED, REMOTE,
    RENDEZVOUS_WAIT, REOPENS, ROUTE, SEGMENT, SENDER, SOURCE, SPARE, STALE,
    STATE, STUN_ATTRIBUTE_BYTES, STUN_BINDING_REQUEST, STUN_BINDING_SUCCESS,
    STUN_COOKIE, STUN_HEADER_BYTES, STUN_IPV4_ADDRESS_BYTES, STUN_IPV4_FAMILY,
    STUN_WAIT, STUN_XOR_MAPPED_ADDRESS, SYN, TCP, VERSION, WORD,
};
#[cfg(target_os = "windows")]
use self::consts::{WAKE, WAKES, WOKEN};

const FORWARD: u8 = 2;
const FORWARDED_PACKET: u8 = 3;
const VIA_PROBE: u8 = 4;
const VIA_REPLY: u8 = 5;
const RENDEZVOUS_BATCH: usize = 4;
const PUNCH_ROUNDS: u8 = 4;
const PUNCH_INTERVAL: Duration = Duration::from_secs(1);
const ECHO_ROUTE: &str = "^/v1/vpn/echo$";
const SERVICE_UNAVAILABLE: u16 = 503;

#[cfg(all(test, target_os = "linux"))]
mod nat_case;

enum RelayReply {
    Live(wasm_direct_tls::response::Response),
    #[cfg(all(test, target_os = "linux"))]
    Fixture(u16, Vec<u8>),
}

impl RelayReply {
    fn parts(&self) -> (u16, &[u8]) {
        match self {
            Self::Live(response) => (response.status, &response.body),
            #[cfg(all(test, target_os = "linux"))]
            Self::Fixture(status, body) => (*status, body),
        }
    }
}

#[cfg(windows)]
#[path = "os/windows.rs"]
mod windows_socket;

cfg_select! {
    target_os = "linux" => {
        use wasm_direct_tun::tun::Tun;

        use crate::os::linux::sendto;
    }
    target_os = "macos" => {
        use wasm_direct_tun::utun::Tun;

        use crate::os::macos::sendto;
    }
    target_os = "windows" => {
        use wasm_direct_core::primitive::ShortPrimitive as _;
        use wasm_direct_tun::tap::Tun;

        use crate::os::windows::{
            CloseHandle, GetCurrentProcessId, ioctlsocket, sendto,
        };

        use self::consts::NONBLOCK;
    }
}

/// The rendezvous record of a machine in the network of the account: its
/// address in the network, the UDP endpoints it can be reached at, at the
/// port it sends its packets from, and the X25519 public key it made for the
/// pair (RFC 7748 clause 6.1), with the extra preshared key of the pair when
/// either side chose one, the key of the asking side echoed in the answer.
#[derive(Deserialize, Serialize)]
struct Peer {
    address: Ipv4Addr,
    endpoints: Vec<SocketAddrV4>,
    key: [u8; KEY],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    preshared: Option<[u8; KEY]>,
}

/// The pair of this machine and one peer: the endpoints of the peer and the
/// endpoint its first opened datagram came from or its answer to a punch
/// named, the ChaCha20-Poly1305 key of
/// their agreement (RFC 8439), the counter of the next datagram this machine
/// seals, and the window of the counters it opened, the highest one and bit
/// by bit the 64 at and below it (RFC 6479).
struct Pair {
    endpoint: Option<SocketAddrV4>,
    last_seen: Option<i64>,
    lan: Option<(SocketAddrV4, i64)>,
    via_seen: Option<(Ipv4Addr, i64)>,
    via_probe: Option<i64>,
    endpoints: Vec<SocketAddrV4>,
    highest: u64,
    key: LessSafeKey,
    preshared: bool,
    punches_left: u8,
    /// The agreed bytes of `key`, which a handover hands the successor.
    #[cfg(windows)]
    secret: [u8; KEY],
    sent: u64,
    window: u64,
}

// 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지 않게
// 하는 것을 포함한다."
/// One pair as a controller hands it to its successor at a handover: the
/// address of the peer, its endpoints, the agreed key bytes, the counter of
/// the next datagram this machine seals and the window of the counters it
/// opened.
#[derive(Clone, Deserialize, Serialize)]
struct Handed {
    address: Ipv4Addr,
    endpoint: Option<SocketAddrV4>,
    #[serde(default)]
    last_seen: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    lan: Option<(SocketAddrV4, i64)>,
    endpoints: Vec<SocketAddrV4>,
    highest: u64,
    preshared: bool,
    secret: [u8; KEY],
    sent: u64,
    window: u64,
}

/// A handover the serve took: the id of the process of the successor,
/// whether it takes a device left open in its process, the sending end of
/// the pipe of its answer and the pairs to hand.
type Handing3 = (u32, bool, TypedTx<Result<Vec<u8>>, RawFd>, Vec<Handed>);

/// The handover of the VPN owner as the stop at `/v1/stop` asks it.
pub struct Handing(TypedTx<Message, RawFd>);

impl Handing {
    /// A detached copy of this handing, one for each request of the stop.
    pub fn detach(&self) -> Self {
        Self(self.0.detach())
    }

    /// Hands the owner `Hand` and answers the `Handover` it writes in JSON
    /// on a pipe of its own once it closed its interface and its endpoint,
    /// which ends the owner; `kept` names a successor that takes a device
    /// left open in its process.
    pub async fn hand(&self, process: u32, kept: bool) -> Result<Vec<u8>> {
        let pipe = pipe::pipe2(ANSWER).await?;
        let hand = Message::Hand(process, kept, pipe.tx.detach());
        let sent = self.0.send(hand).await;
        let answer = match sent {
            Ok(()) => pipe.rx.next().await.and_then(|answer| answer),
            Err(error) => Err(error),
        };
        let closed = pipe.rx.close().await.and(pipe.tx.close().await);
        closed.and(answer)
    }
}

/// The handover of the VPN owner to the successor of its controller: each
/// pair with its keys, its counters and its window. A controller of an
/// earlier release also copies the handles of its interface and endpoint
/// into the successor and names them here; the successor closes those
/// copies, so the device it opens itself stands free once that controller
/// ends. An engine whose successor follows in its own process leaves its
/// device open and names its very handle under `kept`, so the media stays
/// connected and the address stands through the handover; the successor
/// takes it once it carries packets both ways, and opens the device again
/// otherwise.
#[derive(Deserialize, Serialize)]
pub struct Handover {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    device: Option<RawFd>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    endpoint: Option<RawFd>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    port: Option<u16>,
    #[serde(default)]
    kept: bool,
    pairs: Vec<Handed>,
}

impl Pair {
    fn fresh(now: Option<i64>, seen: i64) -> bool {
        now.is_some_and(|now| {
            (0..=HEARTBEAT_TIMEOUT).contains(&now.saturating_sub(seen))
        })
    }

    fn lan_endpoint(&self, now: Option<i64>) -> Option<SocketAddrV4> {
        let (endpoint, seen) = self.lan?;
        Self::fresh(now, seen).then_some(endpoint)
    }

    fn live_endpoint(&self, now: Option<i64>) -> Option<SocketAddrV4> {
        self.lan_endpoint(now).or_else(|| {
            self.last_seen
                .filter(|&seen| Self::fresh(now, seen))
                .and(self.endpoint)
        })
    }

    /// An X25519 key of this machine for one pair, made from the random
    /// source of ring as the key share of wasm-direct-tls `Hello::new`
    /// makes it, beside its public key.
    fn generate() -> Result<(EphemeralPrivateKey, [u8; KEY])> {
        let random = SystemRandom::new();
        let private = EphemeralPrivateKey::generate(&X25519, &random)
            .map_err(|_| ErrorKind::InvalidInput)?;
        let public = private
            .compute_public_key()
            .map_err(|_| ErrorKind::InvalidInput)?;
        let public = <[u8; KEY]>::try_from(public.as_ref())
            .map_err(|_| ErrorKind::InvalidInput)?;
        Ok((private, public))
    }

    /// The pair of the key `private` of this machine, its public key `own`
    /// and the public key `theirs` of the peer at `endpoints`: the SHA-256
    /// digest of their X25519 shared secret and both public keys, the lower
    /// first, then the extra key `preshared` when given, keys
    /// ChaCha20-Poly1305 for both ways, as both sides compute it alike. A
    /// public key of the peer that agrees on no shared secret answers
    /// invalid data.
    fn new(
        private: EphemeralPrivateKey,
        own: &[u8; KEY],
        theirs: &[u8; KEY],
        endpoints: Vec<SocketAddrV4>,
        preshared: Option<&[u8; KEY]>,
    ) -> Result<Self> {
        let (low, high) = (own.min(theirs), own.max(theirs));
        let public = UnparsedPublicKey::new(&X25519, theirs);
        let digest = agree_ephemeral(private, &public, |shared| {
            let mut context = Context::new(&SHA256);
            for part in [shared, low, high] {
                context.update(part);
            }
            if let Some(preshared) = preshared {
                context.update(preshared);
            }
            context.finish()
        })
        .map_err(|_| ErrorKind::InvalidData)?;
        let secret = <[u8; KEY]>::try_from(digest.as_ref())
            .map_err(|_| ErrorKind::InvalidInput)?;
        Self::keyed(secret, endpoints, preshared.is_some())
    }

    // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지 않게
    // 하는 것을 포함한다."
    /// The record of this pair with the peer at `address` that this
    /// controller hands its successor: the key bytes, both counters and the
    /// window, so the successor seals and opens on where this one stopped.
    #[cfg(windows)]
    fn hand(&self, address: Ipv4Addr) -> Handed {
        Handed {
            address,
            endpoint: self.endpoint,
            last_seen: self.last_seen,
            lan: self.lan,
            endpoints: self.endpoints.clone(),
            highest: self.highest,
            preshared: self.preshared,
            secret: self.secret,
            sent: self.sent,
            window: self.window,
        }
    }

    /// The pair of the record `handed`, at the counters and the window it
    /// names, beside the address of its peer.
    fn take(handed: Handed) -> Result<(Ipv4Addr, Self)> {
        let mut pair =
            Self::keyed(handed.secret, handed.endpoints, handed.preshared)?;
        pair.endpoint = handed.endpoint;
        // Older handovers can restore a route without a received heartbeat.
        pair.last_seen = handed.last_seen;
        pair.lan = handed.lan;
        pair.highest = handed.highest;
        pair.sent = handed.sent;
        pair.window = handed.window;
        Ok((handed.address, pair))
    }

    /// The pair of the agreed key bytes `secret` at `endpoints`, at its first
    /// counters: the form `new` ends in, and the one the successor of this
    /// controller takes each pair this one hands it in.
    fn keyed(
        secret: [u8; KEY],
        endpoints: Vec<SocketAddrV4>,
        preshared: bool,
    ) -> Result<Self> {
        let key = UnboundKey::new(&CHACHA20_POLY1305, &secret)
            .map_err(|_| ErrorKind::InvalidInput)?;
        Ok(Self {
            endpoint: None,
            last_seen: None,
            lan: None,
            via_seen: None,
            via_probe: None,
            endpoints,
            highest: u64::MIN,
            key: LessSafeKey::new(key),
            preshared,
            punches_left: 0,
            #[cfg(windows)]
            secret,
            sent: u64::MIN,
            window: u64::MIN,
        })
    }

    // 교시: "암호화 등 각종 옵션은 모두 사용자가 선택할 수 있어야 하고"
    /// An extra preshared key for one pair: 32 bytes of the random source of
    /// ring, as the preshared key of WireGuard.
    fn preshared() -> Result<[u8; KEY]> {
        let mut preshared = [u8::MIN; KEY];
        SystemRandom::new()
            .fill(&mut preshared)
            .map_err(|_| ErrorKind::InvalidInput)?;
        Ok(preshared)
    }

    /// Seals `packet` from the address `from` into `sealed`: the nonce, the
    /// address of the sender and the counter of the datagram in eight
    /// big-endian bytes, then the encrypted packet and its tag; the address
    /// in the nonce keeps both ways under the one key apart. A counter past
    /// its last value answers invalid input.
    fn seal(
        &mut self,
        from: Ipv4Addr,
        packet: &[u8],
        sealed: &mut Vec<u8>,
    ) -> Result<()> {
        let mut nonce = [u8::MIN; NONCE];
        let (sender, counter) = nonce.split_at_mut(SENDER);
        sender.copy_from_slice(&from.octets());
        counter.copy_from_slice(&self.sent.to_be_bytes());
        self.sent = self.sent.checked_add(1).ok_or(ErrorKind::InvalidInput)?;
        sealed.clear();
        sealed.extend_from_slice(&nonce);
        sealed.extend_from_slice(packet);
        let nonce = Nonce::assume_unique_for_key(nonce);
        let inner = &mut sealed[NONCE..];
        let tag = self
            .key
            .seal_in_place_separate_tag(nonce, Aad::empty(), inner)
            .map_err(|_| ErrorKind::InvalidInput)?;
        sealed.extend_from_slice(tag.as_ref());
        Ok(())
    }

    /// Opens the encrypted packet and tag `sealed` under `nonce` in place
    /// and answers the packet, when the counter of the nonce stands open in
    /// the window and the tag holds; the window then closes that counter,
    /// so a datagram sent again opens nothing.
    fn open<'d>(
        &mut self,
        nonce: [u8; NONCE],
        sealed: &'d mut [u8],
    ) -> Option<&'d [u8]> {
        let after = self.after(u64::from_be_bytes(*nonce.last_chunk()?))?;
        let nonce = Nonce::assume_unique_for_key(nonce);
        let packet =
            self.key.open_in_place(nonce, Aad::empty(), sealed).ok()?;
        (self.highest, self.window) = after;
        Some(packet)
    }

    /// The highest counter and the window after `counter` opens, when it
    /// stands open: past the highest counter, which then moves to it, or
    /// one of the 64 counters at and below the highest one that the window
    /// holds unopened (RFC 6479 clause 2).
    fn after(&self, counter: u64) -> Option<(u64, u64)> {
        let Some(behind) = self.highest.checked_sub(counter) else {
            let ahead = u32::try_from(counter - self.highest).ok();
            let window = ahead.and_then(|ahead| self.window.checked_shl(ahead));
            return Some((counter, window.unwrap_or(u64::MIN) | 1));
        };
        let behind = u32::try_from(behind).ok()?;
        let bit = 1_u64.checked_shl(behind)?;
        (self.window & bit == u64::MIN)
            .then_some((self.highest, self.window | bit))
    }
}

/// A message to the VPN owner.
enum Message {
    /// A new account of a sign-in, from the task that follows the pipe of
    /// the accounts.
    Account(User),
    /// The sending end of the pipe that takes the count of the pairs of this
    /// machine in JSON.
    Pairs(TypedTx<Result<Vec<u8>>, RawFd>),
    Echo(Ipv4Addr, TypedTx<Result<Vec<u8>>, RawFd>),
    /// The record of a peer, beside the sending end of the pipe that takes
    /// the record of this machine in JSON.
    Request(Peer, TypedTx<Result<Vec<u8>>, RawFd>),
    /// The options the operator chose, if any, beside the sending end of the
    /// pipe that takes the state of the network in JSON.
    State(Option<VpnOptions>, TypedTx<Result<Vec<u8>>, RawFd>),
    /// The handover to the successor of this controller, the id of whose
    /// process the stop at `/v1/stop` names, and whether it takes a device
    /// left open in its process, beside the sending end of the pipe that
    /// takes the `Handover` of this owner in JSON; the owner then ends at
    /// once with its interface and endpoint left open.
    Hand(u32, bool, TypedTx<Result<Vec<u8>>, RawFd>),
    /// The stop of the root owner, which ends the owner.
    Stop,
}

// 교시: "암호화 등 각종 옵션은 모두 사용자가 선택할 수 있어야 하고" and "VPN
// 활성화 시 네트워크 토폴로지에도 점선으로 표기해야 한다."
/// The state of the network of this machine in the JSON form of the details
/// of the network of the original console: its address, the options of the
/// operator, its pairs, its port and the cipher of its datagrams.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct State {
    address: Ipv4Addr,
    keepalive: u16,
    mtu: u32,
    peers: Vec<Link>,
    port: u16,
    protocol: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DownState {
    status: &'static str,
    stage: &'static str,
    peers: Vec<Link>,
}

/// One pair of the state: the address of the peer, whether a datagram of
/// the peer opened at an endpoint, that endpoint, and whether its key takes
/// an extra preshared key.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Link {
    address: Ipv4Addr,
    connected: bool,
    endpoint: Option<SocketAddrV4>,
    preshared_key: bool,
    transport: LegacyLinkTransport,
    path: LinkTransport,
    #[serde(skip_serializing_if = "Option::is_none")]
    via: Option<Ipv4Addr>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
enum LegacyLinkTransport {
    UdpDirect,
    Disconnected,
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum LinkTransport {
    L3Direct,
    VpnDirect,
    Via,
    Down,
}

/// An event of the VPN owner: the completion of one of the reads it waits
/// on together.
enum Event {
    /// A packet of the interface.
    Packet(Result<Vec<u8>>),
    /// A datagram of the endpoint and its sender.
    Datagram(Result<(Vec<u8>, SocketAddr)>),
    /// A message of its pipe.
    Message(Result<Message>),
    /// The address the gateway in front of the relay saw this machine at,
    /// beside the addresses of the other machines of the account.
    Public(Result<(Option<Ipv4Addr>, BTreeMap<Ipv4Addr, String>)>),
    /// The account's relay registrations are due for another lookup.
    Discover(Result<()>),
    /// The pair agreed with the peer at an address through the relay.
    Pair(Ipv4Addr, Result<Box<Pair>>),
    /// The peer may be asked again after giving its inbound request a turn.
    Retry(Ipv4Addr),
    Echo(Ipv4Addr),
    Punch(Result<()>),
    /// The end of the seconds between two keepalives of each pair.
    Keepalive(Result<()>),
    Stun(Result<()>),
    /// The workspace received a change to the pair count.
    Changed(Result<()>),
}

struct PendingEcho {
    echo: echo::Echo,
    endpoint: SocketAddrV4,
    answer: TypedTx<Result<Vec<u8>>, RawFd>,
}

struct StunBinding {
    server: SocketAddrV4,
    request: [u8; STUN_HEADER_BYTES],
    attempts: u8,
}

impl StunBinding {
    async fn new(server: SocketAddrV4) -> Result<Self> {
        let mut request = [0; STUN_HEADER_BYTES];
        request[..2].copy_from_slice(&STUN_BINDING_REQUEST);
        request[4..8].copy_from_slice(&STUN_COOKIE);
        clock::fill_random(&mut request[8..]).await?;
        Ok(Self {
            server,
            request,
            attempts: 0,
        })
    }

    fn matches(&self, from: SocketAddr, reply: &[u8]) -> bool {
        from == SocketAddr::V4(self.server)
            && reply.get(8..STUN_HEADER_BYTES)
                == Some(&self.request[8..STUN_HEADER_BYTES])
    }
}

// 교시: "원격 리소스 간 직접 연결이 불가능한 경우, 반드시 홀펀칭해 고성능 VPN
// 을 뚫어 사용하라고 했다." and "19. https://relay.mobilex.kr/remote/<key>/...
// 주소는 VPN 홀펀칭 등에도 사용한다." and "즉, 하나의 계정이 그 자체로 하나의
// 클러스터가 되는 것이다." and "동기화나 lock 이 필요한 모든 작업은 lock 이
// 아니라 wasm-direct-core task spawn + pipe2 로 io_uring 이나 NVMe 와 같이 해당
// 작업담당자 task 를 전용으로 만들어 작업을 비동기 제출+대기하는 식으로 작업
// 큐를 구성해 처리해야 한다." and "Clap CLI 명령인자(환경변수도 지원) 로
// 명시적으로 특정 서브시스템만 활성화하는 방식으로 각 에이전트가 절대 충돌할
// 일이 없도록 구현할 수 있다."
/// The VPN owner of the controller: it holds the virtual interface of the
/// network of the account, 100.64.0.0/10, where the machine stands at the
/// address its identity names, the UDP endpoint of the machine at port
/// 51820, at 51821 while the controller before it holds 51820 through its
/// handover, and the table of its peers, each with the key of its pair. Each
/// packet the machine sends to a peer leaves the interface through one eDMA
/// read and the endpoint as one datagram sealed under that key to the
/// endpoint of that peer, and each datagram of a peer that opens under its
/// key at a counter not opened before enters the interface through one eDMA
/// write, while `POST /v1/vpn` of the local HTTP owner, which
/// `relay.mobilex.kr/remote/<key>/v1/vpn` reaches under the token of the
/// account, hands the owner the record of a peer with its public key and
/// answers the record of this machine with the public key of this machine
/// for that pair. A packet toward a machine of the network outside the
/// table asks the relay under the account of the last sign-in for the keys
/// of the account, and posts the record of this machine with a key of its
/// own to `/remote/<key>/v1/vpn` of the key whose machine stands at that
/// address, so its answer agrees the pair; each record names the endpoints
/// of its machine, at the address the gateway in front of the relay saw and
/// at each address of its interfaces, each side punches each endpoint of the
/// other, and the packets of a pair go to the endpoint that the answer of the
/// other names; `GET /v1/vpn` answers the
/// address the gateway in front of the relay saw its request come from, so
/// each account asks it once at the key of this machine and the record of
/// this machine names that address, and `GET /v1/vpn/pairs` answers the
/// count of the pairs of this machine. The switch `--vpn` turns it on; with
/// zero packets and requests its reads wait in the eDMA kind of
/// wasm-direct-core, so the scheduler gives it zero CPU, and its stop on its
/// pipe ends it together with the interface and the endpoint.
pub struct Vpn {
    accounts: TypedPipe2<User>,
    address: Ipv4Addr,
    endpoint: OwnedFd,
    /// The pairs the controller before this one handed, which the serve
    /// takes at its start.
    handed: Vec<Handed>,
    /// The packets the proof of a kept device read beside its probes, which
    /// the serve carries on at its start.
    held: Vec<Vec<u8>>,
    log: TypedTx<String, RawFd>,
    options: VpnOptions,
    port: u16,
    queue: TypedPipe2<Message>,
    settings: PathBuf,
    /// The certificate authorities of the machine, read ahead of the
    /// handover.
    trust: Trust,
    tun: Tun,
}

impl Vpn {
    /// Adds the switch `--vpn` of the subsystem, also taken from its
    /// environment value `WASM_DIRECT_CONTROLLER_VPN`, to the Clap command.
    pub fn switch(command: Command) -> Command {
        let switch = Arg::new(ID).long(ID).env(ENV).action(ArgAction::SetTrue);
        command.arg(switch)
    }

    /// Opens the interface of the network of the account at the address of
    /// this machine, the endpoint and the pipes of the accounts and of the
    /// owner when the switch stands in `switches`, else answers `None`; the
    /// endpoint stands at `SPARE` while another socket, the endpoint of the
    /// controller before this one, holds `PORT`, and `bind` waits while both
    /// stand held; a
    /// fault of the address, the endpoint or a pipe closes what stands and
    /// answers that fault; a fault of the serve hands one line to the log
    /// owner through `log`. The options of the operator stand in `options`,
    /// the defaults when absent, and each choice of the operator lands in
    /// the settings file `settings`. The certificate authorities of the
    /// machine stand in `trust`, which the caller reads ahead of the stop of
    /// the controller before this one, and their fault answers here.
    pub async fn open(
        switches: &ArgMatches,
        log: TypedTx<String, RawFd>,
        settings: PathBuf,
        options: Option<VpnOptions>,
        handover: Option<Vec<u8>>,
        trust: Result<Trust>,
        stage: &mut &'static str,
    ) -> Result<Option<Self>> {
        if !switches.get_flag(ID) {
            return Ok(None);
        }
        *stage = "trust";
        let trust = trust?;
        *stage = "identity";
        let host = Host::read().await?;
        let address = Self::address(host.id());
        // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지
        // 않게 하는 것을 포함한다."
        // A handover carries the pairs of the controller before this one,
        // which closed its interface and its endpoint ahead of its answer:
        // this one opens both as at any start and carries those pairs on
        // with their keys and counters. A copy of the device itself stopped
        // the reads of the interface in its successor (DataPond-VM: zero
        // packets of Windows entered the device after the handover).
        *stage = "handover";
        let handover = match handover {
            Some(bytes) => Some(bytes.parse_json_bytes::<Handover>().await?),
            None => None,
        };
        cfg_select! {
            windows => {
                // An engine before this one in this process leaves its device
                // open under `kept`: this one binds it to its own completion
                // port, names the outcome in one log line and keeps it once
                // it carries packets both ways; a device that fails either
                // closes, and this one opens the device again.
                let kept = handover.as_ref().filter(|handover| handover.kept);
                let kept = kept.and_then(|handover| handover.device);
                let copies = handover.iter().filter(|_| kept.is_none());
                let copies = copies.flat_map(|handover| {
                    [handover.device, handover.endpoint].into_iter().flatten()
                });
                for copy in copies {
                    let copy = core::ptr::without_provenance_mut(
                        copy.cast_unsigned().to_usize(),
                    );
                    // SAFETY: `copy` names a handle the controller before
                    // this one made in this process for this owner alone.
                    unsafe { CloseHandle(copy) };
                }
                let adopted = match kept {
                    Some(device) => Self::adopt(device, address, &log).await?,
                    None => None,
                };
            }
            _ => {
                let adopted = None::<(Tun, Vec<Vec<u8>>)>;
            }
        }
        let handed = handover.is_some();
        let kept = adopted.is_some();
        *stage = "device";
        let clock = ::wasm_direct_core::builtins::clock::wall_clock_now;
        let began = clock().await?.as_millisecond();
        let (mut tun, held) = match adopted {
            Some(adopted) => adopted,
            None => (Self::device(handed).await?, Vec::new()),
        };
        // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지
        // 않게 하는 것을 포함한다."
        // An address that timed out opens the device again, at most
        // `REOPENS` times, each with one log line; a kept device carries its
        // address as it stood.
        let mut opens = u32::MIN;
        while !kept {
            *stage = "address";
            match tun.address(address, PREFIX).await {
                Ok(()) => {
                    let took = clock().await?.as_millisecond() - began;
                    let line = format!(
                        "the network of the account stands at {address} in \
                         {took} ms, {opens} opens again"
                    );
                    let _ = log.send(line).await;
                    break;
                }
                Err(error)
                    if *error.kind() == ErrorKind::TimedOut
                        && opens < REOPENS =>
                {
                    let line = format!(
                        "the network of the account opens its device again: \
                         {error}"
                    );
                    let _ = log.send(line).await;
                    tun.close().await?;
                    *stage = "device";
                    tun = Self::device(true).await?;
                    opens += 1;
                }
                Err(error) => return tun.close().await.and(Err(error)),
            }
        }
        let opened = async {
            *stage = "udp_bind";
            let (endpoint, port) = if handed {
                let port = handover
                    .as_ref()
                    .and_then(|state| state.port)
                    .filter(|port| *port != 0)
                    .unwrap_or(PORT);
                Self::rebind(port).await?
            } else {
                Self::bind().await?
            };
            cfg_select! {
                windows => {
                    *stage = "udp_nonblocking";
                    let mut on = 1;
                    let fd = endpoint.as_raw_fd().cast_unsigned().to_usize();
                    // SAFETY: `fd` names the endpoint just bound and `on` the
                    // value the call reads; both live through the call.
                    if unsafe { ioctlsocket(fd, NONBLOCK, &mut on) } < 0 {
                        let error = Error::last_os_error();
                        return endpoint.close().await.and(Err(error));
                    }
                }
                _ => {}
            }
            *stage = "queues";
            let pipes = async {
                let accounts = pipe::pipe2(QUEUE).await?;
                match pipe::pipe2(QUEUE).await {
                    Ok(queue) => Ok((accounts, queue)),
                    Err(error) => {
                        let closed = accounts.rx.close().await;
                        closed.and(accounts.tx.close().await).and(Err(error))
                    }
                }
            };
            match pipes.await {
                Ok(pipes) => Ok((endpoint, port, pipes)),
                Err(error) => endpoint.close().await.and(Err(error)),
            }
        };
        match opened.await {
            Ok((endpoint, port, (accounts, queue))) => Ok(Some(Self {
                accounts,
                address,
                endpoint,
                handed: handover
                    .map(|handover| handover.pairs)
                    .unwrap_or_default(),
                held,
                log,
                options: options.unwrap_or(VpnOptions {
                    via: BTreeMap::new(),
                    keepalive: KEEPALIVE,
                    mtu: MTU,
                    preshared: Vec::new(),
                    stun: None,
                }),
                port,
                queue,
                settings,
                trust,
                tun,
            })),
            Err(error) => tun.close().await.and(Err(error)),
        }
    }

    // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지 않게
    // 하는 것을 포함한다."
    /// Binds the endpoint at `PORT`, else at `SPARE` while another socket
    /// holds `PORT`, and while both stand held binds again after `BUSY`, at
    /// most `BUSY_BINDS` times, so a controller that starts beside another
    /// successor of the same controller takes the port the first of them
    /// frees at its handover. If Windows excludes a preferred port and
    /// neither is available, use a port assigned by the OS.
    async fn bind() -> Result<(OwnedFd, u16)> {
        let mut binds = u32::MIN;
        loop {
            let mut reserved = false;
            for port in [PORT, SPARE] {
                let any = SocketAddr::from((Ipv4Addr::UNSPECIFIED, port));
                match socket::bind_udp(any).await {
                    Ok(endpoint) => return Ok((endpoint, port)),
                    Err(error) if Self::reserved_port(error.kind()) => {
                        reserved = true;
                    }
                    Err(error) if *error.kind() != ErrorKind::AddrInUse => {
                        return Err(error);
                    }
                    Err(error)
                        if port == SPARE
                            && !reserved
                            && binds >= BUSY_BINDS =>
                    {
                        return Err(error);
                    }
                    Err(_) => {}
                }
            }
            #[cfg(windows)]
            if reserved {
                let any = SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0));
                let socket = socket::bind_udp(any).await?;
                return match windows_socket::port(socket.as_raw_fd()) {
                    Ok(port) => Ok((socket, port)),
                    Err(error) => socket.close().await.and(Err(error)),
                };
            }
            binds += 1;
            time::sleep(BUSY).await?;
        }
    }

    /// Winsock returns WSAEACCES when the OS excludes a UDP port.
    fn reserved_port(error: &ErrorKind) -> bool {
        cfg!(windows) && *error == ErrorKind::PermissionDenied
    }

    // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지 않게
    // 하는 것을 포함한다."
    /// Reopens the port advertised to peers before handover, waiting while
    /// the previous controller holds it. If Windows now excludes that port,
    /// select a new one for the next rendezvous.
    async fn rebind(port: u16) -> Result<(OwnedFd, u16)> {
        let any = SocketAddr::from((Ipv4Addr::UNSPECIFIED, port));
        let mut binds = u32::MIN;
        loop {
            match socket::bind_udp(any).await {
                Ok(endpoint) => return Ok((endpoint, port)),
                Err(error) if Self::reserved_port(error.kind()) => {
                    return Self::bind().await;
                }
                Err(error)
                    if *error.kind() != ErrorKind::AddrInUse
                        || binds >= BUSY_BINDS =>
                {
                    return Err(error);
                }
                Err(_) => {}
            }
            binds += 1;
            time::sleep(BUSY).await?;
        }
    }

    // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지 않게
    // 하는 것을 포함한다."
    /// Opens the device of the interface, for a handover again after `BUSY`
    /// while the controller before this one still holds it, at most
    /// `BUSY_BINDS` times: the device admits one open, and a controller of
    /// an earlier release closes it at its end alone.
    async fn device(handed: bool) -> Result<Tun> {
        let mut opens = u32::MIN;
        loop {
            match Tun::open(NAME).await {
                Ok(tun) => return Ok(tun),
                Err(error) if !handed || opens >= BUSY_BINDS => {
                    return Err(error);
                }
                Err(_) => {}
            }
            opens += 1;
            time::sleep(BUSY).await?;
        }
    }

    /// Answers a detached sending end of the pipe that takes each new
    /// account of a sign-in.
    pub fn accounts(&self) -> TypedTx<User, RawFd> {
        self.accounts.tx.detach()
    }

    // 교시: "하단 바 (VPN 연결 수, 원격 데스크톱 세션 숫자, 파일시스템 마운트
    // 수 등 수량을 아주 간단히 보여주고"
    /// Registers the rendezvous at `/v1/vpn`, the count of the pairs at
    /// `/v1/vpn/pairs` and the state of the network at `/v1/vpn/state` of the
    /// local HTTP owner, each request handed to this owner through a
    /// detached sending end of its pipe.
    pub fn register(&self, http: &mut Http) {
        let queue = self.queue.tx.detach();
        http.register(ROUTE, move || {
            Some(move |handle| Self::send(handle, queue))
        });
        let queue = self.queue.tx.detach();
        http.register(PAIRS, move || {
            Some(move |handle| Self::pairs(handle, queue))
        });
        let queue = self.queue.tx.detach();
        http.register(ECHO_ROUTE, move || {
            Some(move |handle| Self::echo(handle, queue))
        });
        let queue = self.queue.tx.detach();
        http.register(STATE, move || {
            Some(move |handle| Self::state(handle, queue))
        })
    }

    /// Exposes startup diagnostics on local HTTP when the VPN owner is absent.
    pub fn register_down(http: &mut Http, stage: &'static str) {
        http.register(ECHO_ROUTE, || {
            Some(|handle: HttpHandle| async move {
                if *handle.method() != HttpMethod::POST {
                    return Http::fault(handle, ErrorKind::Unsupported.into())
                        .await;
                }
                Http::start(handle, SERVICE_UNAVAILABLE).await?.send().await
            })
        });
        http.register(STATE, move || {
            Some(move |handle: HttpHandle| async move {
                if *handle.method() == HttpMethod::POST {
                    return Http::fault(handle, ErrorKind::Unsupported.into())
                        .await;
                }
                let body = DownState {
                    status: "down",
                    stage,
                    peers: Vec::new(),
                }
                .to_json_bytes()
                .await?;
                let mut response = Http::ok(handle).await?;
                response.append_header(CONTENT_TYPE, JSON);
                response.body(body).await
            })
        });
    }

    // 교시: "원격 데스크톱도 마찬가지다, 로컬 컨트롤러가 없다면 원격
    // 데스크톱도 없다." and "로컬이든 원격이든 리소스에 대한 모든 접근은 로컬
    // 컨트롤러를 통해야 한다."
    /// The address of the HTTP owner of this machine in the network of the
    /// account, which the controllers of its other machines reach through
    /// the interface.
    #[inline]
    pub const fn peers(&self) -> SocketAddr {
        SocketAddr::V4(SocketAddrV4::new(self.address, PEERS))
    }

    /// The address of the HTTP owner of the machine of the key `key` in the
    /// network of the account, `None` for a key outside hexadecimal digits;
    /// the first packet toward it asks the relay for the pair of that
    /// machine.
    pub fn peer(key: &str) -> Option<SocketAddr> {
        let address = Self::address(Self::id(key)?);
        Some(SocketAddr::V4(SocketAddrV4::new(address, PEERS)))
    }

    // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지 않게
    // 하는 것을 포함한다."
    /// The handover of the owner for the stop at `/v1/stop`, through a
    /// detached sending end of its pipe.
    pub fn handing(&self) -> Handing {
        Handing(self.queue.tx.detach())
    }

    // 교시: "제거 과정엔 종료 과정이 당연히 포함된다."
    /// The stop of the owner for the root owner: it hands the owner `Stop`
    /// through a detached sending end of its pipe, which ends `run`.
    pub fn stop(&self) -> impl Future<Output = Result<()>> + use<> {
        let queue = self.queue.tx.detach();
        async move { queue.send(Message::Stop).await }
    }

    // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지
    // 않게 하는 것을 포함한다."
    /// Hands the interface one datagram toward the neighbour address of
    /// `address` in the network at `WAKE` through an eDMA socket of UDP, so
    /// the read the interface holds completes and its close at a handover
    /// ends at once; a fault leaves one warning line, the close then waiting
    /// for the next packet of the network.
    #[cfg(target_os = "windows")]
    async fn wake(address: Ipv4Addr) {
        let neighbour = Ipv4Addr::from_bits(address.to_bits() ^ 1);
        let to = SocketAddr::V4(SocketAddrV4::new(neighbour, WAKE));
        let woken = async {
            let socket = socket::connect_udp(to).await?;
            let sent = socket::send_exact(Vec::from([0]), socket.as_raw_fd());
            let sent = sent.await;
            socket.close().await.and(sent)
        };
        if let Err(error) = woken.await {
            ::wasm_direct_core::tracing::warn!(
                "failed to wake the interface at its handover: {error}"
            );
        }
    }

    // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지
    // 않게 하는 것을 포함한다."
    /// Takes the device `device` that the engine before this one in this
    /// process left open, binds it to the completion port of this engine and
    /// answers it once it carries packets both ways for `address`, each
    /// outcome one line to the log owner through `log`; a device that fails
    /// either closes, so the device stands free for the open that follows,
    /// and answers `None`; a device it takes comes with the packets its proof
    /// read beside the probes, which the serve carries on first.
    #[cfg(target_os = "windows")]
    async fn adopt(
        device: RawFd,
        address: Ipv4Addr,
        log: &TypedTx<String, RawFd>,
    ) -> Result<Option<(Tun, Vec<Vec<u8>>)>> {
        let tun = match Tun::adopt(NAME, device).await {
            Ok(tun) => tun,
            Err(error) => {
                let line = format!(
                    "the network of the account opens its device again: the \
                     device of the engine before: {error}"
                );
                let _ = log.send(line).await;
                let device = core::ptr::without_provenance_mut(
                    device.cast_unsigned().to_usize(),
                );
                // SAFETY: `device` names the handle the engine before this
                // one left open in this process for this owner alone.
                unsafe { CloseHandle(device) };
                return Ok(None);
            }
        };
        let clock = ::wasm_direct_core::builtins::clock::wall_clock_now;
        let began = clock().await?.as_millisecond();
        let proven = tun.proven(address, PREFIX).await;
        let took = clock().await?.as_millisecond() - began;
        match proven {
            Ok(held) => {
                let count = held.len();
                let line = format!(
                    "the network of the account takes the device of the \
                     engine before, proven in {took} ms, {count} packets \
                     carried on"
                );
                let _ = log.send(line).await;
                Ok(Some((tun, held)))
            }
            Err(error) => {
                let line = format!(
                    "the network of the account opens its device again: the \
                     device of the engine before, unproven in {took} ms: \
                     {error}"
                );
                let _ = log.send(line).await;
                tun.close().await.map(|()| None)
            }
        }
    }

    // 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각
    // 반응하고"
    /// Spawns the task that follows the pipe of the accounts and carries
    /// the packets of the network under `account`, the account of the last
    /// sign-in, and then under each new account, each pair it agrees handed
    /// to `changed`, when given, until its stop; then
    /// closes the owning sending end of the accounts, which ends that task,
    /// awaits its end and closes the interface, the endpoint and the pipes
    /// inside the work of the owner. A fault hands its outcome to the root
    /// owner through `root`, and the owner then waits for its stop, so the
    /// stop lands on an open pipe.
    pub async fn run(
        self,
        account: Option<User>,
        root: TypedTx<Result<()>, RawFd>,
        changed: Option<impl AsyncFn() -> Result<()>>,
    ) -> Result<()> {
        let accounts = self.accounts.rx.detach();
        let tx = self.queue.tx.detach();
        let followed = spawn_local(Self::follow(accounts, tx));
        let outcome = self.serve(account, changed.as_ref()).await;
        let (outcome, handing) = match outcome {
            Ok(handing) => (Ok(()), handing),
            Err(error) => (Err(error), None),
        };
        let Self {
            accounts,
            address,
            endpoint,
            port,
            queue,
            tun,
            ..
        } = self;
        #[cfg(not(target_os = "windows"))]
        let _ = address;
        // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이
        // 끊기지 않게 하는 것을 포함한다."
        // A handover wakes the read the interface holds, closes the
        // interface and the endpoint, and answers with the pairs after them,
        // so the successor opens the device, which admits one open, once it
        // stands closed: an engine that follows in the same process opened
        // the device while the one before still held it and took no packet
        // past that close (DataPond-ARM, 528); the wake ends the close at
        // once, where the adapter of DataPond-ARM held it up to the next
        // packet of the network.
        let (closed, open) = match handing {
            Some((successor, takes, answer, pairs)) => {
                // A successor in this process takes the device open, so the
                // media stays connected and the address stands through the
                // handover: the read of the device ended with the serve, whose
                // drop reaped its cancel, so Windows binds the device to the
                // completion port of the successor. A successor in another
                // process opens the device anew: a copy moved into it took no
                // completion of its reads (DataPond-VM, 535 at 11:46:54Z). The
                // endpoint closes always, and the successor binds it again.
                cfg_select! {
                    windows => {
                        // SAFETY: the call reads nothing.
                        let kept = takes
                            && successor == unsafe { GetCurrentProcessId() };
                        // A kept device takes no wake: the serve woke its
                        // read ahead of its drop, and a further datagram
                        // would wait in the device for the successor.
                        if !kept {
                            Self::wake(address).await;
                        }
                        let (closed, device) = if kept {
                            (Ok(()), Some(tun.into_raw()))
                        } else {
                            (tun.close().await, None)
                        };
                    }
                    _ => {
                        let _ = (successor, takes);
                        let kept = false;
                        let (closed, device) = (tun.close().await, None);
                    }
                }
                let closed = closed.and(endpoint.close().await);
                let handover = match &closed {
                    Ok(()) => {
                        let handover = Handover {
                            device,
                            endpoint: None,
                            port: (port != PORT).then_some(port),
                            kept,
                            pairs,
                        };
                        handover.to_json_bytes().await
                    }
                    Err(error) => Err(error.kind().clone().into()),
                };
                let handed = handover.is_ok();
                // A device taken out for a successor that takes no handover
                // closes here, since the device admits one open and the
                // successor opens it again.
                cfg_select! {
                    windows => {
                        if !handed && let Some(device) = device {
                            let device = core::ptr::without_provenance_mut(
                                device.cast_unsigned().to_usize(),
                            );
                            // SAFETY: `device` names the handle `into_raw`
                            // left open in this process for this owner alone.
                            unsafe { CloseHandle(device) };
                        }
                    }
                    _ => {}
                }
                answer.send(handover).await?;
                // The stop of the root owner follows the answer of the stop at
                // `/v1/stop`, so it lands on an open pipe.
                if handed {
                    let rx = &queue.rx;
                    while !matches!(rx.next().await, Ok(Message::Stop) | Err(_))
                    {
                    }
                }
                (closed, None)
            }
            None => (Ok(()), Some((tun, endpoint))),
        };
        if outcome.is_err() {
            root.send(outcome).await?;
            let rx = &queue.rx;
            while let Ok(
                Message::Account(_)
                | Message::Pairs(_)
                | Message::Request(..)
                | Message::State(..)
                | Message::Hand(..),
            ) = rx.next().await
            {}
        }
        let closed = closed.and(accounts.tx.close().await);
        let closed = closed.and(followed.await);
        let closed = closed.and(accounts.rx.close().await);
        let closed = match open {
            Some((tun, endpoint)) => {
                let closed = closed.and(tun.close().await);
                closed.and(endpoint.close().await)
            }
            None => closed,
        };
        let closed = closed.and(queue.rx.close().await);
        closed.and(queue.tx.close().await)
    }

    /// Hands each account of `accounts` to the VPN owner through `tx`, until
    /// the owning sending end of the accounts closes.
    async fn follow(
        accounts: TypedRx<User, RawFd>,
        tx: TypedTx<Message, RawFd>,
    ) -> Result<()> {
        while let Ok(user) = accounts.next().await {
            tx.send(Message::Account(user)).await?;
        }
        Ok(())
    }

    /// Reads the certificate authorities of the
    /// machine once, then waits on the eDMA read of the interface, the eDMA
    /// recv of the endpoint, the eDMA recv of its pipe and the two asks of
    /// the relay together, each read standing until it completes: a packet
    /// of the interface leaves sealed toward its peer, and toward a machine
    /// outside the table asks the relay for the pair, beside a bounded
    /// number of other peers; a datagram of a peer that opens enters the
    /// interface, or as a control packet answers its punch or names the
    /// endpoint of the peer that its packets go to, and the first datagram
    /// of the peer this machine asks for its pair that arrives ahead of the
    /// answer, such as the punch of a peer behind an address translation
    /// that moves its port, waits for that answer and then opens as any
    /// other; an account asks the relay for the address of this machine; a
    /// request agrees the key of its pair, records the pair and answers the
    /// record of this machine, until its stop, after which each packet of
    /// the interface leaves toward its peer for `DRAIN`. A request of a
    /// peer that this machine asks for its pair at that moment, from a
    /// higher address, answers busy, so of two crossing asks the one of the
    /// lower address agrees the pair on both sides. Each event that moves
    /// the count of the pairs hands that change to `changed`, when given.
    async fn serve(
        &self,
        mut account: Option<User>,
        changed: Option<&impl AsyncFn() -> Result<()>>,
    ) -> Result<Option<Handing3>> {
        let trust = &self.trust;
        let mut options = self.options.clone();
        let mut subnets = Self::subnets().await.unwrap_or_default();
        if let Err(error) = self.tun.mtu(options.mtu).await {
            let mtu = options.mtu;
            let line =
                format!("failed to give the network {mtu} bytes: {error}");
            let _ = self.log.send(line).await;
        }
        let mut keepalive = pin!(Fuse::terminated());
        if options.keepalive > u16::MIN {
            keepalive.set(Self::keepalive(options.keepalive).fuse());
        }
        let mut reflexive = None;
        let mut binding = None;
        // Exchange candidates after the first binding result or timeout so
        // the initial punches can target the translated UDP port.
        let mut stun_ready = options.stun.is_none();
        let mut stun_tick = pin!(Fuse::terminated());
        if options.stun.is_some() {
            stun_tick.set(time::sleep(Duration::ZERO).fuse());
        }
        let (mut peers, mut public) = (BTreeMap::new(), None);
        let mut known = BTreeSet::new();
        for handed in self.handed.iter().cloned() {
            let (address, mut pair) = Pair::take(handed)?;
            pair.lan = pair.lan.filter(|(endpoint, _)| {
                Self::on_link(&subnets, *endpoint.ip())
            });
            peers.insert(address, pair);
            known.insert(address);
        }
        let mut asking = BTreeMap::new();
        let mut keys = BTreeMap::new();
        let mut others = Vec::new();
        let mut sealed = Vec::new();
        let mut read = pin!(Self::read(&self.tun, Vec::new()));
        let mut received = pin!(Self::receive(&self.endpoint, Vec::new()));
        let mut ordered = pin!(self.queue.rx.next());
        let mut found = pin!(Fuse::terminated());
        let mut discover = pin!(Fuse::terminated());
        let mut asked = FuturesUnordered::new();
        let mut retrying = BTreeSet::new();
        let mut retries = FuturesUnordered::new();
        let mut echoes: BTreeMap<Ipv4Addr, PendingEcho> = BTreeMap::new();
        let mut echo_ticks = FuturesUnordered::new();
        let mut punch_tick = pin!(Fuse::terminated());
        let mut notifying = pin!(Fuse::terminated());
        let mut notify_pending = false;
        if let Some(user) = &account {
            let user = user.clone();
            found.set(Self::public(trust, user, self.address).fuse());
        }
        // The packets the proof of a kept device read leave toward their
        // peers ahead of the first read, as a packet of the read does, so
        // the take loses none of them.
        for packet in &self.held {
            let mut packet = packet.clone();
            Self::clamp(&mut packet, options.mtu);
            let wanted =
                self.leave(&mut peers, &options, &packet, &mut sealed).await;
            if let Some(destination) = wanted
                && account.is_some()
                && others.len() < RENDEZVOUS_BATCH
                && !others.contains(&destination)
            {
                others.push(destination);
            }
        }
        loop {
            if punch_tick.is_terminated()
                && peers.values().any(|pair| pair.punches_left > 0)
            {
                punch_tick.set(time::sleep(PUNCH_INTERVAL).fuse());
            }
            if notify_pending
                && notifying.is_terminated()
                && let Some(changed) = changed
            {
                notify_pending = false;
                notifying.set(changed().fuse());
            }
            others.retain(|peer| {
                !peers.contains_key(peer)
                    && !asking.contains_key(peer)
                    && !retrying.contains(peer)
            });
            if stun_ready && let Some(user) = &account {
                while asked.len() < RENDEZVOUS_BATCH
                    && let Some(destination) = others.pop()
                {
                    asking.insert(destination, None);
                    let ask = Self::rendezvous(
                        trust,
                        user.clone(),
                        self.address,
                        public,
                        self.port,
                        reflexive,
                        destination,
                        keys.get(&destination).cloned(),
                        options.preshared.contains(&destination),
                    );
                    asked.push(async move { (destination, ask.await) });
                }
            }
            let event = {
                let sources = select(read.as_mut(), received.as_mut());
                let exchanged = pin!(Self::next_exchange(&mut asked));
                let retry = pin!(Self::next_exchange(&mut retries));
                let asks = select(
                    select(found.as_mut(), discover.as_mut()),
                    exchanged,
                );
                let timed = select(asks, select(keepalive.as_mut(), retry));
                let echo = pin!(Self::next_exchange(&mut echo_ticks));
                match select(
                    select(
                        select(notifying.as_mut(), stun_tick.as_mut()),
                        select(echo, punch_tick.as_mut()),
                    ),
                    select(select(ordered.as_mut(), sources), timed),
                )
                .await
                {
                    Either::Left((
                        Either::Left((Either::Left((result, _)), _)),
                        _,
                    )) => Event::Changed(result),
                    Either::Left((
                        Either::Left((Either::Right((result, _)), _)),
                        _,
                    )) => Event::Stun(result),
                    Either::Left((
                        Either::Right((Either::Left((peer, _)), _)),
                        _,
                    )) => Event::Echo(peer),
                    Either::Left((
                        Either::Right((Either::Right((result, _)), _)),
                        _,
                    )) => Event::Punch(result),
                    Either::Right((event, _)) => match event {
                        Either::Left((Either::Left((at, _)), _)) => {
                            Event::Message(at)
                        }
                        Either::Left((
                            Either::Right((Either::Left((at, _)), _)),
                            _,
                        )) => Event::Packet(at),
                        Either::Left((
                            Either::Right((Either::Right((at, _)), _)),
                            _,
                        )) => Event::Datagram(at),
                        Either::Right((
                            Either::Left((
                                Either::Left((Either::Left((at, _)), _)),
                                _,
                            )),
                            _,
                        )) => Event::Public(at),
                        Either::Right((
                            Either::Left((
                                Either::Left((Either::Right((at, _)), _)),
                                _,
                            )),
                            _,
                        )) => Event::Discover(at),
                        Either::Right((
                            Either::Left((
                                Either::Right(((destination, at), _)),
                                _,
                            )),
                            _,
                        )) => Event::Pair(destination, at),
                        Either::Right((
                            Either::Right((Either::Left((at, _)), _)),
                            _,
                        )) => Event::Keepalive(at),
                        Either::Right((
                            Either::Right((Either::Right((at, _)), _)),
                            _,
                        )) => Event::Retry(at),
                    },
                }
            };
            let before = peers.len();
            match event {
                Event::Packet(packet) => {
                    let mut packet = packet?;
                    Self::clamp(&mut packet, options.mtu);
                    let wanted = self
                        .leave(&mut peers, &options, &packet, &mut sealed)
                        .await;
                    if let Some(destination) = wanted
                        && account.is_some()
                        && others.len() < RENDEZVOUS_BATCH
                        && !asking.contains_key(&destination)
                        && !retrying.contains(&destination)
                        && !others.contains(&destination)
                    {
                        others.insert(0, destination);
                    }
                    read.set(Self::read(&self.tun, packet));
                }
                Event::Datagram(datagram) => {
                    let (mut datagram, from) = datagram?;
                    if binding.as_ref().is_some_and(|request: &StunBinding| {
                        request.matches(from, &datagram)
                    }) {
                        if let Ok(endpoint) = Self::decode_reflexive(&datagram)
                        {
                            // Retry unfinished checks when a server-reflexive
                            // candidate becomes available (RFC 8445 §5.1.1.2).
                            if reflexive != Some(endpoint)
                                && let Some(now) = Self::now().await
                            {
                                peers.retain(|address, pair| {
                                    if pair.live_endpoint(Some(now)).is_some()
                                        || options.via.contains_key(address)
                                        || !keys.contains_key(address)
                                    {
                                        return true;
                                    }
                                    if !others.contains(address) {
                                        others.push(*address);
                                    }
                                    false
                                });
                                notify_pending |=
                                    peers.len() != before && changed.is_some();
                            }
                            reflexive = Some(endpoint);
                            binding = None;
                            stun_ready = true;
                            // Refresh the server-reflexive binding while the
                            // account can discover new peers, even when peer
                            // keepalives are disabled (RFC 8445 §5.1.1.4).
                            stun_tick.set(
                                time::sleep(Duration::from_secs(u64::from(
                                    KEEPALIVE,
                                )))
                                .fuse(),
                            );
                        }
                        received.set(Self::receive(&self.endpoint, datagram));
                        continue;
                    }
                    let taken = self
                        .take(
                            &mut peers,
                            &options,
                            &subnets,
                            &mut datagram,
                            from,
                            &mut sealed,
                            &mut echoes,
                        )
                        .await?;
                    // 교시: "원격 리소스 간 직접 연결이 불가능한 경우,
                    // 반드시 홀펀칭해 고성능 VPN 을 뚫어 사용하라고 했다."
                    // The responder can punch before the relay answer arrives.
                    // Hold one early datagram and authenticate it after the
                    // answer supplies the peer key (see the early check
                    // handling in RFC 8445 §7.3).
                    // https://www.rfc-editor.org/rfc/rfc8445.html#section-7.3
                    let sender = datagram.first_chunk::<SENDER>().copied();
                    if !taken
                        && let Some(sender) = sender.map(Ipv4Addr::from)
                        && let Some(early) = asking.get_mut(&sender)
                        && early.is_none()
                    {
                        *early = Some((datagram.clone(), from));
                    }
                    received.set(Self::receive(&self.endpoint, datagram));
                }
                Event::Message(message) => {
                    match message? {
                        Message::Account(user) => {
                            if account.as_ref().is_some_and(|old| {
                                old.issuer != user.issuer || old.sub != user.sub
                            }) {
                                known.clear();
                                peers.clear();
                                public = None;
                            }
                            if account.as_ref().is_some_and(|old| {
                                old.issuer != user.issuer
                                    || old.sub != user.sub
                                    || old.key != user.key
                            }) {
                                others.clear();
                                asked.clear();
                                asking.clear();
                                retries.clear();
                                retrying.clear();
                                keys.clear();
                                echo_ticks.clear();
                                for (_, probe) in core::mem::take(&mut echoes) {
                                    Self::reply(
                                        probe.answer,
                                        Err(ErrorKind::Interrupted.into()),
                                    )
                                    .await;
                                }
                            }
                            let ask =
                                Self::public(trust, user.clone(), self.address);
                            discover.set(Fuse::terminated());
                            found.set(ask.fuse());
                            account = Some(user);
                        }
                        Message::Request(peer, answer) => {
                            let address = peer.address;
                            let crossing = asking.contains_key(&peer.address)
                                && self.address < peer.address;
                            let wanted =
                                options.preshared.contains(&peer.address);
                            let own = if crossing || !stun_ready {
                                Err(Error::from(ErrorKind::ResourceBusy))
                            } else {
                                self.agree(
                                    &mut peers,
                                    peer,
                                    public,
                                    reflexive,
                                    &mut sealed,
                                    wanted,
                                )
                                .await
                            };
                            let own = match own {
                                Ok(own) => {
                                    known.insert(address);
                                    own.to_json_bytes().await
                                }
                                Err(error) => Err(error),
                            };
                            Self::reply(answer, own).await;
                        }
                        Message::Pairs(answer) => {
                            let count = peers.len().to_json_bytes().await;
                            Self::reply(answer, count).await;
                        }
                        Message::Echo(peer, answer) => {
                            let now = Self::now().await;
                            let endpoint = peers
                                .get(&peer)
                                .filter(|pair| {
                                    !options.via.contains_key(&peer)
                                        && pair.lan_endpoint(now).is_none()
                                })
                                .and_then(|pair| pair.live_endpoint(now));
                            if echoes.contains_key(&peer) {
                                Self::reply(
                                    answer,
                                    Err(ErrorKind::ResourceBusy.into()),
                                )
                                .await;
                            } else if let Some(endpoint) = endpoint {
                                let mut echo = echo::Echo::default();
                                match clock::fill_random(&mut echo.token).await
                                {
                                    Ok(()) => {
                                        echoes.insert(
                                            peer,
                                            PendingEcho {
                                                echo,
                                                endpoint,
                                                answer,
                                            },
                                        );
                                        echo_ticks.push(Self::echo_after(
                                            peer,
                                            Duration::ZERO,
                                        ));
                                    }
                                    Err(error) => {
                                        Self::reply(answer, Err(error)).await
                                    }
                                }
                            } else {
                                Self::reply(
                                    answer,
                                    Err(ErrorKind::NotFound.into()),
                                )
                                .await;
                            }
                        }
                        // 교시: "암호화 등 각종 옵션은 모두 사용자가 선택할 수
                        // 있어야 하고"
                        Message::State(change, answer) => {
                            let changed = change.is_some();
                            let chosen = match change {
                                // Each pair whose extra preshared key the
                                // choice turns on or off leaves, so the next
                                // packet agrees it anew.
                                Some(chosen) => {
                                    self.choose(&chosen).await.map(|()| {
                                        let stood = &options.preshared;
                                        let wanted = &chosen.preshared;
                                        peers.retain(|address, _| {
                                            stood.contains(address)
                                                == wanted.contains(address)
                                        });
                                        let seconds = chosen.keepalive;
                                        for (address, pair) in &mut peers {
                                            if options.via.get(address)
                                                != chosen.via.get(address)
                                            {
                                                pair.via_seen = None;
                                                pair.via_probe = None;
                                            }
                                        }
                                        if options.stun != chosen.stun {
                                            reflexive = None;
                                            binding = None;
                                            stun_ready = chosen.stun.is_none();
                                            stun_tick.set(
                                                if chosen.stun.is_some() {
                                                    time::sleep(Duration::ZERO)
                                                        .fuse()
                                                } else {
                                                    Fuse::terminated()
                                                },
                                            );
                                        }
                                        options = chosen;
                                        seconds
                                    })
                                }
                                None => Ok(u16::MIN),
                            };
                            match chosen {
                                Ok(u16::MIN) => {
                                    if changed {
                                        keepalive.set(Fuse::terminated());
                                    }
                                }
                                Ok(seconds) => keepalive
                                    .set(Self::keepalive(seconds).fuse()),
                                Err(_) => {}
                            }
                            if changed && chosen.is_ok() {
                                self.probe_via(
                                    &mut peers,
                                    &options,
                                    &mut sealed,
                                )
                                .await;
                            }
                            let state = match chosen {
                                Ok(_) => {
                                    self.view(&known, &peers, &options)
                                        .await
                                        .to_json_bytes()
                                        .await
                                }
                                Err(error) => Err(error),
                            };
                            Self::reply(answer, state).await;
                        }
                        // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등
                        // 일체 연결이 끊기지 않게 하는 것을 포함한다."
                        // The end of each connection an owner stopped ahead
                        // of this one closed, the remote desktop among them,
                        // still stands in the interface; it leaves toward
                        // its peer within `DRAIN`, so that peer connects to
                        // the successor of this controller at once.
                        // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등
                        // 일체 연결이 끊기지 않게 하는 것을 포함한다."
                        // The successor seals and opens on each pair where
                        // this owner stopped, on the very interface and
                        // endpoint, so each peer keeps its session.
                        // The reads of the interface and the endpoint end
                        // with the serve, ahead of the copies, so their
                        // cancellations reach the port of this controller.
                        Message::Hand(process, takes, answer) => {
                            // The wake completes the read the interface holds
                            // ahead of its drop, whose cancel the adapter of
                            // DataPond-ARM completes at the next packet alone.
                            // The owner awaits that read `WOKEN` at most and
                            // carries its packet on, so the device passes to
                            // a successor in this process with zero reads in
                            // flight; a read still in flight then leaves the
                            // device to close here.
                            let takes = cfg_select! {
                                target_os = "windows" => {{
                                    // The adapter of DataPond-ARM completes
                                    // the read at a packet alone, so a wake
                                    // goes again each `WOKEN` up to `WAKES`
                                    // times: a read dropped there held the
                                    // drop of its runtime for good (the Temp
                                    // 8256 of 538 in `LocalIocp::drop`).
                                    let mut woken = None;
                                    for _ in 0..WAKES {
                                        Self::wake(self.address).await;
                                        let bound = pin!(time::sleep(WOKEN));
                                        if let Either::Left((read, _)) =
                                            select(read.as_mut(), bound).await
                                        {
                                            woken = Some(read);
                                            break;
                                        }
                                    }
                                    match woken {
                                        Some(Ok(mut packet)) => {
                                            Self::clamp(
                                                &mut packet,
                                                options.mtu,
                                            );
                                            self.leave(
                                                &mut peers,
                                                &options,
                                                &packet,
                                                &mut sealed,
                                            )
                                            .await;
                                            takes
                                        }
                                        Some(Err(_)) => takes,
                                        None => false,
                                    }
                                }}
                                _ => takes,
                            };
                            let pairs = cfg_select! {
                                windows => peers
                                    .iter()
                                    .map(|(address, pair)| pair.hand(*address))
                                    .collect(),
                                _ => Vec::new(),
                            };
                            return Ok(Some((process, takes, answer, pairs)));
                        }
                        Message::Stop => {
                            let mut drained = pin!(time::sleep(DRAIN));
                            loop {
                                let mut packet = match select(
                                    read.as_mut(),
                                    drained.as_mut(),
                                )
                                .await
                                {
                                    Either::Left((Ok(packet), _)) => packet,
                                    Either::Left((Err(_), _))
                                    | Either::Right(_) => return Ok(None),
                                };
                                Self::clamp(&mut packet, options.mtu);
                                self.leave(
                                    &mut peers,
                                    &options,
                                    &packet,
                                    &mut sealed,
                                )
                                .await;
                                read.set(Self::read(&self.tun, packet));
                            }
                        }
                    }
                    ordered.set(self.queue.rx.next());
                }
                Event::Public(found) => {
                    // Refresh account membership even with UDP keepalives
                    // disabled. A controller can register after this one.
                    discover.set(Self::keepalive(KEEPALIVE).fuse());
                    if let Ok((address, machines)) = found {
                        public = address.or(public);
                        known.extend(machines.keys().copied());
                        // Rediscover failed or expired direct pairs on the
                        // directory schedule. Keepalives can be disabled or
                        // arrive after the path expires. An expired path may
                        // need new candidates (ICE, RFC 8445 §9).
                        let now = Self::now().await;
                        peers.retain(|peer, pair| {
                            pair.punches_left > 0
                                || pair.live_endpoint(now).is_some()
                                || (now.is_none()
                                    && (pair.endpoint.is_some()
                                        || pair.lan.is_some()))
                                || options.via.contains_key(peer)
                                || !machines.contains_key(peer)
                        });
                        // pop() takes the tail. Keep pending peers ahead of
                        // retries so one unreachable peer cannot starve them.
                        let mut discovered: Vec<_> = machines
                            .keys()
                            .copied()
                            .filter(|peer| !others.contains(peer))
                            .collect();
                        discovered.append(&mut others);
                        others = discovered;
                        keys = machines;
                    }
                }
                Event::Discover(at) => {
                    at?;
                    if let Some(user) = &account {
                        found.set(
                            Self::public(trust, user.clone(), self.address)
                                .fuse(),
                        );
                    }
                }
                Event::Pair(destination, agreed) => {
                    let held = asking.remove(&destination).flatten();
                    if let Err(error) = &agreed
                        && !peers.contains_key(&destination)
                    {
                        ::wasm_direct_core::tracing::debug!(
                            "VPN rendezvous with {destination} failed: {error}"
                        );
                        retrying.insert(destination);
                        let wait = Self::retry_wait(self.address, destination);
                        retries.push(async move {
                            let _ = time::sleep(wait).await;
                            destination
                        });
                        if let Some(user) = &account
                            && found.is_terminated()
                        {
                            discover.set(Fuse::terminated());
                            found.set(
                                Self::public(trust, user.clone(), self.address)
                                    .fuse(),
                            );
                        }
                    }
                    if let Ok(mut pair) = agreed {
                        known.insert(destination);
                        self.start_punching(&mut pair, &mut sealed);
                        peers.insert(destination, *pair);
                        if let Some((mut datagram, from)) = held {
                            self.take(
                                &mut peers,
                                &options,
                                &subnets,
                                &mut datagram,
                                from,
                                &mut sealed,
                                &mut echoes,
                            )
                            .await?;
                        }
                    }
                }
                Event::Retry(destination) => {
                    retrying.remove(&destination);
                    if keys.contains_key(&destination)
                        && !peers.contains_key(&destination)
                        && !others.contains(&destination)
                    {
                        others.insert(0, destination);
                    }
                }
                Event::Changed(result) => {
                    if let Err(error) = result {
                        ::wasm_direct_core::tracing::debug!(
                            "failed to hand the change of the pairs: {error}"
                        );
                    }
                }
                Event::Punch(result) => {
                    result?;
                    for pair in
                        peers.values_mut().filter(|pair| pair.punches_left > 0)
                    {
                        self.signal(pair, PUNCH, None, &mut sealed);
                        pair.punches_left -= 1;
                    }
                }
                Event::Echo(peer) => {
                    if let Some(mut probe) = echoes.remove(&peer) {
                        let now = Self::now().await;
                        let pair = peers.get_mut(&peer).filter(|pair| {
                            !options.via.contains_key(&peer)
                                && pair.lan_endpoint(now).is_none()
                                && pair.live_endpoint(now)
                                    == Some(probe.endpoint)
                        });
                        if let Some(pair) = pair {
                            if probe.echo.attempts < echo::COUNT {
                                let packet =
                                    probe.echo.packet(self.address, peer);
                                let sent = pair
                                    .seal(self.address, &packet, &mut sealed)
                                    .is_ok()
                                    && self.transmit(probe.endpoint, &sealed);
                                probe.echo.attempted(sent);
                                echoes.insert(peer, probe);
                                echo_ticks.push(Self::echo_after(
                                    peer,
                                    Duration::from_secs(1),
                                ));
                            } else {
                                Self::reply(
                                    probe.answer,
                                    probe.echo.counts().to_json_bytes().await,
                                )
                                .await;
                            }
                        } else {
                            Self::reply(
                                probe.answer,
                                Err(ErrorKind::NotFound.into()),
                            )
                            .await;
                        }
                    }
                }
                Event::Stun(result) => {
                    if let Err(error) = result {
                        ::wasm_direct_core::tracing::debug!(
                            "STUN timer failed: {error}"
                        );
                        binding = None;
                        stun_ready = true;
                        continue;
                    }
                    let Some(server) = options.stun else { continue };
                    if binding.is_none() {
                        match StunBinding::new(server).await {
                            Ok(request) => binding = Some(request),
                            Err(error) => {
                                ::wasm_direct_core::tracing::debug!(
                                    "STUN request failed: {error}"
                                );
                                stun_ready = true;
                                stun_tick.set(time::sleep(STUN_WAIT).fuse());
                                continue;
                            }
                        }
                    }
                    let request = binding.as_mut().unwrap();
                    const ATTEMPTS: u8 = 4;
                    if request.attempts == ATTEMPTS {
                        binding = None;
                        stun_ready = true;
                        // STUN can recover even when peer keepalives are off.
                        stun_tick.set(time::sleep(STUN_WAIT).fuse());
                        ::wasm_direct_core::tracing::debug!(
                            "STUN binding timed out"
                        );
                    } else {
                        self.transmit(request.server, &request.request);
                        request.attempts += 1;
                        stun_tick.set(
                            time::sleep(STUN_WAIT / u32::from(ATTEMPTS)).fuse(),
                        );
                    }
                }
                // 교시: "사용자가 직접 종료하거나 장소를 떠나기 전까진 반드시
                // 연결되어있어야 한다."
                // Each pair punches its peer again, which holds the mapping
                // of each address translation between them open.
                Event::Keepalive(at) => {
                    at?;
                    if options.stun.is_some() && stun_tick.is_terminated() {
                        stun_tick.set(time::sleep(Duration::ZERO).fuse());
                    }
                    if let Ok(current) = Self::subnets().await {
                        subnets = current;
                        for pair in peers.values_mut() {
                            pair.lan = pair.lan.filter(|(endpoint, _)| {
                                Self::on_link(&subnets, *endpoint.ip())
                            });
                        }
                    }
                    self.probe_via(&mut peers, &options, &mut sealed).await;
                    // Refresh the rendezvous for a peer that never answered
                    // or whose authenticated endpoint has gone stale. Its NAT
                    // may have changed the address advertised by the old pair.
                    let now = Self::now().await;
                    peers.retain(|address, pair| {
                        now.is_none()
                            || pair.live_endpoint(now).is_some()
                            || options.via.contains_key(address)
                            || pair.punches_left > 0
                            || pair.sent < STALE
                    });
                    for pair in peers.values_mut() {
                        self.signal(pair, PUNCH, None, &mut sealed);
                    }
                    let seconds = options.keepalive;
                    keepalive.set(Self::keepalive(seconds).fuse());
                }
            }
            // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이
            // 끊기지 않게 하는 것을 포함한다."
            if peers.len() != before {
                self.probe_via(&mut peers, &options, &mut sealed).await;
                // The workspace queue can back up while it refreshes. Keep
                // the VPN owner answering requests during that notification.
                notify_pending = changed.is_some();
            }
        }
    }

    // 교시: "암호화 등 각종 옵션은 모두 사용자가 선택할 수 있어야 하고"
    /// Gives the interface the MTU of `chosen` and writes `chosen` into the
    /// settings file, so each later start takes it too; an MTU outside
    /// `MTUS` answers `InvalidInput`.
    async fn choose(&self, chosen: &VpnOptions) -> Result<()> {
        if !MTUS.contains(&chosen.mtu) {
            bail!(InvalidInput, "an MTU of {} bytes", chosen.mtu);
        }
        for (&peer, &hop) in &chosen.via {
            if peer == self.address
                || hop == self.address
                || peer == hop
                || !Self::is_peer(peer)
                || !Self::is_peer(hop)
            {
                bail!(InvalidInput, "invalid VPN next hop {hop} for {peer}");
            }
        }
        if let Err(error) = self.tun.mtu(chosen.mtu).await {
            let mtu = chosen.mtu;
            let line =
                format!("failed to give the network {mtu} bytes: {error}");
            let _ = self.log.send(line).await;
        }
        let mut settings = Settings::load(&self.settings).await?;
        settings.vpn = Some(chosen.clone());
        settings.save(&self.settings).await
    }

    // 교시: "암호화 등 각종 옵션은 모두 사용자가 선택할 수 있어야 하고"
    /// Lowers the maximum segment size the TCP SYN in the IPv4 packet
    /// `packet` names (RFC 9293 clause 3.7.1) to the segment of an MTU of
    /// `mtu` bytes less the IPv4 and TCP heads, the checksum of the segment
    /// updated in place (RFC 1624 clause 3), so the peer sends segments that
    /// fit the MTU of the network whatever MTU the interface stands at, as
    /// on Windows, where the controller of the session of the user may not
    /// set the MTU of the interface.
    fn clamp(packet: &mut [u8], mtu: u32) {
        let mss = u16::try_from(mtu.saturating_sub(HEADS)).unwrap_or(u16::MAX);
        let Some(&first) = packet.first() else {
            return;
        };
        if first >> 4 != VERSION || packet.get(PROTOCOL_AT) != Some(&TCP) {
            return;
        }
        let head = usize::from(first & LOW) * WORD;
        let Some(segment) = packet.get_mut(head..) else {
            return;
        };
        let flags = segment.get(FLAGS_AT).copied().unwrap_or_default();
        if segment.len() < SEGMENT || flags & SYN == 0 {
            return;
        }
        let options = usize::from(segment[OFFSET_AT] >> 4) * WORD;
        let mut at = SEGMENT;
        while at + 4 <= options.min(segment.len()) {
            match segment[at] {
                END => return,
                NOOP => at += 1,
                MSS if at % 2 == 0 => {
                    let value = [segment[at + 2], segment[at + 3]];
                    let stood = u16::from_be_bytes(value);
                    if stood > mss {
                        segment[at + 2..at + 4]
                            .copy_from_slice(&mss.to_be_bytes());
                        let sum =
                            [segment[CHECKSUM_AT], segment[CHECKSUM_AT + 1]];
                        let sum = u16::from_be_bytes(sum);
                        let mut total = u32::from(!sum)
                            + u32::from(!stood)
                            + u32::from(mss);
                        total = (total & 0xFFFF) + (total >> 16);
                        total = (total & 0xFFFF) + (total >> 16);
                        let sum = !u16::try_from(total).unwrap_or_default();
                        segment[CHECKSUM_AT..CHECKSUM_AT + 2]
                            .copy_from_slice(&sum.to_be_bytes());
                    }
                    return;
                }
                _ => match segment.get(at + 1).copied().map(usize::from) {
                    Some(length) if length >= 2 => at += length,
                    _ => return,
                },
            }
        }
    }

    /// The state of the network of this machine under `options` with the
    /// pairs of `peers`.
    async fn view(
        &self,
        known: &BTreeSet<Ipv4Addr>,
        peers: &BTreeMap<Ipv4Addr, Pair>,
        options: &VpnOptions,
    ) -> State {
        let now = clock::wall_clock_now()
            .await
            .ok()
            .map(|now| now.as_millisecond());
        let links = known
            .iter()
            .chain(options.via.keys().filter(|peer| !known.contains(peer)))
            .map(|address| {
                let pair = peers.get(address);
                let via = options.via.get(address).copied();
                let (endpoint, path) = if let Some(hop) = via {
                    let endpoint = pair
                        .and_then(|pair| pair.via_seen)
                        .filter(|&(seen_hop, seen)| {
                            hop == seen_hop && Pair::fresh(now, seen)
                        })
                        .and_then(|_| peers.get(&hop)?.live_endpoint(now));
                    (
                        endpoint,
                        endpoint.map_or(LinkTransport::Down, |_| {
                            LinkTransport::Via
                        }),
                    )
                } else if let Some(endpoint) =
                    pair.and_then(|pair| pair.lan_endpoint(now))
                {
                    (Some(endpoint), LinkTransport::L3Direct)
                } else {
                    let endpoint =
                        pair.and_then(|pair| pair.live_endpoint(now));
                    (
                        endpoint,
                        endpoint.map_or(LinkTransport::Down, |_| {
                            LinkTransport::VpnDirect
                        }),
                    )
                };
                Link {
                    address: *address,
                    connected: endpoint.is_some(),
                    endpoint,
                    preshared_key: pair.map_or_else(
                        || options.preshared.contains(address),
                        |pair| pair.preshared,
                    ),
                    transport: match path {
                        LinkTransport::L3Direct | LinkTransport::VpnDirect => {
                            LegacyLinkTransport::UdpDirect
                        }
                        LinkTransport::Via | LinkTransport::Down => {
                            LegacyLinkTransport::Disconnected
                        }
                    },
                    path,
                    via,
                }
            });
        State {
            address: self.address,
            keepalive: options.keepalive,
            mtu: options.mtu,
            peers: links.collect(),
            port: self.port,
            protocol: PROTOCOL,
        }
    }

    /// Waits through `seconds` with one eDMA sleep, the seconds between two
    /// keepalives of each pair.
    async fn keepalive(seconds: u16) -> Result<()> {
        time::sleep(Duration::from_secs(u64::from(seconds))).await
    }

    async fn echo_after(peer: Ipv4Addr, delay: Duration) -> Ipv4Addr {
        let _ = time::sleep(delay).await;
        peer
    }

    /// Reads the next packet of the interface into `packet` through one
    /// eDMA read and answers it.
    async fn read(tun: &Tun, mut packet: Vec<u8>) -> Result<Vec<u8>> {
        tun.receive(&mut packet).await.map(|()| packet)
    }

    /// Receives the next datagram of the endpoint into `datagram`, which each
    /// recv clears first, through one eDMA recv of a datagram with its
    /// sender, since each recv of a datagram socket answers one datagram,
    /// and answers it beside its sender. The port unreachable of ICMP (RFC
    /// 792) for an earlier datagram toward an endpoint where nothing listens,
    /// which Windows answers on the next receive of the endpoint and
    /// wasm-direct-core as `ErrorKind::ConnectionReset` (`WSAECONNRESET` of
    /// the receive with its sender) or `ErrorKind::Other`, names only that
    /// earlier datagram, since a datagram socket holds no connection, and
    /// leaves the endpoint receiving.
    async fn receive(
        endpoint: &OwnedFd,
        mut datagram: Vec<u8>,
    ) -> Result<(Vec<u8>, SocketAddr)> {
        let fd = endpoint.as_raw_fd();
        loop {
            datagram.clear();
            match socket::recv_from(fd, &mut datagram, PACKET).await {
                Err(error)
                    if matches!(
                        *error.kind(),
                        ErrorKind::ConnectionReset | ErrorKind::Other
                    ) => {}
                received => return received.map(|(_, from)| (datagram, from)),
            }
        }
    }

    // 교시: "원격 리소스 간 직접 연결이 불가능한 경우, 반드시 홀펀칭해 고성능
    // VPN 을 뚫어 사용하라고 했다."
    /// Takes the datagram `datagram` that came from `from` when it opens
    /// under the key of its pair in `peers`, and answers whether it opened:
    /// an advertised on-link source is recorded as a LAN endpoint. Other
    /// authenticated IPv4 sources update the peer endpoint with the source
    /// IP and port, even when the peer advertised a different mapping. This
    /// applies the peer-reflexive candidate learning principle in
    /// [ICE, RFC 8445 §7.3.1.3](https://www.rfc-editor.org/rfc/rfc8445.html#section-7.3.1.3).
    /// With an explicit UDP mapping on one NAT, the peer behind a
    /// destination-dependent NAT can punch that reachable endpoint. This
    /// side learns the peer-specific port from the authenticated punch and
    /// answers there. See [RFC 4787 §4.1](https://www.rfc-editor.org/rfc/rfc4787.html#section-4.1)
    /// for mapping behavior and [RFC 6887 §11](https://www.rfc-editor.org/rfc/rfc6887.html#section-11)
    /// for PCP MAP. The isolated NAT test emulates MAP reachability with a
    /// router-side UDP forward.
    /// This lets traffic follow a peer that changes ports during handover.
    /// An IPv4 packet from the address of its sender enters the interface
    /// through one eDMA write. Other packets are control packets of the pair.
    async fn take(
        &self,
        peers: &mut BTreeMap<Ipv4Addr, Pair>,
        options: &VpnOptions,
        subnets: &[(Ipv4Addr, u32)],
        datagram: &mut [u8],
        from: SocketAddr,
        sealed: &mut Vec<u8>,
        echoes: &mut BTreeMap<Ipv4Addr, PendingEcho>,
    ) -> Result<bool> {
        let Some((sender, packet)) = Self::enter(peers, datagram) else {
            return Ok(false);
        };
        let now = Self::now().await;
        if let (Some(pair), SocketAddr::V4(from)) =
            (peers.get_mut(&sender), from)
        {
            pair.punches_left = 0;
            if pair.endpoints.contains(&from)
                && Self::on_link(subnets, *from.ip())
            {
                if let Some(now) = now {
                    pair.lan = Some((from, now));
                }
            } else {
                pair.last_seen = now;
                pair.endpoint = Some(from);
            }
        }

        match packet {
            [FORWARD, a, b, c, d, inner @ ..] => {
                let destination = Ipv4Addr::new(*a, *b, *c, *d);
                if destination != sender
                    && inner.first_chunk::<SENDER>() == Some(&sender.octets())
                    && let Some(pair) = peers.get_mut(&destination)
                    && let Some(endpoint) = pair.live_endpoint(now)
                {
                    let mut forwarded = Vec::with_capacity(1 + inner.len());
                    forwarded.push(FORWARDED_PACKET);
                    forwarded.extend_from_slice(inner);
                    if pair.seal(self.address, &forwarded, sealed).is_ok() {
                        self.transmit(endpoint, sealed);
                    }
                }
            }
            [FORWARDED_PACKET, inner @ ..] => {
                let mut inner = Vec::from(inner);
                if let Some((source, packet)) = Self::enter(peers, &mut inner) {
                    match packet {
                        [VIA_PROBE] => {
                            self.send_via(
                                peers,
                                source,
                                sender,
                                &[VIA_REPLY],
                                sealed,
                                now,
                            );
                        }
                        [VIA_REPLY]
                            if options.via.get(&source) == Some(&sender) =>
                        {
                            if let Some(pair) = peers.get_mut(&source)
                                && let Some(now) = now
                            {
                                pair.via_seen = Some((sender, now));
                            }
                        }
                        _ if Self::at(packet, SOURCE) == Some(source)
                            && Self::at(packet, DESTINATION)
                                == Some(self.address) =>
                        {
                            self.tun.send(packet).await?;
                        }
                        _ => {}
                    }
                }
            }
            _ if Self::at(packet, SOURCE) == Some(sender) => {
                // Forwarded packets take the separate envelope arm above.
                // Observe an echo only on the direct socket used to send it.
                let measured = Self::at(packet, DESTINATION)
                    == Some(self.address)
                    && echoes.get_mut(&sender).is_some_and(|probe| {
                        from == SocketAddr::V4(probe.endpoint)
                            && probe.echo.receive(packet)
                    });
                if !measured {
                    self.tun.send(packet).await?;
                }
            }
            _ => {
                if let Some(pair) = peers.get_mut(&sender) {
                    self.control(pair, packet, sealed);
                }
            }
        }
        Ok(true)
    }

    async fn now() -> Option<i64> {
        clock::wall_clock_now()
            .await
            .ok()
            .map(|now| now.as_millisecond())
    }

    fn on_link(subnets: &[(Ipv4Addr, u32)], address: Ipv4Addr) -> bool {
        !address.is_loopback()
            && !address.is_unspecified()
            && !Self::is_peer(address)
            && subnets.iter().any(|&(local, mask)| {
                mask != 0
                    && !local.is_loopback()
                    && local.to_bits() & mask == address.to_bits() & mask
            })
    }

    fn is_peer(address: Ipv4Addr) -> bool {
        let bits = address.to_bits();
        let mask = u32::MAX >> PREFIX;
        bits & !mask == NETWORK.to_bits()
            && (1..=HOSTS).contains(&(bits & mask))
    }

    async fn leave(
        &self,
        peers: &mut BTreeMap<Ipv4Addr, Pair>,
        options: &VpnOptions,
        packet: &[u8],
        sealed: &mut Vec<u8>,
    ) -> Option<Ipv4Addr> {
        let peer = Self::at(packet, DESTINATION)?;
        if let Some(&hop) = options.via.get(&peer) {
            if !peers.contains_key(&peer) {
                return Some(peer);
            }
            if !peers.contains_key(&hop) {
                return Some(hop);
            }
            let now = Self::now().await;
            if let Some(pair) = peers.get_mut(&peer)
                && let Some(now) = now
                && pair
                    .via_probe
                    .is_none_or(|sent| now.saturating_sub(sent) >= 10_000)
            {
                pair.via_probe = Some(now);
                self.send_via(
                    peers,
                    peer,
                    hop,
                    &[VIA_PROBE],
                    sealed,
                    Some(now),
                );
            }
            self.send_via(peers, peer, hop, packet, sealed, now);
            return None;
        }
        let Some(pair) = peers.get_mut(&peer) else {
            return Self::is_peer(peer).then_some(peer);
        };
        let lan = if pair.lan.is_some() {
            pair.lan_endpoint(Self::now().await)
        } else {
            None
        };
        self.carry(pair, packet, sealed, lan);
        None
    }

    // A hop forwards a single end-to-end sealed datagram. Its envelope is
    // authenticated separately and the final receiver never forwards it again.
    fn send_via(
        &self,
        peers: &mut BTreeMap<Ipv4Addr, Pair>,
        peer: Ipv4Addr,
        hop: Ipv4Addr,
        packet: &[u8],
        sealed: &mut Vec<u8>,
        now: Option<i64>,
    ) {
        let Some(endpoint) =
            peers.get(&hop).and_then(|pair| pair.live_endpoint(now))
        else {
            return;
        };
        let Some(pair) = peers.get_mut(&peer) else {
            return;
        };
        if pair.seal(self.address, packet, sealed).is_err() {
            return;
        }
        let mut envelope = Vec::with_capacity(5 + sealed.len());
        envelope.push(FORWARD);
        envelope.extend_from_slice(&peer.octets());
        envelope.extend_from_slice(sealed);
        if let Some(hop) = peers.get_mut(&hop)
            && hop.seal(self.address, &envelope, sealed).is_ok()
        {
            self.transmit(endpoint, sealed);
        }
    }

    async fn probe_via(
        &self,
        peers: &mut BTreeMap<Ipv4Addr, Pair>,
        options: &VpnOptions,
        sealed: &mut Vec<u8>,
    ) {
        if !options.via.is_empty() {
            let now = Self::now().await;
            for (&peer, &hop) in &options.via {
                self.send_via(peers, peer, hop, &[VIA_PROBE], sealed, now);
            }
        }
    }

    /// Sends `packet` as one datagram of the endpoint sealed into `sealed`
    /// under the key of `pair` to the endpoint of the peer that its answer
    /// to a punch named, else to each endpoint of the peer, where the window
    /// of the peer opens the one datagram once.
    fn carry(
        &self,
        pair: &mut Pair,
        packet: &[u8],
        sealed: &mut Vec<u8>,
        lan: Option<SocketAddrV4>,
    ) {
        if pair.seal(self.address, packet, sealed).is_err() {
            return;
        }
        match lan.or(pair.endpoint) {
            Some(endpoint) => {
                self.transmit(endpoint, sealed);
            }
            None => {
                for endpoint in &pair.endpoints {
                    self.transmit(*endpoint, sealed);
                }
            }
        }
    }

    // 교시: "원격 리소스 간 직접 연결이 불가능한 경우, 반드시 홀펀칭해 고성능
    // VPN 을 뚫어 사용하라고 했다."
    /// Sends one control packet of `kind` to each endpoint of the peer of
    /// `pair` and to the endpoint its datagrams came from, each sealed into
    /// `sealed` under the key of the pair: a punch names the endpoint it goes
    /// to, and opens the way through the address translation in front of
    /// this machine (RFC 5128 clause 3.3); an answer names `named`, the
    /// endpoint of this machine that a punch of the peer reached, so the peer
    /// carries its packets there.
    fn signal(
        &self,
        pair: &mut Pair,
        kind: u8,
        named: Option<SocketAddrV4>,
        sealed: &mut Vec<u8>,
    ) {
        // The endpoints stand in place, each read by its index, so the seal
        // of each punch borrows the pair with no copy of its endpoints.
        let extra = pair
            .endpoint
            .filter(|endpoint| !pair.endpoints.contains(endpoint));
        let count = pair.endpoints.len() + usize::from(extra.is_some());
        for index in 0..count {
            let Some(endpoint) = pair.endpoints.get(index).copied().or(extra)
            else {
                continue;
            };
            let at = named.unwrap_or(endpoint);
            let [first, second, third, fourth] = at.ip().octets();
            let [high, low] = at.port().to_be_bytes();
            let control = [kind, first, second, third, fourth, high, low];
            if pair.seal(self.address, &control, sealed).is_ok() {
                self.transmit(endpoint, sealed);
            }
        }
    }

    /// Sends PUNCH messages directly to the peer's candidate endpoints.
    /// The responder starts before returning its candidates over the account
    /// relay, and the initiator starts on receipt of those candidates. Both
    /// send from their VPN UDP socket and retry within a bounded window so
    /// the NAT mappings can be open at the same time. These authenticated
    /// PUNCH messages apply the connectivity-check principle of
    /// [ICE, RFC 8445 §7](https://www.rfc-editor.org/rfc/rfc8445.html#section-7)
    /// and the overlapping UDP hole punching described in both
    /// [RFC 5128 §3.3.1](https://www.rfc-editor.org/rfc/rfc5128.html#section-3.3.1)
    /// and [Ford, Srisuresh, and Kegel, USENIX ATC 2005, §3.4](https://www.usenix.org/legacy/events/usenix05/tech/general/full_papers/ford/ford_html/#SECTION00034000000000000000).
    fn start_punching(&self, pair: &mut Pair, sealed: &mut Vec<u8>) {
        self.signal(pair, PUNCH, None, sealed);
        pair.punches_left = PUNCH_ROUNDS - 1;
    }

    /// Takes the control packet `packet` of the peer of `pair`: a punch,
    /// which names the endpoint of this machine it reached, is answered to
    /// each endpoint of the peer naming that endpoint. The authenticated
    /// datagram's source is recorded by `take` as the peer's endpoint.
    fn control(&self, pair: &mut Pair, packet: &[u8], sealed: &mut Vec<u8>) {
        let Ok([kind, first, second, third, fourth, high, low]) =
            <[u8; CONTROL]>::try_from(packet)
        else {
            return;
        };
        let address = Ipv4Addr::new(first, second, third, fourth);
        let at = SocketAddrV4::new(address, u16::from_be_bytes([high, low]));
        if kind == PUNCH {
            self.signal(pair, REACHED, Some(at), sealed);
        }
    }

    /// Sends the datagram `sealed` from the endpoint of this machine to
    /// `endpoint`; a send the socket holds no room for drops the datagram as
    /// a full ring of a network controller drops a frame, and any other
    /// failure of the send writes one warning line.
    fn transmit(&self, endpoint: SocketAddrV4, sealed: &[u8]) -> bool {
        let mut to = [0; ADDRESS];
        to[..2].copy_from_slice(&FAMILY);
        to[2..4].copy_from_slice(&endpoint.port().to_be_bytes());
        to[4..8].copy_from_slice(&endpoint.ip().octets());
        let fd = self.endpoint.as_raw_fd();
        let (bytes, length) = (sealed.as_ptr(), sealed.len());
        let sent = cfg_select! {
            windows => {{
                // A sealed datagram stays within one packet of the interface
                // and its seal, far inside the `int` of the length.
                let length = i32::try_from(length).unwrap_or_default();
                let (socket, to_length) = (
                    fd.cast_unsigned().to_usize(),
                    ADDRESS_LENGTH.cast_signed(),
                );
                // SAFETY: `socket` names the endpoint the owner holds open
                // past the call, and both pointers name the live bytes of
                // their lengths.
                unsafe {
                    sendto(
                        socket,
                        bytes,
                        length,
                        DONTWAIT,
                        to.as_ptr(),
                        to_length,
                    )
                }
            }}
            // SAFETY: `fd` names the endpoint the owner holds open past the
            // call, and both pointers name the live bytes of their lengths.
            _ => unsafe {
                sendto(fd, bytes, length, DONTWAIT, to.as_ptr(), ADDRESS_LENGTH)
            },
        };
        if sent < 0 {
            let error = Error::last_os_error();
            if *error.kind() != ErrorKind::WouldBlock {
                ::wasm_direct_core::tracing::warn!(
                    "failed to send a packet to {endpoint}: {error}"
                );
            }
        }
        sent >= 0
    }

    /// Agrees the key of the pair of the record `peer` of a peer with a key
    /// of this machine made for it, under the extra preshared key the record
    /// names, else under a new one when `wanted`, sends the peer the punches
    /// of the pair through `sealed`, records the pair in `peers` and answers
    /// the record of this machine at `public` with its public key and that
    /// preshared key.
    async fn agree(
        &self,
        peers: &mut BTreeMap<Ipv4Addr, Pair>,
        peer: Peer,
        public: Option<Ipv4Addr>,
        reflexive: Option<SocketAddrV4>,
        sealed: &mut Vec<u8>,
        wanted: bool,
    ) -> Result<Peer> {
        let endpoints = Self::endpoints(public, self.port, reflexive).await?;
        let (private, key) = Pair::generate()?;
        let preshared = match peer.preshared {
            None if wanted => Some(Pair::preshared()?),
            preshared => preshared,
        };
        let theirs = &peer.key;
        let mut pair = Pair::new(
            private,
            &key,
            theirs,
            peer.endpoints,
            preshared.as_ref(),
        )?;
        self.start_punching(&mut pair, sealed);
        peers.insert(peer.address, pair);
        Ok(Peer {
            address: self.address,
            endpoints,
            key,
            preshared,
        })
    }

    /// Builds the advertised endpoint list. When available, `reflexive` is
    /// the first candidate. It is the IPv4 address and UDP port the STUN
    /// server saw for a Binding request sent from the VPN data socket, as
    /// reported by [RFC 8489 §14.2](https://www.rfc-editor.org/rfc/rfc8489.html#section-14.2).
    /// Gathering that server-reflexive candidate follows
    /// [ICE, RFC 8445 §5.1.1.2](https://www.rfc-editor.org/rfc/rfc8445.html#section-5.1.1.2).
    /// The list also includes the relay-observed `public` address (or the
    /// unspecified address) and the non-loopback IPv4 interface addresses
    /// outside the account network, all at the local `port`.
    async fn endpoints(
        public: Option<Ipv4Addr>,
        port: u16,
        reflexive: Option<SocketAddrV4>,
    ) -> Result<Vec<SocketAddrV4>> {
        let public = public.unwrap_or(Ipv4Addr::UNSPECIFIED);
        let interfaces = Self::interfaces().await?;
        let mut endpoints = Vec::with_capacity(interfaces.len() + 2);
        if let Some(reflexive) = reflexive {
            endpoints.push(reflexive);
        }
        let seen = SocketAddrV4::new(public, port);
        if !endpoints.contains(&seen) {
            endpoints.push(seen);
        }
        for address in interfaces {
            let endpoint = SocketAddrV4::new(address, port);
            let inside =
                address.to_bits() & !(u32::MAX >> PREFIX) == NETWORK.to_bits();
            if !address.is_loopback()
                && !inside
                && !endpoints.contains(&endpoint)
            {
                endpoints.push(endpoint);
            }
        }
        Ok(endpoints)
    }

    /// Decodes the first IPv4 XOR-MAPPED-ADDRESS in a STUN Binding success
    /// response as specified in
    /// [STUN, RFC 8489 §14.2](https://www.rfc-editor.org/rfc/rfc8489.html#section-14.2).
    /// The port uses the high 16 bits of the magic cookie and the address
    /// uses all 32 bits. Adapted from the decoder in contrib/wasm-direct-vpn.
    fn decode_reflexive(packet: &[u8]) -> Result<SocketAddrV4> {
        if packet.len() < STUN_HEADER_BYTES
            || packet[..2] != STUN_BINDING_SUCCESS
            || packet[4..8] != STUN_COOKIE
        {
            bail!(InvalidData, "invalid STUN Binding response");
        }
        // RFC 8489 §§5 and 14: the message length excludes the header and
        // includes attribute padding. One UDP datagram carries one message.
        let length = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
        let mut attributes = &packet[STUN_HEADER_BYTES..];
        if length != attributes.len()
            || !length.is_multiple_of(STUN_ATTRIBUTE_BYTES)
        {
            bail!(InvalidData, "invalid STUN message length");
        }
        let mut endpoint = None;
        while !attributes.is_empty() {
            let kind = u16::from_be_bytes([attributes[0], attributes[1]]);
            let size =
                usize::from(u16::from_be_bytes([attributes[2], attributes[3]]));
            let (value, remaining) = attributes[STUN_ATTRIBUTE_BYTES..]
                .split_at_checked(size.next_multiple_of(STUN_ATTRIBUTE_BYTES))
                .ok_or(ErrorKind::InvalidData)?;
            if endpoint.is_none()
                && kind == STUN_XOR_MAPPED_ADDRESS
                && size == STUN_IPV4_ADDRESS_BYTES
                && value[1] == STUN_IPV4_FAMILY
            {
                let port = u16::from_be_bytes([
                    value[2] ^ STUN_COOKIE[0],
                    value[3] ^ STUN_COOKIE[1],
                ]);
                let ip = Ipv4Addr::from(core::array::from_fn::<_, 4, _>(|i| {
                    value[4 + i] ^ STUN_COOKIE[i]
                }));
                endpoint = Some(SocketAddrV4::new(ip, port));
            }
            attributes = remaining;
        }
        endpoint.ok_or_else(|| ErrorKind::InvalidData.into())
    }

    /// The key of the controller whose machine stands at `address` in the
    /// network, the one the last listing of the account named for it; an
    /// address that listing left out answers not found at once, and the
    /// failed pair reads the listing again through `public`, one read at a
    /// time, in place of a listing of the relay for each rendezvous
    /// (DataPond-ARM 631 under TCG: each listing took TLS handshakes on the
    /// main thread, and a destination outside the account asked again after
    /// each retry).
    fn key(discovered: Option<String>) -> Result<String> {
        Ok(discovered.ok_or(ErrorKind::NotFound)?)
    }

    async fn next_exchange<F: Future>(
        asked: &mut FuturesUnordered<F>,
    ) -> F::Output {
        match asked.next().await {
            Some(exchange) => exchange,
            None => pending().await,
        }
    }

    /// After a crossed request, the higher address waits until the lower
    /// address's winning request has settled. If that request fails, the
    /// lower address leaves a full exchange window for the reverse request.
    fn retry_wait(address: Ipv4Addr, destination: Ipv4Addr) -> Duration {
        let window = RENDEZVOUS_WAIT + Duration::from_secs(1);
        if address < destination {
            window * 2
        } else {
            window
        }
    }

    /// The identity of the machine of the key `key`, its 32 hexadecimal
    /// digits in the groups of the UUID form (RFC 9562 clause 4).
    fn id(key: &str) -> Option<u128> {
        let digits: String = key.split(DASH).collect();
        u128::from_str_radix(&digits, HEX).ok()
    }

    /// The address the gateway in front of the relay sees this machine at:
    /// the answer of `GET /v1/vpn` through the relay at the key of the
    /// machine at `address` under `user`, beside the addresses of the other
    /// machines among the keys the relay lists under that token.
    async fn public(
        trust: &Trust,
        user: User,
        address: Ipv4Addr,
    ) -> Result<(Option<Ipv4Addr>, BTreeMap<Ipv4Addr, String>)> {
        #[cfg(all(test, target_os = "linux"))]
        let keys = if let Some(relay) = nat_case::relay_address() {
            let (status, body) =
                nat_case::http(relay, GET, "/remote", &[]).await?;
            Self::rendezvous_status(status)?;
            body.as_slice().parse_json_bytes().await?
        } else {
            Relay::keys(trust, &user).await?
        };
        #[cfg(not(all(test, target_os = "linux")))]
        let keys = Relay::keys(trust, &user).await?;
        let mut key = None;
        let mut others = BTreeMap::new();
        for candidate in keys {
            let Some(other) = Self::id(&candidate).map(Self::address) else {
                continue;
            };
            if other == address {
                key.get_or_insert(candidate);
            } else {
                others.entry(other).or_insert(candidate);
            }
        }
        let Some(key) = key else {
            return Ok((None, others));
        };
        let observed = async {
            let path = format!("{REMOTE}{key}{PATH}");
            let response =
                Self::relay_request(trust, &user, GET, &path, &[]).await?;
            let (status, body) = response.parts();
            if status != 200 {
                bail!(
                    InvalidData,
                    "VPN address lookup returned HTTP {}",
                    status
                );
            }
            body.parse_json_bytes().await
        };
        Ok(Self::with_public_address(
            others,
            observed,
            time::sleep(PUBLIC_ADDRESS_WAIT),
        )
        .await)
    }

    /// Keep the relay's peer list when the optional address lookup fails.
    async fn with_public_address<T>(
        peers: T,
        observed: impl Future<Output = Result<Ipv4Addr>>,
        deadline: impl Future,
    ) -> (Option<Ipv4Addr>, T) {
        let address = match select(pin!(observed), pin!(deadline)).await {
            Either::Left((address, _)) => address.ok(),
            Either::Right(_) => None,
        };
        (address, peers)
    }

    /// The pair of this machine at `address` and the machine at
    /// `destination` under `user`: its key among the keys of the account,
    /// then the record of this machine at `public` and `port` with a key
    /// made for the pair posted to `/remote/<key>/v1/vpn`, whose answer names
    /// the record of the peer; a fault answer carries no record, so its parse
    /// answers invalid data. A new extra preshared key rides in the record
    /// when `wanted`, and the pair takes the one the answer names, which a
    /// peer before such keys leaves out.
    async fn rendezvous(
        trust: &Trust,
        user: User,
        address: Ipv4Addr,
        public: Option<Ipv4Addr>,
        port: u16,
        reflexive: Option<SocketAddrV4>,
        destination: Ipv4Addr,
        discovered: Option<String>,
        wanted: bool,
    ) -> Result<Box<Pair>> {
        let exchange = async {
            let key = Self::key(discovered)?;
            let (private, own) = Pair::generate()?;
            let record = Peer {
                address,
                endpoints: Self::endpoints(public, port, reflexive).await?,
                key: own,
                preshared: wanted.then(Pair::preshared).transpose()?,
            };
            let record = record.to_json_bytes().await?;
            let path = format!("{REMOTE}{key}{PATH}");
            let response =
                Self::relay_request(trust, &user, POST, &path, &record).await?;
            let (status, body) = response.parts();
            Self::rendezvous_status(status)?;
            let peer: Peer = body.parse_json_bytes().await?;
            if peer.address != destination {
                bail!(InvalidData, "VPN rendezvous returned a different peer");
            }
            let preshared = peer.preshared.as_ref();
            let pair =
                Pair::new(private, &own, &peer.key, peer.endpoints, preshared)?;
            Ok(Box::new(pair))
        };
        match select(pin!(exchange), pin!(time::sleep(RENDEZVOUS_WAIT))).await {
            Either::Left((result, _)) => result,
            Either::Right((elapsed, _)) => {
                elapsed?;
                Err(ErrorKind::TimedOut.into())
            }
        }
    }

    async fn relay_request(
        trust: &Trust,
        user: &User,
        method: &str,
        path: &str,
        body: &[u8],
    ) -> Result<RelayReply> {
        #[cfg(all(test, target_os = "linux"))]
        if let Some(relay) = nat_case::relay_address() {
            let (status, body) =
                nat_case::http(relay, method, path, body).await?;
            return Ok(RelayReply::Fixture(status, body));
        }
        Relay::fetch(trust, user, method, path, body)
            .await
            .map(RelayReply::Live)
    }

    fn rendezvous_status(status: u16) -> Result<()> {
        match status {
            200 => Ok(()),
            409 => bail!(ResourceBusy, "VPN rendezvous returned HTTP 409"),
            _ => bail!(InvalidData, "VPN rendezvous returned HTTP {status}"),
        }
    }

    /// The IPv4 address at `range` of the header of `packet`, when the
    /// packet holds an IPv4 header up to that range.
    fn at(packet: &[u8], range: Range<usize>) -> Option<Ipv4Addr> {
        let version = packet.first().map(|byte| byte >> 4);
        let octets = <[u8; 4]>::try_from(packet.get(range)?).ok()?;
        (version == Some(VERSION)).then_some(Ipv4Addr::from(octets))
    }

    /// The sender of the datagram `datagram` of a peer and the packet it
    /// carries, opened in place, when the address at the head of its nonce
    /// names a peer of `peers` and it opens under the key of that pair at a
    /// counter the window holds open.
    fn enter<'d>(
        peers: &mut BTreeMap<Ipv4Addr, Pair>,
        datagram: &'d mut [u8],
    ) -> Option<(Ipv4Addr, &'d [u8])> {
        let (nonce, sealed) = datagram.split_first_chunk_mut::<NONCE>()?;
        let sender = Ipv4Addr::from(*nonce.first_chunk::<SENDER>()?);
        let packet = peers.get_mut(&sender)?.open(*nonce, sealed)?;
        Some((sender, packet))
    }

    /// The address the gateway in front of the relay saw the request
    /// `handle` of a peer come from: the last entry of its `x-forwarded-for`
    /// header, the one that gateway appended, when it names an IPv4 address.
    fn forwarded(handle: &HttpHandle) -> Option<Ipv4Addr> {
        let clients = handle.get_header_first(FORWARDED)?;
        clients.rsplit(LIST).next()?.trim().parse().ok()
    }

    /// The address of the machine of the identity `id` in the network of
    /// the account: the low 32 bits of the identity folded into the host
    /// addresses of the network, past the address of the network.
    const fn address(id: u128) -> Ipv4Addr {
        let [first, second, third, fourth, ..] = id.to_le_bytes();
        let low = u32::from_le_bytes([first, second, third, fourth]);
        Ipv4Addr::from_bits(NETWORK.to_bits() | (low % HOSTS + 1))
    }

    /// Answers the request `handle` in JSON: a `POST` with the record of
    /// this machine, a `GET` with the address the gateway in front of the
    /// relay saw it come from, which a request without that address answers
    /// not found; a fault answers its status.
    async fn send(
        mut handle: HttpHandle,
        queue: TypedTx<Message, RawFd>,
    ) -> Result<HttpResponse> {
        let body = async {
            match *handle.method() {
                HttpMethod::POST => Self::request(&mut handle, queue).await,
                _ => {
                    let forwarded = Self::forwarded(&handle);
                    let address = forwarded.ok_or(ErrorKind::NotFound)?;
                    address.to_json_bytes().await
                }
            }
        };
        let body = match body.await {
            Ok(body) => body,
            Err(error) => return Http::fault(handle, error).await,
        };
        let mut response = Http::ok(handle).await?;
        response.append_header(CONTENT_TYPE, JSON);
        response.body(body).await
    }

    /// Hands the VPN owner the record of the peer in the body of `handle`
    /// through `queue`, each of its endpoints at every address of the peer
    /// then at the address the gateway in front of the relay saw the request
    /// come from when the request names one, and waits on the eDMA recv of a
    /// pipe of its own for the record of this machine.
    async fn request(
        handle: &mut HttpHandle,
        queue: TypedTx<Message, RawFd>,
    ) -> Result<Vec<u8>> {
        let forwarded = Self::forwarded(handle);
        let mut peer: Peer = handle.body().await?.parse_json_bytes().await?;
        if let Some(address) = forwarded {
            for endpoint in &mut peer.endpoints {
                if endpoint.ip().is_unspecified() {
                    endpoint.set_ip(address);
                }
            }
        }
        Self::ask(queue, |answer| Message::Request(peer, answer)).await
    }

    /// Answers the request `handle` with the count of the pairs of this
    /// machine in JSON, which the VPN owner hands through `queue`; a fault
    /// answers its status.
    async fn pairs(
        handle: HttpHandle,
        queue: TypedTx<Message, RawFd>,
    ) -> Result<HttpResponse> {
        let body = match Self::ask(queue, Message::Pairs).await {
            Ok(body) => body,
            Err(error) => return Http::fault(handle, error).await,
        };
        let mut response = Http::ok(handle).await?;
        response.append_header(CONTENT_TYPE, JSON);
        response.body(body).await
    }

    async fn echo(
        mut handle: HttpHandle,
        queue: TypedTx<Message, RawFd>,
    ) -> Result<HttpResponse> {
        if *handle.method() != HttpMethod::POST {
            return Http::fault(handle, ErrorKind::Unsupported.into()).await;
        }
        let body = async {
            let peer: Ipv4Addr =
                handle.body().await?.parse_json_bytes().await?;
            Self::ask(queue, |answer| Message::Echo(peer, answer)).await
        };
        let body = match body.await {
            Ok(body) => body,
            // The direct path can disappear between state sampling and echo.
            Err(error) if *error.kind() == ErrorKind::NotFound => {
                return Http::start(handle, SERVICE_UNAVAILABLE)
                    .await?
                    .send()
                    .await;
            }
            Err(error) => return Http::fault(handle, error).await,
        };
        let mut response = Http::ok(handle).await?;
        response.append_header(CONTENT_TYPE, JSON);
        response.body(body).await
    }

    // 교시: "암호화 등 각종 옵션은 모두 사용자가 선택할 수 있어야 하고"
    /// Answers the request `handle` with the state of the network in JSON,
    /// which the VPN owner hands through `queue`: a `POST` first hands it
    /// the options in its body; a fault answers its status.
    async fn state(
        mut handle: HttpHandle,
        queue: TypedTx<Message, RawFd>,
    ) -> Result<HttpResponse> {
        let body = async {
            let chosen = match *handle.method() {
                HttpMethod::POST => {
                    Some(handle.body().await?.parse_json_bytes().await?)
                }
                _ => None,
            };
            Self::ask(queue, |answer| Message::State(chosen, answer)).await
        };
        let body = match body.await {
            Ok(body) => body,
            Err(error) => return Http::fault(handle, error).await,
        };
        let mut response = Http::ok(handle).await?;
        response.append_header(CONTENT_TYPE, JSON);
        response.body(body).await
    }

    /// A failed send on the request's private reply pipe belongs to that
    /// request. A disconnected HTTP caller must not stop the VPN owner.
    async fn reply(
        answer: TypedTx<Result<Vec<u8>>, RawFd>,
        body: Result<Vec<u8>>,
    ) {
        let _ = answer.send(body).await;
    }

    /// Hands the VPN owner the message `message` makes of the sending end
    /// of a pipe of its own through `queue`, and waits on the eDMA recv of
    /// that pipe for the answer in JSON.
    async fn ask(
        queue: TypedTx<Message, RawFd>,
        message: impl FnOnce(TypedTx<Result<Vec<u8>>, RawFd>) -> Message,
    ) -> Result<Vec<u8>> {
        let pipe = pipe::pipe2(ANSWER).await?;
        let answer = pipe.tx.detach();
        let outcome = async {
            queue.send(message(answer)).await?;
            pipe.rx.next().await?
        };
        let outcome = outcome.await;
        pipe.rx.close().await?;
        pipe.tx.close().await?;
        outcome
    }
}

cfg_select! {
    target_os = "linux" => {
        use wasm_direct_core::{
            fs::{File, FileOptions},
            primitive::U64Primitive,
        };

        use self::consts::{FIB_TRIE, LEAF, LINE, LOCAL, PAGE};

        impl Vpn {
            /// The IPv4 addresses of the interfaces of the machine, each host
            /// leaf of `/proc/net/fib_trie` named a local address, the trie
            /// read whole through eDMA reads of one page each up to the read
            /// that answers zero bytes, since its statx size of zero leaves
            /// each read to its count.
            async fn interfaces() -> Result<Vec<Ipv4Addr>> {
                let text = Self::proc_network(FIB_TRIE).await?;
                let (mut addresses, mut leaf) = (Vec::new(), None);
                for line in text.split(|byte| *byte == LINE) {
                    let line = str::from_utf8(line).unwrap_or_default().trim();
                    if let Some(address) = line.strip_prefix(LEAF) {
                        leaf = address.parse().ok();
                    } else if line == LOCAL
                        && let Some(address) = leaf.take()
                    {
                        addresses.push(address);
                    }
                }
                Ok(addresses)
            }

            async fn subnets() -> Result<Vec<(Ipv4Addr, u32)>> {
                let routes = Self::proc_network("/proc/net/route").await?;
                let routes = str::from_utf8(&routes)
                    .map_err(|_| ErrorKind::InvalidData)?;
                Ok(routes
                    .lines()
                    .skip(1)
                    .filter_map(|row| {
                        let mut columns = row.split_ascii_whitespace().skip(1);
                        let address =
                            u32::from_str_radix(columns.next()?, 16).ok()?;
                        let gateway =
                            u32::from_str_radix(columns.next()?, 16).ok()?;
                        let flags =
                            u32::from_str_radix(columns.next()?, 16).ok()?;
                        let mask =
                            u32::from_str_radix(columns.nth(3)?, 16).ok()?;
                        // RTF_UP, with neither RTF_GATEWAY nor RTF_HOST.
                        (gateway == 0 && flags & 7 == 1 && mask != 0).then(
                            || {
                                (
                                    Ipv4Addr::from(address.to_le_bytes()),
                                    u32::from_be_bytes(mask.to_le_bytes()),
                                )
                            },
                        )
                    })
                    .collect())
            }

            async fn proc_network(name: &str) -> Result<Vec<u8>> {
                let options = FileOptions::default().read_only();
                let path = PathBuf::try_new(name)?;
                let file = File::open(&path, options).await?;
                let mut text = Vec::new();
                let mut offset = 0;
                let nonblock = false;
                let fd = file.as_raw_fd();
                let read = loop {
                    match pipe::pread(fd, offset, &mut text, PAGE, nonblock)
                        .await
                    {
                        Ok(0) => break Ok(()),
                        Ok(read) => offset += read.to_i64(),
                        Err(error) => break Err(error),
                    }
                };
                file.close().await?;
                read.map(|()| text)
            }
        }
    }
    target_os = "macos" => {
        use core::ptr;

        use crate::os::macos::{freeifaddrs, getifaddrs};

        use self::consts::INET;

        impl Vpn {
            /// The IPv4 addresses of the interfaces of the machine, each
            /// entry of getifaddrs(3) whose address names `AF_INET`.
            async fn interfaces() -> Result<Vec<Ipv4Addr>> {
                Ok(Self::subnets()
                    .await?
                    .into_iter()
                    .map(|(address, _)| address)
                    .collect())
            }

            async fn subnets() -> Result<Vec<(Ipv4Addr, u32)>> {
                let mut first = ptr::null_mut();
                // SAFETY: `first` names the slot the call writes the list to.
                if unsafe { getifaddrs(&mut first) } < 0 {
                    return Err(Error::last_os_error());
                }
                let (mut addresses, mut at) = (Vec::new(), first);
                // SAFETY: each entry of the list stands until `freeifaddrs`.
                while let Some(entry) = unsafe { at.as_ref() } {
                    let address = entry.address;
                    // SAFETY: an address of an entry holds its length and
                    // family bytes first.
                    let family = unsafe { address.cast::<[u8; 2]>().as_ref() };
                    if family.is_some_and(|[_, family]| *family == INET) {
                        // SAFETY: an `AF_INET` address holds the 16 bytes of
                        // `sockaddr_in`, its address at bytes 4 to 8.
                        let bytes = unsafe { address.cast::<[u8; 8]>().read() };
                        let [.., first, second, third, fourth] = bytes;
                        // BSD may omit the trailing zero bytes of a netmask.
                        let mut mask = [0; 4];
                        // SAFETY: a non-null sockaddr starts with sa_len.
                        if let Some(&len) = unsafe { entry.netmask.as_ref() } {
                            for (index, octet) in mask.iter_mut().enumerate() {
                                if index + 4 >= usize::from(len) {
                                    break;
                                }
                                // SAFETY: the offset is inside sa_len.
                                *octet =
                                    unsafe { *entry.netmask.add(index + 4) };
                            }
                        }
                        addresses.push((
                            Ipv4Addr::new(first, second, third, fourth),
                            u32::from_be_bytes(mask),
                        ));
                    }
                    at = entry.next;
                }
                // SAFETY: `first` names the list `getifaddrs` made.
                unsafe { freeifaddrs(first) };
                Ok(addresses)
            }
        }
    }
    target_os = "windows" => {
        use alloc::vec;
        use core::ptr;

        use crate::os::windows::GetIpAddrTable;

        use self::consts::{MORE, ROW, ROWS_AT};

        impl Vpn {
            /// The IPv4 addresses of the interfaces of the machine, the
            /// address of each row of the table GetIpAddrTable writes into
            /// the words its first answer asks for.
            async fn interfaces() -> Result<Vec<Ipv4Addr>> {
                Ok(Self::subnets()
                    .await?
                    .into_iter()
                    .map(|(address, _)| address)
                    .collect())
            }

            async fn subnets() -> Result<Vec<(Ipv4Addr, u32)>> {
                let mut size = 0_u32;
                // SAFETY: a null table of zero bytes asks for its size alone.
                let sized =
                    unsafe { GetIpAddrTable(ptr::null_mut(), &mut size, 0) };
                if sized != MORE {
                    bail!(NotFound, "interface addresses, status {sized}");
                }
                let mut table = vec![0_u32; size.div_ceil(4).to_usize()];
                let words = table.as_mut_ptr().cast();
                // SAFETY: `table` holds the `size` bytes the call writes, at
                // the alignment of the words of its rows.
                let filled = unsafe { GetIpAddrTable(words, &mut size, 0) };
                if filled != 0 {
                    bail!(NotFound, "interface addresses, status {filled}");
                }
                let count = table.first().copied().unwrap_or_default();
                let rows = table.get(ROWS_AT..).unwrap_or_default();
                let addresses =
                    rows.as_chunks::<ROW>().0.iter().take(count.to_usize());
                Ok(addresses
                    .map(|row| {
                        (
                            Ipv4Addr::from(row[0].to_ne_bytes()),
                            u32::from_be_bytes(row[2].to_ne_bytes()),
                        )
                    })
                    .collect())
            }
        }
    }
}

#[cfg(test)]
mod cases {
    use alloc::{format, string::String, vec::Vec};
    use core::{
        future::{pending, ready},
        net::{Ipv4Addr, SocketAddr, SocketAddrV4},
        pin::pin,
        time::Duration,
    };

    use wasm_direct_console::user::User;
    use wasm_direct_core::{
        RuntimeBuilder,
        builtins::{clock, pipe, socket},
        clap::Command,
        default::TryDefault,
        error::{Error, ErrorKind},
        fd::{AsRawFd, RawFd},
        future::spawn_local,
        futures::{
            future::{Either, join, select},
            stream::FuturesUnordered,
        },
        path::PathBuf,
        pipe::TypedPipe2,
        result::Result,
        serde::{BytesDeserialize, BytesSerialize},
    };
    use wasm_direct_host::host::Host;
    use wasm_direct_http::{
        HttpClient, HttpHandle, HttpRoutePattern, HttpServer, StaticHttpRouter,
    };
    use wasm_direct_tls::trust::Trust;

    use crate::{http::Http, identity::Identity, relay::Relay};

    use super::{
        Handover, LegacyLinkTransport, Link, LinkTransport, Pair, Peer, State,
        Vpn,
        consts::{
            FORWARDED, GET, HOSTS, NETWORK, NONCE, PAIRS, PATH, PREFIX, PUNCH,
            REACHED, REMOTE, RENDEZVOUS_WAIT, ROUTE, STUN_BINDING_SUCCESS,
            STUN_COOKIE, STUN_HEADER_BYTES,
        },
    };

    #[test]
    fn stun_candidate_requires_a_complete_binding_response() {
        let mut packet = alloc::vec![0; STUN_HEADER_BYTES];
        packet[..2].copy_from_slice(&STUN_BINDING_SUCCESS);
        packet[4..8].copy_from_slice(&STUN_COOKIE);
        // SOFTWARE with three bytes of padding.
        packet.extend_from_slice(&[0x80, 0x22, 0, 1, b'x', 0, 0, 0]);
        // XOR-MAPPED-ADDRESS for 192.0.2.1:32852.
        packet.extend_from_slice(&[
            0, 0x20, 0, 8, 0, 1, 0xa1, 0x46, 0xe1, 0x12, 0xa6, 0x43,
        ]);
        packet[2..4].copy_from_slice(&20_u16.to_be_bytes());
        let expected = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 32852);
        assert_eq!(Vpn::decode_reflexive(&packet).unwrap(), expected);

        packet[2..4].copy_from_slice(&8_u16.to_be_bytes());
        assert!(Vpn::decode_reflexive(&packet).is_err());
        packet[2..4].copy_from_slice(&24_u16.to_be_bytes());
        assert!(Vpn::decode_reflexive(&packet).is_err());
        packet.extend_from_slice(&[0x80, 0x22, 0, 1]);
        assert!(Vpn::decode_reflexive(&packet).is_err());
        assert!(
            Vpn::decode_reflexive(&packet[..STUN_HEADER_BYTES - 1]).is_err()
        );
    }

    /// The second endpoint of the peer of the case.
    const CANDIDATE: SocketAddrV4 =
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, 17_347);

    /// The local HTTP address of the case.
    const LOCAL: SocketAddr =
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 17_343));

    /// The local HTTP address of the case behind the key of this machine at
    /// the relay.
    const OWN: SocketAddr =
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 17_345));

    /// The local HTTP address of the case behind the key of the far peer of
    /// the case at the relay.
    const FAR: SocketAddr =
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 17_346));

    /// The issuer of the account of the case, the realm the relay case
    /// signs under.
    const ISSUER: &str = "https://auth.mobilex.kr/realms/test";

    /// The endpoint of the peer of the case.
    const PEER: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 17_344);

    /// The `x-forwarded-for` value of the rendezvous of the case: an address
    /// the client wrote (RFC 5737 clause 3), then the address of the peer
    /// the gateway appended.
    const CLIENTS: &str = "192.0.2.1, 127.0.0.1";

    /// The port of the sockets of the case inside the network.
    const INNER: u16 = 17_342;

    /// The data of each datagram of the case.
    const PAYLOAD: &[u8] = b"pond";

    /// The data of the datagram of the case toward a peer outside the table
    /// and of the datagram of the case changed on its way.
    const LOST: &[u8] = b"lost";

    /// The data of the datagram of the case after the one changed on its way.
    const NEXT: &[u8] = b"next";

    /// The bytes of an IPv4 header without options (RFC 791) and of a UDP
    /// header (RFC 768).
    const HEADERS: [usize; 2] = [20, 8];

    #[test]
    fn crossed_rendezvous_leaves_time_for_a_reverse_exchange() {
        let lower = Ipv4Addr::new(100, 64, 0, 1);
        let higher = Ipv4Addr::new(100, 64, 0, 2);
        let conflict = Vpn::rendezvous_status(409).unwrap_err();
        assert_eq!(*conflict.kind(), ErrorKind::ResourceBusy);
        assert_eq!(
            *Vpn::rendezvous_status(504).unwrap_err().kind(),
            ErrorKind::InvalidData
        );
        assert!(Vpn::rendezvous_status(200).is_ok());

        let failed = RENDEZVOUS_WAIT;
        let lower_restarts = failed + Vpn::retry_wait(lower, higher);
        for conflict_at in [Duration::ZERO, RENDEZVOUS_WAIT] {
            let higher_restarts = conflict_at + Vpn::retry_wait(higher, lower);
            assert!(higher_restarts > failed);
            assert!(higher_restarts + RENDEZVOUS_WAIT < lower_restarts);
        }
    }

    #[test]
    fn disconnected_vpn_request_does_not_interrupt_following_replies() {
        let runtime = RuntimeBuilder::try_default()
            .unwrap()
            .build_local()
            .unwrap();
        runtime.block_on(async {
            let cancelled = pipe::pipe2(1).await.unwrap();
            cancelled.rx.close().await.unwrap();
            assert!(cancelled.tx.send(Ok(Vec::new())).await.is_err());
            Vpn::reply(cancelled.tx.detach(), Ok(Vec::new())).await;
            cancelled.tx.close().await.unwrap();

            let next = pipe::pipe2(1).await.unwrap();
            let body = Vec::from(PAYLOAD);
            let (_, received) =
                join(Vpn::reply(next.tx.detach(), Ok(body)), next.rx.next())
                    .await;
            assert_eq!(received.unwrap().unwrap(), PAYLOAD);
            next.rx.close().await.unwrap();
            next.tx.close().await.unwrap();
        });
    }

    #[test]
    fn state_serializes_each_path_beside_legacy_transport() {
        #[derive(serde::Deserialize)]
        struct WireState {
            peers: Vec<WireLink>,
        }

        #[derive(serde::Deserialize)]
        struct WireLink {
            connected: bool,
            transport: String,
            path: String,
            via: Option<Ipv4Addr>,
        }

        let runtime = RuntimeBuilder::try_default()
            .unwrap()
            .build_local()
            .unwrap();
        runtime.block_on(async {
            let hop = Ipv4Addr::new(100, 64, 0, 1);
            let state = State {
                address: hop,
                keepalive: 25,
                mtu: 1420,
                peers: [
                    (
                        LinkTransport::L3Direct,
                        LegacyLinkTransport::UdpDirect,
                        true,
                        None,
                    ),
                    (
                        LinkTransport::VpnDirect,
                        LegacyLinkTransport::UdpDirect,
                        true,
                        None,
                    ),
                    (
                        LinkTransport::Via,
                        LegacyLinkTransport::Disconnected,
                        true,
                        Some(hop),
                    ),
                    (
                        LinkTransport::Down,
                        LegacyLinkTransport::Disconnected,
                        false,
                        None,
                    ),
                ]
                .into_iter()
                .enumerate()
                .map(|(index, (path, transport, connected, via))| Link {
                    address: Ipv4Addr::new(
                        100,
                        64,
                        0,
                        u8::try_from(index + 2).unwrap(),
                    ),
                    connected,
                    endpoint: connected.then_some(PEER),
                    preshared_key: false,
                    transport,
                    path,
                    via,
                })
                .collect(),
                port: PEER.port(),
                protocol: "test",
            };
            let bytes = state.to_json_bytes().await.unwrap();
            let wire: WireState = bytes.parse_json_bytes().await.unwrap();
            let peers: Vec<_> = wire
                .peers
                .iter()
                .map(|link| {
                    (
                        link.path.as_str(),
                        link.transport.as_str(),
                        link.connected,
                        link.via,
                    )
                })
                .collect();
            assert_eq!(
                peers,
                [
                    ("l3_direct", "udpDirect", true, None),
                    ("vpn_direct", "udpDirect", true, None),
                    ("via", "disconnected", true, Some(hop)),
                    ("down", "disconnected", false, None),
                ]
            );
        });
    }

    #[test]
    fn slow_or_missing_peer_does_not_block_other_exchanges() {
        let runtime = RuntimeBuilder::try_default()
            .unwrap()
            .build_local()
            .unwrap();
        runtime.block_on(async {
            let mut exchanges = FuturesUnordered::new();
            for peer in 0..3 {
                exchanges.push(async move {
                    let result: Result<()> = match peer {
                        0 => pending().await,
                        1 => Err(ErrorKind::NotFound.into()),
                        _ => Ok(()),
                    };
                    (peer, result)
                });
            }
            let (peer, missing) = Vpn::next_exchange(&mut exchanges).await;
            assert_eq!(peer, 1);
            assert!(missing.is_err());
            let (peer, healthy) = Vpn::next_exchange(&mut exchanges).await;
            assert_eq!(peer, 2);
            assert!(healthy.is_ok());
            assert_eq!(exchanges.len(), 1);
        });
    }

    #[test]
    fn peer_list_survives_failed_or_slow_address_lookup() {
        let runtime = RuntimeBuilder::try_default()
            .unwrap()
            .build_local()
            .unwrap();
        runtime.block_on(async {
            let peers = Vec::from([Ipv4Addr::new(100, 64, 0, 2)]);
            let address = Ipv4Addr::new(192, 0, 2, 1);
            let success = Vpn::with_public_address(
                peers.clone(),
                ready(Ok(address)),
                pending::<()>(),
            )
            .await;
            assert_eq!(success, (Some(address), peers.clone()));
            let failed = Vpn::with_public_address(
                peers.clone(),
                ready(Err(ErrorKind::NotFound.into())),
                pending::<()>(),
            )
            .await;
            assert_eq!(failed, (None, peers.clone()));
            let timed_out =
                Vpn::with_public_address(peers.clone(), pending(), ready(()))
                    .await;
            assert_eq!(timed_out, (None, peers));
        });
    }

    #[test]
    fn handover_preserves_the_advertised_port() {
        let runtime = RuntimeBuilder::try_default()
            .unwrap()
            .build_local()
            .unwrap();
        runtime.block_on(async {
            let old = br#"{"kept":false,"pairs":[]}"#;
            let mut handover: Handover =
                old.as_slice().parse_json_bytes().await.unwrap();
            assert_eq!(handover.port, None);
            handover.port = Some(50_745);
            let bytes = handover.to_json_bytes().await.unwrap();
            let restored: Handover = bytes.parse_json_bytes().await.unwrap();
            assert_eq!(restored.port, handover.port);
        });
    }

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
        packet.extend_from_slice(&[0, 0, 0x40, 0, 64, 17, 0, 0]);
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

    /// The control packet of `kind` naming `endpoint`.
    fn control(kind: u8, endpoint: SocketAddrV4) -> Vec<u8> {
        let mut packet = Vec::from([kind]);
        packet.extend_from_slice(&endpoint.ip().octets());
        packet.extend_from_slice(&endpoint.port().to_be_bytes());
        packet
    }

    /// Sends the control packet of `kind` naming `named` from `fd`, sealed
    /// under `pair` from the address `from`.
    async fn signal(
        fd: RawFd,
        pair: &mut Pair,
        from: Ipv4Addr,
        kind: u8,
        named: SocketAddrV4,
    ) {
        let mut sealed = Vec::new();
        pair.seal(from, &control(kind, named), &mut sealed).unwrap();
        socket::send_exact(sealed, fd).await.unwrap();
    }

    /// Receives one datagram at `fd` and answers it beside the packet it
    /// opens to under `pair`.
    async fn opened(fd: RawFd, pair: &mut Pair) -> (Vec<u8>, Vec<u8>) {
        let mut captured = Vec::new();
        socket::recv(fd, &mut captured, 128, true).await.unwrap();
        let mut datagram = captured.clone();
        let (nonce, sealed) =
            datagram.split_first_chunk_mut::<NONCE>().unwrap();
        let packet = pair.open(*nonce, sealed).unwrap().to_vec();
        (captured, packet)
    }

    /// Receives one datagram at `fd` of a local socket of this machine, or
    /// ends the case with the fault the owner hands its root through `root`
    /// in place of a wait, such as a write the interface turns away.
    async fn entered(fd: RawFd, root: &TypedPipe2<Result<()>>) -> Vec<u8> {
        let mut received = Vec::new();
        let read = socket::recv(fd, &mut received, 64, true);
        match select(pin!(read), pin!(root.rx.next())).await {
            Either::Left((read, _)) => read.unwrap(),
            Either::Right((fault, _)) => panic!("{fault:?}"),
        };
        received
    }

    /// Posts the record of the peer of the case once to `/v1/vpn` at
    /// `LOCAL` under the header the gateway in front of the relay appends
    /// and answers the status and the body of the answer.
    async fn rendezvous(record: &[u8]) -> Result<(u16, Vec<u8>)> {
        let mut client = HttpClient::connect(LOCAL).await?;
        let mut request = client.post("/v1/vpn");
        request.header(FORWARDED, CLIENTS)?;
        let request = request.body(record.to_vec()).await?;
        let response = request.response().await?;
        let answer = (response.status(), response.body().await?);
        client.close().await?;
        Ok(answer)
    }

    /// Asks `/v1/vpn/pairs` at `LOCAL` once and answers the status and the
    /// body of the answer.
    async fn pairs() -> Result<(u16, Vec<u8>)> {
        let mut client = HttpClient::connect(LOCAL).await?;
        let response = client.get("/v1/vpn/pairs").send().await?;
        let response = response.response().await?;
        let answer = (response.status(), response.body().await?);
        client.close().await?;
        Ok(answer)
    }

    /// The addresses of the network fold every identity past the address of
    /// the network and short of its broadcast; without its switch the VPN
    /// owner stays absent. With it the owner opens the interface at the
    /// address of this machine, which a local socket binds, and its endpoint
    /// at port 51820, or 51821 beside a controller that holds 51820, where the
    /// send of wasm-direct-core on a bound UDP socket answers the error of
    /// `EDESTADDRREQ`, the ground of its os item `sendto`. The rendezvous of a
    /// peer with its public key, the port of an endpoint of the case and a
    /// second endpoint of the case, under an `x-forwarded-for` header whose
    /// last entry names the address of that endpoint and whose first one names
    /// another, answers the record of this machine with its own, at every
    /// address and at each address of its interfaces outside the loopback, both
    /// sides agree one key, the count of the pairs then answers one, a
    /// punch naming each endpoint of the case reaches that endpoint first,
    /// and a datagram toward that peer reaches both endpoints as one sealed
    /// datagram, holding neither its data nor the two addresses of its IPv4
    /// header, and opens there to that packet; the sealed IPv4 packet of
    /// that peer from the endpoint of the case reaches a local socket of
    /// this machine, while the same datagram sent again and a datagram with
    /// one byte changed reach nothing, so the next datagram arrives right
    /// after the first. Those datagrams come from a third port of the case,
    /// the way an address translation in front of a peer moves the port of
    /// its datagrams, so the first one names that port as the endpoint of
    /// the peer: the answer of the case naming its first endpoint and its
    /// punch naming 127.0.0.1 at that port bring the answer naming 127.0.0.1 at
    /// that port to both endpoints and to that port, and the next datagram
    /// toward that peer then reaches that port alone, ahead of the answer to
    /// the next punch at the two endpoints. Through the live relay, under an
    /// account of this run (its subject ends with 8 random bytes drawn
    /// through eDMA, the form of the relay case), with this machine
    /// registered at its key and a far peer of the case at a key of its
    /// own: `GET /remote/<key>/v1/vpn` at the key of this machine answers
    /// the address the gateway in front of the relay saw the case at, a
    /// packet toward the far peer stays inside and asks the relay for the
    /// pair, its record reaches the far peer from that same address at the
    /// port of the network, and the punch of the far peer naming
    /// 127.0.0.1 at that port from a port of its own ahead of its answer, the
    /// way a peer behind an address translation that moves its port answers,
    /// waits for that answer: the punch of the pair reaches the endpoint of
    /// the case, the answer naming 127.0.0.1 at that port reaches that endpoint
    /// and that port, and the next packet reaches that port alone, each sealed
    /// under the key of the pair. A packet toward that peer once the endpoint
    /// of the case closes brings the port unreachable of ICMP back to the
    /// endpoint, which leaves the owner serving, so the next sealed packet of
    /// the peer still reaches the local socket, and the root of the owner holds
    /// zero faults through the whole case. Its stop ends it with the interface
    /// gone, so the same bind answers as it did ahead of the open:
    /// `AddrNotAvailable` on a machine where no other interface holds the
    /// address, and success beside the interface of a running controller at
    /// that address or, on Windows, beside the interface of the installer,
    /// where Windows admits the bind with the device closed; on Windows it ends
    /// with its device closed, so the device opens again, since TAP-Windows6
    /// admits one open of a device at a time.
    #[test]
    fn packets_through_the_account_network() {
        let network = NETWORK.to_bits();
        let broadcast = network | (u32::MAX >> PREFIX);
        for id in [0, 1, u128::from(HOSTS), u128::MAX] {
            let address = Vpn::address(id).to_bits();
            assert!(address > network && address < broadcast);
        }
        assert_eq!(Vpn::address(0), Vpn::address(u128::from(HOSTS)));
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        runtime.block_on(async {
            let command = Vpn::switch(Command::new("controller"));
            let switches = command.clone().try_get_matches_from(["controller"]);
            let log: TypedPipe2<String> = pipe::pipe2(1).await.unwrap();
            let settings = PathBuf::try_from(String::from(".vpn-case.json"));
            let settings = settings.unwrap();
            let switches = switches.unwrap();
            let tx = log.tx.detach();
            let trust = Trust::open().await;
            let absent = Vpn::open(
                &switches,
                tx,
                settings.clone(),
                None,
                None,
                trust,
                &mut "disabled",
            )
            .await;
            assert!(absent.unwrap().is_none());
            let given = ["controller", "--vpn"];
            let switches = command.try_get_matches_from(given).unwrap();
            let id = Host::read().await.unwrap().id();
            let own = Vpn::address(id);
            let local = SocketAddrV4::new(own, INNER);
            let held = match socket::bind_udp(SocketAddr::V4(local)).await {
                Ok(held) => held.close().await.map_err(|error| *error.kind()),
                Err(error) => Err(*error.kind()),
            };
            let tx = log.tx.detach();
            let trust = Trust::open().await;
            let mut stage = "disabled";
            let vpn = Vpn::open(
                &switches, tx, settings, None, None, trust, &mut stage,
            );
            let vpn = vpn.await.unwrap();
            let vpn = vpn.unwrap();
            let port = vpn.port;
            let fd = vpn.endpoint.as_raw_fd();
            let ground = socket::send_exact(Vec::from(PAYLOAD), fd).await;
            assert_eq!(*ground.unwrap_err().kind(), ErrorKind::Other);
            let bound = socket::bind_udp(SocketAddr::V4(local)).await.unwrap();
            let peer = SocketAddrV4::new(Vpn::address(!id), INNER);
            let case = socket::bind_udp(SocketAddr::V4(PEER)).await.unwrap();
            let other = SocketAddr::V4(CANDIDATE);
            let other = socket::bind_udp(other).await.unwrap();
            let queue = vpn.queue.tx.detach();
            let router = StaticHttpRouter::<&str>::default();
            let mut server = HttpServer::bind_with_router(LOCAL, 8, router)
                .await
                .unwrap();
            let route = HttpRoutePattern::from_static(ROUTE);
            server.register(ROUTE, route, move || {
                Some(move |handle| Vpn::send(handle, queue))
            });
            let queue = vpn.queue.tx.detach();
            let route = HttpRoutePattern::from_static(PAIRS);
            server.register(PAIRS, route, move || {
                Some(move |handle| Vpn::pairs(handle, queue))
            });
            let root: TypedPipe2<Result<()>> = pipe::pipe2(1).await.unwrap();
            let stop = vpn.stop();
            let accounts = vpn.accounts();
            let changes: TypedPipe2<Result<()>> = pipe::pipe2(8).await.unwrap();
            let change = changes.tx.detach();
            let changed = async move || change.send(Ok(())).await;
            let owner = vpn.run(None, root.tx.detach(), Some(changed));
            let ended = spawn_local(owner);
            let out = socket::connect_udp(SocketAddr::V4(peer)).await.unwrap();
            let (private, key) = Pair::generate().unwrap();
            let address = *peer.ip();
            let first = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, PEER.port());
            let record = Peer {
                address,
                endpoints: Vec::from([first, CANDIDATE]),
                key,
                preshared: None,
            };
            let record = record.to_json_bytes().await.unwrap();
            let served = async move {
                for _ in [ROUTE, PAIRS] {
                    let fd = server.accept().await?.unwrap();
                    server.handle_raw_once(fd.as_raw_fd()).await;
                    fd.close().await?;
                }
                server.close().await
            };
            let asked = async { (rendezvous(&record).await, pairs().await) };
            let (served, (answer, counted)) = join(served, asked).await;
            served.unwrap();
            assert_eq!(counted.unwrap(), (200, Vec::from(*b"1")));
            changes.rx.next().await.unwrap().unwrap();
            let (status, body) = answer.unwrap();
            assert_eq!(status, 200);
            let answered: Peer = body.parse_json_bytes().await.unwrap();
            let any = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port);
            assert_eq!(answered.address, own);
            let (head, interfaces) = answered.endpoints.split_first().unwrap();
            assert_eq!(*head, any);
            assert!(!interfaces.is_empty());
            for endpoint in interfaces {
                assert_eq!(endpoint.port(), port);
                assert!(!endpoint.ip().is_loopback());
            }
            let theirs = &answered.key;
            let mut pair =
                Pair::new(private, &key, theirs, Vec::new(), None).unwrap();
            let sent =
                socket::send_exact(Vec::from(PAYLOAD), out.as_raw_fd()).await;
            out.close().await.unwrap();
            sent.unwrap();
            let (fd, second) = (case.as_raw_fd(), other.as_raw_fd());
            let punched = opened(fd, &mut pair).await.1;
            assert_eq!(punched, control(PUNCH, PEER));
            let punched = opened(second, &mut pair).await.1;
            assert_eq!(punched, control(PUNCH, CANDIDATE));
            let (captured, packet) = opened(fd, &mut pair).await;
            let mut copy = Vec::<u8>::new();
            socket::recv(second, &mut copy, 128, true).await.unwrap();
            assert_eq!(copy, captured);
            let addresses = [own.octets(), address.octets()].concat();
            for inner in [PAYLOAD, &addresses] {
                let mut windows = captured.windows(inner.len());
                assert!(!windows.any(|bytes| bytes == inner));
            }
            assert_eq!(captured.first_chunk(), Some(&own.octets()));
            assert_eq!(packet.get(12..16), Some(&own.octets()[..]));
            assert_eq!(packet.get(16..20), Some(&address.octets()[..]));
            let [ip, udp] = HEADERS;
            assert_eq!(packet.get(ip + udp..), Some(PAYLOAD));
            let into = socket::connect_udp(SocketAddr::from((
                Ipv4Addr::LOCALHOST,
                port,
            )))
            .await
            .unwrap();
            let mut seal = |payload| {
                let mut sealed = Vec::new();
                let inner = datagram(peer, local, payload);
                pair.seal(address, &inner, &mut sealed).unwrap();
                sealed
            };
            let first = seal(PAYLOAD);
            let mut changed = seal(LOST);
            let next = seal(NEXT);
            changed[NONCE] ^= 1;
            for bytes in [first.clone(), first, changed, next] {
                socket::send_exact(bytes, into.as_raw_fd()).await.unwrap();
            }
            for payload in [PAYLOAD, NEXT] {
                assert_eq!(entered(bound.as_raw_fd(), &root).await, payload);
            }
            let loopback = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
            let reached = control(REACHED, loopback);
            let sent = into.as_raw_fd();
            signal(sent, &mut pair, address, REACHED, PEER).await;
            signal(sent, &mut pair, address, PUNCH, loopback).await;
            for at in [fd, second, sent] {
                assert_eq!(opened(at, &mut pair).await.1, reached);
            }
            let out = socket::connect_udp(SocketAddr::V4(peer)).await.unwrap();
            socket::send_exact(Vec::from(NEXT), out.as_raw_fd())
                .await
                .unwrap();
            out.close().await.unwrap();
            let (_, packet) = opened(sent, &mut pair).await;
            assert_eq!(packet.get(ip + udp..), Some(NEXT));
            signal(sent, &mut pair, address, PUNCH, loopback).await;
            into.close().await.unwrap();
            for at in [second, fd] {
                assert_eq!(opened(at, &mut pair).await.1, reached);
            }
            let key = Identity::read().await.unwrap().info().id.clone();
            let trust = Trust::open().await.unwrap();
            let mut run = 0_u64.to_ne_bytes();
            clock::fill_random(&mut run).await.unwrap();
            let run = u64::from_ne_bytes(run);
            let user = User {
                email: None,
                issuer: String::from(ISSUER),
                key: None,
                name: None,
                sub: format!("vpn-case-{key}-{run:016x}"),
                username: None,
            };
            let far = !id ^ 1;
            let theirs = format!("{far:032x}");
            let remote = SocketAddrV4::new(Vpn::address(far), INNER);
            let router = StaticHttpRouter::<()>::default();
            let mut near =
                HttpServer::bind_with_router(OWN, 8, router).await.unwrap();
            let route = HttpRoutePattern::from_static(ROUTE);
            near.register((), route, move || {
                Some(move |handle| Vpn::send(handle, queue))
            });
            let moved = socket::connect_udp(SocketAddr::from((
                Ipv4Addr::LOCALHOST,
                port,
            )))
            .await
            .unwrap();
            let translated = moved.as_raw_fd();
            let records: TypedPipe2<(Peer, Option<Ipv4Addr>, Pair)> =
                pipe::pipe2(1).await.unwrap();
            let tx = records.tx.detach();
            let router = StaticHttpRouter::<()>::default();
            let mut server =
                HttpServer::bind_with_router(FAR, 8, router).await.unwrap();
            let route = HttpRoutePattern::from_static(ROUTE);
            server.register((), route, move || {
                Some(move |mut handle: HttpHandle| async move {
                    let forwarded = Vpn::forwarded(&handle);
                    let body = handle.body().await?;
                    let posted: Peer = body.parse_json_bytes().await?;
                    let (private, key) = Pair::generate()?;
                    let theirs = &posted.key;
                    let mut pair =
                        Pair::new(private, &key, theirs, Vec::new(), None)?;
                    let address = *remote.ip();
                    signal(translated, &mut pair, address, PUNCH, loopback)
                        .await;
                    let endpoints = Vec::from([PEER]);
                    let record = Peer {
                        address,
                        endpoints,
                        key,
                        preshared: None,
                    };
                    let record = record.to_json_bytes().await?;
                    tx.send((posted, forwarded, pair)).await?;
                    Http::ok(handle).await?.body(record).await
                })
            });
            let path = format!("{REMOTE}{key}{PATH}");
            let work = async {
                accounts.send(user.clone()).await?;
                let served = async {
                    for _ in 0..2 {
                        let fd = near.accept().await?.unwrap();
                        near.handle_raw_many(fd.as_raw_fd()).await;
                        fd.close().await?;
                    }
                    near.close().await
                };
                let seen = Relay::fetch(&trust, &user, GET, &path, &[]);
                let (served, seen) = join(served, seen).await;
                served?;
                let seen: Ipv4Addr =
                    seen?.body.as_slice().parse_json_bytes().await?;
                let out = socket::connect_udp(SocketAddr::V4(remote)).await?;
                socket::send_exact(Vec::from(LOST), out.as_raw_fd()).await?;
                let fd = server.accept().await?.unwrap();
                server.handle_raw_many(fd.as_raw_fd()).await;
                fd.close().await?;
                server.close().await?;
                let (posted, forwarded, mut pair) = records.rx.next().await?;
                let fd = case.as_raw_fd();
                assert_eq!(opened(fd, &mut pair).await.1, control(PUNCH, PEER));
                for at in [fd, translated] {
                    assert_eq!(opened(at, &mut pair).await.1, reached);
                }
                socket::send_exact(Vec::from(PAYLOAD), out.as_raw_fd()).await?;
                let (_, packet) = opened(translated, &mut pair).await;
                out.close().await?;
                Ok::<_, Error>((seen, posted, forwarded, packet))
            };
            let session = Relay::connect(&trust, &theirs, &user);
            let work = Relay::session(session.await.unwrap(), FAR, work);
            let session = Relay::connect(&trust, &key, &user);
            let relayed = Relay::session(session.await.unwrap(), OWN, work);
            let relayed =
                match select(pin!(relayed), pin!(root.rx.next())).await {
                    Either::Left((relayed, _)) => relayed,
                    Either::Right((fault, _)) => panic!("{fault:?}"),
                };
            let (seen, posted, forwarded, packet) =
                relayed.unwrap().unwrap().unwrap();
            assert_eq!(Some(seen), forwarded);
            assert_eq!(posted.address, own);
            assert!(posted.endpoints.iter().all(|at| at.port() == port));
            let [ip, udp] = HEADERS;
            assert_eq!(packet.get(16..20), Some(&remote.ip().octets()[..]));
            assert_eq!(packet.get(ip + udp..), Some(PAYLOAD));
            case.close().await.unwrap();
            let out = socket::connect_udp(SocketAddr::V4(peer)).await.unwrap();
            let sent = socket::send_exact(Vec::from(LOST), out.as_raw_fd());
            sent.await.unwrap();
            out.close().await.unwrap();
            let into = socket::connect_udp(SocketAddr::from((
                Ipv4Addr::LOCALHOST,
                port,
            )))
            .await
            .unwrap();
            let mut sealed = Vec::new();
            let inner = datagram(peer, local, PAYLOAD);
            pair.seal(address, &inner, &mut sealed).unwrap();
            socket::send_exact(sealed, into.as_raw_fd()).await.unwrap();
            into.close().await.unwrap();
            assert_eq!(entered(bound.as_raw_fd(), &root).await, PAYLOAD);
            records.rx.close().await.unwrap();
            records.tx.close().await.unwrap();
            bound.close().await.unwrap();
            other.close().await.unwrap();
            moved.close().await.unwrap();
            stop.await.unwrap();
            ended.await.unwrap();
            let gone = socket::bind_udp(SocketAddr::V4(local)).await;
            let gone = gone.map(drop).map_err(|error| *error.kind());
            assert_eq!(gone, held);
            cfg_select! {
                windows => {
                    let reopened = super::Tun::open(super::consts::NAME).await;
                    reopened.unwrap().close().await.unwrap();
                }
                _ => {}
            }
            root.tx.close().await.unwrap();
            if let Ok(fault) = root.rx.next().await {
                panic!("{fault:?}");
            }
            root.rx.close().await.unwrap();
            changes.tx.close().await.unwrap();
            changes.rx.close().await.unwrap();
            log.rx.close().await.unwrap();
            log.tx.close().await.unwrap();
        })
    }
}
