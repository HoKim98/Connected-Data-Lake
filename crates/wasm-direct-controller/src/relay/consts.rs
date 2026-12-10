//! The relay registration of the controller.

use core::{
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    time::Duration,
};

/// The answers the pipe of one stream answer holds: its one outcome.
pub(super) const ANSWER: i32 = 1;

/// The header of the opening handshake that carries the token of the
/// account (RFC 9110 clause 11.6.2).
pub(super) const AUTHORIZATION: &str = "authorization";

/// The scheme of the token ahead of its value (RFC 6750 clause 2.1).
pub(super) const BEARER: &str = "Bearer ";

/// The bytes of one stream chunk of the relay tunnel, `CHUNK_BYTES` of
/// `crates/wasm-direct-relay` (`src/consts.rs:31`).
pub(super) const CHUNK: usize = 65_536;

/// The chunks of a stream the relay takes ahead of their credits, `CHUNKS`
/// of `crates/wasm-direct-relay` (`src/consts.rs:30`).
pub(super) const CHUNKS: usize = 32;

/// The packet of the relay that closes one stream (`src/consts.rs:46`).
pub(super) const CLOSE: u8 = 3;

/// The packet of the relay that grants one more chunk of a stream
/// (`src/consts.rs:48`).
pub(super) const CREDIT: u8 = 5;

/// The packet of the relay that carries one chunk of a stream
/// (`src/consts.rs:45`).
pub(super) const DATA: u8 = 2;

// 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지 않게
// 하는 것을 포함한다."
/// The time a stopped session waits at most for the closing frame of the
/// relay and the end of the answers in flight.
pub(super) const ENDED: Duration = Duration::from_secs(2);

/// The environment value of the switch of the subsystem.
pub(super) const ENV: &str = "WASM_DIRECT_CONTROLLER_RELAY";

// 교시: "당연하겠지만, 유효한 사용자 검증은 각 로컬 컨트롤러에서 한다."
/// The header in which the console names the access token of its sign-in
/// beside the subject of its account as the token of the relay, in lowercase
/// for a comparison that ignores case (RFC 9110 clause 5.1).
pub(super) const CONSOLE: &[u8] = b"x-controller-authorization:";

/// The mark after the subject of the account in the token of its gate: the
/// registration that passes only the request lines of `GATES`, so a
/// controller that lacks the key of the account reaches the key sealed for
/// the mint of a direct invitation it holds.
pub(super) const GATE: &str = "#gate";

/// The request lines the gate passes, each a method, a target and the count
/// of lowercase hex digits after that target: a nonce and its HMAC under the
/// mint of a direct invitation.
pub(super) const GATES: [(&[u8], &[u8], usize); 1] =
    [(b"GET", b"/v1/account/mint/", 128)];

/// The bytes ahead of the payload of a packet of the relay: its kind and the
/// little-endian identifier of its stream (`PACKET_HEADER`,
/// `src/consts.rs:41`).
pub(super) const HEADER: usize = 9;

/// The digits of the lowercase hex the gate passes after a target.
pub(super) const HEX: &[u8] = b"0123456789abcdef";

/// The switch of the subsystem, `--relay`.
pub(super) const ID: &str = "relay";

/// The end of the request line of a head (RFC 9112 clause 3).
pub(super) const LINE: u8 = b'\r';

/// The address of the local HTTP owner, `http://127.0.0.1:17832`, the
/// `controllerUrl` of the console.
pub(super) const LOCAL: SocketAddr =
    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 17_832));

/// The longest a loopback connect holds the session owner.
pub(super) const LOOPBACK_WAIT: Duration = Duration::from_secs(2);

/// The longest an individual HTTP write holds the relay session owner.
pub(super) const LOOPBACK_WRITE_WAIT: Duration = Duration::from_secs(20);

/// One chunk of the credits of a stream.
pub(super) const ONE: usize = 1;

/// The packet of the relay that opens one stream with the head of its
/// request (`src/consts.rs:44`).
pub(super) const OPEN: u8 = 1;

/// The path of the WebSocket endpoint of the relay ahead of the key of the
/// controller.
pub(super) const PATH: &str = "/local/";

/// The port of HTTPS (RFC 9110 clause 4.2.2).
pub(super) const PORT: u16 = 443;

/// The messages the pipe of an owner holds at once (the worker pipe of
/// wasm-direct-core `thread::pool` holds 64 signals).
pub(super) const QUEUE: i32 = 64;

/// The host of the relay of the console.
pub(super) const RELAY: &str = "relay.mobilex.kr";

#[cfg(feature = "workspace")]
pub(super) mod directory {
    use core::time::Duration;

    pub(in crate::relay) const DIRECTORY: &str = "/remote";
    pub(in crate::relay) const INFO: &str = "/v1/info";
    pub(in crate::relay) const GET: &str = "GET";
    pub(in crate::relay) const OK: u16 = 200;
    pub(in crate::relay) const DIRECTORY_WAIT: Duration =
        Duration::from_secs(1);
    pub(in crate::relay) const IDENTITY_BATCH: usize = 8;
}

/// The wait ahead of the next registration after a session ends, the
/// heartbeat period of the relay (`HEARTBEAT_SECONDS`, `src/consts.rs:52`).
pub(super) const RETRY: Duration = Duration::from_secs(20);

/// The period of the read of the directory of the relay by a session of the
/// key, which asks whether the relay still lists the key it carries: 120 s.
#[cfg(feature = "workspace")]
pub(super) const LISTED: Duration = Duration::from_secs(120);

/// The longest read of the directory of `LISTED`: 20 s.
#[cfg(feature = "workspace")]
pub(super) const LISTED_WAIT: Duration = Duration::from_secs(20);

/// The reads in a row of `LISTED` that answer the directory without the key
/// before the session of the key ends to register again: 2.
#[cfg(feature = "workspace")]
pub(super) const LISTED_MISSES: u32 = 2;

/// The wait the userinfo endpoint of the issuer takes at most to answer an
/// access token a stream of the session of the subject names, so a silent
/// issuer holds no session.
pub(super) const ADMIT_WAIT: Duration = Duration::from_secs(10);

/// The wait in which a session hears nothing of the relay before it ends as
/// dead and registers again: three heartbeat periods of the relay
/// (`HEARTBEAT_SECONDS`, 20 s), so a session the relay lost or answers no
/// more (DataPond-ARM 624: registered at the relay, every request timed out
/// while its controller answered locally) opens again within two such waits.
pub(super) const SILENCE: Duration = Duration::from_secs(60);

/// The multiple of the handshake this machine last took that the bound of
/// its next registration takes at least, up to this multiple of `SILENCE`.
pub(super) const HANDSHAKE_SPAN: u32 = 4;

/// The multiple of the handshake this machine last took that a silent
/// session waits beyond `SILENCE`.
pub(super) const SILENCE_SPAN: u32 = 2;

/// The least bound of one TCP connect to an address of the relay.
pub(super) const CONNECT: Duration = Duration::from_secs(10);

/// The multiple of the connect this machine last took that the bound of
/// one connect takes at least.
pub(super) const CONNECT_SPAN: u32 = 8;

/// The doublings of `SILENCE` a registration bound takes at most after
/// registrations in a row ran out of theirs: four times `SILENCE`.
pub(super) const HANDSHAKE_DOUBLINGS: u32 = 2;

/// The multiple of its bound after which a registration that its shutdown
/// at the bound did not end is dropped all the same.
pub(super) const HANDSHAKE_BACKSTOP: u32 = 2;

/// The mark between the method and the target of a request line (RFC 9112
/// clause 3).
pub(super) const SPACE: u8 = b' ';

/// The mark between the issuer and the subject of the account in its token:
/// the pair that names one user of OpenID Connect (OpenID Connect Core 1.0
/// clause 5.7).
pub(super) const SUBJECT: char = '#';

// 교시: "당연하겠지만, 유효한 사용자 검증은 각 로컬 컨트롤러에서 한다."
/// The milliseconds an access token that the userinfo endpoint of the issuer
/// answered for the subject of the account opens the streams of the session
/// of that subject without a new ask, the life of an access token of the
/// provider (`accessTokenLifespan` of Keycloak, 300 s).
pub(super) const VERIFIED: i64 = 300_000;

/// The wait between two looks at the turn of the handshakes while another
/// registration of the owner holds it.
pub(super) const TURN: Duration = Duration::from_millis(500);
