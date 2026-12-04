//! The local HTTP owner of the controller.

use core::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

/// The key of the route of every path that no other route takes; the router
/// asks its routes in the order of their keys, and the key of every other
/// route is its pattern, which starts with `^`, so this one comes last.
pub(super) const ABSENT: &str = "absent";

/// The address of the local controller, the `controllerUrl` of the console,
/// `http://127.0.0.1:17832`.
pub(super) const ADDRESS: SocketAddr =
    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 17_832));

/// The header of a preflight answer that names the request headers a page
/// sends (Fetch standard, CORS protocol).
pub(super) const ALLOW_HEADERS: &str = "access-control-allow-headers";

/// The header of a preflight answer that names the methods a page sends
/// (Fetch standard, CORS protocol).
pub(super) const ALLOW_METHODS: &str = "access-control-allow-methods";

/// The header that names the origins whose pages read an answer (Fetch
/// standard, CORS protocol).
pub(super) const ALLOW_ORIGIN: &str = "access-control-allow-origin";

/// The header of a preflight answer that lets a public page reach the local
/// controller (Private Network Access).
pub(super) const ALLOW_PRIVATE_NETWORK: &str =
    "access-control-allow-private-network";

/// Every method and request header.
pub(super) const ANY: &str = "*";

/// The connections the listening socket holds before the owner accepts them
/// (the backlog of the hello-world guest of wasm-direct-http).
pub(super) const BACKLOG: i32 = 128;

/// The connection option that closes the connection after its final
/// response (RFC 9112, 9.6).
pub(super) const CLOSE: &str = "close";

/// The header that carries the connection options of a message (RFC 9110,
/// 7.6.1).
pub(super) const CONNECTION: &str = "connection";

/// The origin of the console page, the one page that reads the local
/// controller across origins.
pub(super) const CONSOLE: &str = "https://console.mobilex.kr";

/// The environment value of the switch of the subsystem.
pub(super) const ENV: &str = "WASM_DIRECT_CONTROLLER_HTTP";

/// The pattern of every path.
pub(super) const EVERY: &str = "^/";

/// The status of a preflight from a page of another origin.
pub(super) const FORBIDDEN: u16 = 403;

/// The switch of the subsystem, `--http`.
pub(super) const ID: &str = "http";

/// The header that sets the lifetime of a successful browser preflight.
pub(super) const MAX_AGE: &str = "access-control-max-age";

/// Reuse the console's preflight for up to one minute.
pub(super) const PREFLIGHT_AGE: &str = "60";

/// The status of a request that no route takes.
pub(super) const NOT_FOUND: u16 = 404;

/// The status of a request whose method the route does not accept.
#[cfg(feature = "vpn")]
pub(super) const METHOD_NOT_ALLOWED: u16 = 405;

/// The status of an answer of a route.
pub(super) const OK: u16 = 200;

/// The request header that names the origin of the page (Fetch standard,
/// CORS protocol), and the value of `vary` that names it.
pub(super) const ORIGIN: &str = "origin";

/// The orders the pipe of the owner holds at once: the end of each
/// connection and the two stops of the root owner (the worker pipe of
/// wasm-direct-core `thread::pool` holds 64 signals).
pub(super) const QUEUE: i32 = 64;

/// The value of `access-control-allow-private-network` that allows it.
pub(super) const TRUE: &str = "true";

/// The header that names the request headers an answer depends on (RFC
/// 9110, 12.5.5).
pub(super) const VARY: &str = "vary";
