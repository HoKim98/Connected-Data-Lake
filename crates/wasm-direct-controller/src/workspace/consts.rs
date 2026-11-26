//! The workspace of the account of the controller.

use core::time::Duration;

/// The answers the pipe of one request holds: its one answer.
pub(super) const ANSWER: i32 = 1;

/// The header of each request to the relay that carries the token of the
/// account (RFC 9110 clause 11.6.2).
pub(super) const AUTHORIZATION: &str = "authorization";

/// The header that names the media type of an answer (RFC 9110 clause
/// 8.3).
pub(super) const CONTENT_TYPE: &str = "content-type";

/// The bytes the read of the client of a held request asks for: its end
/// answers zero of them.
pub(super) const END: u64 = 1;

/// The environment value of the switch of the subsystem.
pub(super) const ENV: &str = "WASM_DIRECT_CONTROLLER_WORKSPACE";

/// The method of each request to the relay.
pub(super) const GET: &str = "GET";

/// The switch of the subsystem, `--workspace`.
pub(super) const ID: &str = "workspace";

/// The route of the identity of a controller on its local HTTP owner.
pub(super) const INFO: &str = "/v1/info";

/// The media type of the workspace (RFC 8259 clause 11).
pub(super) const JSON: &str = "application/json";

/// The route of the relay that lists the keys of the controllers registered
/// under the token of a request (`LIST`, `crates/wasm-direct-relay`
/// `src/consts.rs:48`).
pub(super) const LIST: &str = "/remote";

/// The status of an answer that carries its body (RFC 9110 clause 15.3.1).
pub(super) const OK: u16 = 200;

/// The port of HTTPS (RFC 9110 clause 4.2.2).
pub(super) const PORT: u16 = 443;

/// The method of the notice of a change to another controller.
pub(super) const POST: &str = "POST";

/// The requests the pipe of the workspace owner holds at once (the worker
/// pipe of wasm-direct-core `thread::pool` holds 64 signals).
pub(super) const QUEUE: i32 = 64;

/// The host of the relay of the console.
pub(super) const RELAY: &str = "relay.mobilex.kr";

/// The route of the relay ahead of the key of a controller and the route of
/// its local HTTP owner (`REMOTE`, `src/consts.rs:47`).
pub(super) const REMOTE: &str = "/remote/";

/// The route of the workspace on the local HTTP owner.
pub(super) const ROUTE: &str = "^/v1/workspace$";

/// The route of the telemetry of a controller on its local HTTP owner.
pub(super) const TELEMETRY: &str = "/v1/telemetry";

/// The time each controller of the account takes at most to answer its
/// identity and its telemetry through the relay (the bound of a route of
/// another machine, `peer/consts.rs:22`).
pub(super) const WAIT: Duration = Duration::from_secs(2);

/// The route of the workspace of a controller on its local HTTP owner, the
/// one the notice of a change takes.
pub(super) const WORKSPACE: &str = "/v1/workspace";
