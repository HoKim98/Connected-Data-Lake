//! The workspace of the account of the controller.

use core::time::Duration;

/// The answers the pipe of one request holds: its one answer.
pub(super) const ANSWER: i32 = 1;

/// The header of each request to the relay that carries the token of the
/// account (RFC 9110 clause 11.6.2).
pub(super) const AUTHORIZATION: &str = "authorization";

/// The route of the dashboards of the console on the local HTTP owner.
pub(super) const BOARDS: &str = "^/v1/dashboards$";

/// The answer of the dashboards before their first state: JSON `null`, so a
/// controller of a fresh install answers 200 and the console starts from its
/// first template.
pub(super) const NO_BOARDS: &[u8] = b"null";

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

/// The status of an answer that carries its body (RFC 9110 clause 15.3.1).
pub(super) const OK: u16 = 200;

/// The port of HTTPS (RFC 9110 clause 4.2.2).
pub(super) const PORT: u16 = 443;

/// The notices of the console the owner keeps at most, the newest of them.
pub(super) const NOTICE_LIMIT: usize = 256;

/// The route of the notices of the console on the local HTTP owner: the
/// list and the new notice, and the read mark at `/read`.
pub(super) const NOTICES: &str = "^/v1/notifications(/read)?$";

/// The method of the notice of a change to another controller.
pub(super) const POST: &str = "POST";

/// The requests the pipe of the workspace owner holds at once (the worker
/// pipe of wasm-direct-core `thread::pool` holds 64 signals).
pub(super) const QUEUE: i32 = 64;

/// The bytes of one record of the console the owner keeps at most.
pub(super) const RECORD_BYTES: usize = 16_384;

/// The records of the console the owner keeps at most.
pub(super) const RECORD_LIMIT: usize = 4_096;

/// The route of the records of the console on the local HTTP owner, each at
/// the key of its query.
pub(super) const RECORDS: &str = "^/v1/records$";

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
pub(super) const WAIT: Duration = Duration::from_secs(1);

/// The live peers a starting owner asks at most for the controllers of the
/// account they list, the first that answers ending the asks.
pub(super) const LEARN: usize = 3;

/// The time a peer takes at most to answer its workspace through the relay
/// to a starting owner (12 s answered as 0.1 s at 625 for most peers).
pub(super) const LEARN_WAIT: Duration = Duration::from_secs(4);

/// Refresh membership even when no console is polling the workspace.
pub(super) const MEMBERSHIP_REFRESH: Duration = Duration::from_secs(30);

/// The route of the workspace of a controller on its local HTTP owner, the
/// one the notice of a change takes.
pub(super) const WORKSPACE: &str = "/v1/workspace";
