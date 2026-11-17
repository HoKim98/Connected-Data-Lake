//! The account of the controller.

/// The answers the pipe of one request holds: its one answer.
pub(super) const ANSWER: i32 = 1;

/// The header that names the media type of an answer (RFC 9110 clause
/// 8.3).
pub(super) const CONTENT_TYPE: &str = "content-type";

/// The environment value of the switch of the subsystem.
pub(super) const ENV: &str = "WASM_DIRECT_CONTROLLER_ACCOUNT";

/// The switch of the subsystem, `--account`.
pub(super) const ID: &str = "account";

/// The media type of the account (RFC 8259 clause 11).
pub(super) const JSON: &str = "application/json";

/// The route of the third-party account management systems on the local
/// HTTP owner.
pub(super) const PROVIDERS: &str = "^/v1/account/providers$";

/// The requests the pipe of the account owner holds at once (the worker
/// pipe of wasm-direct-core `thread::pool` holds 64 signals).
pub(super) const QUEUE: i32 = 64;

/// The route of the account on the local HTTP owner.
pub(super) const ROUTE: &str = "^/v1/account$";
