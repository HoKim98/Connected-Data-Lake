//! The anonymous links of the controller.

/// The answers the pipe of one request holds: its one answer.
pub(super) const ANSWER: i32 = 1;

/// The header that names the media type of a body (RFC 9110 clause 8.3).
pub(super) const CONTENT_TYPE: &str = "content-type";

/// The environment value of the switch of the subsystem.
pub(super) const ENV: &str = "WASM_DIRECT_CONTROLLER_SHARE";

/// The host of the anonymous links.
pub(super) const GO: &str = "go.mobilex.kr";

/// The switch of the subsystem, `--share`.
pub(super) const ID: &str = "share";

/// The origin of the console, the head of every destination of an anonymous
/// link.
pub(super) const CONSOLE: &str = "https://console.mobilex.kr/";

/// The destination of the anonymous link of a provider: the console page,
/// with the key of the link in place of `{key}` (the key reference of the
/// link service).
pub(super) const INVITE: &str = "https://console.mobilex.kr/?invite={key}";

/// The key reference of the link service in a destination.
pub(super) const KEY: &str = "{key}";

/// The media type of a link and of its answer (RFC 8259 clause 11).
pub(super) const JSON: &str = "application/json";

/// The kind of the anonymous link of an OpenID Connect provider.
pub(super) const KIND: &str = "oidc";

/// The route of the link service that makes one anonymous link.
pub(super) const LINKS: &str = "/v1/links";

/// The method that makes one anonymous link.
pub(super) const POST: &str = "POST";

/// The port of HTTPS (RFC 9110 clause 4.2.2).
pub(super) const PORT: u16 = 443;

/// The requests the pipe of the share owner holds at once (the worker pipe
/// of wasm-direct-core `thread::pool` holds 64 signals).
pub(super) const QUEUE: i32 = 64;

/// The route of the share button of a provider on the local HTTP owner.
pub(super) const ROUTE: &str = "^/v1/account/providers/share$";
