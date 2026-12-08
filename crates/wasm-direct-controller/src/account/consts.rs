//! The account of the controller.

/// The request header that names the client (RFC 9110 clause 10.1.5).
pub(super) const AGENT: &str = "user-agent";

/// The answers the pipe of one request holds: its one answer.
pub(super) const ANSWER: i32 = 1;

/// The request header that carries the token of the account to the relay
/// (RFC 9110 clause 11.6.2).
pub(super) const AUTHORIZATION: &str = "authorization";

/// The scheme of the token of the account at the relay (RFC 6750 clause
/// 2.1).
pub(super) const BEARER: &str = "Bearer ";

/// The place of the page body in `PAGE`.
pub(super) const BODY: &str = "{body}";

/// The request header a browser of Fetch Metadata sends and a CLI client
/// such as `curl` leaves out (Fetch Metadata Request Headers,
/// `Sec-Fetch-Mode`).
pub(super) const BROWSER: &str = "sec-fetch-mode";

/// The page body of a browser that opens a direct invitation link: the
/// authentication group and the account, its user name emphasized, and the
/// one long Yes button, whose `POST` registers the controller.
pub(super) const CONSENT: &str = r#"<h1>Join this computer to the account?</h1>
<dl>
<dt>Authentication group</dt><dd>{realm} realm of {host}</dd>
<dt>Account name</dt><dd class="user">{username}</dd>
<dt>Full name</dt><dd>{name}</dd>
<dt>Email</dt><dd>{email}</dd>
</dl>
<form method="post"><button type="submit">Yes</button></form>"#;

/// The header that names the media type of an answer (RFC 9110 clause
/// 8.3).
pub(super) const CONTENT_TYPE: &str = "content-type";

/// The request header that names the destination of the request (Fetch
/// Metadata Request Headers, `Sec-Fetch-Dest`).
pub(super) const DEST: &str = "sec-fetch-dest";

/// The path of the discovery document under the URL of an issuer (OpenID
/// Connect Discovery 1.0 clause 4).
pub(super) const DISCOVERY: &str = "/.well-known/openid-configuration";

/// The `Sec-Fetch-Dest` of a top-level page, the one destination whose
/// `POST` of the Yes registers the controller.
pub(super) const DOCUMENT: &str = "document";

/// The place of the email address of the account in a page.
pub(super) const EMAIL: &str = "{email}";

/// The characters of an account a page writes as character references
/// (HTML, clause 13.1.4), beside their references.
pub(super) const ENTITIES: [(char, &str); 7] = [
    ('"', "&quot;"),
    ('&', "&amp;"),
    ('\'', "&#39;"),
    ('<', "&lt;"),
    ('>', "&gt;"),
    ('{', "&#123;"),
    ('}', "&#125;"),
];

/// The environment value of the switch of the subsystem.
pub(super) const ENV: &str = "WASM_DIRECT_CONTROLLER_ACCOUNT";

/// The policy that keeps every answer out of a frame of another page, so
/// the Yes of a consent page is the click of its own top-level page (CSP
/// Level 3, `frame-ancestors`).
pub(super) const FRAMES: &str = "frame-ancestors 'none'";

/// The mark after the subject of the account in the token of its gate at the
/// relay (`GATE` of the relay owner).
pub(super) const GATE: &str = "#gate";

/// The route of the link service that makes one go.mobilex.kr link.
pub(super) const GO: &str = "https://go.mobilex.kr/v1/links";

/// The place of the host of the account management system in a page.
pub(super) const HOST: &str = "{host}";

/// The media type of a page (HTML, clause 16.1).
pub(super) const HTML: &str = "text/html; charset=utf-8";

/// The scheme of the URL of an issuer and of its endpoints (RFC 9110 clause
/// 4.2.2).
pub(super) const HTTPS: &str = "https://";

/// The switch of the subsystem, `--account`.
pub(super) const ID: &str = "account";

/// The route of the direct invitation link of the account on the local HTTP
/// owner.
pub(super) const INVITE: &str = "^/v1/account/invite$";

/// The route of a direct invitation link on the local HTTP owner: the
/// invitation in its token of unpadded URL-safe base64 (RFC 4648 clause 5).
pub(super) const INVITED: &str = "^/v1/account/invite/[0-9A-Za-z_-]+$";

// 교시: "로컬 컨트롤러가 없으면 설치하라는 안내를 하게 하라. 브라우저에선
// 레이아웃으로, CLI 에선 status code 와 메세지로."
/// The console page of a direct invitation before its token, the
/// destination of its go.mobilex.kr link: a browser there goes on to the
/// consent page of its local controller or reads the install layout, and a
/// CLI client reads the script of the invitation.
pub(super) const JOIN: &str = "https://console.mobilex.kr/?join=";

/// The line a CLI client reads once the link registers the controller.
pub(super) const JOINED: &str =
    "This computer joined {username} of the {realm} realm of {host}.\n";

/// The page body of a browser once its Yes registers the controller.
pub(super) const JOINED_PAGE: &str = r#"<h1>This computer joined the account</h1>
<dl>
<dt>Authentication group</dt><dd>{realm} realm of {host}</dd>
<dt>Account name</dt><dd class="user">{username}</dd>
</dl>"#;

/// The method of the ask for the account of a mint (RFC 9110 clause 9.3.1).
pub(super) const GET: &str = "GET";

/// The media type of the account (RFC 8259 clause 11).
pub(super) const JSON: &str = "application/json";

/// The characters of the key of a controller in its UUID form (RFC 9562
/// clause 4) and of a mint in lowercase hex, the one alphabet a direct
/// invitation link puts in the path it asks the relay for.
pub(super) const KEY: &str = "-0123456789abcdef";

/// The kind of the go.mobilex.kr link of a direct invitation link.
pub(super) const KIND: &str = "account";

/// The time to live of the go.mobilex.kr link of a direct invitation link in
/// seconds: one day.
pub(super) const LIFE: u64 = 86_400;

/// The route of the other accounts the controller stands registered to on
/// the local HTTP owner.
pub(super) const LINKS: &str = "^/v1/account/links$";

/// The direct invitation link of an account without its token: the local
/// controller of the machine that opens it, `http://127.0.0.1:17832`.
pub(super) const LINK: &str = "http://127.0.0.1:17832/v1/account/invite/";

/// The origin of a consent page, the `Origin` whose `POST` of the Yes
/// registers the controller for a browser without `Sec-Fetch-Site`.
pub(super) const LOCAL: &str = "http://127.0.0.1:17832";

/// The route of the mint of the direct invitation links on the local HTTP
/// owner, the one route the relay carries a check of a link to: a nonce and
/// its HMAC-SHA256 under the mint, each in 64 lowercase hex digits.
pub(super) const MINT: &str = "^/v1/account/mint/[0-9a-f]{128}$";

/// The path of the nonce and its HMAC under the mint of a direct invitation
/// link under the key of its controller at the relay.
pub(super) const MINTED: &str = "/v1/account/mint/";

/// The random bytes of a mint: 256 bits, beyond any guess.
pub(super) const MINT_BYTES: usize = 32;

/// The start of the `User-Agent` of every browser, the one a browser
/// without `Sec-Fetch-Mode` reads as a browser by.
pub(super) const MOZILLA: &str = "Mozilla/";

/// The place of the full name of the account in a page.
pub(super) const NAME: &str = "{name}";

/// The request header that names the origin of the page that sends a
/// `POST` (RFC 6454 clause 7).
pub(super) const ORIGIN: &str = "origin";

/// The page a browser reads at a direct invitation link, with its body in
/// place of `{body}`.
pub(super) const PAGE: &str = r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Data Pond invitation</title>
<style>
:root{color-scheme:light dark;--ink:#1d1d1f;--mute:#6e6e73;--card:#fff;--page:#f2f2f5;--line:#d9d9de;--accent:#0a66ff}
@media (prefers-color-scheme:dark){:root{--ink:#f5f5f7;--mute:#a1a1a6;--card:#1c1c1e;--page:#000;--line:#38383a;--accent:#3d8bff}}
body{margin:0;min-height:100vh;display:grid;place-items:center;background:var(--page);color:var(--ink);font:16px/1.5 system-ui,sans-serif}
main{box-sizing:border-box;width:min(30rem,calc(100% - 2rem));background:var(--card);border:1px solid var(--line);border-radius:16px;padding:2rem}
h1{margin:0 0 1.5rem;font-size:1.25rem}
dl{margin:0 0 2rem}
dt{color:var(--mute);font-size:.875rem}
dd{margin:0 0 1rem;overflow-wrap:anywhere}
.user{font-size:1.75rem;font-weight:700;color:var(--accent)}
button{width:100%;padding:1.125rem;border:0;border-radius:12px;background:var(--accent);color:#fff;font:700 1.375rem/1 system-ui,sans-serif;cursor:pointer}
</style>
</head>
<body><main>{body}</main></body>
</html>
"#;

/// The header that carries `FRAMES` (CSP Level 3, clause 3.1).
pub(super) const POLICY: &str = "content-security-policy";

/// The port of the relay of the console (RFC 9110 clause 4.2.2).
pub(super) const PORT: u16 = 443;

/// The method that makes one go.mobilex.kr link (RFC 9110 clause 9.3.3).
pub(super) const POST: &str = "POST";

/// The route of the third-party account management systems on the local
/// HTTP owner.
pub(super) const PROVIDERS: &str = "^/v1/account/providers$";

/// The requests the pipe of the account owner holds at once (the worker
/// pipe of wasm-direct-core `thread::pool` holds 64 signals).
pub(super) const QUEUE: i32 = 64;

/// The place of the realm of the account management system in a page.
pub(super) const REALM: &str = "{realm}";

/// The host of the relay of the console, the reach of a controller to the
/// controller that minted a direct invitation link.
pub(super) const RELAY: &str = "relay.mobilex.kr";

/// The path at the relay of the local HTTP owner of a controller, its key
/// following.
pub(super) const REMOTE: &str = "/remote/";

/// The route of the account on the local HTTP owner.
pub(super) const ROUTE: &str = "^/v1/account$";

/// The `Sec-Fetch-Site` of a request a page of the same origin sends, the
/// one site whose `POST` of the Yes registers the controller.
pub(super) const SAME_ORIGIN: &str = "same-origin";

/// The separator of the scheme of the issuer URL and its host (RFC 3986
/// clause 3).
pub(super) const SCHEME: &str = "://";

/// The `User-Agent` mark of `Invoke-WebRequest`, the `curl` of Windows
/// PowerShell 5.1, a CLI client although its `User-Agent` starts with
/// `MOZILLA`.
pub(super) const SHELL: &str = "PowerShell/";

/// The mark between the issuer and the subject of the account in its token
/// at the relay (OpenID Connect Core 1.0 clause 5.7).
pub(super) const SUBJECT: char = '#';

/// The request header that names the site of the page that sends it
/// (Fetch Metadata Request Headers, `Sec-Fetch-Site`).
pub(super) const SITE: &str = "sec-fetch-site";

/// The media type of the line of a CLI client (RFC 2046 clause 4.1).
pub(super) const TEXT: &str = "text/plain; charset=utf-8";

/// The place of the user name of the account in a page.
pub(super) const USERNAME: &str = "{username}";
/// Total time allowed for discovering the issuer and verifying an access token.
pub(super) const VERIFY_TIMEOUT: core::time::Duration =
    core::time::Duration::from_secs(7);
