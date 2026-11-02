// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다."
pub(super) const COMMANDS: i32 = 256;
pub(super) const REPLIES: i32 = 1;
pub(super) const CHUNKS: i32 = 32;
pub(super) const CHUNK_BYTES: usize = 64 << 10;
pub(super) const STREAMS: usize = 1024;
pub(super) const PACKET_HEADER: usize = 9;
pub(super) const OPEN: u8 = 1;
pub(super) const DATA: u8 = 2;
pub(super) const CLOSE: u8 = 3;
pub(super) const HEARTBEAT: u8 = 4;
pub(super) const CREDIT: u8 = 5;
pub(super) const RETRY_MILLISECONDS: u64 = 1000;
pub(super) const RETRY_SECONDS: u64 = 1;
pub(super) const CREDENTIAL_MILLISECONDS: u64 = 1000;
pub(super) const TOKEN_BYTES: usize = 4096;
pub(super) const HEAD_END: &[u8] = b"\r\n\r\n";
pub(super) const LINE_END: &str = "\r\n";
pub(super) const CONNECTION: &str = "Connection";
pub(super) const CONNECTION_CLOSE: &str = "Connection: close\r\n\r\n";
pub(super) const CONTENT_LENGTH: &str = "Content-Length";
pub(super) const SWITCHING_PROTOCOLS: u16 = 101;
// 교시: "릴레이 서버는 원격데스크톱 등 고부하 연산을 맡을 수 없다.
// 관련 접속은 HTTP 405 로 우선 처리한다."
pub(super) const RESOURCE_PATHS: &[&str] = &[
    "/v1/desktop",
    "/v1/files",
    "/v1/mount",
    "/v1/umount",
    "/v1/remote",
];
pub(super) const RESOURCE_RESPONSE: &[u8] = b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
#[cfg(all(windows, feature = "accounts", feature = "lifecycle"))]
pub(super) const ACCOUNT_LEASE_BYTES: usize = 32;
#[cfg(all(windows, feature = "accounts", feature = "lifecycle"))]
pub(super) const ACCOUNT_POST: &str = "POST";
#[cfg(all(windows, feature = "accounts", feature = "lifecycle"))]
pub(super) const ACCOUNT_DELETE: &str = "DELETE";
#[cfg(all(windows, feature = "accounts", feature = "lifecycle"))]
pub(super) const ACCOUNT_OK: u16 = 200;
#[cfg(all(windows, feature = "accounts", feature = "lifecycle"))]
pub(super) const HTTP_PREFIX: &str = "http://";
#[cfg(all(windows, feature = "accounts", feature = "lifecycle"))]
pub(super) const ORIGIN_HEADER: &str = "Origin";
#[cfg(all(windows, feature = "accounts", feature = "lifecycle"))]
pub(super) const CONTENT_TYPE_HEADER: &str = "Content-Type";
#[cfg(all(windows, feature = "accounts", feature = "lifecycle"))]
pub(super) const JSON_CONTENT_TYPE: &str = "application/json";
// 교시: "릴레이 서버는 https://relay.mobilex.kr/local/<key> WS endpoint 를 가진다."
pub(super) const ORIGIN: &str = "https://relay.mobilex.kr";
pub(super) const LOCAL: &str = "/local/";
pub(crate) const REMOTE: &str = "/remote";
pub(crate) const IDENTITY_PATH: &str = "/v1/relay";
