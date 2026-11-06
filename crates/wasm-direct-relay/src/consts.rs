// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다."
pub const CONFIG: &str = "/etc/wasm-direct-relay/args";
pub const SHARD_MEMBER: &str = "--shard-member";
pub const RAFT_MEMBER: &str = "--raft-member";
pub const PROGRAM: &str = "wasm-direct-relay";
pub const OWNER: &str = "127.0.0.1:17944";
// 교시: "모든 I/O 와 프로세스 작업은 오직 eDMA 를 통해서만 가능"
pub const OWNER_SOCKET: &str = "/tmp/wasm-direct-relay.sock";
pub const SESSION_PORT: u16 = 17945;
pub const GENERATION_BYTES: usize = 16;
pub const TOKEN_BYTES: usize = 4096;
pub const KEY_BYTES: usize = 1024;
// 교시: "릴레이 서버는 원격데스크톱 등 고부하 연산을 맡을 수 없다.
// 관련 접속은 HTTP 405 로 우선 처리한다."
pub const DATA_PATHS: &[&str] =
    &["/v1/desktop/stream", "/v1/files/stream", "/v1/files/export"];
// 교시: "시간 제한을 넘기거나 예기치 못한 대용량 전송이 오가는 경우에
// 강제로 연결을 끊으며, 이러한 설정과 임계치 등 일체를 helm values 로
// 설정한다."
pub const REQUEST_MILLISECONDS: u64 = 1_800_000;
pub const REQUEST_BYTES: u64 = 8 << 20;
pub const COMMANDS: i32 = 256;
pub const REPLIES: i32 = 1;
// 교시: "99% 가 60ms 내에, 최악의 경우가 240ms 내에 반응할 수 있도록"
pub const SESSION_DIAGNOSTIC_MILLISECONDS: i64 = 60;
pub const DIAGNOSTIC_FD: i32 = 2;
pub const CHUNKS: i32 = 32;
pub const CHUNK_BYTES: usize = 64 << 10;
pub const STREAMS: usize = 1024;
pub const WIRE_BYTES: usize = 1 << 20;
pub const WIRE_CANCEL: u64 = u64::MAX;
// 교시: "REST API 및 WS 중계."
pub const REQUEST_CLOSE_BYTES: u64 = 1;
pub const REQUEST_CLOSE_MILLISECONDS: u64 = 10;
pub const PACKET_HEADER: usize = 9;
pub const LENGTH_BYTES: usize = 8;
pub const OPEN: u8 = 1;
pub const DATA: u8 = 2;
pub const CLOSE: u8 = 3;
pub const HEARTBEAT: u8 = 4;
pub const CREDIT: u8 = 5;
// 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지 않게
// 하는 것을 포함한다."
pub const HANDOFF: u8 = 6;
pub const HEARTBEAT_SECONDS: u64 = 20;
pub const LOCAL: &str = "/local/";
pub const REMOTE: &str = "/remote/";
pub const LIST: &str = "/remote";
pub const GET: &str = "GET";
pub const POST: &str = "POST";
pub const HANDOFF_QUERY: &str = "handoff=";
pub const AUTHORIZATION: &str = "Authorization";
pub const BEARER: &str = "Bearer";
pub const CONTENT_TYPE: &str = "Content-Type";
pub const JSON: &str = "application/json";
pub const CACHE_CONTROL: &str = "Cache-Control";
pub const NO_STORE: &str = "no-store";
pub const CONNECTION: &str = "Connection";
pub const AUTHENTICATE: &str = "WWW-Authenticate";
pub const UPGRADE: &str = "Upgrade";
pub const WEBSOCKET: &str = "websocket";
pub const TRANSFER_ENCODING: &str = "Transfer-Encoding";
pub const CHUNKED: &str = "chunked";
pub const HTTP_VERSION: &str = "HTTP/1.1";
pub const LINE_END: &str = "\r\n";
pub const HEADER_SEPARATOR: &[u8] = b": ";
pub const UPGRADE_END: &[u8] = b"Connection: Upgrade\r\n\r\n";
pub const CLOSE_END: &[u8] = b"Connection: close\r\n\r\n";
pub const CHUNK_END: &[u8] = b"0\r\n\r\n";
pub const EMPTY_REPLY: &[u8] = b"{}";
pub const BEARER_REQUIRED: &[u8] = b"{\"error\":\"bearer_required\"}";
pub const KEY_REQUIRED: &[u8] = b"{\"error\":\"key_required\"}";
pub const HEX_RADIX: u32 = 16;
pub const WS_HEADER_BYTES: usize = 2;
pub const WS_EXTENDED_BYTES: usize = 2;
pub const WS_CLOSE: &[u8] = &[0x88, 0x00];
pub const WS_FINAL: u8 = 0x80;
pub const WS_RESERVED: u8 = 0x70;
pub const WS_OPCODE: u8 = 0x0f;
pub const WS_LENGTH: u8 = 0x7f;
pub const WS_EXTENDED: u8 = 126;
pub const WS_LARGE: u8 = 127;
pub const WS_MASK_BYTES: usize = 4;
pub const WS_CONTROL_BYTES: usize = 125;
pub const WS_CONTINUATION: u8 = 0;
pub const WS_BINARY: u8 = 2;
pub const WS_END: u8 = 8;
pub const WS_PING: u8 = 9;
pub const WS_PONG: u8 = 10;
pub const HTTP_OK: u16 = 200;
pub const HTTP_BAD_REQUEST: u16 = 400;
pub const HTTP_UNAUTHORIZED: u16 = 401;
pub const HTTP_NOT_FOUND: u16 = 404;
pub const HTTP_METHOD_NOT_ALLOWED: u16 = 405;
pub const HTTP_UNAVAILABLE: u16 = 503;
