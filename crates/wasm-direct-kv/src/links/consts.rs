// 교시: "서브시스템 등 gated 된 mod 는 mod 별로 consts.rs 를 운용한다."
pub const CONFIG: &str = "/etc/wasm-direct-kv/args";
pub const SHARD_MEMBER: &str = "--shard-member";
pub const RAFT_MEMBER: &str = "--raft-member";
pub const PROGRAM: &str = "wasm-direct-kv";
pub const OWNER: &str = "127.0.0.1:17942";
// 교시: "모든 I/O 와 프로세스 작업은 오직 eDMA 를 통해서만 가능"
pub const OWNER_SOCKET: &str = "/tmp/wasm-direct-kv.sock";
pub const LINKS_ROUTE: &str = "/v1/links";
// 교시: "초당 백만건 이상의 Mixed 처리가 가능하도록 실시간성을 보장해라."
pub const VALUES_PREFIX: &str = "/v1/kv/";
// 교시: "연결 재사용 상태의 요청 제출부터 본문 수신 완료까지"
pub const UPGRADE: &str = "Upgrade";
pub const WEBSOCKET: &str = "websocket";
pub const VALUES_NAMESPACE: &[u8] = b"kv";
pub const BATCH_BYTES: usize = 1 << 20;
// 교시: "초당 백만건 이상의 Mixed 처리가 가능하도록 실시간성을 보장해라."
pub const BATCH_EXCHANGE_PREFIX: &[u8] = b"{\"request\":{\"Batch\":[";
pub const BATCH_EXCHANGE_BODY: &[u8] = b",";
pub const BATCH_EXCHANGE_SUFFIX: &[u8] = b"]},\"keep_alive\":true}";
pub const BATCH_OPERATIONS: usize = 16 << 10;
pub const BATCH_CLIENT_BYTES: usize = 16;
// 교시: "초당 백만건 이상의 Mixed 처리가 가능하도록 실시간성을 보장해라."
pub const PACKED_PREFIX: &[u8] = b"{\"packed\":";
pub const PACKED_MINIMUM: usize = 1024;
pub const QUEUE: i32 = 128;
// 교시: "작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해 처리해야 한다."
pub const DRAIN_QUEUE: i32 = 1;
pub const KEY_BYTES: usize = 12;
// 교시: "그 자체로 콘솔과 아무 상관없는 다른 서비스 개발에도 기 배포되는
// 서비스를 그대로 사용할 계획이다."
pub const KEY_REFERENCE: &str = "{key}";
pub const PUBLIC_ORIGIN: &str = "*";
pub const PREFIXES: &[u8] =
    b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz-_";
pub const FRAME_BYTES: usize = 16 << 20;
pub const BODY_BYTES: usize = 16 << 10;
pub const PREFIX_BYTES: usize = 4;
pub const HEADER_JSON: &str = "application/json";
pub const CONTENT_TYPE: &str = "Content-Type";
// 교시: "초당 백만건 이상의 Mixed 처리가 가능하도록 실시간성을 보장해라."
pub const CONTENT_ENCODING: &str = "Content-Encoding";
pub const ACCEPT_ENCODING: &str = "Accept-Encoding";
pub const DEFLATE: &str = "deflate";
pub const ENCODING_SEPARATOR: char = ',';
pub const DEFLATE_LEVEL: u8 = 1;
pub const CACHE_CONTROL: &str = "Cache-Control";
pub const NO_STORE: &str = "no-store";
pub const TIMING_ORIGIN: &str = "Timing-Allow-Origin";
pub const KEY_MAXIMUM: usize = 64;
pub const LINK_PREFIX: &str = "/v1/links/";
pub const GET: &str = "GET";
pub const POST: &str = "POST";
pub const PUT: &str = "PUT";
pub const OPTIONS: &str = "OPTIONS";
pub const LOCATION: &str = "Location";
pub const ALLOW: &str = "Allow";
pub const ALLOW_ORIGIN: &str = "Access-Control-Allow-Origin";
pub const ALLOW_METHODS: &str = "Access-Control-Allow-Methods";
pub const ALLOW_HEADERS: &str = "Access-Control-Allow-Headers";
pub const REQUEST_HEADERS: &str =
    "Content-Type, Content-Encoding, Authorization";
pub const METHODS: &str = "GET, POST, PUT, OPTIONS";
pub const HTTP_OK: u16 = 200;
pub const HTTP_CREATED: u16 = 201;
pub const HTTP_REDIRECT: u16 = 307;
pub const HTTP_NOT_FOUND: u16 = 404;
pub const HTTP_METHOD_NOT_ALLOWED: u16 = 405;
pub const HTTP_CONFLICT: u16 = 409;
pub const HTTP_CAPACITY: u16 = 429;
pub const FIELD_ERROR: &str = "error";
pub const FIELD_GUEST: &str = "guest";
pub const FIELD_URL: &str = "url";
pub const FIELD_KEY: &str = "key";
pub const FIELD_EXPIRY: &str = "expiresAt";
pub const GUEST: &str = "polyasm32";
pub const LINK_EXPIRED: &str = "Link expired";
pub const LINK_CONFLICT: &str = "Link key already exists";
pub const LINK_CAPACITY: &str = "Link capacity reached";
pub const ASCII_DELETE: u8 = 127;
pub const MEMORY_FRAME_DIVISOR: usize = 2;
// 교시: "오류 등 중요 진단 정보만 포함해야 한다."
pub const DIAGNOSTIC_FD: i32 = 2;
pub const REQUEST_DIAGNOSTIC: &str = "KV request: ";
