// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다."
pub const INITIAL_INDEX: u64 = 0;
pub const INITIAL_TERM: u64 = 0;
pub const PEER_PORT: u16 = 17948;
// 교시: "Deployment 의 Pod 들이 자동으로 샤딩과 RAFT 를 이루는 구조다."
pub const READY_PORT: u16 = 17949;
pub(crate) const ADMISSION_SOURCES: usize = 5;
pub const READY_RESPONSE: &[u8] =
    b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
pub const RECOVERING_RESPONSE: &[u8] =
    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
pub const PROBE_BYTES: usize = 4096;
pub const QUEUE_CAPACITY: i32 = 64;
pub const REPLY_CAPACITY: i32 = 1;
pub const FRAME_BYTES: usize = 262_144;
pub const PREFIX_BYTES: usize = 4;
// 교시: "샤딩과 RAFT의 경우, 각각 wasm-direct-shard, wasm-direct-raft
// crate 로 library 를 만들어 의존성으로 사용한다."
pub const TICK_MILLISECONDS: u64 = 100;
pub const HEARTBEAT_TICKS: u64 = 2;
pub const ELECTION_TICKS: u64 = 12;
pub const ELECTION_JITTER_TICKS: u64 = 12;
pub const PEER_RETRY_TICKS: u64 = 10;
pub const PLACEMENT_TICKS: u64 = 50;
pub const RANDOM_BYTES: usize = 16;
pub const ENTROPY_BYTES: usize = 8;
pub const WORKERS_PER_QUEUE: usize = 8;
pub const FRAME_PAYLOAD_DIVISOR: usize = 8;
pub const INITIAL_SEQUENCE: u64 = 1;
pub const FIRST_INDEX: u64 = 1;
pub const JOURNAL_ROOT: &str = "/tmp/wasm-direct-raft";
pub const JOURNAL_FILE: &str = "journal.json";
pub const JOURNAL_PENDING: &str = "journal.pending";
pub const DIRECTORY_MODE: u32 = 0o700;
pub const REQUEST_TICKS: u64 = 100;
pub const IO_MILLISECONDS: u64 = 10;
pub const IO_ATTEMPTS: u64 = 1000;
pub const SNAPSHOT_BYTES: usize = 67_108_864;
