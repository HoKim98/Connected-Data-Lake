// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다."
pub const INITIAL_INDEX: u64 = 0;
pub const INITIAL_TERM: u64 = 0;
// 교시: "래프트 알고리즘은 샤딩 등 제어를 누가 할 것인지를 선출하는
// 기능, 즉 컨트롤러 역할을 누가 맡느냐를 선출하고 임기를 부여하는 역할"
pub const CONTROL_PARTITION: u64 = 1;
pub const CONTROL_NAMESPACE: &[u8] = b"wasm-direct-control";
pub const CONTROL_KEY: &[u8] = b"representative";
pub const PEER_PORT: u16 = 17948;
// 교시: "Deployment 의 Pod 들이 자동으로 샤딩과 RAFT 를 이루는 구조다."
pub const READY_PORT: u16 = 17949;
pub(crate) const ADMISSION_SOURCES: usize = 7;
pub(crate) const ADMISSION_TICK: usize = 0;
pub(crate) const ADMISSION_PROBE: usize = 1;
pub(crate) const ADMISSION_SOCKET: usize = 2;
pub(crate) const ADMISSION_SUBMISSION: usize = 3;
// 교시: "모든 기능이 바로 수행되고"
pub(crate) const ADMISSION_CONTROL: usize = 4;
pub(crate) const ADMISSION_DISCOVERY: usize = 5;
pub(crate) const ADMISSION_BATCH: usize = 8;
// 교시: "KV 와 Relay 가 항상 20 쓰레드 동시 부하 요청에서도 5ms 내에
// 반응할 수 있도록 실시간성을 보장해라."
pub(crate) const SUBMISSION_BATCH: usize = 32;
// 교시: "초당 백만건 이상의 Mixed 처리가 가능하도록 실시간성을 보장해라."
pub(crate) const CATALOG_ENTRIES: usize = 32;
pub(crate) const READ_RETRY_TICKS: u64 = 1;
pub const READY_RESPONSE: &[u8] =
    b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
pub const RECOVERING_RESPONSE: &[u8] =
    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
pub const PROBE_BYTES: usize = 4096;
// 교시: "고가용성(샤딩)과 견고성(RAFT)"
pub const DRAIN_REQUEST: &[u8] = b"GET /drain ";
// 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지
// 않게 하는 것을 포함한다."
pub const HANDOFF_REQUEST: &[u8] = b"GET /handoff ";
pub const PROBE_LINE_END: &[u8] = b"\r\n";
pub const QUEUE_CAPACITY: i32 = 64;
pub const REPLY_CAPACITY: i32 = 1;
pub const FRAME_BYTES: usize = 262_144;
pub const PREFIX_BYTES: usize = 4;
// 교시: "초당 백만건 이상의 Mixed 처리가 가능하도록 실시간성을 보장해라."
pub(crate) const BYTE_REPRESENTATION: &str = "UTF-8 text or a byte array";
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
// 교시: "20 쓰레드에서 60초간 무한한 동시 부하 요청에서도 90% 가 10ms
// 내에, 99% 가 20ms 내에, 최악의 경우가 80ms 내에 반응할 수 있도록
// 실시간성을 보장해라."
pub const REPLICATION_PAYLOAD_BYTES: usize = 32 << 10;
// 교시: "초당 백만건 이상의 Mixed 처리가 가능하도록 실시간성을 보장해라."
pub(crate) const RETAINED_LOG_BYTES: usize = 16 << 20;
pub(crate) const RETAINED_LOG_ENTRIES: usize = 32;
pub const INITIAL_SEQUENCE: u64 = 1;
pub const FIRST_INDEX: u64 = 1;
pub const JOURNAL_ROOT: &str = "/tmp/wasm-direct-raft";
pub const JOURNAL_FILE: &str = "journal.json";
pub const JOURNAL_PENDING: &str = "journal.pending";
// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다."
pub const JOURNAL_ARRAY_OPEN: u8 = b'[';
pub const JOURNAL_ARRAY_CLOSE: u8 = b']';
pub const JOURNAL_RECORD_SEPARATOR: u8 = b',';
pub const JOURNAL_FRAME_BYTES: usize = 2;
// 교시: "KV 와 Relay 가 항상 20 쓰레드 동시 부하 요청에서도 5ms 내에
// 반응할 수 있도록 실시간성을 보장해라."
pub const JOURNAL_COMPACT_MULTIPLIER: usize = 2;
// 교시: "초당 백만건 이상의 Mixed 처리가 가능하도록 실시간성을 보장해라."
pub const JOURNAL_CHECKPOINT_BYTES: usize = 64 << 20;
// 교시: "초당 백만건 이상의 Mixed 처리가 가능하도록 실시간성을 보장해라."
pub(crate) const JOURNAL_RESERVE_BYTES: usize = 4 << 20;
pub(crate) const JOURNAL_RESERVE_STEP: usize = 64 << 10;
pub(crate) const JOURNAL_PADDING: u8 = b' ';
// 교시: "초당 백만건 이상의 Mixed 처리가 가능하도록 실시간성을 보장해라."
pub(crate) const CHECKPOINT_RECORDS: usize = 4;
// 교시: "최악의 경우가 80ms 내에 반응할 수 있도록"
pub(crate) const STORAGE_BUDGET_MILLISECONDS: i64 = 80;
// 교시: "오류 등 중요 진단 정보만 포함해야 한다."
pub(crate) const DIAGNOSTIC_FD: i32 = 2;
pub(crate) const OWNER_EVENT_DIAGNOSTIC: &str = "Raft control event";
pub(crate) const OWNER_DRIVE_DIAGNOSTIC: &str = "Raft control advancement";
// 교시: "초당 백만건 이상의 Mixed 처리가 가능하도록 실시간성을 보장해라."
pub(crate) const SNAPSHOT_PACK_BYTES: usize = 1024;
pub const DIRECTORY_MODE: u32 = 0o700;
pub const REQUEST_TICKS: u64 = 100;
pub const IO_MILLISECONDS: u64 = 10;
// 교시: "KV 와 Relay 가 항상 20 쓰레드 동시 부하 요청에서도 5ms 내에
// 반응할 수 있도록 실시간성을 보장해라."
pub const IO_TIMEOUT_MILLISECONDS: u64 = 10_000;
// 교시: "초당 백만건 이상의 Mixed 처리가 가능하도록 실시간성을 보장해라."
pub(crate) const IO_RETRY_MICROSECONDS: u64 = 100;
pub const CONNECTION_IDLE_MILLISECONDS: u64 = 5_000;
// 교시: "초당 백만건 이상의 Mixed 처리가 가능하도록 실시간성을 보장해라."
pub(crate) const REQUEST_START_BYTES: usize = 1;
pub const SNAPSHOT_BYTES: usize = 67_108_864;
pub const GROUP: &str = "raft";
pub const ARG_DISCOVERY: &str = "raft-discovery";
pub const ARG_MEMBER: &str = "raft-member";
pub const ARG_PEER_PORT: &str = "raft-peer-port";
pub const ARG_READY_PORT: &str = "raft-ready-port";
pub const ARG_QUEUE_CAPACITY: &str = "raft-queue-capacity";
pub const ARG_FRAME_BYTES: &str = "raft-frame-bytes";
pub const ARG_STORAGE: &str = "raft-storage";
pub const ARG_TICK_MILLISECONDS: &str = "raft-tick-milliseconds";
pub const ARG_HEARTBEAT_TICKS: &str = "raft-heartbeat-ticks";
pub const ARG_ELECTION_TICKS: &str = "raft-election-ticks";
pub const ARG_ELECTION_JITTER_TICKS: &str = "raft-election-jitter-ticks";
pub const ARG_REQUEST_TICKS: &str = "raft-request-ticks";
pub const ARG_PLACEMENT_TICKS: &str = "raft-placement-ticks";
pub const ARG_SNAPSHOT_BYTES: &str = "raft-snapshot-bytes";
pub const ENV_DISCOVERY: &str = "WASM_DIRECT_RAFT_DISCOVERY";
pub const ENV_MEMBER: &str = "WASM_DIRECT_RAFT_MEMBER";
pub const ENV_PEER_PORT: &str = "WASM_DIRECT_RAFT_PEER_PORT";
pub const ENV_READY_PORT: &str = "WASM_DIRECT_RAFT_READY_PORT";
pub const ENV_QUEUE_CAPACITY: &str = "WASM_DIRECT_RAFT_QUEUE_CAPACITY";
pub const ENV_FRAME_BYTES: &str = "WASM_DIRECT_RAFT_FRAME_BYTES";
pub const ENV_STORAGE: &str = "WASM_DIRECT_RAFT_STORAGE";
pub const ENV_TICK_MILLISECONDS: &str = "WASM_DIRECT_RAFT_TICK_MILLISECONDS";
pub const ENV_HEARTBEAT_TICKS: &str = "WASM_DIRECT_RAFT_HEARTBEAT_TICKS";
pub const ENV_ELECTION_TICKS: &str = "WASM_DIRECT_RAFT_ELECTION_TICKS";
pub const ENV_ELECTION_JITTER_TICKS: &str =
    "WASM_DIRECT_RAFT_ELECTION_JITTER_TICKS";
pub const ENV_REQUEST_TICKS: &str = "WASM_DIRECT_RAFT_REQUEST_TICKS";
pub const ENV_PLACEMENT_TICKS: &str = "WASM_DIRECT_RAFT_PLACEMENT_TICKS";
pub const ENV_SNAPSHOT_BYTES: &str = "WASM_DIRECT_RAFT_SNAPSHOT_BYTES";
