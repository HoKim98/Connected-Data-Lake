// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다."
pub const SCORE_SEED: u64 = 0xcbf2_9ce4_8422_2325;
pub const SCORE_MULTIPLIER: u64 = 0x0000_0100_0000_01b3;
pub const MIX_FIRST: u64 = 0xbf58_476d_1ce4_e5b9;
pub const MIX_SECOND: u64 = 0x94d0_49bb_1331_11eb;
pub const MIX_SHIFT_FIRST: u32 = 30;
pub const MIX_SHIFT_SECOND: u32 = 27;
pub const MIX_SHIFT_LAST: u32 = 31;
// 교시: "shard raft 는 라이브러리라고"
// Discovery returns the replication owner's listener in each product guest.
pub const PEER_PORT: u16 = 17948;
pub const REPLICAS: usize = 3;
pub const GROUP: &str = "shard";
pub const ARG_DISCOVERY: &str = "shard-discovery";
pub const ARG_MEMBER: &str = "shard-member";
pub const ARG_PEER_PORT: &str = "shard-peer-port";
pub const ARG_REPLICAS: &str = "shard-replicas";
pub const ENV_DISCOVERY: &str = "WASM_DIRECT_SHARD_DISCOVERY";
pub const ENV_MEMBER: &str = "WASM_DIRECT_SHARD_MEMBER";
pub const ENV_PEER_PORT: &str = "WASM_DIRECT_SHARD_PEER_PORT";
pub const ENV_REPLICAS: &str = "WASM_DIRECT_SHARD_REPLICAS";

// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다."
pub const MEMBER_REFRESH_SECONDS: i64 = 5;
pub const PARTITION_DOMAIN: u64 = 0;
pub const MEMBER_DOMAIN: u64 = 1;
pub const MEMBER_NAMESPACE: &[u8] = b"wasm-direct-member";
pub const FIRST_ID: u64 = 1;
pub const RESOLVER_PATH: &str = "/etc/resolv.conf";
pub const HOSTNAME_PATH: &str = "/etc/hostname";
pub const HOSTS_PATH: &str = "/etc/hosts";
pub const RESOLVER_NAMESERVER: &str = "nameserver";
pub const RESOLVER_SEARCH: &str = "search";
pub const RESOLVER_DOMAIN: &str = "domain";
pub const RESOLVER_OPTIONS: &str = "options";
pub const RESOLVER_NDOTS: &str = "ndots:";
pub const DEFAULT_NDOTS: usize = 1;
pub const DNS_PORT: u16 = 53;
pub const DNS_PREFIX_BYTES: usize = 2;
pub const DNS_HEADER_BYTES: usize = 12;
pub const DNS_NAME_BYTES: usize = 255;
pub const DNS_LABEL_BYTES: usize = 63;
pub const DNS_QUESTION_BYTES: usize = 4;
pub const DNS_RECORD_BYTES: usize = 10;
pub const DNS_TYPE_A: u16 = 1;
pub const DNS_TYPE_CNAME: u16 = 5;
pub const DNS_TYPE_AAAA: u16 = 28;
pub const DNS_CLASS_IN: u16 = 1;
pub const DNS_REQUEST_FLAGS: u16 = 0x0100;
pub const DNS_RESPONSE_FLAG: u16 = 0x8000;
pub const DNS_OPCODE_MASK: u16 = 0x7800;
pub const DNS_TRUNCATED_FLAG: u16 = 0x0200;
pub const DNS_RESULT_MASK: u16 = 0x000f;
pub const DNS_NAME_ERROR: u16 = 3;
pub const DNS_POINTER_MASK: u8 = 0xc0;
pub const DNS_POINTER_HIGH_MASK: u8 = 0x3f;
pub const DNS_POINTER_SHIFT: u32 = 8;
pub const DNS_ID_OFFSET: usize = 0;
pub const DNS_FLAGS_OFFSET: usize = 2;
pub const DNS_QUESTIONS_OFFSET: usize = 4;
pub const DNS_ANSWERS_OFFSET: usize = 6;
pub const DNS_RECORD_CLASS_OFFSET: usize = 2;
pub const DNS_RECORD_TTL_OFFSET: usize = 4;
pub const DNS_RECORD_LENGTH_OFFSET: usize = 8;
pub const DNS_IPV4_BYTES: usize = 4;
pub const DNS_IPV6_BYTES: usize = 16;

// 교시: "Gateway API 를 사용해 진입시 자동 분기되도록 샤딩을 연동하되,
// 쿠버네티스와의 통신 자체는 내가 기존에 말한 방식 그대로, 프로세스 생성
// 없이 한다."
pub const KUBERNETES_ORIGIN: &str = "https://kubernetes.default.svc";
pub const KUBERNETES_HOST: &str = "kubernetes.default.svc";
pub const HTTPS_PREFIX: &str = "https://";
pub const SERVICE_ACCOUNT: &str =
    "/var/run/secrets/kubernetes.io/serviceaccount";
pub const SERVICE_ACCOUNT_CA: &str = "ca.crt";
pub const SERVICE_ACCOUNT_TOKEN: &str = "token";
pub const SERVICE_ACCOUNT_NAMESPACE: &str = "namespace";
// 교시: "서비스 디스커버리는 단일 Service 에 연결된 Endpointslices 들을
// 활용하는 것으로 구현한다."
pub const ENDPOINTS_API: &str = "discovery.k8s.io/v1";
pub const ENDPOINTS_SERVICE_SELECTOR: &str = "kubernetes.io%2Fservice-name";
pub const ENDPOINTS_PEER_PORT: &str = "peers";
pub const GATEWAY_API: &str = "gateway.networking.k8s.io/v1";
pub const GATEWAY_GROUP: &str = "gateway.networking.k8s.io";
pub const GATEWAY_FIELD_MANAGER: &str = "wasm-direct-shard";
pub const GATEWAY_LABEL: &str = "wasm-direct.io/shard-service";
pub const GATEWAY_MEMBER_LABEL: &str = "wasm-direct.io/shard-member";
pub const GATEWAY_PATH_BYTES: usize = 1024;
pub const GATEWAY_MATCHES: usize = 8;
pub const HTTP_OK: u16 = 200;
pub const HTTP_LAST_SUCCESS: u16 = 299;
pub const HTTP_NOT_FOUND: u16 = 404;
pub const HTTP_CONFLICT: u16 = 409;
pub const API_CONTENT_TYPE: &str = "Content-Type";
pub const API_JSON: &str = "application/json";
pub const API_APPLY: &str = "application/apply-patch+yaml";
pub const AUTHORIZATION: &str = "Authorization";
pub const BEARER: &str = "Bearer ";
pub const API_GET: &str = "GET";
pub const API_PATCH: &str = "PATCH";
pub const API_PUT: &str = "PUT";
pub const API_POST: &str = "POST";
pub const API_DELETE: &str = "DELETE";
pub const DATA_PORT: u16 = 9000;
// 교시: "Gateway API 로 본연의 업무만을 맡을 수 있도록 라우팅을 최적화하고"
pub const PROXY_API: &str = "gateway.nginx.org/v1alpha2";
pub const PROXY_GROUP: &str = "gateway.nginx.org";
pub const PROXY_KIND: &str = "NginxProxy";
pub const PROXY_SERVICE_TYPE: &str = "ClusterIP";
pub const PROXY_DISTRIBUTION: &str = "PreferSameNode";
// 교시: "Gateway API 로 본연의 업무만을 맡을 수 있도록 라우팅을 최적화하고"
pub const PROXY_GATEWAY_LABEL: &str = "gateway.networking.k8s.io/gateway-name";
pub const PROXY_ENTRY_LABEL: &str = "wasm-direct.io/shard-entry";
pub const PROXY_ENTRY_SELECTED: &str = "true";
pub const PROXY_ENTRY_STANDBY: &str = "false";
pub const PROXY_READY: &str = "Ready";
pub const SERVICE_PORT: u16 = 80;
pub const SHARD_SLOTS: usize = 64;
// 교시: "KV 가 항상 20 쓰레드 이상에서 60초간 무한한 동시 부하 요청에서도"
// Independent reads own bounded queues while mutations retain one ordered
// queue.
pub const SHARED_READ_LANES: usize = 8;
pub const PLAN_READ_BATCH: usize = 64;
// 교시: "이때 존재하지 않는 링크에 대한 처리 등도 포함한다."
pub const SHARED_LOOKUP_BATCH: usize = 64;
// 교시: "이때 존재하지 않는 링크에 대한 처리 등도 포함한다."
pub const SHARED_MEMBERSHIP_PREFIX: &str = "membership-";
// 교시: "즉시 새로운 업무를 맡을 수 있도록 하는 것을 원칙으로 함"
pub const SHARED_MEMBERSHIP_READS: usize = 16;
// 교시: "각 인스턴스는 독자적인 상태 관리를 하지 못 하고"
pub const SHARED_PATH_HINTS: usize = 64;
pub const SLOT_MULTIPLIER: usize = 17;
pub const ROUTE_ALPHABET: &[u8] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
pub const TOPOLOGY_NODE_COST: u64 = 0;
pub const TOPOLOGY_ZONE_COST: u64 = 1;
pub const TOPOLOGY_REMOTE_COST: u64 = 2;
// 교시: "공동 저장 공간 ... 에 상태 저장"
pub const SHARED_DIRECTORY_MODE: u32 = 0o700;
pub const SHARED_OBJECTS: &str = "objects";
pub const SHARED_CONTROL: &str = "control";
// 교시: "공동 저장 공간 자체의 관리는 제어 평면이므로 대표가 함"
pub const PLAN_SELECTORS: &str = "placement-current";
pub const SHARED_PLAN: &str = "placement.json";
pub const SHARED_CLIENT_BYTES: usize = 16;
pub const SHARED_ENTROPY_BYTES: usize = 8;
pub const SHARED_FIRST_SEQUENCE: u64 = 1;
// 교시: "Relay 는 항상 20 쓰레드에서 60초간 무한한 동시 부하 요청에서도"
pub const SHARED_READ_CACHE_BYTES: usize = 4 * 1024 * 1024;
pub const SHARED_MUTATION_CACHE_BYTES: usize = 4 * 1024 * 1024;
// 교시: "초당 백만건 이상의 Mixed 처리가 가능하도록 실시간성을 보장해라."
pub const SHARED_JOURNAL_SUFFIX: &str = ".records";
pub const SHARED_JOURNAL_PREFIX: usize = size_of::<u32>();
pub const SHARED_JOURNAL_RECORDS: usize = 128;
pub const SHARED_JOURNAL_BYTES: usize = 4 * 1024 * 1024;
// 교시: "90% 가 10ms 내에, 99% 가 20ms 내에"
pub const REPLY_CAPACITY: i32 = 1;
pub const READY_RESPONSE: &[u8] =
    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK";
pub const BYTE_REPRESENTATION: &str = "a byte string or byte array";
pub const EMPTY: &str = "";
pub const STORAGE_ROOT: &str = "/var/lib/wasm-direct-shard";
pub const ARG_STORAGE: &str = "shard-storage";
pub const ENV_STORAGE: &str = "WASM_DIRECT_SHARD_STORAGE";
pub const ARG_POOLS: &str = "shard-pools";
pub const ENV_POOLS: &str = "WASM_DIRECT_SHARD_POOLS";
pub const ARG_SERVICE: &str = "shard-service";
pub const ENV_SERVICE: &str = "WASM_DIRECT_SHARD_SERVICE";
pub const ARG_GATEWAY: &str = "shard-gateway";
pub const ENV_GATEWAY: &str = "WASM_DIRECT_SHARD_GATEWAY";
pub const ARG_HOST: &str = "shard-host";
pub const ENV_HOST: &str = "WASM_DIRECT_SHARD_HOST";
pub const ARG_HEADER: &str = "shard-header";
pub const ENV_HEADER: &str = "WASM_DIRECT_SHARD_HEADER";
pub const ARG_PREFIX: &str = "shard-prefix";
pub const ENV_PREFIX: &str = "WASM_DIRECT_SHARD_PREFIX";
pub const ARG_API: &str = "shard-api";
pub const ENV_API: &str = "WASM_DIRECT_SHARD_API";
pub const ARG_CREDENTIALS: &str = "shard-credentials";
pub const ENV_CREDENTIALS: &str = "WASM_DIRECT_SHARD_CREDENTIALS";
pub const PLAN_PREFIX: &str = "placement-";
// 교시: "물론 이 역할은 제어 평면이므로 대표가 함"
pub const ELECTORS_PREFIX: &str = "electors-";
// 교시: "대표가 사라졌을 때 즉시 재선출하는 역할만 맡는다."
pub const GENERATION_DIGITS: usize = 20;
// 교시: "언제든지 다른 인스턴스가 생성 혹은 삭제되어 업무 공간이
// 달라지더라도 즉시 새로운 업무를 맡을 수 있도록"
pub const INCARNATION_FILE: &str = "incarnation";
pub const DEPLOYMENT_KIND: &str = "Deployment";
pub const REPLICA_SET_KIND: &str = "ReplicaSet";
pub const DEPLOYMENT_REVISION: &str = "deployment.kubernetes.io/revision";
pub const JSON_SUFFIX: &str = ".json";
pub const DEFAULT_POOL: &str = "shared";
pub const OBJECT_DOMAIN: u64 = 2;
pub const API_MERGE: &str = "application/merge-patch+json";
pub const GATEWAY_FENCE: &str = "wasm-direct.io/control-generation";
pub const POD_RUNNING: &str = "Running";
pub const NODE_ZONE: &str = "topology.kubernetes.io/zone";
pub const FRAME_PREFIX: usize = 4;
pub const REQUEST_PORT: u16 = 17950;
pub const RECONCILE_MILLISECONDS: u64 = 1000;
pub const RETRY_MILLISECONDS: u64 = 1;
pub const ARG_REQUEST_PORT: &str = "shard-request-port";
pub const ENV_REQUEST_PORT: &str = "WASM_DIRECT_SHARD_REQUEST_PORT";
pub const DIAGNOSTIC_FD: i32 = 2;
pub const CONTROL_DIAGNOSTIC: &str = "Shard control: ";
// 교시: "90% 가 10ms 내에"; "오류 등 중요 진단 정보만 포함해야 한다."
pub const SHARED_DIAGNOSTIC_MILLISECONDS: i64 = 10;
pub const SHARED_DIAGNOSTIC: &str = "Shard request latency:";
pub const SHARED_READY: &str = "routing-ready.json";
pub const PROBE_PREFIX: &[u8; 4] = b"GET ";
pub const HEADER_END: &[u8] = b"\r\n\r\n";
pub const PROBE_BYTES: usize = 8192;
pub const STARTING_RESPONSE: &[u8] = b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
pub const CONDITION_TRUE: &str = "True";
pub const CONDITION_ACCEPTED: &str = "Accepted";
pub const CONDITION_RESOLVED: &str = "ResolvedRefs";
pub const CONDITION_PROGRAMMED: &str = "Programmed";
pub const IDENTITY_PATH: &str = "/var/run/wasm-direct-shard/uid";
pub const ARG_IDENTITY: &str = "shard-identity";
pub const ENV_IDENTITY: &str = "WASM_DIRECT_SHARD_IDENTITY";
pub const SHARED_STATE_LABEL: &str = "wasm-direct.io/shared-state";
pub const SHARED_STATE_ENABLED: &str = "true";
