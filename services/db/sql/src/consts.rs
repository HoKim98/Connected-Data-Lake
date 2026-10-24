//! Every constant this crate defines.

/// The lowercase hexadecimal digits, indexed by nibble.
pub(crate) const HEX: &[u8; 16] = b"0123456789abcdef";

/// Constants of [`crate::execution`].
#[cfg(all(feature = "guest", feature = "distributed"))]
pub(crate) mod execution {
    pub const SETTINGS_PATH: &str =
        "/etc/connected-data-lake/db-execution.json";
    pub const WORKER_PATH: &str = "/db/query-worker";
    pub const WORKER_REQUEST_BYTES: usize = 128 * 1024 * 1024;
    pub(crate) const CHUNK: usize = 65_536;
    pub(crate) const GRAPH_VERTICES: usize = 65_536;
    pub(crate) const GRAPH_EDGES: usize = 262_144;
}

/// Constants of [`crate::service`].
#[cfg(feature = "guest")]
pub(crate) mod service {
    pub(crate) const ROOT: &str = "./data/db";
    pub(crate) const CHUNK: u64 = 65536;
    pub(crate) const REQUEST_BYTES: usize = 16 * 1024 * 1024;
    pub(crate) const SESSIONS: usize = 256;
}

/// Constants of [`crate::subring_carrier`].
pub(crate) mod subring_carrier {
    pub(crate) const FORMAT: u64 = 0x3252_5241_434c_4443;
    pub(crate) const PREFIX: usize = 64;
    pub(crate) const STRIDE: usize = 64;
    pub(crate) const DATA: usize = 16;
    pub(crate) const CLOSING: u64 = u64::MAX;
}

/// Constants of [`crate::subring_device`].
pub(crate) mod subring_device {
    pub(crate) const KIND: usize = 13;
    pub(crate) const RING: usize = 14;
    pub(crate) const INDEX: usize = 15;
    pub(crate) const OFFSET: usize = 16;
    pub(crate) const LENGTH: usize = 17;
    #[cfg(all(feature = "subring-rdma", target_os = "linux"))]
    pub(crate) const COMPLETED: usize = 18;
    #[cfg(all(feature = "subring-rdma", target_os = "linux"))]
    pub(crate) const NATIVE_PEAK: usize = 19;
    pub(crate) const POOL_STATS: usize = 20;
    #[cfg(all(feature = "subring-rdma", target_os = "linux"))]
    pub(crate) const WIDE_COMPLETED: usize = 27;
    #[cfg(all(feature = "subring-rdma", target_os = "linux"))]
    pub(crate) const ATOMICS_COMPLETED: usize = 28;
    pub(crate) const LEASED_COMPARE: u64 = 2;
    pub(crate) const WIDE_COMPARE: u64 = 3;
    pub(crate) const DEVICE: u64 = 2;
    pub(crate) const FILE_DEVICE: u64 = 1 << 32;
    pub(crate) const FILE_READ: u64 = 4;
    pub(crate) const PUBLISH: u64 = 5;
    pub(crate) const FILE_ALIGN: usize = 4096;
}

/// Constants of [`crate::subring_sql`].
pub(crate) mod subring_sql {
    pub(crate) const PREFIX: usize = 4096;
    pub(crate) const MAGIC: u64 = 0x314b_4e4c_4244_4c43;
    pub(crate) const STATE: usize = 1;
    #[cfg(all(feature = "subring-native", target_os = "linux"))]
    pub(crate) const BELL: usize = 8;
    pub(crate) const READY: u64 = 1;
    pub(crate) const ATTACHED: u64 = 2;
    pub(crate) const CLOSED: u64 = 3;
    pub(crate) const SQL: u64 = 1;
    pub(crate) const STOP: u64 = 2;
    pub(crate) const RESPONSE_ACK: u64 = 3;
    pub(crate) const RESPONSE_MORE: u64 = 2;
    pub(crate) const SPACE_COUNT: usize = 29;
    pub(crate) const SPACE_TABLE: usize = 32;
    pub(crate) const SPACE_WORDS: usize = 16;
    pub(crate) const MAX_SPACES: usize = 16;
    pub(crate) const ENDPOINT_COUNT: usize = 30;
    pub(crate) const ENDPOINT_TABLE: usize =
        SPACE_TABLE + MAX_SPACES * SPACE_WORDS;
    pub(crate) const ENDPOINT_WORDS: usize = 8;
    pub(crate) const MAX_ENDPOINTS: usize = 16;
    pub(crate) const ENDPOINT_ORDER: usize =
        ENDPOINT_TABLE + MAX_ENDPOINTS * ENDPOINT_WORDS;
    pub(crate) const FILE_COUNT: usize = 31;
    pub(crate) const FILE_TABLE: usize = ENDPOINT_ORDER + MAX_ENDPOINTS;
    pub(crate) const FILE_WORDS: usize = 10;
    pub(crate) const SIGNAL_WORDS: usize = 8;
    pub(crate) const SIGNAL_MODE: usize = 0;
    #[cfg(all(feature = "subring-native", target_os = "linux"))]
    pub(crate) const SIGNAL_STATE: usize = 1;
    #[cfg(all(feature = "subring-native", target_os = "linux"))]
    pub(crate) const SIGNAL_ACK: usize = 2;
    pub(crate) const SIGNAL_OFFER: usize = 3;
    #[cfg(all(feature = "subring-polytime", target_os = "linux"))]
    pub(crate) const SIGNAL_CALLS: usize = 4;
    #[cfg(all(feature = "subring-polytime", target_os = "linux"))]
    pub(crate) const SIGNAL_HOLDS: usize = 5;
    #[cfg(all(feature = "subring-polytime", target_os = "linux"))]
    pub(crate) const SIGNAL_PUBLISHED: usize = 6;
}

/// Constants of [`crate::syntax`].
pub(crate) mod syntax {
    pub const MAX_SQL_BYTES: usize = 1_048_576;
    pub const MAX_SQL_TOKENS: usize = 65_536;
    pub const MAX_SQL_STATEMENTS: usize = 1_024;
    pub const MAX_SQL_PARAMETERS: usize = 65_535;
    pub const MAX_SQL_NESTING: usize = 128;
    pub const MAX_SQL_COMPLEXITY: usize = 256;
}

/// Constants of [`crate::transport`].
#[cfg(all(feature = "subring-native", target_os = "linux"))]
pub(crate) mod transport {
    pub(crate) const BIND: u32 = 1;
    pub(crate) const NOTIFY: u32 = 2;
    pub(crate) const SIGNAL_BIND: u32 = 3;
}
