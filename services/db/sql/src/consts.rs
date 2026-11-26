//! Every constant this crate defines.

/// The lowercase hexadecimal digits, indexed by nibble.
pub(crate) const HEX: &[u8; 16] = b"0123456789abcdef";

#[cfg(all(feature = "subring-rdma", target_os = "linux"))]
pub(crate) const _SC_PAGESIZE: i32 = cfg_select! {
    target_os = "macos" => 29,
    _ => 30,
};
#[cfg(all(feature = "subring-rdma", target_os = "linux"))]
pub(crate) const EINVAL: i32 = 22;
#[cfg(all(feature = "subring-rdma", target_os = "linux"))]
pub(crate) const EIO: i32 = 5;
#[cfg(all(feature = "subring-rdma", target_os = "linux"))]
pub(crate) const ENOTCONN: i32 = cfg_select! {
    target_os = "macos" => 57,
    _ => 107,
};
#[cfg(all(feature = "subring-rdma", target_os = "linux"))]
pub(crate) const ETIMEDOUT: i32 = cfg_select! {
    target_os = "macos" => 60,
    _ => 110,
};
#[cfg(any(
    all(feature = "subring-native", target_os = "linux"),
    all(feature = "subring-rdma", target_os = "linux")
))]
pub(crate) const MAP_ANONYMOUS: i32 = cfg_select! {
    target_os = "macos" => 0x1000,
    _ => 32,
};
#[cfg(any(
    all(feature = "subring-native", target_os = "linux"),
    all(feature = "subring-rdma", target_os = "linux")
))]
pub(crate) const MAP_FAILED: *mut ::libc::c_void =
    ::core::ptr::without_provenance_mut(usize::MAX);
#[cfg(all(feature = "subring-native", target_os = "linux"))]
pub(crate) const MAP_FIXED: i32 = 16;
#[cfg(all(feature = "subring-native", target_os = "linux"))]
pub(crate) const MAP_NORESERVE: i32 = cfg_select! {
    target_os = "macos" => 64,
    _ => 0x4000,
};
#[cfg(any(
    all(feature = "subring-native", target_os = "linux"),
    all(feature = "subring-rdma", target_os = "linux")
))]
pub(crate) const MAP_PRIVATE: i32 = 2;
#[cfg(all(feature = "subring-native", target_os = "linux"))]
pub(crate) const MAP_SHARED: i32 = 1;
#[cfg(all(feature = "subring-rdma", target_os = "linux"))]
pub(crate) const O_CLOEXEC: i32 = cfg_select! {
    target_os = "macos" => 0x100_0000,
    _ => 0x8_0000,
};
#[cfg(all(
    feature = "subring-rdma",
    not(target_os = "macos"),
    target_os = "linux"
))]
pub(crate) const O_DIRECT: i32 = cfg_select! {
    target_arch = "aarch64" => 0x1_0000,
    _ => 0x4000,
};
#[cfg(all(feature = "subring-rdma", target_os = "linux"))]
pub(crate) const PROT_EXEC: i32 = 4;
#[cfg(all(feature = "subring-native", target_os = "linux"))]
pub(crate) const PROT_NONE: i32 = 0;
#[cfg(any(
    all(feature = "subring-native", target_os = "linux"),
    all(feature = "subring-rdma", target_os = "linux")
))]
pub(crate) const PROT_READ: i32 = 1;
#[cfg(any(
    all(feature = "subring-native", target_os = "linux"),
    all(feature = "subring-rdma", target_os = "linux")
))]
pub(crate) const PROT_WRITE: i32 = 2;
#[cfg(all(feature = "subring-polytime", target_os = "linux"))]
pub(crate) const RTLD_LOCAL: i32 = cfg_select! {
    target_os = "macos" => 4,
    _ => 0,
};
#[cfg(all(feature = "subring-polytime", target_os = "linux"))]
pub(crate) const RTLD_NOW: i32 = 2;
#[cfg(all(feature = "subring-native", target_os = "linux"))]
pub(crate) const SYS_MBIND: ::libc::c_long = cfg_select! {
    any(target_arch = "aarch64", target_arch = "riscv64") => 235,
    _ => 237,
};

#[cfg(all(feature = "subring-native", target_os = "linux"))]
const _: () = const {
    assert!(MAP_FIXED == ::libc::MAP_FIXED);
    assert!(MAP_NORESERVE == ::libc::MAP_NORESERVE);
    assert!(MAP_SHARED == ::libc::MAP_SHARED);
    assert!(PROT_NONE == ::libc::PROT_NONE);
    assert!(SYS_MBIND == ::libc::SYS_mbind);
};

#[cfg(all(
    feature = "subring-native",
    feature = "subring-polytime",
    target_os = "linux"
))]
const _: () = const {
    assert!(RTLD_LOCAL == ::libc::RTLD_LOCAL);
    assert!(RTLD_NOW == ::libc::RTLD_NOW);
};

#[cfg(all(
    feature = "subring-native",
    feature = "subring-rdma",
    not(target_os = "macos"),
    target_os = "linux"
))]
const _: () = const {
    assert!(O_DIRECT == ::libc::O_DIRECT);
};

#[cfg(all(
    feature = "subring-native",
    feature = "subring-rdma",
    target_os = "linux"
))]
const _: () = const {
    assert!(_SC_PAGESIZE == ::libc::_SC_PAGESIZE);
    assert!(EINVAL == ::libc::EINVAL);
    assert!(EIO == ::libc::EIO);
    assert!(ENOTCONN == ::libc::ENOTCONN);
    assert!(ETIMEDOUT == ::libc::ETIMEDOUT);
    assert!(O_CLOEXEC == ::libc::O_CLOEXEC);
    assert!(PROT_EXEC == ::libc::PROT_EXEC);
};

#[cfg(all(
    any(
        all(feature = "subring-native", target_os = "linux"),
        all(feature = "subring-rdma", target_os = "linux")
    ),
    feature = "subring-native"
))]
const _: () = const {
    assert!(MAP_ANONYMOUS == ::libc::MAP_ANONYMOUS);
    assert!(
        unsafe {
            ::core::mem::transmute::<*mut ::libc::c_void, usize>(MAP_FAILED)
        } == unsafe {
            ::core::mem::transmute::<*mut ::libc::c_void, usize>(
                ::libc::MAP_FAILED,
            )
        }
    );
    assert!(MAP_PRIVATE == ::libc::MAP_PRIVATE);
    assert!(PROT_READ == ::libc::PROT_READ);
    assert!(PROT_WRITE == ::libc::PROT_WRITE);
};

/// Constants of [`crate::execution`].
#[cfg(all(feature = "distributed", feature = "guest"))]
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
    /// The commands of the kernel device endpoint.
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub(crate) enum Command {
        Bind,
        Notify,
        SignalBind,
    }

    impl Command {
        /// The `cmd_op` word the kernel device endpoint reads.
        pub(crate) const fn word(self) -> u32 {
            match self {
                Self::Bind => 1,
                Self::Notify => 2,
                Self::SignalBind => 3,
            }
        }
    }
}
