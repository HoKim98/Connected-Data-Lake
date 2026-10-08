//! Every constant this crate defines.

/// Left rows of the generated relations.
pub(crate) const DEFAULT_LEFT: u64 = 20_000;

/// Right rows of the generated relations.
pub(crate) const DEFAULT_RIGHT: u64 = 2_000;

/// Distinct join keys of the generated relations; one per right row.
pub(crate) const DEFAULT_KEYS: u64 = 2_000;

/// Queries of one stream.
pub(crate) const DEFAULT_QUERIES: u64 = 24;

/// Repetitions of every stream under every policy.
pub(crate) const DEFAULT_REPETITIONS: u64 = 1;

/// Joined rows per batch.
pub(crate) const DEFAULT_BATCH: usize = 1024;

/// Operator bytes of a disk join.
pub(crate) const DEFAULT_BUDGET: usize = 1 << 20;

/// The query streams, in order.
pub(crate) const DEFAULT_SCENARIOS: &str =
    "sparse,dense,alternating,burst,churn";

/// The policies, in order.
pub(crate) const DEFAULT_POLICIES: &str = "pull,offload,sync,myopic,credit";

/// The medium source and replica keep.
pub(crate) const DEFAULT_MEDIUM: &str = "disk";

/// The directory measurements create their stores in.
pub(crate) const DEFAULT_ROOT: &str = "target/placement-online";

/// The report the command results go to: standard output.
pub(crate) const DEFAULT_REPORT: &str = "/dev/stdout";

/// The benchmarker built with its `bench` feature.
pub(crate) const DEFAULT_WASM_DIRECT: &str = "target/release/wasm-direct";

/// The native guest library built with its `works` feature.
pub(crate) const DEFAULT_GUEST: &str =
    "target/release/libwasm_direct_example_placement_online_guest.so";

/// The measured work.
pub(crate) const WORK: &str = "online";

/// Nanoseconds of one second.
pub(crate) const NANOSECONDS: f64 = 1e9;
