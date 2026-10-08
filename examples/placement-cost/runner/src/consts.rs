//! Every constant this crate defines.

/// Mutation cycles after the bootstrap.
pub(crate) const DEFAULT_CYCLES: u64 = 6;

/// Left rows one spread cycle rewrites.
pub(crate) const DEFAULT_CHANGED: u64 = 100;

/// Joined rows per batch.
pub(crate) const DEFAULT_BATCH: usize = 1024;

/// Operator bytes of a disk join.
pub(crate) const DEFAULT_BUDGET: usize = 1 << 20;

/// The directory measurements create their stores and observation files in.
pub(crate) const DEFAULT_ROOT: &str = "target/placement-cost";

/// The report the command results go to: standard output.
pub(crate) const DEFAULT_REPORT: &str = "/dev/stdout";

/// The address a served store listens on.
pub(crate) const DEFAULT_ADDRESS: &str = "127.0.0.1:7878";

/// The benchmarker built with its `bench` feature.
pub(crate) const DEFAULT_WASM_DIRECT: &str = "target/release/wasm-direct";

/// The native guest library built with its `std` feature.
pub(crate) const DEFAULT_GUEST: &str =
    "target/release/libwasm_direct_example_placement_cost_guest.so";

/// The Parquet import runner.
pub(crate) const DEFAULT_PARQUET: &str =
    "target/release/wasm-direct-example-placement-cost-parquet";

/// The TPC-H generator.
pub(crate) const DEFAULT_TPCHGEN: &str = "tpchgen-cli";

/// The TPC-H scale factor.
pub(crate) const DEFAULT_SCALE: f64 = 1.0;

/// The snapshot `prepare` writes.
pub(crate) const PREPARED_SNAPSHOT: &str = "selected.pcd";

/// The TPC-H generator log `prepare` writes.
pub(crate) const GENERATION_LOG: &str = "generation.log";

/// The Parquet import log `prepare` writes.
pub(crate) const IMPORT_LOG: &str = "import.log";

/// The left relation, its key and its value.
pub(crate) const LINEITEM: [&str; 3] =
    ["lineitem.parquet", "l_orderkey", "l_extendedprice"];

/// The right relation, its key and its value.
pub(crate) const ORDERS: [&str; 3] =
    ["orders.parquet", "o_orderkey", "o_totalprice"];
