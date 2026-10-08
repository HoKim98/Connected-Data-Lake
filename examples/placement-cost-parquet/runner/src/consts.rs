//! Every constant this crate defines.

/// The key column of either relation.
pub(crate) const DEFAULT_KEY: &str = "key";

/// The value column of either relation.
pub(crate) const DEFAULT_VALUE: &str = "value";

/// The directory a run creates its own directory in.
pub(crate) const DEFAULT_ROOT: &str = "target/examples";

/// The report the JSON line goes to: standard output.
pub(crate) const DEFAULT_REPORT: &str = "/dev/stdout";

/// The label of the directory one run creates.
pub(crate) const LABEL: &str = "placement-cost-parquet";

/// The snapshot inside the directory of one run.
pub(crate) const SNAPSHOT: &str = "snapshot.pcd";

/// The generated left relation inside the directory of one run.
pub(crate) const LEFT_FILE: &str = "left.parquet";

/// The generated right relation inside the directory of one run.
pub(crate) const RIGHT_FILE: &str = "right.parquet";

/// The decimal precision of a generated value, TPC-H's `decimal(15,2)`.
pub(crate) const PRECISION: u8 = 15;

/// The decimal scale of a generated value, TPC-H's `decimal(15,2)`.
pub(crate) const SCALE: i8 = 2;

/// Rows of one record batch the Parquet writer encodes.
pub(crate) const BATCH_ROWS: usize = 8192;
