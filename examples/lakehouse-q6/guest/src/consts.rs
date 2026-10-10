//! Every constant this crate defines.

/// Rows one decoded record batch carries.
pub(crate) const BATCH_ROWS: usize = 65_536;

/// The most ranged reads in flight per file.
pub(crate) const MAX_DEPTH: u32 = 8;

/// The decimal scale of the Q6 revenue.
pub(crate) const OUTPUT_SCALE: i8 = 4;

/// The four Q6 columns: ship date, discount, quantity and extended price.
pub(crate) const Q6_COLUMNS: [&str; 4] =
    ["l_shipdate", "l_discount", "l_quantity", "l_extendedprice"];

/// The day past the Q6 ship date window, in days since the Unix epoch.
pub(crate) const Q6_END_DAY: i32 = 9_131;

/// The first day of the Q6 ship date window, in days since the Unix epoch.
pub(crate) const Q6_START_DAY: i32 = 8_766;

/// Ranged reads in flight per file.
#[cfg(feature = "works")]
pub(crate) const READ_DEPTH: u32 = 4;

/// The schema of one Result Return answer.
pub(crate) const RESULT_RETURN_SCHEMA: &str = "lakehouse.result-return.v1";

/// Constants of [`crate::columns`].
#[cfg(feature = "fs")]
pub(crate) mod columns {
    use wasm_direct_fs::Physical;

    use super::Q6_COLUMNS;

    /// The four Q6 columns and their physical types, in the order
    /// [`crate::scan::q6`] takes them.
    pub(crate) const COLUMNS: [(&str, Physical); 4] = [
        (Q6_COLUMNS[0], Physical::Int32),
        (Q6_COLUMNS[1], Physical::Int64),
        (Q6_COLUMNS[2], Physical::Int64),
        (Q6_COLUMNS[3], Physical::Int64),
    ];

    /// Bytes one read of standard input asks for.
    pub(crate) const STDIN_CHUNK: u64 = 1 << 16;

    /// Column reads in flight per file when a request names no width.
    pub(crate) const WIDTH: usize = COLUMNS.len();
}

/// Constants of [`crate::works`].
#[cfg(feature = "works")]
pub(crate) mod works {
    /// The completion marker of one materialization.
    pub(crate) const COMPLETE: &str = "control/MATERIALIZATION_COMPLETE";

    /// The directory of the data files.
    pub(crate) const DATA_DIR: &str = "lakehouse";

    /// The decimal digits of the decimal columns.
    pub(crate) const DECIMAL_PRECISION: i32 = 15;

    /// The fractional decimal digits of the decimal columns.
    pub(crate) const DECIMAL_SCALE: i32 = 2;

    /// The data files of one materialization.
    pub(crate) const FILE_COUNT: u32 = 50;

    /// The rows of one data file: TPC-H scale factor 1 over [`FILE_COUNT`]
    /// files.
    pub(crate) const FILE_ROWS: u32 = 120_000;

    /// The listing of the generated data files.
    pub(crate) const GENERATED: &str = "control/generated.json";

    /// The schema of the listing of the generated data files.
    pub(crate) const GENERATED_SCHEMA: &str = "lakehouse.generated.v1";

    /// The manifest of one materialization.
    pub(crate) const MANIFEST: &str = "control/materialization.json";

    /// The schema of the manifest of one materialization.
    pub(crate) const MANIFEST_SCHEMA: &str = "lakehouse.materialization.v1";

    /// The first `o_orderdate` day, in days since the Unix epoch.
    pub(crate) const ORDER_FIRST_DAY: i32 = 8_035;

    /// The last `o_orderdate` day, in days since the Unix epoch.
    pub(crate) const ORDER_LAST_DAY: i32 = 10_440;

    /// TPC-H scale factor 1 parts, the domain of `l_partkey`.
    pub(crate) const PARTS: u64 = 200_000;

    /// Milliseconds between two looks at the materialization.
    pub(crate) const POLL_MS: u64 = 2_000;

    /// The table root of `lakehouse/result-return`, whose working directory
    /// is `lakehouse/`.
    pub(crate) const RESULT_ROOT: &str = "..";

    /// The table root of the works that run at the volume root.
    pub(crate) const VOLUME_ROOT: &str = ".";
}
