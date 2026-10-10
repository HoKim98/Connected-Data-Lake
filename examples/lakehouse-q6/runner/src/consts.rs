//! Every constant this crate defines.

/// The directory under the Cargo target directory that holds generated
/// inputs.
pub(crate) const DATA_DIR: &str = "examples";

/// The manifest of the Q6 guest, relative to the repository root.
pub(crate) const GUEST_MANIFEST: &str =
    "examples/lakehouse-q6/guest/Cargo.toml";

/// The Q6 guest module, relative to the Cargo target directory.
pub(crate) const GUEST_MODULE: &str = "wasm32-unknown-unknown/release/wasm_direct_example_lakehouse_q6_guest.wasm";

/// The target triple the Q6 guest builds for.
pub(crate) const GUEST_TARGET: &str = "wasm32-unknown-unknown";

/// The guest bytes one Q6 input copy takes.
pub(crate) const INPUT_CAPACITY: usize = 65_536;

/// The table name of the generated `lineitem` input.
pub(crate) const INPUT_FILE: &str = "lineitem.parquet";

/// The percentile the median reports.
pub(crate) const MEDIAN: usize = 50;

/// The tail percentile the summary reports.
pub(crate) const TAIL: usize = 95;

/// Directory names one input directory allocation tries.
pub(crate) const WORK_DIR_ATTEMPTS: u32 = 1_000;

/// The namespace of the Q6 work.
pub(crate) const WORK_NAMESPACE: &str = "lakehouse";

/// The name of the Q6 work.
pub(crate) const WORK_NAME: &str = "q-6";

/// Constants of [`crate::lineitem`].
pub(crate) mod lineitem {
    /// The decimal precision of the Q6 decimal columns.
    pub(crate) const PRECISION: i32 = 15;

    /// The decimal scale of the Q6 decimal columns.
    pub(crate) const SCALE: i32 = 2;
}
