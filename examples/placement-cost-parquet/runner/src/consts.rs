//! Every constant this crate defines.

/// The Cargo program every build runs by default.
pub(crate) const DEFAULT_CARGO: &str = "cargo";

/// The key column of both relations by default.
pub(crate) const DEFAULT_KEY: &str = "key";

/// Distinct keys of the generated relations.
pub(crate) const DEFAULT_KEYS: u64 = 1_000;

/// Left rows of the generated relations.
pub(crate) const DEFAULT_LEFT_ROWS: u64 = 10_000;

/// Right rows of the generated relations.
pub(crate) const DEFAULT_RIGHT_ROWS: u64 = 2_000;

/// The wasm-direct-fs root by default, the root placement-cost reads.
pub(crate) const DEFAULT_ROOT: &str = "target/placement-cost";

/// The Cargo target directory of `wasm-direct` by default.
pub(crate) const DEFAULT_TARGET_DIR: &str = "target";

/// The value column of both relations by default.
pub(crate) const DEFAULT_VALUE: &str = "value";

/// The label of the directory one run writes under the root.
pub(crate) const DIRECTORY_LABEL: &str = "placement-cost-parquet";

/// The eDMA kind `wasm-direct` runs the guest's host operations on.
pub(crate) const EDMA_KIND: &str = "blocking";

/// The guest features of the import work.
pub(crate) const GUEST_FEATURES: &str = "works,wasm-direct-core/unwind";

/// The guest package.
pub(crate) const GUEST_PACKAGE: &str =
    "wasm-direct-example-placement-cost-parquet-guest";

/// The stored Parquet file of the left relation.
pub(crate) const LEFT_FILE: &str = "left.parquet";

/// The namespace of the import work.
pub(crate) const NAMESPACE: &str = "placement";

/// Every 97th generated left row carries a NULL key.
pub(crate) const NULL_EVERY: u64 = 97;

/// The decimal precision of the generated value column.
pub(crate) const PRECISION: u8 = 15;

/// The Cargo profile of the guest build.
pub(crate) const PROFILE: &str = "release";

/// The stored Parquet file of the right relation.
pub(crate) const RIGHT_FILE: &str = "right.parquet";

/// Generated right values cycle through `1..=7`.
pub(crate) const RIGHT_VALUE_MODULUS: u64 = 7;

/// The decimal scale of the generated value column.
pub(crate) const SCALE: i8 = 2;

/// The stored snapshot of the fresh directory.
pub(crate) const SNAPSHOT_FILE: &str = "snapshot.pcd";

/// Generated left values cycle through `0..1000`.
pub(crate) const VALUE_MODULUS: u64 = 1_000;

/// The manifest of `wasm-direct`, from the repository root.
pub(crate) const WASM_DIRECT_MANIFEST: &str = "crates/wasm-direct/Cargo.toml";

/// The import work.
pub(crate) const WORK: &str = "parquet-import";
