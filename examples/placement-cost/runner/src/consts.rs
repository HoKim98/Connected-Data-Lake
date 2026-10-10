//! Every constant this crate defines.

/// The Cargo program every build runs by default.
pub(crate) const DEFAULT_CARGO: &str = "cargo";

/// Left rows one spread cycle rewrites.
pub(crate) const DEFAULT_CHANGED: u64 = 100;

/// Mutation cycles after the bootstrap.
pub(crate) const DEFAULT_CYCLES: u64 = 6;

/// Distinct keys of the generated relations.
pub(crate) const DEFAULT_KEYS: u64 = 1_000;

/// Left rows of the generated relations.
pub(crate) const DEFAULT_LEFT: u64 = 10_000;

/// Right rows of the generated relations.
pub(crate) const DEFAULT_RIGHT: u64 = 2_000;

/// The wasm-direct-fs root of a run by default.
pub(crate) const DEFAULT_ROOT: &str = "target/placement-cost";

/// The Cargo target directory of `wasm-direct` by default.
pub(crate) const DEFAULT_TARGET_DIR: &str = "target";

/// The label of the directory one run writes under the root.
pub(crate) const DIRECTORY_LABEL: &str = "placement-cost";

/// The eDMA kind `wasm-direct` runs the guest's host operations on.
pub(crate) const EDMA_KIND: &str = "blocking";

/// The guest features of the measured work.
pub(crate) const GUEST_FEATURES: &str = "works,unwind";

/// The guest package.
pub(crate) const GUEST_PACKAGE: &str =
    "wasm-direct-example-placement-cost-guest";

/// The namespace of the measured work.
pub(crate) const NAMESPACE: &str = "placement";

/// The byte that ends one line of the guest output and of the output file.
pub(crate) const NEWLINE: u8 = b'\n';

/// The strategy that runs the join at the data and ships its rows.
pub(crate) const OFFLOAD: &str = "offload";

/// The Cargo profile of the guest build.
pub(crate) const PROFILE: &str = "release";

/// The strategy that ships the whole state to a fresh copy.
pub(crate) const PULL: &str = "pull";

/// The strategy that keeps a copy current with the deltas.
pub(crate) const SYNC: &str = "sync";

/// The manifest of `wasm-direct`, from the repository root.
pub(crate) const WASM_DIRECT_MANIFEST: &str = "crates/wasm-direct/Cargo.toml";

/// The measured work.
pub(crate) const WORK: &str = "join-update";
