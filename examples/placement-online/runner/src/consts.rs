//! Every constant this crate defines.

use crate::analyze::Policy;

/// The Cargo program every build runs by default.
pub(crate) const DEFAULT_CARGO: &str = "cargo";

/// Distinct keys of the generated relations.
pub(crate) const DEFAULT_KEYS: u64 = 2_000;

/// Left rows of the generated relations.
pub(crate) const DEFAULT_LEFT: u64 = 20_000;

/// Every policy, in replay order.
pub(crate) const DEFAULT_POLICIES: [Policy; 5] = [
    Policy::Pull,
    Policy::Offload,
    Policy::Sync,
    Policy::Myopic,
    Policy::Credit,
];

/// Queries of every stream.
pub(crate) const DEFAULT_QUERIES: u64 = 24;

/// The deltas the source journal keeps behind its committed sequence.
pub(crate) const DEFAULT_RETAIN: u64 = 4;

/// Right rows of the generated relations.
pub(crate) const DEFAULT_RIGHT: u64 = 2_000;

/// Every stream, in replay order.
pub(crate) const DEFAULT_SCENARIOS: [&str; 5] =
    ["sparse", "dense", "alternating", "burst", "churn"];

/// The Cargo target directory of `wasm-direct` by default.
pub(crate) const DEFAULT_TARGET_DIR: &str = "target";

/// The eDMA kind `wasm-direct` runs the guest's host operations on.
pub(crate) const EDMA_KIND: &str = "blocking";

/// The guest features of the replay work.
pub(crate) const GUEST_FEATURES: &str = "works,unwind";

/// The guest package.
pub(crate) const GUEST_PACKAGE: &str =
    "wasm-direct-example-placement-online-guest";

/// The weight of the upper 32 bits of a 64-bit integer.
pub(crate) const HIGH_WORD: f64 = 4_294_967_296.0;

/// The namespace of the replay work.
pub(crate) const NAMESPACE: &str = "placement";

/// The Cargo profile of the guest build.
pub(crate) const PROFILE: &str = "release";

/// The kind of a query line.
pub(crate) const QUERY: &str = "query";

/// The kind of a summary line.
pub(crate) const SUMMARY: &str = "summary";

/// The manifest of `wasm-direct`, from the repository root.
pub(crate) const WASM_DIRECT_MANIFEST: &str = "crates/wasm-direct/Cargo.toml";

/// The replay work.
pub(crate) const WORK: &str = "online";
