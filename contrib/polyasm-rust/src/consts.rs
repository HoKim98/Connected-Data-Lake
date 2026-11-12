//! Every constant of this crate.

use ::rustc_structures::CrateType;

/// The value of `target_abi` and of `target_arch` on a PolyASM target.
pub(crate) const ABI: &str = "polyasm";

/// The crate types whose output is a PolyASM image.
pub(crate) const IMAGES: [CrateType; 2] =
    [CrateType::Executable, CrateType::Cdylib];

/// The reason the MIR inliner keeps the call of a marker.
pub(crate) const KEPT: &str = "a PolyASM marker keeps its call";

/// The lang items of `Always` and of `NotAlways` in the `polyasm` crate.
pub(crate) const LANG_ITEMS: [&str; 2] =
    ["polyasm_always", "polyasm_compiler_counterexample"];

/// The diagnostic items of the markers by index: the marker of `NotAlways`,
/// the marker of `Always`, and the marker of the steps of a value.
pub(crate) const MARKERS: [&str; 3] = [
    "polyasm_require_not_always",
    "polyasm_require_always",
    "polyasm_require_statement",
];

/// The extension of a PolyASM image.
pub(crate) const SUFFIX: &str = ".poly";

/// Each PolyASM target tuple and the WebAssembly tuple whose layout it takes.
pub(crate) const TARGETS: [(&str, &str); 3] = [
    ("polyasm-unknown-unknown", "wasm32-unknown-unknown"),
    ("polyasm32-unknown-unknown", "wasm32-unknown-unknown"),
    ("polyasm64-unknown-unknown", "wasm64-unknown-unknown"),
];

/// The options of LLVM that keep each loop of a PolyASM compilation whole
/// unless its constant trip count unrolls it fully within a cost of 600,
/// which folds the loops over the constant arrays of a frame.
pub(crate) const UNROLLING: [&str; 3] = [
    "-unroll-allow-partial=false",
    "-unroll-runtime=false",
    "-unroll-threshold=600",
];
