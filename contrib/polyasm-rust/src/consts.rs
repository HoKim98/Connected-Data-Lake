//! Every constant of this crate.

use ::core::ops::RangeInclusive;

use ::rustc_structures::CrateType;

/// The value of `target_abi` and of `target_arch` on a PolyASM target.
pub(crate) const ABI: &str = "polyasm";

/// The crate types whose output is a PolyASM image.
pub(crate) const IMAGES: [CrateType; 2] =
    [CrateType::Executable, CrateType::Cdylib];

/// The reason the MIR inliner keeps the call of a marker.
pub(crate) const KEPT: &str = "a PolyASM marker keeps its call";

/// The bytes of one lane an `extern "polyasm"` function takes or answers an
/// array of lanes of by value: the lanes of 32 and of 64 bits.
pub(crate) const LANE: [u64; 2] = [4, 8];

/// The bytes of an array of lanes an `extern "polyasm"` function takes or
/// answers by value, past the two registers of a pair up to the 512 bits of
/// the widest vector of the vector set.
pub(crate) const LANES: RangeInclusive<u64> = 9..=64;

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
/// which folds the loops over the constant arrays of a frame, and that
/// specialize a function of 50 instructions or more over its constant
/// arguments where the copy saves 5 percent of its latency or of its code.
pub(crate) const UNROLLING: [&str; 6] = [
    "-unroll-allow-partial=false",
    "-unroll-runtime=false",
    "-unroll-threshold=600",
    "-funcspec-min-function-size=50",
    "-funcspec-min-latency-savings=5",
    "-funcspec-min-codesize-savings=5",
];
