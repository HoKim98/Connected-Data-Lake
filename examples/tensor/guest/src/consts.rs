//! Every constant this crate defines.

/// The Unicode general-category table of a model directory.
pub const CATEGORIES: &str = "DerivedGeneralCategory.txt";
/// The merge table of a model directory.
pub const MERGES: &str = "merges.txt";
/// The vocabulary of a model directory.
pub const VOCABULARY: &str = "vocab.json";
/// The checkpoint of a model directory.
pub const WEIGHTS: &str = "model.safetensors";
/// The tensor the projection work reads from a checkpoint.
pub const WEIGHT: &str = "weight";
