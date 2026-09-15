//! Browser and native demos share the same Rust guest implementations.
pub use {curve, gradient, palette, pulse};
pub const NAMES: [&str; 4] = ["palette", "gradient", "curve", "pulse"];
