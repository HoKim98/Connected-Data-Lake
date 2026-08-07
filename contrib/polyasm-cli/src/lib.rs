#![no_std]

extern crate alloc;
#[cfg(any(feature = "hosted", feature = "std", test))]
extern crate std;

pub mod args;
pub mod artifact;
#[cfg(feature = "hosted")]
pub mod command;
pub mod error;
pub mod example;
pub mod report;
pub mod runner;
mod rust_mir;
pub mod source;
pub mod target;

/// The canonical PolyASM bytecode extension.
pub const BYTECODE_EXTENSION: &str = "poly";

/// The Rust-facing PolyASM target name required by the language contract.
pub const RUST_TARGET: &str = "polyasm-unknown-unknown";

/// The target descriptor consumed by `polytime rustc` and `target-spec`.
pub const RUST_TARGET_SPEC: &str = r#"{
  "arch": "polyasm",
  "binary-format": "poly",
  "data-layout": "e-p:64:64-i64:64-n32:64-S128",
  "dynamic-linking": false,
  "env": "",
  "executables": true,
  "linker-flavor": "polytime",
  "os": "unknown",
  "panic-strategy": "abort",
  "pointer-width": 64,
  "target": "polyasm-unknown-unknown",
  "vendor": "unknown"
}"#;
