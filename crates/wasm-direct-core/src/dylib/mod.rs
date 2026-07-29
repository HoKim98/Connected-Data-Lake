#[cfg(feature = "alloc")]
extern crate alloc;

pub mod abi;
pub mod handle;

#[cfg(all(
    feature = "dylib-native",
    not(target_os = "none"),
    not(target_os = "unknown"),
))]
pub mod native;
#[cfg(feature = "wamr")]
pub mod wamr;
#[cfg(feature = "wasmer")]
pub mod wasmer;
#[cfg(feature = "wasmtime")]
pub mod wasmtime;

/// A generic symbol.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Symbol<T> {
    pub namespace: T,
    pub name: T,
}

/// Returns a symbol name.
#[cfg(feature = "alloc")]
#[inline]
pub fn get_symbol(
    namespace: &str,
    name: &str,
    kind: &str,
) -> alloc::string::String {
    alloc::format!("wasm-direct::guest::{namespace}::{name}::{kind}")
}

/// Returns a symbol name as a `regex` pattern.
#[cfg(feature = "regex")]
#[inline]
pub fn get_symbol_regex() -> ::regex::Regex {
    let re = r"wasm-direct::guest::([0-9a-z-]+)::([0-9a-z-]+)::([0-9a-z-]+)";
    ::regex::Regex::new(re).unwrap()
}
