//! The crate name and namespace the generated paths spell, and the argument
//! count the generated signatures measure against.

pub(crate) const CRATE_NAME: &str = "wasm_direct_core";
pub(crate) const NAMESPACE: &str = "wasm-direct";
/// The declared argument count `clippy::too_many_arguments` tolerates.
///
/// Clippy reports a function once its declared argument count passes
/// `too-many-arguments-threshold`, and a tree that carries no `clippy.toml`
/// runs that lint on the default this value mirrors. A generated wrapper
/// copies the annotated argument list, so the macro reaches the same count
/// ahead of expansion and marks the signatures that pass it.
pub(crate) const TOO_MANY_ARGUMENTS_THRESHOLD: usize = 7;
