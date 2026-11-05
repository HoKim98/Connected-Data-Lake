//! Every constant this crate defines.
//!
//! A value the Pulley form steps by is a constant, so it lives here and a
//! reader asking what this backend assumes reads one file.

/// The bytes of the stack the Pulley interpreter calls through.
///
/// One mebibyte, the interpreter's own default: the bytecode keeps its frames
/// and the argument array of every host call there, apart from guest memory.
pub(crate) const INTERPRETER_STACK_BYTES: usize = 1 << 20;

/// What every host operation the bytecode enters is named under: the prefix,
/// then the registered numeric identity of the operation.
///
/// The name the Cranelift frontend imports each host call by, with the C ABI
/// `fn(*mut [u64], *mut u8) -> u64`: the argument words in, the answer in
/// the first word.
pub(crate) const HOST_CALL_PREFIX: &str =
    "wasm-direct::runtime::polytime::host-call::";

/// What every elementary row the bytecode enters is named under: the prefix,
/// then the registry name of the row.
pub(crate) const ELEMENTARY_PREFIX: &str =
    "wasm-direct::runtime::polytime::elementary::";

/// The C library's byte copy, which a counted copy enters.
pub(crate) const MEMORY_COPY: &str = "memcpy";

/// The C library's overlapping byte copy, which a counted move enters.
pub(crate) const MEMORY_MOVE: &str = "memmove";

/// The C library's byte fill, which a counted fill enters.
pub(crate) const MEMORY_SET: &str = "memset";

/// How many answer words one host call writes back at most.
pub(crate) const HOST_ANSWERS: usize = 8;
