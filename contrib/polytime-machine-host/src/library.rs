//! The contract a guest library keeps with the host process that loads it.
//!
//! The native machine emitter of `wasm-direct-dylib-polytime` writes a guest
//! library. It takes the symbols a library imports, the way it is linked and
//! the resident call bindings it enters from this module, so every library
//! keeps one contract.

#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm",
    target_arch = "riscv64",
    target_arch = "x86_64",
))]
pub use crate::consts::library::LINKER_ENVIRONMENT;
pub use crate::consts::library::{
    ELEMENTARY_SYMBOL_PREFIX, EPIPE_RUN_HOST_SYMBOL, HOST_CALL_SYMBOL_PREFIX,
    LINEAR_MEMORY_BASE_SYMBOL, LINKER_ARGUMENTS, LINKER_PROGRAM,
    OFFLOAD_DECLINED, OPERATOR_SYMBOL_PREFIX, RUNTIME_WORK_ABORT_SYMBOL,
    RUNTIME_WORK_READ_SYMBOL, RUNTIME_WORK_WAKE_CURRENT_SYMBOL,
    RUNTIME_WORK_WAKE_SYMBOL,
};

/// Expands to the literal every host operation symbol begins with.
///
/// A macro beside [`HOST_CALL_SYMBOL_PREFIX`] because the defining side spells
/// the symbol inside `#[unsafe(export_name = concat!(...))]`, which takes a
/// literal. Both sides expand this one literal.
#[macro_export]
macro_rules! host_call_symbol_prefix {
    () => {
        "wasm-direct::polytime::host-call::"
    };
}

/// Expands to the literal every elementary host entry begins with.
///
/// A macro for the reason [`host_call_symbol_prefix`] is one: the defining
/// side in [`crate::elementary`] spells each symbol inside
/// `#[unsafe(export_name = concat!(...))]`, which takes a literal.
#[macro_export]
macro_rules! elementary_symbol_prefix {
    () => {
        "wasm-direct::polytime::elementary::"
    };
}

/// Expands to the literal every operator host entry begins with.
///
/// A macro for the reason [`elementary_symbol_prefix`] is one: the defining
/// side spells each symbol inside a `concat!`, which takes a literal.
#[macro_export]
macro_rules! operator_symbol_prefix {
    () => {
        "wasm-direct::polytime::operator::"
    };
}

/// Expands to the symbol of the thread-local linear-memory base word.
///
/// A macro beside [`LINEAR_MEMORY_BASE_SYMBOL`] for the reason
/// [`host_call_symbol_prefix`] is one: [`crate::global`] exports the word
/// under this literal.
#[macro_export]
macro_rules! linear_memory_base_symbol {
    () => {
        "wasm-direct::polytime::linear-memory-base"
    };
}

/// Answers the host entry an elementary row is answered by.
///
/// The row's registry name follows [`ELEMENTARY_SYMBOL_PREFIX`], so the
/// defining side and every emitter derive the one spelling from the opcode.
#[must_use]
pub fn elementary_symbol(
    opcode: ::polyasm_format::executable::Opcode,
) -> ::alloc::string::String {
    ::alloc::format!("{ELEMENTARY_SYMBOL_PREFIX}{opcode:?}")
}

/// Answers the host entry an operator row is answered by.
#[must_use]
pub fn operator_symbol(
    opcode: ::polyasm_format::executable::Opcode,
) -> ::alloc::string::String {
    ::alloc::format!("{OPERATOR_SYMBOL_PREFIX}{opcode:?}")
}

/// One admitted source call site and its resident execution entry.
///
/// The call at `call_pc` of `caller_record` into `callee_record` enters
/// `entry` with `context` in place of the guest body.
#[derive(Clone, Copy, Debug)]
pub struct OffloadBinding {
    /// The record the call site stands in.
    pub caller_record: u32,
    /// The program counter of the call step.
    pub call_pc: u32,
    /// The record the call site enters.
    pub callee_record: u32,
    /// The resident entry the call enters.
    pub entry: u64,
    /// The context the resident entry receives.
    pub context: u64,
    /// Host-memory access gate shared by the call-site bindings of one image.
    /// A zero entry keeps ordinary eager resident output handling.
    pub host_access_entry: u64,
    /// The address of the word holding the access gate's page table pointer.
    pub host_access_pages: u64,
    /// The address of the word holding the guest base the page table covers.
    pub host_access_base: u64,
    /// The address of the word holding the page table's page count.
    pub host_access_page_count: u64,
    /// The linear calling protocol: the call site stores every argument
    /// register into the host file and passes the guest stack pointer as a
    /// fourth word.
    pub linear: bool,
}
