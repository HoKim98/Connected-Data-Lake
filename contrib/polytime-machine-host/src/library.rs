//! The contract a guest library keeps with the host process that loads it.
//!
//! Two emitters write a guest library: the native machine emitter of
//! `wasm-direct-dylib-polytime` and the LLVM emitter of `polytime-llvm-aot`.
//! Both take the symbols a library imports, the way it is linked and the
//! resident call bindings it enters from this module, so both libraries keep
//! one contract.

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

/// What every host operation an emitted body enters is named under.
///
/// The registered numeric identity of the operation follows the prefix.
pub const HOST_CALL_SYMBOL_PREFIX: &str = host_call_symbol_prefix!();

/// The thread-local word an emitted body reads its linear memory base from.
///
/// The host defines it and the library imports it strongly, so a library
/// opens only in a process that publishes the base.
pub const LINEAR_MEMORY_BASE_SYMBOL: &str = linear_memory_base_symbol!();

/// The host entry a dedicated `EpipeRunHost` instruction calls.
///
/// Its C ABI is `fn(*mut Return, *const u8, u64) -> WorkId`. The symbol names
/// the official eDMA builtin `wasm-direct::interface::e-pipe::run-host-raw`
/// that `wasm-direct-core` declares in `src/builtins/epipe.rs`.
pub const EPIPE_RUN_HOST_SYMBOL: &str =
    "wasm-direct::interface::e-pipe::run-host-raw";

/// The host entry a dedicated `RuntimeWorkAbort` instruction calls, with the
/// C ABI `fn(WorkId)`.
pub const RUNTIME_WORK_ABORT_SYMBOL: &str = "wasm-direct::runtime::abort";

/// The host entry a dedicated `RuntimeWorkRead` instruction calls, with the
/// C ABI `fn() -> WorkId`.
pub const RUNTIME_WORK_READ_SYMBOL: &str = "wasm-direct::runtime::current::id";

/// The host entry a dedicated `RuntimeWorkWake` instruction calls, with the
/// C ABI `fn(WorkId)`.
pub const RUNTIME_WORK_WAKE_SYMBOL: &str = "wasm-direct::runtime::wake";

/// The host entry a dedicated `RuntimeWorkWakeCurrent` instruction calls,
/// with the C ABI `fn()`.
pub const RUNTIME_WORK_WAKE_CURRENT_SYMBOL: &str =
    "wasm-direct::runtime::current::wake";

/// What every elementary host entry is named under: the prefix, then the
/// registry name of the row it answers.
pub const ELEMENTARY_SYMBOL_PREFIX: &str = elementary_symbol_prefix!();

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

/// What every operator host entry is named under: the prefix, then the
/// registry name of the row it answers.
///
/// The entry has the C ABI `fn(descriptor: u64, memory: u64) -> u64`, the
/// host-call convention's second argument being the base of guest linear
/// memory: it reads the descriptor at that guest address, answers the
/// operator over the guest memory the calling thread maps, and returns the
/// status word the call the row is answers in guest register zero.
pub const OPERATOR_SYMBOL_PREFIX: &str = operator_symbol_prefix!();

/// Answers the host entry an operator row is answered by.
#[must_use]
pub fn operator_symbol(
    opcode: ::polyasm_format::executable::Opcode,
) -> ::alloc::string::String {
    ::alloc::format!("{OPERATOR_SYMBOL_PREFIX}{opcode:?}")
}

/// What the objects of a guest library are linked with.
///
/// `-nostdlib` keeps the startup objects out. The library leaves the linear
/// memory base and the host operations undefined, and the loader resolves
/// them at open time: `-z now` binds every one of them when the library
/// opens. `-Bsymbolic` binds the library's own symbols to its own
/// definitions, which a stub's instruction-relative reference into the
/// register file requires. The stack is marked non-executable explicitly.
pub const LINKER_ARGUMENTS: &[&str] = &[
    "-shared",
    "-nostdlib",
    "-Wl,-Bsymbolic",
    "-Wl,-z,noexecstack",
    "-Wl,-z,now",
];

/// The compiler driver that links a guest library.
///
/// The driver knows where this host's linker lives and which flavour it is.
pub const LINKER_PROGRAM: &str = "cc";

/// The Cargo target linker override that names the driver in place of
/// [`LINKER_PROGRAM`], so a cross-run process links with the driver of its
/// own architecture.
#[cfg(target_arch = "x86_64")]
pub const LINKER_ENVIRONMENT: &str = "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER";

/// The Cargo target linker override that names the driver in place of
/// [`LINKER_PROGRAM`].
#[cfg(target_arch = "aarch64")]
pub const LINKER_ENVIRONMENT: &str = "CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER";

/// The Cargo target linker override that names the driver in place of
/// [`LINKER_PROGRAM`].
#[cfg(target_arch = "riscv64")]
pub const LINKER_ENVIRONMENT: &str =
    "CARGO_TARGET_RISCV64GC_UNKNOWN_LINUX_GNU_LINKER";

/// The status a resident offload entry answers when the call stays with its
/// source body: the call site then enters the callee record as an ordinary
/// call, so a call the runtime declines runs on the CPU.
pub const OFFLOAD_DECLINED: u64 = 0x4445_434c;

/// One admitted source call site and its resident execution entry.
///
/// The call at `call_pc` of `caller_record` into `callee_record` enters
/// `entry` with `context` in place of the guest body.
#[derive(Copy, Clone, Debug)]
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

#[cfg(target_arch = "arm")]
pub const LINKER_ENVIRONMENT: &str = "CARGO_TARGET_ARMV7_UNKNOWN_LINUX_GNUEABIHF_LINKER";
