use crate::property::{
    Always, Architecture, CompilerStaticClockEvidence, NotAlways, Property,
    StaticCallable, StaticClock, StaticClockArchitecture,
};

/// Compiler-only function-item marker retained in authoritative rustc MIR.
#[doc(hidden)]
#[cfg_attr(
    target_abi = "polyasm",
    rustc_diagnostic_item = "polyasm_require_always"
)]
#[inline(never)]
pub fn __polytime_compiler_require_always<P, Arch, F>(_function: F)
where
    P: Property,
    Arch: Architecture,
    F: Always<P, Arch>,
{
}

/// Compiler-only negative function-item marker retained in authoritative
/// rustc MIR.
#[doc(hidden)]
#[cfg_attr(
    target_abi = "polyasm",
    rustc_diagnostic_item = "polyasm_require_not_always"
)]
#[inline(never)]
pub fn __polytime_compiler_require_not_always<P, Arch, F>(_function: F)
where
    P: Property,
    Arch: Architecture,
    F: NotAlways<P, Arch>,
{
}

/// Compiler-only source-statement marker retained in authoritative rustc MIR.
#[doc(hidden)]
#[cfg_attr(
    target_abi = "polyasm",
    rustc_diagnostic_item = "polyasm_require_statement"
)]
#[inline(never)]
pub fn __polytime_compiler_require_statement<P, Arch, T>(value: T) -> T
where
    P: Property,
    Arch: Architecture,
{
    value
}

/// Compiler-only static-clock binding marker retained in authoritative rustc
/// MIR.
#[doc(hidden)]
#[cfg_attr(
    target_abi = "polyasm",
    rustc_diagnostic_item = "polyasm_bind_static_clock"
)]
#[inline(always)]
pub fn __polytime_compiler_bind_static_clock<Arch, F, const CYCLES: u64>(
    function: F,
) -> StaticCallable<F, Arch, CYCLES>
where
    Arch: StaticClockArchitecture,
    F: Always<StaticClock, Arch> + CompilerStaticClockEvidence<Arch, CYCLES>,
{
    StaticCallable::from_compiler(function)
}

/// Requires the PolyASM compiler to prove one property for a concrete
/// function item or closure.
///
/// The `polyasm-unknown-unknown` compiler recognizes this call in rustc
/// MIR, resolves `function` to its normalized function body, and checks
/// the body with the same analyzer used for target admission. The call has
/// no runtime effect. Failure is a source-located `Always<P, Arch>`
/// compilation error.
///
/// A function pointer is intentionally not accepted: the compiler must
/// retain the identity of the callable body it proves.
pub use __polytime_compiler_require_always as require_always;

/// Requires the PolyASM compiler to disprove one property for a concrete
/// function item or closure.
///
/// This is the negative counterpart of [`require_always`]. The target
/// compiler rejects the call unless its normalized graph contains a
/// concrete reason that `Always<P, Arch>` cannot be derived. A function
/// pointer is intentionally rejected because it no longer identifies the
/// body being disproved.
pub use __polytime_compiler_require_not_always as require_not_always;

/// Requires the PolyASM compiler to prove one property for exactly the
/// evaluated argument expression.
///
/// The target compiler already derives an automatic `Always` scope for
/// every normalized statement without requiring this call. This marker is
/// the source-level assertion used when compilation must fail unless one
/// exact expression range has the requested property. Rust statements are
/// not types, so the assertion deliberately does not attach an `Always`
/// implementation to `T`: two unrelated expressions can produce the same
/// value type. The compiler retains the identity call in MIR, proves the
/// argument's source scope after monomorphization, and records its exact
/// lowered instruction range in the resulting `.poly` artifact. The
/// returned value is unchanged.
///
/// Blocks are accepted, so one proof can cover multiple source statements:
///
/// ```ignore
/// let value = require_statement::<EBPF, arch::Ebpf, _>({
///     let lhs = 19_u32;
///     let rhs = 57_u32;
///     lhs ^ rhs
/// });
/// ```
pub use __polytime_compiler_require_statement as require_statement;

/// Requires the PolyASM compiler to bind one exact static schedule to a
/// concrete function item or closure.
///
/// The target compiler resolves `function` from rustc MIR, analyzes that
/// body with `Arch`'s immutable registered board timing table, and rejects
/// the compilation unless the derived cycle count is exactly `CYCLES`. A
/// function pointer is intentionally rejected because it has lost the body
/// identity required by this check. Generic [`super::arch::Fpga`] is not a
/// static-clock architecture; select one concrete board architecture
/// instead. Binding measures a body without running it, so a bound
/// callable is lowered only where something actually calls it.
pub use __polytime_compiler_bind_static_clock as bind_static_clock;
