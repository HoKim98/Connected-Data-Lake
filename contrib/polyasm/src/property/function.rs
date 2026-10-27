use core::marker::Destruct;

use crate::property::{
    Always, Architecture, CompilerStaticClockCertificate, EBPF, NotAlways,
    Property, StaticCallable, StaticClock, StaticClockArchitecture, Verilog,
    arch,
};

#[cfg(target_abi = "polyasm")]
struct ExactCallSiteRequired<F>(core::marker::PhantomData<F>);

#[cfg(target_abi = "polyasm")]
impl<F> ExactCallSiteRequired<F> {
    const CHECK: () = panic!(
        "PolyASM compiler must lower this marker onto its exact direct-call instruction"
    );
}

/// Compiler-only function-item marker retained in authoritative rustc MIR.
#[doc(hidden)]
#[cfg_attr(
    target_abi = "polyasm",
    rustc_diagnostic_item = "polyasm_require_always"
)]
pub const fn __polyasm_compiler_require_always<P, Arch, F>(_function: F)
where
    P: Property,
    Arch: Architecture,
    F: Always<P, Arch> + [const] Destruct,
{
}

#[inline(always)]
pub const fn sigbpf<F>(function: F) -> F
where
    F: Copy
        + Always<EBPF, arch::Ebpf>
        + Always<Verilog, arch::Fpga>
        + [const] Destruct,
{
    __polyasm_compiler_require_always::<EBPF, arch::Ebpf, F>(function);
    __polyasm_compiler_require_always::<Verilog, arch::Fpga, F>(function);
    function
}

/// Compiler-only negative function-item marker retained in authoritative
/// rustc MIR.
#[doc(hidden)]
#[cfg_attr(
    target_abi = "polyasm",
    rustc_diagnostic_item = "polyasm_require_not_always"
)]
pub const fn __polyasm_compiler_require_not_always<P, Arch, F>(_function: F)
where
    P: Property,
    Arch: Architecture,
    F: NotAlways<P, Arch> + [const] Destruct,
{
}

/// Compiler-only source-statement marker retained in authoritative rustc MIR.
#[doc(hidden)]
#[cfg_attr(
    target_abi = "polyasm",
    rustc_diagnostic_item = "polyasm_require_statement"
)]
pub const fn __polyasm_compiler_require_statement<P, Arch, T>(value: T) -> T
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
pub const fn __polyasm_compiler_bind_static_clock<Arch, F, const CYCLES: u64>(
    function: F,
) -> StaticCallable<F, Arch, CYCLES>
where
    Arch: StaticClockArchitecture,
    F: Always<StaticClock, Arch> + CompilerStaticClockCertificate<Arch, CYCLES>,
{
    StaticCallable::from_compiler(function)
}

/// Compiler-only offload-request marker retained in authoritative rustc MIR.
#[doc(hidden)]
#[cfg_attr(target_abi = "polyasm", rustc_diagnostic_item = "polyasm_offload")]
pub const fn __polyasm_compiler_offload<P, Arch, F>(function: F) -> F
where
    P: Property,
    Arch: Architecture,
    F: Always<P, Arch>,
{
    #[cfg(target_abi = "polyasm")]
    let _ = ExactCallSiteRequired::<F>::CHECK;
    function
}

/// Records an untrusted placement request for one concrete callable.
/// The host must prove the target independently before placing it.
#[doc(hidden)]
#[cfg_attr(
    target_abi = "polyasm",
    rustc_diagnostic_item = "polyasm_request_offload"
)]
pub const fn __polyasm_compiler_request_offload<P, Arch, F>(function: F) -> F
where
    P: Property,
    Arch: Architecture,
{
    #[cfg(target_abi = "polyasm")]
    let _ = ExactCallSiteRequired::<F>::CHECK;
    function
}

/// Materialize a recognized value-level marker on one exact direct call.
/// The compiler supplies the caller's final linked name and instruction PC.
/// A false return means the named PC identifies another opcode or record.
#[doc(hidden)]
#[must_use]
pub const fn lower_marked_call_site<P, Arch>(
    image: &mut ::polyasm_format::executable::Image,
    caller: &str,
    call_pc: u32,
) -> bool
where
    P: Property,
    Arch: Architecture,
{
    image.request_call_site(
        caller,
        call_pc,
        ::polyasm_format::ir::Request::onto(P::REQUEST, Arch::REQUEST),
    )
}

/// Requires the PolyASM compiler to bind one exact static schedule to a
/// concrete function item or closure.
///
/// The target compiler resolves `function` from rustc MIR, analyzes that
/// body with `Arch`'s immutable registered board timing table, and
/// completes the compilation exactly when the derived cycle count is
/// `CYCLES`. The check takes a function item, which carries the body
/// identity a function pointer drops. Generic [`super::arch::Fpga`] lies
/// outside the static-clock architectures; select one concrete board
/// architecture instead. Binding measures a body ahead of any run, so a
/// bound callable is lowered only where something actually calls it.
pub use __polyasm_compiler_bind_static_clock as bind_static_clock;
/// Asks that one concrete function item or closure be moved onto `Arch`,
/// and answers that same callable back.
///
/// The request half of heterogeneous placement, and the only half a guest
/// writes. A guest names the body it wants moved and the target it wants
/// it moved to. The compiler records the request on the direct call that
/// immediately invokes the marked callable:
///
/// ```ignore
/// use polyasm::property::{Accelerator, arch, offload};
///
/// /// A function satisfying `Always<Accelerator, arch::Npu>`.
/// pub async fn projection(inputs: Inputs) -> Outputs { /* ... */ }
///
/// let outputs = offload::<Accelerator, arch::Npu, _>(projection)(inputs).await;
/// ```
///
/// Returning the callable is what separates this from [`require_always`].
/// That one proves a property and answers the unit value, so it stands as
/// a statement of its own beside the code it is about. This one is written
/// into the expression that names the function, so the request travels
/// with the body it names.
///
/// `F: Always<P, Arch>` is the compiler's source check. The host still
/// independently proves the record before placement, because a guest is
/// free to alter its image after compilation.
///
/// **The request travels; the certificate stays behind.** What reaches the
/// image
/// is the pair [`super::Property::REQUEST`] and
/// [`super::Architecture::REQUEST`] spell, which is `P`'s claims beside
/// `Arch`'s row. It is written onto the exact direct-call instruction
/// through [`lower_marked_call_site`] as an
/// `::polyasm_format::ir::Request`. Each call carries its own request,
/// including calls to the same function from one body.
///
/// An image is a file whose bytes whoever holds it is free to rewrite. A
/// host reads the request to decide which machines are worth weighing and
/// proves the property for itself before it moves anything.
pub use __polyasm_compiler_offload as offload;
/// Requests `Arch` placement for a concrete callable and leaves open
/// whether the callable satisfies `P` on that machine. The compiler
/// records only the function identity and requested property and
/// architecture. The host treats these bytes as untrusted and admits the
/// target only after it proves the property itself.
///
/// ```ignore
/// let outputs = request_offload::<Accelerator, arch::Npu, _>(matmul)(inputs).await;
/// ```
///
/// Use [`offload`] when compilation itself must prove `Always<P, Arch>`.
pub use __polyasm_compiler_request_offload as request_offload;
/// Value-level spelling for [`request_offload`]. This is the same compiler
/// marker and the same untrusted request on one call instruction.
pub use __polyasm_compiler_request_offload as marker;

/// Carries a finite dot-product error budget on a marked callable value.
/// The budget is `2^-GAMMA_EXPONENT * sum(abs(input_i * weight_i))`.
/// A target compiler retains this hint on the same concrete function record
/// as [`marker`]; device admission derives its own bound from the decoded
/// body and selected arithmetic path.
#[doc(hidden)]
#[cfg_attr(
    target_abi = "polyasm",
    rustc_diagnostic_item = "polyasm_approximate_dot"
)]
pub const fn __polyasm_compiler_approximate_dot<
    const GAMMA_EXPONENT: u8,
    Accumulator,
    F,
>(
    function: F,
) -> F
where
    Accumulator: super::DotAccumulator,
{
    const { assert!(GAMMA_EXPONENT >= 1 && GAMMA_EXPONENT <= 127) };
    function
}

/// Value-level spelling of a dot-product numerical request.
pub use __polyasm_compiler_approximate_dot as approximate_dot;
/// Requires the PolyASM compiler to prove one property for a concrete
/// function item or closure.
///
/// The `polyasm-unknown-unknown` compiler recognizes this call in rustc
/// MIR, resolves `function` to its normalized function body, and checks
/// the body with the same analyzer used for target admission. The call has
/// zero runtime effect. Failure is a source-located `Always<P, Arch>`
/// compilation error.
///
/// A function pointer is intentionally rejected: the compiler retains the
/// identity of the callable body it proves.
pub use __polyasm_compiler_require_always as require_always;
/// Requires the PolyASM compiler to disprove one property for a concrete
/// function item or closure.
///
/// This is the negative counterpart of [`require_always`]. The target
/// compiler accepts the call exactly when its normalized graph contains a
/// concrete reason that `Always<P, Arch>` stays underivable. The call
/// takes a function item, which identifies the body being disproved.
pub use __polyasm_compiler_require_not_always as require_not_always;
/// Requires the PolyASM compiler to prove one property for exactly the
/// evaluated argument expression.
///
/// The target compiler derives an automatic `Always` scope for
/// every normalized statement on its own. This marker is
/// the source-level assertion used when compilation must fail unless one
/// exact expression range has the requested property. Rust statements are
/// values rather than types, so the assertion deliberately leaves `T` free
/// of an `Always` implementation: two unrelated expressions produce the
/// same value type. The compiler retains the identity call in MIR, proves
/// the argument's source scope after monomorphization, and records its
/// exact lowered instruction range in the resulting `.poly` artifact. The
/// returned value is unchanged.
///
/// Blocks are accepted, so one certificate covers multiple source
/// statements:
///
/// ```ignore
/// let value = require_statement::<EBPF, arch::Ebpf, _>({
///     let lhs = 19_u32;
///     let rhs = 57_u32;
///     lhs ^ rhs
/// });
/// ```
pub use __polyasm_compiler_require_statement as require_statement;
