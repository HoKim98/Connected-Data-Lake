use crate::property::{
    Always, Architecture, CompilerStaticClockEvidence, NotAlways, Property,
    StaticCallable, StaticClock, StaticClockArchitecture,
};

#[cfg(target_abi = "polyasm")]
struct ExactCallSiteRequired<F>(core::marker::PhantomData<F>);

#[cfg(target_abi = "polyasm")]
impl<F> ExactCallSiteRequired<F> {
    const CHECK: () = panic!("PolyASM compiler must lower this marker onto its exact direct-call instruction");
}

/// Compiler-only function-item marker retained in authoritative rustc MIR.
#[doc(hidden)]
#[cfg_attr(
    target_abi = "polyasm",
    rustc_diagnostic_item = "polyasm_require_always"
)]
#[inline(never)]
pub fn __polyasm_compiler_require_always<P, Arch, F>(_function: F)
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
pub fn __polyasm_compiler_require_not_always<P, Arch, F>(_function: F)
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
pub fn __polyasm_compiler_require_statement<P, Arch, T>(value: T) -> T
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
pub fn __polyasm_compiler_bind_static_clock<Arch, F, const CYCLES: u64>(
    function: F,
) -> StaticCallable<F, Arch, CYCLES>
where
    Arch: StaticClockArchitecture,
    F: Always<StaticClock, Arch> + CompilerStaticClockEvidence<Arch, CYCLES>,
{
    StaticCallable::from_compiler(function)
}

/// Compiler-only offload-request marker retained in authoritative rustc MIR.
#[doc(hidden)]
#[cfg_attr(target_abi = "polyasm", rustc_diagnostic_item = "polyasm_offload")]
#[inline(never)]
pub fn __polyasm_compiler_offload<P, Arch, F>(function: F) -> F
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
#[inline(never)]
pub fn __polyasm_compiler_request_offload<P, Arch, F>(function: F) -> F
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
pub fn lower_marked_call_site<P, Arch>(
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
/// body with `Arch`'s immutable registered board timing table, and rejects
/// the compilation unless the derived cycle count is exactly `CYCLES`. A
/// function pointer is intentionally rejected because it has lost the body
/// identity required by this check. Generic [`super::arch::Fpga`] is not a
/// static-clock architecture; select one concrete board architecture
/// instead. Binding measures a body without running it, so a bound
/// callable is lowered only where something actually calls it.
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
/// That one proves a property and answers nothing, so it stands as a
/// statement of its own beside the code it is about, and a guest that
/// moved the function had to remember to move the statement too. This one
/// is written into the expression that names the function, so the request
/// cannot be left behind pointing at a body that is no longer there.
///
/// `F: Always<P, Arch>` is the compiler's source check. The host still
/// independently proves the record before placement, because a guest may
/// alter its image after compilation.
///
/// **The proof does not travel; the request does.** What reaches the image
/// is the pair [`super::Property::REQUEST`] and
/// [`super::Architecture::REQUEST`] spell, which is `P`'s claims beside
/// `Arch`'s row. It is written onto the exact direct-call instruction
/// through [`lower_marked_call_site`] as an
/// `::polyasm_format::ir::Request`. Each call carries its own request,
/// including calls to the same function from one body.
///
/// An image is a file whose bytes whoever holds it may rewrite. A host
/// reads the request to decide which machines are worth weighing and
/// proves the property for itself before it moves anything.
pub use __polyasm_compiler_offload as offload;
/// Requests `Arch` placement for a concrete callable without asserting
/// that the callable satisfies `P` on that machine. The compiler records
/// only the function identity and requested property and architecture. The
/// host treats these bytes as untrusted and admits the target only after
/// its own proof.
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
#[cfg_attr(target_abi = "polyasm", rustc_diagnostic_item = "polyasm_approximate_dot")]
#[inline(never)]
pub fn __polyasm_compiler_approximate_dot<const GAMMA_EXPONENT: u8, Accumulator, F>(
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
/// no runtime effect. Failure is a source-located `Always<P, Arch>`
/// compilation error.
///
/// A function pointer is intentionally not accepted: the compiler must
/// retain the identity of the callable body it proves.
pub use __polyasm_compiler_require_always as require_always;
/// Requires the PolyASM compiler to disprove one property for a concrete
/// function item or closure.
///
/// This is the negative counterpart of [`require_always`]. The target
/// compiler rejects the call unless its normalized graph contains a
/// concrete reason that `Always<P, Arch>` cannot be derived. A function
/// pointer is intentionally rejected because it does not identify the
/// body being disproved.
pub use __polyasm_compiler_require_not_always as require_not_always;
/// Requires the PolyASM compiler to prove one property for exactly the
/// evaluated argument expression.
///
/// The target compiler derives an automatic `Always` scope for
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
pub use __polyasm_compiler_require_statement as require_statement;

#[cfg(test)]
mod tests {
    use core::{
        future::Future,
        pin::Pin,
        ptr::fn_addr_eq,
        sync::atomic::{AtomicU32, Ordering},
        task::{Context, Poll, Waker},
    };

    use super::offload;
    use crate::property::{
        Accelerator, Always, Architecture, CompilerEvidence, Proof, arch,
    };

    /// How many times [`counted`] has run.
    ///
    /// A counter and not a flag, because what is asserted is that the
    /// answered callable runs the wrapped body exactly once for one call, and
    /// a flag cannot tell one run from three. Relaxed ordering throughout:
    /// the test reads it from the thread that wrote it, and a stronger
    /// ordering would state a synchronization this file does not perform.
    static CALLS: AtomicU32 = AtomicU32::new(0);

    /// A body whose every run is visible, so a caller can count them.
    ///
    /// The effect is what makes the run observable at all. A pure body can
    /// only be checked by its answer, and an answer cannot distinguish a
    /// callable that ran the body once from one that ran it twice and threw
    /// the first answer away.
    fn counted(value: u64) -> u64 {
        CALLS.fetch_add(1, Ordering::Relaxed);
        value.wrapping_mul(3)
    }

    /// [`counted`] named at the pointer type its witness is attached to.
    ///
    /// An ascription and not a cast: a cast would accept any body whose
    /// signature merely happened to be castable, and the ascription makes the
    /// compiler check this one.
    const COUNTED: fn(u64) -> u64 = counted;

    /// A body taking nothing, so the marker is exercised on the shape that
    /// has no argument to carry its identity.
    fn constant() -> u32 {
        57
    }

    /// [`constant`] named at the pointer type its witness is attached to.
    const CONSTANT: fn() -> u32 = constant;

    /// The shape a guest's matrix product actually has: two borrowed inputs,
    /// one borrowed output written through, and a refusal answered as a value.
    ///
    /// Present because this is the body an accelerator request is written
    /// about in practice, and a marker that accepted only scalar signatures
    /// would be useless to the guest that needs it.
    fn contract(
        weights: &[f32],
        inputs: &[f32],
        sums: &mut [f32],
    ) -> Option<()> {
        if weights.len() != inputs.len() || sums.is_empty() {
            return None;
        }
        let mut total = 0.0_f32;
        for (weight, input) in weights.iter().zip(inputs) {
            total += weight * input;
        }
        sums[0] += total;
        Some(())
    }

    /// [`contract`] named at the pointer type its witness is attached to.
    ///
    /// The lifetimes are elided, so the type is the higher-ranked pointer
    /// every caller of [`contract`] already uses, and the witness below is
    /// attached to that one type rather than to some single borrow region.
    const CONTRACT: fn(&[f32], &[f32], &mut [f32]) -> Option<()> = contract;

    /// One future that is finished the moment it is made.
    ///
    /// Named and concrete, because a witness cannot be attached to the
    /// unnameable type an `async fn` answers. It stands for that shape: the
    /// marker answers the callable, and the call site that follows awaits the
    /// callable's answer exactly as the owner's form writes it.
    struct Ready(u64);

    impl Future for Ready {
        type Output = u64;

        /// Answers immediately, so the awaiting test needs no executor and no
        /// wake path, and measures only what the marker did to the callable.
        fn poll(
            self: Pin<&mut Self>,
            _context: &mut Context<'_>,
        ) -> Poll<Self::Output> {
            Poll::Ready(self.0)
        }
    }

    /// A body answering a future, which is the shape an `async fn` has once
    /// the compiler is done with it.
    fn projection(inputs: u64) -> Ready {
        Ready(inputs.wrapping_add(1))
    }

    /// [`projection`] named at the pointer type its witness is attached to.
    const PROJECTION: fn(u64) -> Ready = projection;

    // SAFETY: A test-only witness standing for a body the analyzer proved on
    // the accelerator, which is what a call site off the PolyASM target has no
    // compiler to issue. It grants nothing at run time, and every assertion
    // below reads what the marker did to a value rather than what this
    // implementation says about a proof.
    unsafe impl CompilerEvidence<Accelerator, arch::Npu> for fn(u64) -> u64 {}

    // SAFETY: The same witness for a second architecture over the same body,
    // so the pair of requests below differ in what they ask for and in
    // nothing else. It models one guest asking for a target it will not get.
    unsafe impl CompilerEvidence<Accelerator, arch::Gpu> for fn(u64) -> u64 {}

    // SAFETY: The nullary shape, witnessed for the same reason.
    unsafe impl CompilerEvidence<Accelerator, arch::Npu> for fn() -> u32 {}

    // SAFETY: The borrowed-slice shape, witnessed for the same reason. The
    // implementation is higher-ranked over the borrows, matching the one
    // pointer type every caller of the body writes.
    unsafe impl CompilerEvidence<Accelerator, arch::Npu>
        for fn(&[f32], &[f32], &mut [f32]) -> Option<()>
    {
    }

    // SAFETY: The future-answering shape, witnessed for the same reason.
    unsafe impl CompilerEvidence<Accelerator, arch::Npu> for fn(u64) -> Ready {}

    /// Calls whatever it is handed, at the wrapped body's own type.
    ///
    /// The parameter type is written out rather than made generic, so passing
    /// the marker's answer here is the call compatibility being asserted: a
    /// wrapper type would not be accepted at this parameter.
    fn apply(body: fn(u64) -> u64, value: u64) -> u64 {
        body(value)
    }

    /// [`arch::Npu`] is an architecture.
    ///
    /// Not a `#[test]`. The trait solver answers it while the crate compiles,
    /// so there is no run in which it could pass or fail, and a harness line
    /// reporting it green would report work no runtime did. Naming the type
    /// in the argument position is the whole of the assertion.
    const _: () = {
        /// An empty function whose bound is the entire judgment.
        const fn architecture<Arch: Architecture>() {}

        architecture::<arch::Npu>()
    };

    /// `Always<Accelerator, arch::Npu>` is the bound the marker requires, and
    /// it is satisfiable at that exact pair.
    ///
    /// Written with the crate's own evidence type rather than with one of the
    /// witnesses above, so what it checks is that the bound admits evidence
    /// issued for this pair, and not that this file managed to write an
    /// implementation.
    const _: () = {
        /// The marker's own `where` clause, with nothing else in it.
        const fn require<F: Always<Accelerator, arch::Npu>>() {}

        require::<Proof<Accelerator, arch::Npu>>()
    };

    /// The marker answers the callable it was handed, for every shape a guest
    /// writes, and the answer is the same address.
    ///
    /// Address equality and not merely equal results: two distinct bodies
    /// computing the same answers would pass a value comparison, and what is
    /// claimed here is that no second body exists. `#[inline(never)]` on the
    /// marker is what makes the claim non-trivial, since the answer has to
    /// come back out of a real call.
    #[test]
    fn answers_the_same_callable_for_every_shape() {
        // Each ascription is half of its assertion: the marker's answer is
        // `F`, so a wrapper type smuggled into any of these would fail to
        // compile rather than fail at run time.
        let counted: fn(u64) -> u64 =
            offload::<Accelerator, arch::Npu, _>(COUNTED);
        let constant: fn() -> u32 =
            offload::<Accelerator, arch::Npu, _>(CONSTANT);
        let contract: fn(&[f32], &[f32], &mut [f32]) -> Option<()> =
            offload::<Accelerator, arch::Npu, _>(CONTRACT);
        let projection: fn(u64) -> Ready =
            offload::<Accelerator, arch::Npu, _>(PROJECTION);

        assert!(
            fn_addr_eq(counted, COUNTED),
            "the marker answered some callable other than the scalar body",
        );
        assert!(
            fn_addr_eq(constant, CONSTANT),
            "the marker answered some callable other than the nullary body",
        );
        assert!(
            fn_addr_eq(contract, CONTRACT),
            "the marker answered some callable other than the borrowing body",
        );
        assert!(
            fn_addr_eq(projection, PROJECTION),
            "the marker answered some callable other than the future body",
        );
        assert_eq!(constant(), CONSTANT());
    }

    /// The answered callable is accepted wherever the wrapped one is, and
    /// computes what the wrapped one computes.
    ///
    /// The answer is handed to a parameter spelled at the body's own type,
    /// which is the compatibility half, and both are then run on the same
    /// input, which is the transparency half.
    #[test]
    fn the_answer_stands_wherever_the_wrapped_body_stands() {
        let offloaded: fn(u64) -> u64 =
            offload::<Accelerator, arch::Npu, _>(COUNTED);

        assert_eq!(apply(offloaded, 19), apply(COUNTED, 19));
        assert_eq!(apply(offloaded, 19), 57);
        assert_eq!(offloaded(u64::MAX), COUNTED(u64::MAX));
    }

    /// The answered callable writes through a borrowed output exactly as the
    /// wrapped one does, and refuses exactly where the wrapped one refuses.
    ///
    /// A body that only answers a value could be replaced by a cached answer
    /// and still pass. This one is checked on what it wrote and on the shape
    /// it declines, so the effect is compared and not only the result.
    #[test]
    fn the_answer_writes_what_the_wrapped_body_writes() {
        let offloaded: fn(&[f32], &[f32], &mut [f32]) -> Option<()> =
            offload::<Accelerator, arch::Npu, _>(CONTRACT);
        let weights = [1.5_f32, 2.0, -0.5];
        let inputs = [2.0_f32, 4.0, 8.0];
        let mut direct = [0.0_f32];
        let mut through = [0.0_f32];

        assert_eq!(CONTRACT(&weights, &inputs, &mut direct), Some(()));
        assert_eq!(offloaded(&weights, &inputs, &mut through), Some(()));
        assert_eq!(through, direct);
        assert_eq!(through[0], 7.0);
        assert_eq!(offloaded(&weights, &inputs[..2], &mut through), None);
        assert_eq!(through[0], 7.0);
    }

    /// One call through the answered callable runs the wrapped body once.
    ///
    /// This is what says the marker is a request and not a wrapper. A wrapper
    /// that ran the body and then ran it again on a fallback path, or one that
    /// ran a substitute first, would show a count other than one, and no
    /// comparison of answers could see either.
    #[test]
    fn runs_the_wrapped_body_exactly_once_for_one_call() {
        let offloaded: fn(u64) -> u64 =
            offload::<Accelerator, arch::Npu, _>(COUNTED);
        let before = CALLS.load(Ordering::Relaxed);

        assert_eq!(offloaded(7), 21);

        let after = CALLS.load(Ordering::Relaxed);
        assert_eq!(after.wrapping_sub(before), 1);
    }

    /// What the guest asked for does not reach the answer.
    ///
    /// The same body is requested onto two different architectures and then
    /// called unrequested, and all three answers are one value from one
    /// address. A guest's request is therefore unable to change what its own
    /// code computes, which is what lets a host ignore a request it does not
    /// believe and still run the guest correctly. This speaks about the value
    /// and not about the time: a host that honors a request may well be
    /// faster, and nothing here measures that.
    #[test]
    fn a_false_request_cannot_change_an_answer() {
        let onto_npu: fn(u64) -> u64 =
            offload::<Accelerator, arch::Npu, _>(COUNTED);
        let onto_gpu: fn(u64) -> u64 =
            offload::<Accelerator, arch::Gpu, _>(COUNTED);
        let twice: fn(u64) -> u64 =
            offload::<Accelerator, arch::Npu, _>(onto_gpu);

        assert!(fn_addr_eq(onto_npu, COUNTED));
        assert!(fn_addr_eq(onto_gpu, COUNTED));
        assert!(fn_addr_eq(twice, COUNTED));
        assert_eq!(onto_npu(11), COUNTED(11));
        assert_eq!(onto_gpu(11), COUNTED(11));
        assert_eq!(twice(11), COUNTED(11));
    }

    /// The call site the owner wrote, run end to end.
    ///
    /// `offload::<Accelerator, arch::Npu, _>(f)(inputs).await`.
    /// The await is performed by hand against a waker that
    /// does nothing, because the body answers a finished future and this test
    /// is about the marker rather than about an executor.
    #[test]
    fn awaits_the_answered_callable_in_the_shape_a_guest_writes() {
        let mut outputs = offload::<Accelerator, arch::Npu, _>(PROJECTION)(41);
        let mut context = Context::from_waker(Waker::noop());
        let answer = match Pin::new(&mut outputs).poll(&mut context) {
            Poll::Ready(value) => Some(value),
            Poll::Pending => None,
        };

        assert_eq!(answer, Some(42));
    }
}
