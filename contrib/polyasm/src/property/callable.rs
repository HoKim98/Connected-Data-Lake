use core::{
    cmp::Ordering,
    marker::{Destruct, PhantomData},
};

use crate::property::{
    Always, Architecture, ClockDelta, ClockEq, ClockOrd, ClockSchedule,
    CompilerEvidence, CompilerStaticClockEvidence, Proof, StaticClock,
    StaticClockArchitecture, StaticClockProof, compare_schedules,
};

/// A runtime observation of `ticks / clock_hz` seconds.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct TickSample {
    clock_hz: u64,
    ticks: u64,
}

impl TickSample {
    /// Creates a runtime tick sample for a non-zero clock rate.
    #[inline]
    pub const fn new(ticks: u64, clock_hz: u64) -> Option<Self> {
        if clock_hz == 0 {
            None
        } else {
            Some(Self { clock_hz, ticks })
        }
    }

    /// Returns the observed clock rate.
    #[inline]
    pub const fn clock_hz(&self) -> u64 {
        self.clock_hz
    }

    /// Returns the observed tick count.
    #[inline]
    pub const fn ticks(&self) -> u64 {
        self.ticks
    }
}

/// A function or closure paired with a runtime tick observation.
pub struct RuntimeCallable<F> {
    function: F,
    sample: TickSample,
}

impl<F> RuntimeCallable<F> {
    /// Attaches a runtime tick observation to a function or closure.
    #[inline]
    pub const fn new(function: F, sample: TickSample) -> Self {
        Self { function, sample }
    }

    /// Returns the runtime tick observation.
    #[inline]
    pub const fn sample(&self) -> TickSample {
        self.sample
    }
}

/// A function or closure carrying verified static-clock evidence.
#[cfg_attr(
    target_abi = "polyasm",
    rustc_diagnostic_item = "polyasm_static_callable"
)]
pub struct StaticCallable<F, Arch, const CYCLES: u64>
where
    Arch: StaticClockArchitecture,
{
    function: F,
    proof: StaticClockProof<Arch>,
    architecture: PhantomData<Arch>,
}

// SAFETY: `StaticCallable` can only be constructed by binding matching static
// clock evidence to its callable at the compiler trust boundary.
unsafe impl<F, Arch, const CYCLES: u64> CompilerEvidence<StaticClock, Arch>
    for StaticCallable<F, Arch, CYCLES>
where
    Arch: StaticClockArchitecture,
{
}

impl<F, Arch, const CYCLES: u64> StaticCallable<F, Arch, CYCLES>
where
    Arch: StaticClockArchitecture,
{
    /// Builds a callable from evidence the compiler already issued.
    ///
    /// `pub(super)` and not public: the only legitimate caller is the binding
    /// path that holds a `CompilerStaticClockEvidence` obligation, and a
    /// public constructor would let anyone attach any schedule to any body
    /// -- which is precisely what the whole type exists to prevent.
    ///
    /// The schedule is rebuilt from `CYCLES` and the architecture's registered
    /// clock rather than accepted as a parameter, so the two halves cannot
    /// disagree. A zero frequency is `unreachable!` rather than an error
    /// because the clock came from a sealed board record: reaching it would
    /// mean the ABI data itself is wrong, which no caller could repair.
    pub(super) fn from_compiler(function: F) -> Self {
        let Some(schedule) = ClockSchedule::new(CYCLES, Arch::CLOCK_HZ) else {
            unreachable!(
                "compiler evidence never permits a zero-frequency static clock"
            )
        };
        // SAFETY: This constructor is private to the compiler-bound marker
        // whose lang-item obligations prove this exact callable and schedule.
        let property = unsafe { Proof::<StaticClock, Arch>::new_unchecked() };
        // SAFETY: Both values are created together from the exact const
        // schedule accepted by `CompilerStaticClockEvidence`.
        let proof =
            unsafe { StaticClockProof::new_unchecked(property, schedule) };
        Self {
            function,
            proof,
            architecture: PhantomData,
        }
    }

    /// Returns the attached verified static-clock evidence.
    #[inline]
    pub const fn proof(&self) -> &StaticClockProof<Arch> {
        &self.proof
    }
}

/// Two verified callables compare equal when their bodies take the same wall
/// time.
///
/// Both the callable types and the architectures are free, so a closure proven
/// on an Agilex board can be compared against one proven on a Zynq -- which is
/// the comparison a placement actually makes. The cycle counts differ as const
/// parameters, so two callables with different counts are different types and
/// the comparison still has to go through the schedules.
const impl<
    Lhs,
    Rhs,
    LhsArch,
    RhsArch,
    /// The left body's proven cycle count, part of its type so that
    /// understating it is not something a caller can do at a call site.
    const LHS_CYCLES: u64,
    /// The right body's proven cycle count.
    const RHS_CYCLES: u64,
> ClockEq<StaticCallable<Rhs, RhsArch, RHS_CYCLES>>
    for StaticCallable<Lhs, LhsArch, LHS_CYCLES>
where
    LhsArch: StaticClockArchitecture,
    RhsArch: StaticClockArchitecture,
{
    /// The architecture the left body was proven on, carried so a caller can
    /// name which side of a comparison came from which board.
    type LhsArch = LhsArch;

    /// The architecture the right body was proven on.
    type RhsArch = RhsArch;

    /// Compares the attached schedules rather than the cycle counts.
    ///
    /// Two callables can carry the same `CYCLES` and still take different
    /// times, or different counts and take the same, so the const
    /// parameters are never the thing compared. `None` on overflow rather
    /// than a guess.
    #[inline]
    fn clock_eq(
        &self,
        rhs: &StaticCallable<Rhs, RhsArch, RHS_CYCLES>,
    ) -> Option<bool> {
        match compare_schedules(self.proof.schedule(), rhs.proof.schedule()) {
            Some((ordering, _)) => Some(matches!(ordering, Ordering::Equal)),
            None => None,
        }
    }
}

/// Verified callables order by the wall time of their bodies, across boards.
///
/// This is the ordering `invoke_static_faster_proven` acts on, which is why it
/// is a `const impl`: the branch has to settle at compile time so the slower
/// body is never even reached.
const impl<
    Lhs,
    Rhs,
    LhsArch,
    RhsArch,
    /// The left body's proven cycle count.
    const LHS_CYCLES: u64,
    /// The right body's proven cycle count.
    const RHS_CYCLES: u64,
> ClockOrd<StaticCallable<Rhs, RhsArch, RHS_CYCLES>>
    for StaticCallable<Lhs, LhsArch, LHS_CYCLES>
where
    LhsArch: StaticClockArchitecture,
    RhsArch: StaticClockArchitecture,
{
    /// `Less` means the left body finishes sooner, because what is ordered is
    /// elapsed time and not speed.
    #[inline]
    fn clock_cmp(
        &self,
        rhs: &StaticCallable<Rhs, RhsArch, RHS_CYCLES>,
    ) -> Option<Ordering> {
        match compare_schedules(self.proof.schedule(), rhs.proof.schedule()) {
            Some((ordering, _)) => Some(ordering),
            None => None,
        }
    }

    /// The exact difference between the two bodies, as a reduced fraction, so a
    /// caller can report how much a placement decision is worth rather than
    /// only which side won.
    #[inline]
    fn clock_delta(
        &self,
        rhs: &StaticCallable<Rhs, RhsArch, RHS_CYCLES>,
    ) -> Option<ClockDelta> {
        match compare_schedules(self.proof.schedule(), rhs.proof.schedule()) {
            Some((_, delta)) => Some(delta),
            None => None,
        }
    }
}

/// Binds compiler-produced evidence to the callable that was analyzed.
///
/// The type-level schedule must exactly match the verified value, preventing
/// a caller from selecting a faster path by merely understating its ticks.
///
/// # Safety
///
/// `proof` must have been produced by analyzing this exact function or
/// closure body. It must not be moved between callables, even when their
/// signatures or schedules happen to match. This boundary is unsafe because
/// Rust cannot name the compiler graph identity in a stable source type.
///
/// ```compile_fail
/// use polyasm::property::{
///     ClockSchedule, Proof, StaticClock, StaticClockProof, arch,
///     bind_static_clock_unchecked,
/// };

/// let schedule = ClockSchedule::new(3, 300_000_000).unwrap();

/// let property = unsafe {
///     Proof::<StaticClock, arch::IntelAgilexAt300Mhz>::new_unchecked()
/// };

/// let proof = unsafe {
///     StaticClockProof::new_unchecked(property, schedule)
/// };

/// // Compiler evidence cannot be attached to a callable through safe code.
/// let _ = bind_static_clock_unchecked::<_, arch::IntelAgilexAt300Mhz, 3>(
///     || 42,
///     proof,
/// );

/// ```
#[inline(always)]
pub const unsafe fn bind_static_clock_unchecked<F, Arch, const CYCLES: u64>(
    function: F,
    proof: StaticClockProof<Arch>,
) -> Option<StaticCallable<F, Arch, CYCLES>>
where
    Arch: StaticClockArchitecture,
    F: [const] Destruct,
{
    let schedule = proof.schedule();
    if schedule.cycles() != CYCLES || schedule.clock_hz() != Arch::CLOCK_HZ {
        return None;
    }
    Some(StaticCallable {
        function,
        proof,
        architecture: PhantomData,
    })
}

/// Invokes only the faster runtime-observed function or closure.
///
/// Equal observations deterministically select the left callable.
#[inline]
pub fn invoke_runtime_faster<Lhs, Rhs, Output>(
    lhs: RuntimeCallable<Lhs>,
    rhs: RuntimeCallable<Rhs>,
) -> Option<Output>
where
    Lhs: FnOnce() -> Output,
    Rhs: FnOnce() -> Output,
{
    match runtime_tick_cmp(lhs.sample, rhs.sample)? {
        Ordering::Less | Ordering::Equal => Some((lhs.function)()),
        Ordering::Greater => Some((rhs.function)()),
    }
}

/// Invokes only the faster compiler-proven static function or closure.
///
/// This form cannot fail: its [`StaticCallable`] inputs already carry
/// compiler-validated, non-zero clock schedules, so the `const` comparison
/// below is total. That block only fixes the answer; the elimination itself
/// belongs to the compiler, which recognizes this diagnostic item before
/// scalar lowering, never walks this body, and roots only the selected
/// callable. The slower body is proven and then never lowered, so the
/// artifact holds no record of it. Equal schedules select the left callable.
///
/// A comparison of two `Always<StaticClock>` callables is expressible only
/// through this marker, [`invoke_static_faster_exact`] or
/// [`invoke_static_faster_on`]. An ordinary Rust branch over the same
/// schedules would leave both bodies reachable: the `const` condition alone
/// is folded by a MIR pass that does not run at `mir-opt-level` 0, so an
/// unoptimized build would still collect and lower the rejected callable.
#[cfg_attr(
    target_abi = "polyasm",
    rustc_diagnostic_item = "polyasm_invoke_static_faster"
)]
#[inline(always)]
pub fn invoke_static_faster_proven<
    Lhs,
    Rhs,
    LhsArch,
    RhsArch,
    Output,
    /// The left callable's proven cycle count, taken from its type so the
    /// selection below can be decided in a `const` block.
    const LHS_CYCLES: u64,
    /// The right callable's proven cycle count.
    const RHS_CYCLES: u64,
>(
    lhs: StaticCallable<Lhs, LhsArch, LHS_CYCLES>,
    rhs: StaticCallable<Rhs, RhsArch, RHS_CYCLES>,
) -> Output
where
    Lhs: FnOnce() -> Output,
    Rhs: FnOnce() -> Output,
    LhsArch: StaticClockArchitecture,
    RhsArch: StaticClockArchitecture,
{
    let lhs_is_faster = const {
        let Some(lhs_schedule) =
            ClockSchedule::new(LHS_CYCLES, LhsArch::CLOCK_HZ)
        else {
            panic!(
                "StaticCallable cannot carry a zero-frequency clock schedule"
            )
        };
        let Some(rhs_schedule) =
            ClockSchedule::new(RHS_CYCLES, RhsArch::CLOCK_HZ)
        else {
            panic!(
                "StaticCallable cannot carry a zero-frequency clock schedule"
            )
        };
        let Some((ordering, _)) = compare_schedules(lhs_schedule, rhs_schedule)
        else {
            panic!("registered static-clock schedules are exact")
        };
        matches!(ordering, Ordering::Less | Ordering::Equal)
    };
    if lhs_is_faster {
        (lhs.function)()
    } else {
        (rhs.function)()
    }
}

/// Invokes the faster of two callables with compiler-issued exact schedules.
///
/// The callable types themselves carry both `Always<StaticClock, Arch>` and
/// exact cycle evidence. All timing inputs are const generics, so the slower
/// callable is dropped during monomorphization, without constructing runtime
/// evidence wrappers and without reaching code generation at all.
#[cfg_attr(target_abi = "polyasm", inline(never))]
#[cfg_attr(not(target_abi = "polyasm"), inline(always))]
#[cfg_attr(
    target_abi = "polyasm",
    rustc_diagnostic_item = "polyasm_invoke_static_faster_exact"
)]
pub fn invoke_static_faster_exact<
    Lhs,
    Rhs,
    LhsArch,
    RhsArch,
    Output,
    /// The left body's cycle count, which the `CompilerStaticClockEvidence`
    /// bound requires to match the analyzed schedule exactly.
    const LHS_CYCLES: u64,
    /// The right body's cycle count, bound to its evidence the same way.
    const RHS_CYCLES: u64,
>(
    lhs: Lhs,
    rhs: Rhs,
) -> Output
where
    Lhs: FnOnce() -> Output
        + Always<StaticClock, LhsArch>
        + CompilerStaticClockEvidence<LhsArch, LHS_CYCLES>,
    Rhs: FnOnce() -> Output
        + Always<StaticClock, RhsArch>
        + CompilerStaticClockEvidence<RhsArch, RHS_CYCLES>,
    LhsArch: StaticClockArchitecture,
    RhsArch: StaticClockArchitecture,
{
    let lhs_is_faster = const {
        let Some(lhs_schedule) =
            ClockSchedule::new(LHS_CYCLES, LhsArch::CLOCK_HZ)
        else {
            panic!("compiler evidence cannot carry a zero-frequency clock")
        };
        let Some(rhs_schedule) =
            ClockSchedule::new(RHS_CYCLES, RhsArch::CLOCK_HZ)
        else {
            panic!("compiler evidence cannot carry a zero-frequency clock")
        };
        let Some((ordering, _)) = compare_schedules(lhs_schedule, rhs_schedule)
        else {
            panic!("registered static-clock schedules are exact")
        };
        matches!(ordering, Ordering::Less | Ordering::Equal)
    };
    if lhs_is_faster { lhs() } else { rhs() }
}

/// Invokes the statically faster callable on one compiler-known architecture.
///
/// This is the architecture-relative counterpart of
/// [`invoke_static_faster_exact`]. Both operands must be concrete function
/// items or closures with a unit environment. On a registered FPGA board the
/// compiler applies that board's immutable timing table. On a virtual
/// architecture such as [`super::arch::Current`], it selects a callable only
/// when all normalized instruction-class counts dominate the other profile.
/// A device-dependent crossed profile is a compilation error; use
/// [`invoke_runtime_faster`] when runtime placement must decide it.
///
/// The PolyASM compiler erases this marker and emits one direct call edge to
/// the selected body; the rejected body is never lowered. An ordinary Rust
/// target has no authoritative normalized timing graph, so reaching this
/// marker there panics instead of guessing.
#[cfg_attr(
    target_abi = "polyasm",
    rustc_diagnostic_item = "polyasm_invoke_static_faster_on"
)]
#[inline(never)]
pub fn invoke_static_faster_on<Lhs, Rhs, Arch, Output>(
    _lhs: Lhs,
    _rhs: Rhs,
) -> Output
where
    Lhs: FnOnce() -> Output + Always<StaticClock, Arch>,
    Rhs: FnOnce() -> Output + Always<StaticClock, Arch>,
    Arch: Architecture,
{
    cfg_select! {
        target_abi = "polyasm" => {
            loop {}
        },
        _ => {
            panic!(
                "invoke_static_faster_on requires compiler-owned PolyASM timing selection"
            )
        }
    }
}

/// Compares two runtime tick observations without rounding.
#[inline]
pub const fn runtime_tick_cmp(
    lhs: TickSample,
    rhs: TickSample,
) -> Option<Ordering> {
    let lhs = match ClockSchedule::new(lhs.ticks, lhs.clock_hz) {
        Some(schedule) => schedule,
        None => return None,
    };
    let rhs = match ClockSchedule::new(rhs.ticks, rhs.clock_hz) {
        Some(schedule) => schedule,
        None => return None,
    };
    match compare_schedules(lhs, rhs) {
        Some((ordering, _)) => Some(ordering),
        None => None,
    }
}

/// Tests two runtime tick observations for exact elapsed-time equality.
#[inline]
pub const fn runtime_tick_eq(lhs: TickSample, rhs: TickSample) -> Option<bool> {
    match runtime_tick_cmp(lhs, rhs) {
        Some(ordering) => Some(matches!(ordering, Ordering::Equal)),
        None => None,
    }
}

/// Compares two const schedules without rounding.
#[inline]
pub const fn static_tick_cmp<
    /// The left schedule's cycle count.
    const LHS_CYCLES: u64,
    /// The left schedule's clock. Passed separately from the cycles because
    /// this entry point takes a bare schedule rather than a proof, so
    /// there is no architecture to read the rate from.
    const LHS_CLOCK_HZ: u64,
    /// The right schedule's cycle count.
    const RHS_CYCLES: u64,
    /// The right schedule's clock.
    const RHS_CLOCK_HZ: u64,
>() -> Option<Ordering> {
    let lhs = match ClockSchedule::new(LHS_CYCLES, LHS_CLOCK_HZ) {
        Some(schedule) => schedule,
        None => return None,
    };
    let rhs = match ClockSchedule::new(RHS_CYCLES, RHS_CLOCK_HZ) {
        Some(schedule) => schedule,
        None => return None,
    };
    match compare_schedules(lhs, rhs) {
        Some((ordering, _)) => Some(ordering),
        None => None,
    }
}

/// Tests two const schedules for exact elapsed-time equality.
#[inline]
pub const fn static_tick_eq<
    /// The left schedule's cycle count.
    const LHS_CYCLES: u64,
    /// The left schedule's clock.
    const LHS_CLOCK_HZ: u64,
    /// The right schedule's cycle count.
    const RHS_CYCLES: u64,
    /// The right schedule's clock.
    const RHS_CLOCK_HZ: u64,
>() -> Option<bool> {
    match static_tick_cmp::<LHS_CYCLES, LHS_CLOCK_HZ, RHS_CYCLES, RHS_CLOCK_HZ>(
    ) {
        Some(ordering) => Some(matches!(ordering, Ordering::Equal)),
        None => None,
    }
}

#[cfg(test)]
mod tests {
    use core::{cell::Cell, cmp::Ordering};

    use crate::property::{Architecture, Proof, StaticClock, arch};

    use super::*;

    /// Builds a schedule proof from literal cycles and hertz, for tests only.
    ///
    /// `const` so the callables below can be built at compile time. It panics
    /// rather than answering `None`: a fixture with an invalid clock should
    /// fail to compile rather than become a proof nobody checked.
    const fn proof<Arch: Architecture>(
        cycles: u64,
        clock_hz: u64,
    ) -> StaticClockProof<Arch> {
        let schedule = match ClockSchedule::new(cycles, clock_hz) {
            Some(schedule) => schedule,
            None => panic!("invalid test schedule"),
        };
        // SAFETY: Test evidence represents the literal schedule above.
        let proof = unsafe { Proof::<StaticClock, Arch>::new_unchecked() };
        // SAFETY: Both values describe the same literal test schedule.
        unsafe { StaticClockProof::new_unchecked(proof, schedule) }
    }

    /// The body attached to the faster proof. It answers a distinctive value so
    /// a selection test can tell which body ran from the result alone,
    /// without needing the call counters.
    const fn fast_value() -> u32 {
        42
    }

    /// The body attached to the slower proof, answering a different value for
    /// the same reason.
    const fn slow_value() -> u32 {
        7
    }

    // SAFETY: This test-only witness reaches the ordinary-host marker body to
    // prove that it fails closed instead of selecting either function.
    unsafe impl CompilerEvidence<StaticClock, arch::Host> for fn() -> u32 {}

    /// Three cycles at 300 MHz, so ten nanoseconds.
    ///
    /// Built through the struct literal rather than through `from_compiler`,
    /// because that constructor is reserved for real compiler evidence and a
    /// test has none. Same cycle count as [`SLOW_CALLABLE`] at a different
    /// clock, which is the case a comparison on cycles alone would get
    /// wrong.
    const FAST_CALLABLE: StaticCallable<
        fn() -> u32,
        arch::IntelAgilexAt300Mhz,
        3,
    > = StaticCallable {
        function: fast_value as fn() -> u32,
        proof: proof(3, 300_000_000),
        architecture: PhantomData,
    };

    /// Three cycles at 100 MHz, thirty nanoseconds, and on a different board --
    /// so the comparison has to hold with the two architectures differing.
    const SLOW_CALLABLE: StaticCallable<
        fn() -> u32,
        arch::XilinxZynq7000At100Mhz,
        3,
    > = StaticCallable {
        function: slow_value as fn() -> u32,
        proof: proof(3, 100_000_000),
        architecture: PhantomData,
    };

    /// Evaluated at compile time. That this is a `const` is the assertion: an
    /// ordering that could not settle during const evaluation would fail to
    /// build rather than fail a test.
    const CALLABLE_ORDERING: Option<Ordering> =
        FAST_CALLABLE.clock_cmp(&SLOW_CALLABLE);

    /// The exact difference between the two callables, settled at compile time
    /// and reduced -- twenty nanoseconds, spelled as one over fifty
    /// million.
    const CALLABLE_DELTA: Option<ClockDelta> =
        FAST_CALLABLE.clock_delta(&SLOW_CALLABLE);

    /// The const and the runtime comparison paths must agree about the same
    /// pair of schedules; they share `compare_schedules` but reach it
    /// through different entry points, and only a test holds the two
    /// together.
    #[test]
    fn compares_const_and_runtime_function_ticks() {
        assert_eq!(
            static_tick_cmp::<3, 300_000_000, 3, 200_000_000>(),
            Some(Ordering::Less)
        );
        assert_eq!(
            static_tick_eq::<3, 300_000_000, 1, 100_000_000>(),
            Some(true)
        );
        let lhs = TickSample::new(3, 300_000_000).unwrap();
        let rhs = TickSample::new(3, 200_000_000).unwrap();
        assert_eq!(runtime_tick_cmp(lhs, rhs), Some(Ordering::Less));
        assert_eq!(runtime_tick_eq(lhs, rhs), Some(false));
    }

    /// Reads back values computed at compile time, so the test body only checks
    /// them: were the trait comparison unable to run in const evaluation this
    /// file would not build. The delta is asserted as an exact reduced
    /// fraction because that is what rounding would destroy.
    #[test]
    fn compares_always_static_callables_through_const_traits() {
        assert_eq!(CALLABLE_ORDERING, Some(Ordering::Less));
        assert_eq!(CALLABLE_DELTA.unwrap().numerator(), 1);
        assert_eq!(CALLABLE_DELTA.unwrap().denominator(), 50_000_000);
    }

    /// The whole point of a compile-time selection is that the losing body
    /// never runs. Counting calls is the only way to see that: a test that
    /// checked only the returned value would pass just as well if both
    /// closures had been invoked and one result discarded.
    #[test]
    fn static_selection_never_invokes_the_slower_closure() {
        let fast_calls = Cell::new(0_u32);
        let slow_calls = Cell::new(0_u32);
        // SAFETY: Each proof describes the closure body it is attached to.
        let fast = unsafe {
            bind_static_clock_unchecked::<_, arch::IntelAgilexAt300Mhz, 3>(
                || {
                    fast_calls.set(fast_calls.get() + 1);
                    42
                },
                proof(3, 300_000_000),
            )
        }
        .unwrap();
        // SAFETY: Each proof describes the closure body it is attached to.
        let slow = unsafe {
            bind_static_clock_unchecked::<_, arch::XilinxZynq7000At100Mhz, 3>(
                || {
                    slow_calls.set(slow_calls.get() + 1);
                    7
                },
                proof(3, 100_000_000),
            )
        }
        .unwrap();
        assert_eq!(invoke_static_faster_proven(fast, slow), 42);
        assert_eq!(fast_calls.get(), 1);
        assert_eq!(slow_calls.get(), 0);
    }

    /// On a host without PolyASM's own timing, the selection must fail closed
    /// rather than pick a side. A guess here would be a placement decision made
    /// with no evidence behind it, which is worse than refusing -- so the panic
    /// is the specified behaviour and the test pins its message.
    #[test]
    #[should_panic(
        expected = "invoke_static_faster_on requires compiler-owned PolyASM timing selection"
    )]
    fn architecture_relative_selection_never_guesses_on_an_ordinary_host() {
        let _ = invoke_static_faster_on::<_, _, arch::Current, _>(
            fast_value as fn() -> u32,
            slow_value as fn() -> u32,
        );
    }

    /// Two counts one apart at `u64::MAX` make the cross-products overflow 64
    /// bits, which is exactly where a comparison done in `u64` would wrap
    /// and order the pair backwards. The `u128` scaling has to get it
    /// right, and the call counters prove the correct body ran rather than
    /// merely that the answer matched.
    #[test]
    fn static_selection_is_exact_when_cross_products_overflow_u64() {
        let left_calls = Cell::new(0_u32);
        let right_calls = Cell::new(0_u32);
        // SAFETY: Each proof describes the closure body it is attached to.
        let left = unsafe {
            bind_static_clock_unchecked::<
                _,
                arch::IntelAgilexAt300Mhz,
                { u64::MAX },
            >(
                || {
                    left_calls.set(left_calls.get() + 1);
                    7
                },
                proof(u64::MAX, 300_000_000),
            )
        }
        .unwrap();
        // SAFETY: Each proof describes the closure body it is attached to.
        let right = unsafe {
            bind_static_clock_unchecked::<
                _,
                arch::IntelAgilexAt300Mhz,
                { u64::MAX - 1 },
            >(
                || {
                    right_calls.set(right_calls.get() + 1);
                    42
                },
                proof(u64::MAX - 1, 300_000_000),
            )
        }
        .unwrap();
        assert_eq!(invoke_static_faster_proven(left, right), 42);
        assert_eq!(left_calls.get(), 0);
        assert_eq!(right_calls.get(), 1);
    }

    /// The runtime path selects on measured ticks rather than on a proof, and
    /// must reach the same kind of answer -- run one body, not both. Paired
    /// with the static selection test so the two paths cannot drift apart.
    #[test]
    fn runtime_selection_uses_observed_ticks() {
        let left_calls = Cell::new(0_u32);
        let right_calls = Cell::new(0_u32);
        let left = RuntimeCallable::new(
            || {
                left_calls.set(left_calls.get() + 1);
                7
            },
            TickSample::new(8, 100).unwrap(),
        );
        let right = RuntimeCallable::new(
            || {
                right_calls.set(right_calls.get() + 1);
                42
            },
            TickSample::new(3, 100).unwrap(),
        );
        assert_eq!(invoke_runtime_faster(left, right), Some(42));
        assert_eq!(left_calls.get(), 0);
        assert_eq!(right_calls.get(), 1);
    }

    /// A proof of three cycles bound at a type-level count of two must be
    /// refused.
    ///
    /// This is the attack the binding exists to stop: understating a cycle
    /// count would make a body win every comparison it should lose. The
    /// refusal is a `None` rather than a panic because a caller can handle
    /// it, and it happens at binding time rather than at comparison time so
    /// the forged value never reaches a schedule at all.
    #[test]
    fn binding_rejects_a_forged_type_level_schedule() {
        assert!(
            unsafe {
                // SAFETY: The proof describes this test closure; only the
                // deliberately forged type-level schedule is under test.
                bind_static_clock_unchecked::<_, arch::IntelAgilexAt300Mhz, 2>(
                    || 42,
                    proof(3, 300_000_000),
                )
            }
            .is_none()
        );
    }
}
