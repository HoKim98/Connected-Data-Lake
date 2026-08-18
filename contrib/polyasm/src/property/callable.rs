use core::{
    cmp::Ordering,
    marker::{Destruct, PhantomData},
};

use super::{
    Always, Architecture, ClockDelta, ClockEq, ClockOrd, ClockSchedule,
    CompilerEvidence, CompilerStaticClockEvidence, Proof, StaticClock,
    StaticClockArchitecture, StaticClockProof, compare_schedules,
};

/// A runtime observation of `ticks / clock_hz` seconds.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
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

const impl<
    Lhs,
    Rhs,
    LhsArch,
    RhsArch,
    const LHS_CYCLES: u64,
    const RHS_CYCLES: u64,
> ClockEq<StaticCallable<Rhs, RhsArch, RHS_CYCLES>>
    for StaticCallable<Lhs, LhsArch, LHS_CYCLES>
where
    LhsArch: StaticClockArchitecture,
    RhsArch: StaticClockArchitecture,
{
    type LhsArch = LhsArch;
    type RhsArch = RhsArch;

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

const impl<
    Lhs,
    Rhs,
    LhsArch,
    RhsArch,
    const LHS_CYCLES: u64,
    const RHS_CYCLES: u64,
> ClockOrd<StaticCallable<Rhs, RhsArch, RHS_CYCLES>>
    for StaticCallable<Lhs, LhsArch, LHS_CYCLES>
where
    LhsArch: StaticClockArchitecture,
    RhsArch: StaticClockArchitecture,
{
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

/// Invokes only the faster statically verified function or closure.
///
/// All schedule inputs are const generics. After monomorphization the branch
/// is constant and the slower call edge is removed before backend lowering.
/// Equal schedules deterministically select the left callable.
#[inline(always)]
pub fn invoke_static_faster<
    Lhs,
    Rhs,
    LhsArch,
    RhsArch,
    Output,
    const LHS_CYCLES: u64,
    const RHS_CYCLES: u64,
>(
    lhs: StaticCallable<Lhs, LhsArch, LHS_CYCLES>,
    rhs: StaticCallable<Rhs, RhsArch, RHS_CYCLES>,
) -> Option<Output>
where
    Lhs: FnOnce() -> Output,
    Rhs: FnOnce() -> Output,
    LhsArch: StaticClockArchitecture,
    RhsArch: StaticClockArchitecture,
{
    let lhs_schedule = ClockSchedule::new(LHS_CYCLES, LhsArch::CLOCK_HZ)?;
    let rhs_schedule = ClockSchedule::new(RHS_CYCLES, RhsArch::CLOCK_HZ)?;
    let lhs_is_faster = matches!(
        compare_schedules(lhs_schedule, rhs_schedule)?.0,
        Ordering::Less | Ordering::Equal
    );
    if lhs_is_faster {
        Some((lhs.function)())
    } else {
        Some((rhs.function)())
    }
}

/// Invokes only the faster compiler-proven static function or closure.
///
/// Unlike [`invoke_static_faster`], this form cannot return `None`: its
/// [`StaticCallable`] inputs already carry compiler-validated, non-zero clock
/// schedules. The PolyASM target recognizes this call before scalar lowering
/// and emits one direct call edge to the faster body. The slower body is not
/// reachable from the resulting bytecode function.
#[inline(always)]
#[cfg_attr(
    target_abi = "polyasm",
    rustc_diagnostic_item = "polyasm_invoke_static_faster"
)]
pub fn invoke_static_faster_proven<
    Lhs,
    Rhs,
    LhsArch,
    RhsArch,
    Output,
    const LHS_CYCLES: u64,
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
/// call edge is removed during monomorphization without constructing runtime
/// evidence wrappers.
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
    const LHS_CYCLES: u64,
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
/// the selected body. An ordinary Rust target has no authoritative normalized
/// timing graph, so reaching this marker there panics instead of guessing.
#[inline(never)]
#[cfg_attr(
    target_abi = "polyasm",
    rustc_diagnostic_item = "polyasm_invoke_static_faster_on"
)]
pub fn invoke_static_faster_on<Lhs, Rhs, Arch, Output>(
    _lhs: Lhs,
    _rhs: Rhs,
) -> Output
where
    Lhs: FnOnce() -> Output + Always<StaticClock, Arch>,
    Rhs: FnOnce() -> Output + Always<StaticClock, Arch>,
    Arch: Architecture,
{
    #[cfg(target_abi = "polyasm")]
    loop {}
    #[cfg(not(target_abi = "polyasm"))]
    panic!(
        "invoke_static_faster_on requires compiler-owned PolyASM timing selection"
    )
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
    const LHS_CYCLES: u64,
    const LHS_CLOCK_HZ: u64,
    const RHS_CYCLES: u64,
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
    const LHS_CYCLES: u64,
    const LHS_CLOCK_HZ: u64,
    const RHS_CYCLES: u64,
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

    use super::*;
    use crate::property::{Architecture, Proof, StaticClock, arch};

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

    const fn fast_value() -> u32 {
        42
    }

    const fn slow_value() -> u32 {
        7
    }

    // SAFETY: This test-only witness reaches the ordinary-host marker body to
    // prove that it fails closed instead of selecting either function.
    unsafe impl CompilerEvidence<StaticClock, arch::Host> for fn() -> u32 {}

    const FAST_CALLABLE: StaticCallable<
        fn() -> u32,
        arch::IntelAgilexAt300Mhz,
        3,
    > = StaticCallable {
        function: fast_value as fn() -> u32,
        proof: proof(3, 300_000_000),
        architecture: PhantomData,
    };
    const SLOW_CALLABLE: StaticCallable<
        fn() -> u32,
        arch::XilinxZynq7000At100Mhz,
        3,
    > = StaticCallable {
        function: slow_value as fn() -> u32,
        proof: proof(3, 100_000_000),
        architecture: PhantomData,
    };
    const CALLABLE_ORDERING: Option<Ordering> =
        FAST_CALLABLE.clock_cmp(&SLOW_CALLABLE);
    const CALLABLE_DELTA: Option<ClockDelta> =
        FAST_CALLABLE.clock_delta(&SLOW_CALLABLE);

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

    #[test]
    fn compares_always_static_callables_through_const_traits() {
        assert_eq!(CALLABLE_ORDERING, Some(Ordering::Less));
        assert_eq!(CALLABLE_DELTA.unwrap().numerator(), 1);
        assert_eq!(CALLABLE_DELTA.unwrap().denominator(), 50_000_000);
    }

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
        assert_eq!(invoke_static_faster(fast, slow), Some(42));
        assert_eq!(fast_calls.get(), 1);
        assert_eq!(slow_calls.get(), 0);
    }

    #[test]
    fn proven_static_selection_returns_the_faster_output_directly() {
        let fast = unsafe {
            bind_static_clock_unchecked::<_, arch::IntelAgilexAt300Mhz, 3>(
                || 42,
                proof(3, 300_000_000),
            )
        }
        .unwrap();
        let slow = unsafe {
            bind_static_clock_unchecked::<_, arch::XilinxZynq7000At100Mhz, 3>(
                || 7,
                proof(3, 100_000_000),
            )
        }
        .unwrap();
        assert_eq!(invoke_static_faster_proven(fast, slow), 42);
    }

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
        assert_eq!(invoke_static_faster(left, right), Some(42));
        assert_eq!(left_calls.get(), 0);
        assert_eq!(right_calls.get(), 1);
    }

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
