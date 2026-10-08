use core::{
    cmp::Ordering,
    marker::{Destruct, PhantomData},
    num::NonZeroU64,
};

use crate::property::{
    Always, Architecture, ClockDelta, ClockEq, ClockOrd, ClockSchedule,
    CompilerEvidence, CompilerStaticClockEvidence, Proof, StaticClock,
    StaticClockArchitecture, StaticClockProof, compare_schedules,
};
#[cfg(not(target_abi = "polyasm"))]
use crate::{
    error::{Error, ErrorKind},
    result::Result,
};

cfg_select! {
    target_abi = "polyasm" => {
        /// Spells what an architecture selection answers: the output itself,
        /// because compiler selection has already settled the side.
        macro_rules! architecture_selection_result {
            ($output:ty) => {
                $output
            };
        }
    },
    _ => {
        /// Spells what an architecture selection answers: a result, because
        /// a host build has no compiler selection to settle the side.
        macro_rules! architecture_selection_result {
            ($output:ty) => {
                Result<$output>
            };
        }
    },
}

/// A runtime observation of `ticks / clock_hz` seconds.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct TickSample {
    /// The observed clock rate.
    ///
    /// Non-zero in the type: a sample taken against a stopped clock measures
    /// no elapsed time, so it is not a sample.
    pub clock_hz: NonZeroU64,

    /// The observed tick count.
    pub ticks: u64,
}

/// A function or closure paired with a runtime tick observation.
pub struct RuntimeCallable<F> {
    /// The function or closure the observation was taken of.
    pub function: F,

    /// The observation.
    pub sample: TickSample,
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
    /// Builds a callable from evidence the compiler issued.
    ///
    /// `pub(super)` and not public: the only legitimate caller is the binding
    /// path that holds a `CompilerStaticClockEvidence` obligation, and a public
    /// constructor would let anyone attach any schedule to any body, which is
    /// precisely what the whole type exists to prevent.
    ///
    /// The schedule is rebuilt from `CYCLES` and the architecture's registered
    /// clock, and never accepted as a parameter, so the two halves cannot
    /// disagree. Both are constants, so the rebuilding happens where they are,
    /// at compile time: a board record with a zero clock stops the build that
    /// names it rather than reaching a caller who could not repair it.
    pub(super) fn from_compiler(function: F) -> Self {
        let schedule = const {
            match NonZeroU64::new(Arch::CLOCK_HZ) {
                Some(clock_hz) => ClockSchedule {
                    clock_hz,
                    cycles: CYCLES,
                },
                None => panic!(
                    "compiler evidence never permits a zero-frequency static clock"
                ),
            }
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
/// on an Agilex board can be compared against one proven on a Zynq, which is
/// the comparison a placement actually makes. The cycle counts differ as const
/// parameters, so two callables with different counts are different types and
/// the comparison still has to go through the schedules.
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
    /// The architecture the left body is proven on, carried so a caller can
    /// name which side of a comparison came from which board.
    type LhsArch = LhsArch;
    /// The architecture the right body is proven on.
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
    const LHS_CYCLES: u64,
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

/// Binds compiler-produced evidence to the callable that is analyzed.
///
/// The type-level schedule must exactly match the verified value, preventing
/// a caller from selecting a faster path by merely understating its ticks.
///
/// # Safety
///
/// `proof` must be produced by analyzing this exact function or
/// closure body. It must not be moved between callables, even when their
/// signatures or schedules happen to match. This boundary is unsafe because
/// Rust cannot name the compiler graph identity in a stable source type.
///
/// Compiler evidence reaches a callable through an `unsafe` call alone: a
/// call of this function outside an `unsafe` block stops the build with
/// `E0133`.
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
    if schedule.cycles != CYCLES || schedule.clock_hz.get() != Arch::CLOCK_HZ {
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
    let pair = TickPair {
        lhs: lhs.sample,
        rhs: rhs.sample,
    };
    match runtime_tick_cmp(pair)? {
        Ordering::Less | Ordering::Equal => Some((lhs.function)()),
        Ordering::Greater => Some((rhs.function)()),
    }
}

/// Invokes only the faster compiler-proven static function or closure.
///
/// This form cannot fail: its [`StaticCallable`] inputs carry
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
/// unoptimized build would still collect and lower the unselected callable.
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
        let Some(lhs_clock_hz) = NonZeroU64::new(LhsArch::CLOCK_HZ) else {
            panic!(
                "StaticCallable cannot carry a zero-frequency clock schedule"
            )
        };
        let lhs_schedule = ClockSchedule {
            clock_hz: lhs_clock_hz,
            cycles: LHS_CYCLES,
        };
        let Some(rhs_clock_hz) = NonZeroU64::new(RhsArch::CLOCK_HZ) else {
            panic!(
                "StaticCallable cannot carry a zero-frequency clock schedule"
            )
        };
        let rhs_schedule = ClockSchedule {
            clock_hz: rhs_clock_hz,
            cycles: RHS_CYCLES,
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
#[inline(always)]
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
        let Some(lhs_clock_hz) = NonZeroU64::new(LhsArch::CLOCK_HZ) else {
            panic!("compiler evidence cannot carry a zero-frequency clock")
        };
        let lhs_schedule = ClockSchedule {
            clock_hz: lhs_clock_hz,
            cycles: LHS_CYCLES,
        };
        let Some(rhs_clock_hz) = NonZeroU64::new(RhsArch::CLOCK_HZ) else {
            panic!("compiler evidence cannot carry a zero-frequency clock")
        };
        let rhs_schedule = ClockSchedule {
            clock_hz: rhs_clock_hz,
            cycles: RHS_CYCLES,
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
/// the selected body; the other body stays unlowered. An ordinary Rust
/// target has no authoritative normalized timing graph, so reaching this marker
/// there answers `InvalidProof` rather than guessing, the selection is the
/// compiler's to make, and a target that cannot make it says so.
///
/// On PolyASM this answers `Output`, because compiler selection has already
/// proved one side and replaces the marker with that direct call. On every
/// other target it answers [`Result<Output>`](Result) and stops with
/// `InvalidProof`, because the authoritative normalized timing graph lives in
/// the compiler alone.
#[cfg_attr(
    target_abi = "polyasm",
    rustc_diagnostic_item = "polyasm_invoke_static_faster_on"
)]
pub fn invoke_static_faster_on<Lhs, Rhs, Arch, Output>(
    _lhs: Lhs,
    _rhs: Rhs,
) -> architecture_selection_result!(Output)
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
            Err(Error::module(ErrorKind::InvalidProof))
        }
    }
}

/// The two runtime tick observations one comparison is asked about.
///
/// A struct and not two parameters because both are a [`TickSample`]: written
/// side by side they accept each other's value, the compiler has nothing to
/// check the order against, and the answer a comparison gives is the order.
/// Named sides make a swap a different sentence.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct TickPair {
    /// The observation the answer is given from the side of.
    pub lhs: TickSample,

    /// The observation it is compared against.
    pub rhs: TickSample,
}

/// Compares two runtime tick observations without rounding.
#[inline]
pub const fn runtime_tick_cmp(pair: TickPair) -> Option<Ordering> {
    let TickPair { lhs, rhs } = pair;
    let lhs = ClockSchedule {
        clock_hz: lhs.clock_hz,
        cycles: lhs.ticks,
    };
    let rhs = ClockSchedule {
        clock_hz: rhs.clock_hz,
        cycles: rhs.ticks,
    };
    match compare_schedules(lhs, rhs) {
        Some((ordering, _)) => Some(ordering),
        None => None,
    }
}

/// Tests two runtime tick observations for exact elapsed-time equality.
#[inline]
pub const fn runtime_tick_eq(pair: TickPair) -> Option<bool> {
    match runtime_tick_cmp(pair) {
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
    let lhs = match NonZeroU64::new(LHS_CLOCK_HZ) {
        Some(clock_hz) => ClockSchedule {
            clock_hz,
            cycles: LHS_CYCLES,
        },
        None => return None,
    };
    let rhs = match NonZeroU64::new(RHS_CLOCK_HZ) {
        Some(clock_hz) => ClockSchedule {
            clock_hz,
            cycles: RHS_CYCLES,
        },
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
