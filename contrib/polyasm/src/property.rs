use core::{cmp::Ordering, marker::PhantomData};

/// A marker implemented by verified code properties.
pub trait Property {}

/// A type-level execution architecture.
pub trait Architecture {}

/// Internal bridge from one non-generic architecture auto trait.
#[doc(hidden)]
pub trait SatisfiesArchitecture<Arch: Architecture> {}

/// Internal bridge from one non-generic property auto trait.
#[doc(hidden)]
pub trait SatisfiesProperty<T: Property> {}

/// A graph or proof admitted to automatic `Always` derivation.
///
/// Verifiers implement this marker on their output type. The property and
/// architecture auto traits then propagate negative evidence through fields.
#[doc(hidden)]
pub trait VerifiedEvidence {}

/// Architecture parameters accepted by `Always<T, Arch>`.
pub mod arch {
    use super::{Architecture, SatisfiesArchitecture};

    macro_rules! architecture {
        ($($name:ident),+ $(,)?) => {
            /// Non-generic architecture auto traits used by `Always`.
            #[doc(hidden)]
            pub mod automatic {
                $(pub auto trait $name {})+
            }

            $(
                #[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
                pub struct $name;

                impl Architecture for $name {}

                impl<G> SatisfiesArchitecture<$name> for G
                where
                    G: automatic::$name + ?Sized,
                {
                }
            )+
        };
    }

    architecture!(
        Aarch64, Cxl, Dpu, Ebpf, Fpga, Gpu, Host, Polyasm, Riscv64, Wasm32,
        X86_64, Xdp,
    );

    /// The architecture selected by the active Rust compilation adapter.
    #[cfg(not(polyasm_target))]
    pub type Current = Host;

    /// The architecture selected by `polyasm-unknown-unknown`.
    #[cfg(polyasm_target)]
    pub type Current = Polyasm;
}

pub use self::arch::Current;

#[cfg(not(polyasm_target))]
const _: arch::Current = arch::Host;

#[cfg(polyasm_target)]
const _: arch::Current = arch::Polyasm;

/// Compile-time evidence that a graph always satisfies `T` on `Arch`.
///
/// rustc currently rejects generic auto traits before target lowering. The
/// Rust adapter therefore exposes this method-free generic facade. Separate
/// non-generic auto traits retain structural derivation and negative-impl
/// propagation for every property and architecture. `polyasm_target` selects
/// [`arch::Polyasm`] as the default architecture but does not pretend rustc
/// accepted a generic auto-trait declaration.
///
/// A dynamic-allocation field removes static-memory evidence transitively:
///
/// ```compile_fail
/// use polyasm::property::{
///     Always, DynamicAllocation, StaticMemory, VerifiedEvidence, arch,
/// };
/// struct Graph(DynamicAllocation);
/// impl VerifiedEvidence for Graph {}
/// fn require<T: Always<StaticMemory, arch::Polyasm>>() {}
/// require::<Graph>();
/// ```
pub trait Always<T: Property, Arch: Architecture = Current> {}

impl<G, T, Arch> Always<T, Arch> for G
where
    G: SatisfiesArchitecture<Arch>
        + SatisfiesProperty<T>
        + VerifiedEvidence
        + ?Sized,
    T: Property,
    Arch: Architecture,
{
}

macro_rules! properties {
    ($($(#[$attribute:meta])* $name:ident),+ $(,)?) => {
        /// Non-generic property auto traits used by `Always`.
        #[doc(hidden)]
        pub mod property_auto {
            $(pub auto trait $name {})+
        }

        $(
            $(#[$attribute])*
            #[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
            pub struct $name;

            impl Property for $name {}

            impl<G> SatisfiesProperty<$name> for G
            where
                G: property_auto::$name + ?Sized,
            {
            }
        )+
    };
}

properties!(
    /// eBPF eligibility.
    EBPF,
    /// Linux kernel-space safety.
    LinuxSafe,
    /// Statically predictable clock behavior.
    StaticClock,
    /// Statically addressed memory behavior.
    StaticMemory,
    /// Statically bounded memory behavior.
    StaticMemoryUpper,
);

/// Marker embedded by graphs that perform dynamic allocation.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct DynamicAllocation;

impl !property_auto::StaticMemory for DynamicAllocation {}
impl !property_auto::StaticMemoryUpper for DynamicAllocation {}

/// Marker embedded by graphs with floating-point eBPF operations.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct FloatingPoint;

impl !property_auto::EBPF for FloatingPoint {}

/// Marker embedded by graphs without a statically predictable schedule.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct UnboundedClock;

impl !property_auto::StaticClock for UnboundedClock {}

/// Verified, zero-sized evidence for `Always<T>`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Proof<T: Property, Arch: Architecture = Current>(
    PhantomData<(T, Arch)>,
);

impl<T: Property, Arch: Architecture> VerifiedEvidence for Proof<T, Arch> {}

impl<T: Property, Arch: Architecture> Proof<T, Arch> {
    /// Creates evidence after a verifier establishes `T`.
    ///
    /// # Safety
    ///
    /// The caller must have verified that the complete graph always satisfies
    /// `T`.
    #[inline]
    pub const unsafe fn new_unchecked() -> Self {
        Self(PhantomData)
    }
}

/// An exact static execution schedule measured in clock cycles.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct ClockSchedule {
    cycles: u64,
    clock_hz: u64,
}

impl ClockSchedule {
    /// Creates a valid `cycles / clock_hz` schedule.
    ///
    /// A zero-frequency clock cannot establish static timing and is rejected.
    #[inline]
    pub const fn new(cycles: u64, clock_hz: u64) -> Option<Self> {
        if clock_hz == 0 {
            None
        } else {
            Some(Self { cycles, clock_hz })
        }
    }

    /// Returns the statically bounded cycle count.
    #[inline]
    pub const fn cycles(&self) -> u64 {
        self.cycles
    }

    /// Returns the target clock rate.
    #[inline]
    pub const fn clock_hz(&self) -> u64 {
        self.clock_hz
    }

    /// Returns the conservative whole-nanosecond execution bound.
    ///
    /// Exact comparison remains rational; this conversion is only intended for
    /// integer-nanosecond cost interfaces.
    #[inline]
    pub const fn nanoseconds_ceil(&self) -> Option<u128> {
        let Some(numerator) = (self.cycles as u128).checked_mul(1_000_000_000)
        else {
            return None;
        };
        checked_ceil_div(numerator, self.clock_hz as u128)
    }
}

/// Verified static-clock evidence for one execution architecture.
///
/// Construction consumes an existing graph proof, so a schedule cannot become
/// `Always<StaticClock, Arch>` evidence on timing data alone.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct StaticClockProof<Arch: Architecture = Current> {
    proof: Proof<StaticClock, Arch>,
    schedule: ClockSchedule,
}

impl<Arch: Architecture> VerifiedEvidence for StaticClockProof<Arch> {}

impl<Arch: Architecture> StaticClockProof<Arch> {
    /// Attaches an exact schedule to verified static-clock evidence.
    ///
    /// # Safety
    ///
    /// The schedule must describe the complete graph represented by `proof`.
    #[inline]
    pub const unsafe fn new_unchecked(
        proof: Proof<StaticClock, Arch>,
        schedule: ClockSchedule,
    ) -> Self {
        Self { proof, schedule }
    }

    /// Returns the underlying graph-property evidence.
    #[inline]
    pub const fn proof(&self) -> &Proof<StaticClock, Arch> {
        &self.proof
    }

    /// Returns the exact clock schedule.
    #[inline]
    pub const fn schedule(&self) -> ClockSchedule {
        self.schedule
    }
}

/// An exact absolute difference between two static clock schedules.
///
/// The elapsed-time difference is `numerator / denominator` seconds. Values
/// are reduced to their lowest terms without floating-point conversion.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct ClockDelta {
    numerator: u128,
    denominator: u128,
}

impl ClockDelta {
    /// Returns the positive denominator in seconds.
    #[inline]
    pub const fn denominator(&self) -> u128 {
        self.denominator
    }

    /// Returns the absolute numerator in seconds.
    #[inline]
    pub const fn numerator(&self) -> u128 {
        self.numerator
    }

    /// Returns whether both schedules have identical elapsed time.
    #[inline]
    pub const fn is_zero(&self) -> bool {
        self.numerator == 0
    }
}

/// Const-evaluable elapsed-time equality for verified clock evidence.
pub const trait ClockEq<Rhs = Self>:
    Always<StaticClock, Self::LhsArch>
where
    Rhs: Always<StaticClock, Self::RhsArch>,
{
    /// The architecture of the left static-clock evidence.
    type LhsArch: Architecture;

    /// The architecture of the right static-clock evidence.
    type RhsArch: Architecture;

    /// Compares two exact `cycles / clock_hz` schedules.
    ///
    /// `None` fails closed if an intermediate exact calculation overflows.
    fn clock_eq(&self, rhs: &Rhs) -> Option<bool>;
}

/// Const-evaluable elapsed-time ordering for verified clock evidence.
pub const trait ClockOrd<Rhs = Self>: [const] ClockEq<Rhs>
where
    Rhs: Always<StaticClock, Self::RhsArch>,
{
    /// Orders exact elapsed times. `Less` means the left schedule is faster.
    fn clock_cmp(&self, rhs: &Rhs) -> Option<Ordering>;

    /// Computes the exact absolute elapsed-time difference.
    fn clock_delta(&self, rhs: &Rhs) -> Option<ClockDelta>;
}

/// The faster side selected from two verified static schedules.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum ClockChoice {
    /// The left schedule has lower elapsed time.
    Left,
    /// Both schedules have equal elapsed time.
    Equal,
    /// The right schedule has lower elapsed time.
    Right,
}

/// A compile-time clock-wise optimization decision.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct ClockSelection {
    choice: ClockChoice,
    delta: ClockDelta,
}

impl ClockSelection {
    /// Returns the faster schedule, or `Equal` for identical elapsed time.
    #[inline]
    pub const fn choice(&self) -> ClockChoice {
        self.choice
    }

    /// Returns the exact elapsed-time advantage of the selected schedule.
    #[inline]
    pub const fn delta(&self) -> ClockDelta {
        self.delta
    }
}

/// Selects the faster verified schedule during const evaluation.
///
/// This is the clock-wise optimizer boundary: any evidence pair implementing
/// [`ClockOrd`] can participate without converting timing to floating point or
/// rounded nanoseconds.
#[inline]
pub const fn select_clock<Lhs, Rhs>(
    lhs: &Lhs,
    rhs: &Rhs,
) -> Option<ClockSelection>
where
    Lhs: [const] ClockOrd<Rhs>,
    Rhs: Always<StaticClock, <Lhs as ClockEq<Rhs>>::RhsArch>,
{
    let Some(ordering) = lhs.clock_cmp(rhs) else {
        return None;
    };
    let Some(delta) = lhs.clock_delta(rhs) else {
        return None;
    };
    let choice = match ordering {
        Ordering::Less => ClockChoice::Left,
        Ordering::Equal => ClockChoice::Equal,
        Ordering::Greater => ClockChoice::Right,
    };
    Some(ClockSelection { choice, delta })
}

const impl<LhsArch, RhsArch> ClockEq<StaticClockProof<RhsArch>>
    for StaticClockProof<LhsArch>
where
    LhsArch: Architecture,
    RhsArch: Architecture,
    StaticClockProof<LhsArch>:
        SatisfiesArchitecture<LhsArch> + SatisfiesProperty<StaticClock>,
    StaticClockProof<RhsArch>:
        SatisfiesArchitecture<RhsArch> + SatisfiesProperty<StaticClock>,
{
    type LhsArch = LhsArch;
    type RhsArch = RhsArch;

    #[inline]
    fn clock_eq(&self, rhs: &StaticClockProof<RhsArch>) -> Option<bool> {
        let Some((ordering, _)) =
            compare_schedules(self.schedule, rhs.schedule)
        else {
            return None;
        };
        Some(matches!(ordering, Ordering::Equal))
    }
}

const impl<LhsArch, RhsArch> ClockOrd<StaticClockProof<RhsArch>>
    for StaticClockProof<LhsArch>
where
    LhsArch: Architecture,
    RhsArch: Architecture,
    StaticClockProof<LhsArch>:
        SatisfiesArchitecture<LhsArch> + SatisfiesProperty<StaticClock>,
    StaticClockProof<RhsArch>:
        SatisfiesArchitecture<RhsArch> + SatisfiesProperty<StaticClock>,
{
    #[inline]
    fn clock_cmp(&self, rhs: &StaticClockProof<RhsArch>) -> Option<Ordering> {
        let Some((ordering, _)) =
            compare_schedules(self.schedule, rhs.schedule)
        else {
            return None;
        };
        Some(ordering)
    }

    #[inline]
    fn clock_delta(
        &self,
        rhs: &StaticClockProof<RhsArch>,
    ) -> Option<ClockDelta> {
        let Some((_, delta)) = compare_schedules(self.schedule, rhs.schedule)
        else {
            return None;
        };
        Some(delta)
    }
}

const fn checked_ceil_div(numerator: u128, denominator: u128) -> Option<u128> {
    if denominator == 0 {
        return None;
    }
    let quotient = numerator / denominator;
    let remainder = numerator % denominator;
    quotient.checked_add((remainder != 0) as u128)
}

const fn compare_schedules(
    lhs: ClockSchedule,
    rhs: ClockSchedule,
) -> Option<(Ordering, ClockDelta)> {
    let Some(lhs_scaled) =
        (lhs.cycles as u128).checked_mul(rhs.clock_hz as u128)
    else {
        return None;
    };
    let Some(rhs_scaled) =
        (rhs.cycles as u128).checked_mul(lhs.clock_hz as u128)
    else {
        return None;
    };
    let Some(denominator) =
        (lhs.clock_hz as u128).checked_mul(rhs.clock_hz as u128)
    else {
        return None;
    };
    if denominator == 0 {
        return None;
    }
    let ordering = if lhs_scaled < rhs_scaled {
        Ordering::Less
    } else if lhs_scaled > rhs_scaled {
        Ordering::Greater
    } else {
        Ordering::Equal
    };
    let numerator = lhs_scaled.abs_diff(rhs_scaled);
    let divisor = greatest_common_divisor(numerator, denominator);
    Some((
        ordering,
        ClockDelta {
            numerator: numerator / divisor,
            denominator: denominator / divisor,
        },
    ))
}

const fn greatest_common_divisor(mut lhs: u128, mut rhs: u128) -> u128 {
    while rhs != 0 {
        let remainder = lhs % rhs;
        lhs = rhs;
        rhs = remainder;
    }
    if lhs == 0 { 1 } else { lhs }
}

#[cfg(test)]
mod tests {
    use core::cmp::Ordering;

    use super::{
        Always, ClockChoice, ClockEq, ClockOrd, ClockSchedule, Proof,
        StaticClock, StaticClockProof, StaticMemory, VerifiedEvidence, arch,
        select_clock,
    };

    struct StaticGraph;

    impl VerifiedEvidence for StaticGraph {}

    struct NotFpga;

    impl VerifiedEvidence for NotFpga {}
    impl !arch::automatic::Fpga for NotFpga {}

    const fn proof<Arch: super::Architecture>(
        cycles: u64,
        clock_hz: u64,
    ) -> StaticClockProof<Arch> {
        let schedule = match ClockSchedule::new(cycles, clock_hz) {
            Some(schedule) => schedule,
            None => panic!("invalid test clock"),
        };
        // SAFETY: Test evidence represents the literal schedule above.
        let property = unsafe { Proof::<StaticClock, Arch>::new_unchecked() };
        // SAFETY: Both values describe the same literal test schedule.
        unsafe { StaticClockProof::new_unchecked(property, schedule) }
    }

    const FAST: StaticClockProof<arch::Fpga> = proof(3, 300_000_000);
    const EQUIVALENT: StaticClockProof<arch::Xdp> = proof(1, 100_000_000);
    const SLOW: StaticClockProof<arch::Wasm32> = proof(3, 200_000_000);
    const EQUAL: Option<bool> = FAST.clock_eq(&EQUIVALENT);
    const ORDERING: Option<Ordering> = FAST.clock_cmp(&SLOW);
    const DELTA: Option<super::ClockDelta> = FAST.clock_delta(&SLOW);
    const FASTEST: Option<super::ClockSelection> = select_clock(&FAST, &SLOW);
    const TIED: Option<super::ClockSelection> =
        select_clock(&FAST, &EQUIVALENT);

    #[test]
    fn compares_verified_schedules_during_const_evaluation() {
        assert_eq!(EQUAL, Some(true));
        assert_eq!(ORDERING, Some(Ordering::Less));
        let delta = DELTA.unwrap();
        assert_eq!(delta.numerator(), 1);
        assert_eq!(delta.denominator(), 200_000_000);
        let fastest = FASTEST.unwrap();
        assert_eq!(fastest.choice(), ClockChoice::Left);
        assert_eq!(fastest.delta(), delta);
        let tied = TIED.unwrap();
        assert_eq!(tied.choice(), ClockChoice::Equal);
        assert!(tied.delta().is_zero());
    }

    #[test]
    fn generic_facade_uses_non_generic_auto_traits() {
        fn require<T: Always<StaticMemory, arch::Polyasm>>() {}

        require::<StaticGraph>();
        require::<NotFpga>();
    }

    #[test]
    fn rejects_zero_frequency_and_rounds_cost_only_at_boundary() {
        assert_eq!(ClockSchedule::new(1, 0), None);
        assert_eq!(
            ClockSchedule::new(1, 3).unwrap().nanoseconds_ceil(),
            Some(333_333_334)
        );
    }
}
