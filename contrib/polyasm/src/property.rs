mod callable;
mod function;
mod tile;

use core::{cmp::Ordering, marker::PhantomData, num::NonZeroU64};

use ::polyasm_format::ir::Attributes;

use crate::consts::NANOSECONDS_PER_SECOND;

pub use self::{
    callable::{
        RuntimeCallable, StaticCallable, TickPair, TickSample,
        bind_static_clock_unchecked, invoke_runtime_faster,
        invoke_static_faster_exact, invoke_static_faster_on,
        invoke_static_faster_proven, runtime_tick_cmp, runtime_tick_eq,
        static_tick_cmp, static_tick_eq,
    },
    function::{
        approximate_dot, bind_static_clock, lower_marked_call_site, marker, offload, request_offload,
        require_always, require_not_always, require_statement,
    },
    tile::bf16_tile_8x16,
};

/// A marker implemented by verified code properties.
pub trait Property {
    /// How this property is spelled in one record's offload request.
    ///
    /// The bridge between a property, which is a type the compiler reasons
    /// about and which no image can carry, and
    /// [`::polyasm_format::ir::Attributes`], which is a set of bits an image
    /// carries and no compiler reads. [`offload`] is what crosses it: a guest
    /// names a property and a target in its source, the compiler proves
    /// `Always<P, Arch>` or refuses the build, and what survives into the
    /// record is this constant.
    ///
    /// A property the record format states no bit for answers
    /// [`::polyasm_format::ir::Attributes::NONE`], which is the same answer a
    /// frontend that proved nothing gives. That is deliberate: the format's
    /// claim set is small on purpose, and a property outside it is proven at
    /// compile time and asks nothing of a placement.
    const REQUEST: ::polyasm_format::ir::Attributes;

    /// Optional numerical request retained alongside the marked body.
    /// The compiler reads this from the concrete property's type parameter;
    /// a host proves the decoded function and target arithmetic separately.
    const APPROXIMATE_DOT: Option<::polyasm_format::executable::ApproximateDot> = None;
}

/// FP32 accumulation requested for an approximate dot product.
#[cfg_attr(target_abi = "polyasm", rustc_diagnostic_item = "polyasm_dot_fp32")]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Fp32;

/// Accumulator formats accepted by [`approximate_dot`].
pub trait DotAccumulator {}

impl DotAccumulator for Fp32 {}

/// Function-level absolute error request
/// `|computed - exact| <= 2^-GAMMA_EXPONENT * sum(abs(x_i * w_i))`.
/// The compiler binds this property to the concrete callable passed through
/// [`marker`] and the host proves the contract from the decoded body.
#[cfg_attr(target_abi = "polyasm", rustc_diagnostic_item = "polyasm_property_approximate_dot")]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct ApproximateDot<const GAMMA_EXPONENT: u8, Accumulator = Fp32>(PhantomData<Accumulator>);

impl<const GAMMA_EXPONENT: u8> Property for ApproximateDot<GAMMA_EXPONENT, Fp32> {
    const REQUEST: Attributes = Attributes::ACCELERATOR;
    const APPROXIMATE_DOT: Option<::polyasm_format::executable::ApproximateDot> =
        Some(match ::polyasm_format::executable::ApproximateDot::fp32(GAMMA_EXPONENT) {
            Some(contract) => contract,
            None => panic!("ApproximateDot exponent must be in 1..=127"),
        });
}

/// A type-level execution architecture.
pub trait Architecture {
    /// How this architecture is spelled in one record's offload request.
    ///
    /// The other half of [`Property::REQUEST`], and the bridge the same kind
    /// of gap: an architecture is a type the compiler reasons about and no
    /// image can carry, and [`::polyasm_format::ir::Architecture`] is a byte
    /// an image carries and no compiler reads. [`offload`] is what crosses
    /// it. A guest names a property and a target in its source, the compiler
    /// proves `Always<P, Arch>` or refuses the build, and what survives into
    /// the record is this constant beside that one.
    ///
    /// Every architecture has a row, and the row is named by this type's own
    /// name, so an architecture declared here and missing from the record
    /// format stops the build rather than reaching an image as some other
    /// target.
    const REQUEST: ::polyasm_format::ir::Architecture;
}

mod architecture_seal {
    /// The seal on [`super::StaticClockArchitecture`].
    ///
    /// Private to this module and named in that trait's supertrait list, so a
    /// type outside this crate cannot implement it and therefore cannot
    /// implement the public trait either. A clock rate is target ABI data:
    /// without the seal an application could declare a board at whatever
    /// frequency suited it, and every schedule comparison downstream would
    /// be against a number nobody verified.
    pub trait StaticClockArchitecture {}
}

/// An execution architecture with one compiler-registered machine clock.
///
/// This trait is sealed: a clock rate is target ABI data and application code
/// cannot manufacture a new static-clock architecture or change a registered
/// board's frequency.
pub trait StaticClockArchitecture:
    Architecture + architecture_seal::StaticClockArchitecture
{
    /// The immutable board ABI represented by this architecture.
    const BOARD: &'static ::polyasm_format::board::FpgaBoard;

    /// The immutable target clock registered for this architecture.
    const CLOCK_HZ: u64 = Self::BOARD.clock_hz();
}

/// Architecture parameters accepted by `Always<T, Arch>`.
pub mod arch {
    use crate::property::Architecture;

    macro_rules! architecture {
        ($($name:ident => $diagnostic:literal),+ $(,)?) => {
            $(
                /// One type-level architecture, generated once per name.
                ///
                /// A unit struct, because it is a
                /// *type* argument to `Always<T, Arch>`: the same function can
                /// prove a property on one architecture and fail on another,
                /// and that difference has to be a compile error, with no
                /// runtime comparison. The diagnostic item is what lets the
                /// compiler name the architecture in its own rejection message.
                #[cfg_attr(target_abi = "polyasm", rustc_diagnostic_item = $diagnostic)]
                #[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
                pub struct $name;

                impl Architecture for $name {
                    /// The row the record format spells this architecture in.
                    ///
                    /// Named by this type's own name and never by a second
                    /// table: the record format's rows carry the same
                    /// spellings as the types here, so an architecture added
                    /// in one place and missed in the other fails to compile
                    /// at this line instead of encoding as whatever row a
                    /// hand-written table happened to pair it with.
                    const REQUEST: ::polyasm_format::ir::Architecture =
                        ::polyasm_format::ir::Architecture::$name;
                }
            )+
        };
    }

    architecture!(
        Aarch64 => "polyasm_arch_aarch64",
        Cxl => "polyasm_arch_cxl",
        Dpu => "polyasm_arch_dpu",
        Ebpf => "polyasm_arch_ebpf",
        Fpga => "polyasm_arch_fpga",
        Gpu => "polyasm_arch_gpu",
        Host => "polyasm_arch_host",
        Npu => "polyasm_arch_npu",
        Polyasm => "polyasm_arch_polyasm",
        Riscv64 => "polyasm_arch_riscv64",
        Wasm32 => "polyasm_arch_wasm32",
        X86_64 => "polyasm_arch_x86_64",
        Xdp => "polyasm_arch_xdp",
    );

    macro_rules! fpga_architecture {
        ($(
            $name:ident, $constant:ident => {
                diagnostic_item: $diagnostic:literal,
                target: $target:literal,
                clock_hz: $clock_hz:literal,
                atomic: $atomic:ident,
                cycles: $cycles:expr
            }
        ),+ $(,)?) => {
            $(
                /// One type-level FPGA board, generated once per registered
                /// board.
                ///
                /// Distinct from the plain architectures above because a board
                /// additionally carries a clock, which is what makes
                /// `StaticClock` provable on it at all. The board list is not
                /// written here. It comes from `polyasm_for_each_fpga_board!`,
                /// so `polyasm-format` stays the one place a board and its
                /// frequency are declared.
                #[cfg_attr(target_abi = "polyasm", rustc_diagnostic_item = $diagnostic)]
                #[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
                pub struct $name;

                impl Architecture for $name {
                    /// The row the record format spells this board in.
                    ///
                    /// The same rule the plain architectures follow: the row
                    /// carries this type's own name, so a board registered in
                    /// `polyasm-format` and missing a row there stops the
                    /// build here rather than requesting some other board.
                    const REQUEST: ::polyasm_format::ir::Architecture =
                        ::polyasm_format::ir::Architecture::$name;
                }
                impl super::architecture_seal::StaticClockArchitecture for $name {}

                impl super::StaticClockArchitecture for $name {
                    /// Binds this architecture to its board record in `polyasm-
                    /// format`.
                    ///
                    /// A reference to the shared constant, and no copy of
                    /// its fields, so the clock a schedule is proven against is
                    /// the same value the emitter and the runtime read.
                    /// Duplicating the frequency here would let a design be
                    /// proven at one rate and synthesised at another, with
                    /// nothing to catch it.
                    const BOARD: &'static ::polyasm_format::board::FpgaBoard =
                        &::polyasm_format::board::$constant;
                }

                impl $name {
                    /// The stable Verilog board target represented by this type.
                    pub const TARGET: &'static str =
                        ::polyasm_format::board::$constant.target();
                }
            )+
        };
    }

    ::polyasm_format::polyasm_for_each_fpga_board!(fpga_architecture);

    cfg_select! {
        not(target_abi = "polyasm") => {
            /// The architecture selected by the active Rust compilation adapter.
            pub type Current = Host;
        },
        _ => {
            /// The architecture selected by `polyasm-unknown-unknown`.
            pub type Current = Polyasm;
        }
    }
}

pub use self::arch::Current;

cfg_select! {
    not(target_abi = "polyasm") => {
        /// Asserts that `Current` really is `Host` off the PolyASM target.
        ///
        /// Anonymous because nothing reads it: the point is the type check.
        /// `Current` is what every unparameterised proof defaults to, so a
        /// `cfg_select` arm that drifted would silently retarget every such
        /// proof at an architecture the code is not being built for.
        const _: arch::Current = arch::Host;
    },
    _ => {
        /// The same assertion for the `polyasm-unknown-unknown` arm, so
        /// whichever arm is compiled is the one that gets checked.
        const _: arch::Current = arch::Polyasm;
    }
}

/// Unsafe compiler-evidence boundary backing [`Always`].
///
/// This trait is public only so the separate `polytime-compiler` crate can
/// attach evidence to the exact verified function, closure, or statement
/// value. Application code never needs to implement it. As with an unsafe
/// manual implementation of `Send` or `Sync`, an incorrect implementation
/// can invalidate compiler guarantees.
///
/// # Safety
///
/// Implementors must represent a scope for which the complete PolyASM
/// analyzer proved `T` on `Arch`. Evidence must remain tied to that scope.
#[doc(hidden)]
#[cfg_attr(target_abi = "polyasm", lang = "polyasm_compiler_evidence")]
#[diagnostic::on_unimplemented(
    message = "PolyASM cannot prove `Always<{T}, {Arch}>` for `{Self}`",
    label = "this code does not satisfy the requested PolyASM property",
    note = "the compiler derives evidence for each statement, closure, and function and reports its source-located rejection"
)]
pub unsafe trait CompilerEvidence<T: Property, Arch: Architecture> {}

/// Unsafe compiler-evidence boundary backing [`NotAlways`].
///
/// # Safety
///
/// Implementors must represent a scope for which the complete PolyASM
/// analyzer produced a concrete rejection of `Always<T, Arch>`.
#[doc(hidden)]
#[cfg_attr(target_abi = "polyasm", lang = "polyasm_compiler_negative_evidence")]
#[diagnostic::on_unimplemented(
    message = "PolyASM cannot prove `NotAlways<{T}, {Arch}>` for `{Self}`",
    label = "this code has no compiler-issued negative property evidence",
    note = "negative evidence requires a concrete source-located rejection; absence of positive evidence is not a negative proof"
)]
pub unsafe trait CompilerNegativeEvidence<T: Property, Arch: Architecture> {}

/// Exact compiler-issued cycle and clock evidence for one callable body.
///
/// `CYCLES` is a const parameter, so that
/// two different counts are two different bounds: a callable proven at three
/// cycles does not satisfy a requirement for four, and the mismatch is a
/// compile error, with no comparison someone has to remember to write.
///
/// # Safety
///
/// Implementors must be the exact callable whose complete normalized graph
/// is proven to take `CYCLES` at the immutable clock registered for `Arch`.
#[doc(hidden)]
#[cfg_attr(
    target_abi = "polyasm",
    lang = "polyasm_compiler_static_clock_evidence"
)]
#[diagnostic::on_unimplemented(
    message = "PolyASM cannot bind the requested static schedule to `{Self}`",
    label = "this callable has no compiler-issued exact schedule evidence",
    note = "the requested cycle count must exactly match the normalized compiler schedule for this concrete board architecture"
)]
pub unsafe trait CompilerStaticClockEvidence<
    Arch: StaticClockArchitecture,
    const CYCLES: u64,
>
{
}

cfg_select! {
    not(target_abi = "polyasm") => {
        /// Compiler-issued evidence that a scope always satisfies `T` on `Arch`.
        ///
        /// Ordinary host Rust does not own PolyASM's generic auto-trait lang item.
        /// Host-side analyzers therefore return a typed, method-free verified function
        /// or scope value through this compatibility bound. The built-in
        /// `polyasm-unknown-unknown` target uses the compiler-owned [`Always`] auto
        /// trait below and derives it directly from normalized MIR. The exact property
        /// proof remains the low-level token used when evidence must cross the
        /// compiler/runtime crate boundary.
        ///
        /// The error code is named, so this canary cannot go quiet by
        /// starting to fail for some unrelated reason.
        ///
        /// ```compile_fail,E0277
        /// use polyasm::property::{
        ///     Always, Proof, StaticClock, StaticMemory, arch,
        /// };
        ///
        /// fn require<T: Always<StaticMemory, arch::Polyasm>>() {}
        ///
        /// // Evidence for another property cannot be substituted.
        /// require::<Proof<StaticClock, arch::Polyasm>>();
        /// ```
        #[diagnostic::on_unimplemented(
            message = "PolyASM cannot prove `Always<{T}, {Arch}>` for `{Self}`",
            label = "this code does not satisfy the requested PolyASM property",
            note = "the compiler derives `Always` for each statement, closure, and function; inspect its source-located proof rejection, and repair the operation it names"
        )]
        pub trait Always<T: Property, Arch: Architecture = Current>:
            CompilerEvidence<T, Arch>
        {
        }

        impl<E, T, Arch> Always<T, Arch> for E
        where
            E: CompilerEvidence<T, Arch>,
            T: Property,
            Arch: Architecture,
        {
        }
    },
    _ => {
        /// Compiler-derived auto trait for a source scope on one architecture.
        ///
        /// Unlike structural auto traits, this compiler-owned generic auto trait is
        /// implemented only when rustc's normalized MIR analysis proves `T` for the
        /// concrete function item or closure on `Arch`.
        #[diagnostic::on_unimplemented(
            message = "PolyASM cannot prove `Always<{T}, {Arch}>` for `{Self}`",
            label = "this code does not satisfy the requested PolyASM property",
            note = "the compiler derives `Always` for each statement, closure, and function; inspect its source-located proof rejection, and repair the operation it names"
        )]
        #[lang = "polyasm_always"]
        pub auto trait Always<T: Property, Arch: Architecture = Current> {}
    }
}

/// Compiler-issued evidence that a scope does not satisfy `Always<T, Arch>`.
#[diagnostic::on_unimplemented(
    message = "PolyASM cannot prove `NotAlways<{T}, {Arch}>` for `{Self}`",
    label = "this code has no compiler-issued negative property evidence",
    note = "the compiler derives negative evidence only from a concrete source-located rejection; absence of positive evidence is not a negative proof"
)]
pub trait NotAlways<T: Property, Arch: Architecture = Current>:
    CompilerNegativeEvidence<T, Arch>
{
}

impl<E, T, Arch> NotAlways<T, Arch> for E
where
    E: CompilerNegativeEvidence<T, Arch>,
    T: Property,
    Arch: Architecture,
{
}

macro_rules! properties {
    ($($(#[$attribute:meta])* $name:ident => $request:expr),+ $(,)?) => {
        $(
            $(#[$attribute])*
            /// One provable property, generated once per name.
            ///
            /// A unit struct so it can be a type argument to `Always<T, Arch>`.
            /// The attributes are forwarded from the invocation rather than
            /// written here, because each property carries its own doc comment
            /// and its own diagnostic item, the macro supplies the shape, not
            /// the meaning. The request is forwarded for the same reason: how
            /// a property is spelled in an image is part of what the property
            /// means, and the macro knows only that every property has one.
            #[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
            pub struct $name;

            impl Property for $name {
                const REQUEST: ::polyasm_format::ir::Attributes = $request;
            }
        )+
    };
}

properties!(
    /// Heterogeneous accelerator eligibility.
    #[cfg_attr(target_abi = "polyasm", rustc_diagnostic_item = "polyasm_property_accelerator")]
    Accelerator => Attributes::ACCELERATOR,
    /// CUDA bridge eligibility.
    #[cfg_attr(target_abi = "polyasm", rustc_diagnostic_item = "polyasm_property_cuda")]
    CUDA => Attributes::NONE,
    /// DPA eligibility.
    #[cfg_attr(target_abi = "polyasm", rustc_diagnostic_item = "polyasm_property_dpa")]
    DPA => Attributes::NONE,
    /// eBPF eligibility.
    #[cfg_attr(target_abi = "polyasm", rustc_diagnostic_item = "polyasm_property_ebpf")]
    EBPF => Attributes::EBPF,
    /// Cranelift-to-LLVM bridge eligibility.
    #[cfg_attr(target_abi = "polyasm", rustc_diagnostic_item = "polyasm_property_llvm_bridge")]
    LLVMBridge => Attributes::NONE,
    /// Linux kernel-space safety.
    #[cfg_attr(target_abi = "polyasm", rustc_diagnostic_item = "polyasm_property_linux_safe")]
    LinuxSafe => Attributes::LINUX_SAFE,
    /// Native-code eligibility.
    #[cfg_attr(target_abi = "polyasm", rustc_diagnostic_item = "polyasm_property_native")]
    Native => Attributes::NONE,
    /// P4 eligibility.
    #[cfg_attr(target_abi = "polyasm", rustc_diagnostic_item = "polyasm_property_p4")]
    P4 => Attributes::NONE,
    /// PTX eligibility.
    #[cfg_attr(target_abi = "polyasm", rustc_diagnostic_item = "polyasm_property_ptx")]
    PTX => Attributes::NONE,
    /// Rust recovery eligibility.
    #[cfg_attr(target_abi = "polyasm", rustc_diagnostic_item = "polyasm_property_rust")]
    Rust => Attributes::NONE,
    /// Statically predictable clock behavior.
    #[cfg_attr(target_abi = "polyasm", rustc_diagnostic_item = "polyasm_property_static_clock")]
    StaticClock => Attributes::STATIC_CLOCK,
    /// Statically addressed memory behavior.
    #[cfg_attr(target_abi = "polyasm", rustc_diagnostic_item = "polyasm_property_static_memory")]
    StaticMemory => Attributes::STATIC_MEMORY,
    /// Statically bounded memory behavior.
    #[cfg_attr(target_abi = "polyasm", rustc_diagnostic_item = "polyasm_property_static_memory_upper")]
    StaticMemoryUpper => Attributes::STATIC_MEMORY_UPPER,
    /// Verilog eligibility with compiler-verified linear-memory accesses.
    ///
    /// Sized Rust references provide their pointee's alignment and extent.
    /// Integer atomics retain this evidence through their `UnsafeCell`
    /// storage. An unproven raw pointer provides no such memory guarantee.
    #[cfg_attr(target_abi = "polyasm", rustc_diagnostic_item = "polyasm_property_verilog")]
    Verilog => Attributes::NONE,
    /// Wasm eligibility with ordinary runtime linear-memory checks.
    ///
    /// This property admits dynamic loops and indexing; it does not imply
    /// [`StaticMemory`] or authorize removing a memory check. Concrete
    /// iterator and method bodies are checked after MIR normalization.
    #[cfg_attr(target_abi = "polyasm", rustc_diagnostic_item = "polyasm_property_wasm")]
    Wasm => Attributes::NONE,
    /// XDP eligibility.
    #[cfg_attr(target_abi = "polyasm", rustc_diagnostic_item = "polyasm_property_xdp")]
    XDP => Attributes::NONE,
);

/// Verified, zero-sized evidence for `Always<T>`.
///
/// There is deliberately no safe constructor or `Default` implementation:
/// evidence is issued by a verifier, or explicitly assumed at the unsafe
/// boundary below.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Proof<T: Property, Arch: Architecture = Current>(
    PhantomData<(T, Arch)>,
);

// SAFETY: the private field and absence of `Default` prevent safe
// fabrication. Construction is an explicit compiler/verifier trust boundary.
unsafe impl<T: Property, Arch: Architecture> CompilerEvidence<T, Arch>
    for Proof<T, Arch>
{
}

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
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ClockSchedule {
    /// The target clock rate.
    ///
    /// Non-zero in the type rather than checked by a constructor: a
    /// zero-frequency clock establishes no static timing, and a schedule that
    /// could hold one would owe every reader of it a refusal path for a
    /// figure the reader cannot repair.
    pub clock_hz: NonZeroU64,

    /// The statically bounded cycle count.
    pub cycles: u64,
}

impl ClockSchedule {
    /// Returns the conservative whole-nanosecond execution bound.
    ///
    /// Exact comparison remains rational; this conversion is only intended for
    /// integer-nanosecond cost interfaces.
    #[inline]
    pub const fn nanoseconds_ceil(&self) -> Option<u128> {
        let Some(numerator) =
            u128::from(self.cycles).checked_mul(NANOSECONDS_PER_SECOND)
        else {
            return None;
        };
        checked_ceil_div(numerator, u128::from(self.clock_hz.get()))
    }
}

/// Verified static-clock evidence for one execution architecture.
///
/// Construction consumes an existing graph proof, so a schedule cannot become
/// `Always<StaticClock, Arch>` evidence on timing data alone.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct StaticClockProof<Arch: Architecture = Current> {
    proof: Proof<StaticClock, Arch>,
    schedule: ClockSchedule,
}

// SAFETY: construction requires matching compiler-issued property evidence and
// a schedule for the same complete graph.
unsafe impl<Arch: Architecture> CompilerEvidence<StaticClock, Arch>
    for StaticClockProof<Arch>
{
}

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
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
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

    /// Returns whether both schedules have identical elapsed time.
    #[inline]
    pub const fn is_zero(&self) -> bool {
        self.numerator == 0
    }

    /// Returns the absolute numerator in seconds.
    #[inline]
    pub const fn numerator(&self) -> u128 {
        self.numerator
    }
}

/// Const-evaluable elapsed-time equality for verified clock evidence.
pub const trait ClockEq<Rhs = Self>:
    CompilerEvidence<StaticClock, Self::LhsArch>
where
    Rhs: CompilerEvidence<StaticClock, Self::RhsArch>,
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
    Rhs: CompilerEvidence<StaticClock, Self::RhsArch>,
{
    /// Orders exact elapsed times. `Less` means the left schedule is faster.
    fn clock_cmp(&self, rhs: &Rhs) -> Option<Ordering>;

    /// Computes the exact absolute elapsed-time difference.
    fn clock_delta(&self, rhs: &Rhs) -> Option<ClockDelta>;
}

/// The faster side selected from two verified static schedules.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ClockChoice {
    /// The left schedule has lower elapsed time.
    Left,
    /// Both schedules have equal elapsed time.
    Equal,
    /// The right schedule has lower elapsed time.
    Right,
}

/// A compile-time clock-wise optimization decision.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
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
    Rhs: CompilerEvidence<StaticClock, <Lhs as ClockEq<Rhs>>::RhsArch>,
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

/// Two verified schedules compare equal when they take the same wall time.
///
/// The architectures are free parameters: comparing a proof on an FPGA against
/// one on XDP is the whole point, since a placement chooses between them. What
/// is compared is time and not cycles, which is why this goes through
/// `compare_schedules` rather than reading `cycles` directly.
///
/// `const impl` so a comparison can settle during const evaluation, which is
/// what lets a placement be decided at compile time.
const impl<LhsArch, RhsArch> ClockEq<StaticClockProof<RhsArch>>
    for StaticClockProof<LhsArch>
where
    LhsArch: Architecture,
    RhsArch: Architecture,
{
    /// The architecture the left schedule is proven on, carried so a caller
    /// can name which side of a comparison came from where.
    type LhsArch = LhsArch;
    /// The architecture the right schedule is proven on.
    type RhsArch = RhsArch;

    /// Answers `None` where the comparison would overflow, rather than
    /// guessing.
    ///
    /// Equality is read off the same ordering the other two methods use, so
    /// `clock_eq`, `clock_cmp` and `clock_delta` cannot disagree about a pair
    /// of schedules.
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

/// Verified schedules order by wall time, across architectures.
///
/// Faster is `Less`, because what is being compared is elapsed time and not
/// speed. The order is total only where the scaling does not overflow, which is
/// why every method answers an `Option`.
const impl<LhsArch, RhsArch> ClockOrd<StaticClockProof<RhsArch>>
    for StaticClockProof<LhsArch>
where
    LhsArch: Architecture,
    RhsArch: Architecture,
{
    /// The ordering half of `compare_schedules`, with the delta discarded.
    ///
    /// Callers needing both take [`Self::clock_delta`] as well rather than
    /// having this return a pair, so the common question (which of two is
    /// faster) reads as a comparison.
    #[inline]
    fn clock_cmp(&self, rhs: &StaticClockProof<RhsArch>) -> Option<Ordering> {
        let Some((ordering, _)) =
            compare_schedules(self.schedule, rhs.schedule)
        else {
            return None;
        };
        Some(ordering)
    }

    /// How far apart two schedules are, as an exact reduced fraction.
    ///
    /// A fraction, because the answer has to be exact in
    /// const evaluation: rounding to nanoseconds here would make two schedules
    /// that differ compare as equal at high clock rates, and the ordering
    /// above would then disagree with the delta.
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

/// Divides rounding up, refusing a zero denominator.
///
/// Rounding up rather than to nearest because the only caller converts a cycle
/// count to nanoseconds: a body that takes any part of a nanosecond takes that
/// nanosecond, and rounding down would let a schedule claim a deadline it
/// misses. The zero check answers `None` for a clock of zero hertz, keeping a
/// division fault out of const evaluation.
const fn checked_ceil_div(numerator: u128, denominator: u128) -> Option<u128> {
    if denominator == 0 {
        return None;
    }
    let quotient = numerator / denominator;
    let remainder = numerator % denominator;
    quotient.checked_add(u128::from(remainder != 0))
}

/// Compares two schedules exactly, by cross-multiplication rather than by
/// dividing.
///
/// `lhs.cycles / lhs.clock_hz` against `rhs.cycles / rhs.clock_hz` is compared
/// as `lhs.cycles * rhs.clock_hz` against `rhs.cycles * lhs.clock_hz`, in
/// `u128`, so nothing rounds and no two distinct schedules can compare equal.
/// Every multiply is checked and answers `None` on overflow: refusing to
/// compare is correct, whereas a wrapped product would order two schedules
/// backwards and a placement would act on it.
///
/// The delta is reduced by its greatest common divisor, so the same difference
/// has one spelling however it is reached and two deltas can be compared for
/// equality.
#[inline(always)]
const fn compare_schedules(
    lhs: ClockSchedule,
    rhs: ClockSchedule,
) -> Option<(Ordering, ClockDelta)> {
    let Some(lhs_scaled) =
        u128::from(lhs.cycles).checked_mul(u128::from(rhs.clock_hz.get()))
    else {
        return None;
    };
    let Some(rhs_scaled) =
        u128::from(rhs.cycles).checked_mul(u128::from(lhs.clock_hz.get()))
    else {
        return None;
    };
    let Some(denominator) = u128::from(lhs.clock_hz.get())
        .checked_mul(u128::from(rhs.clock_hz.get()))
    else {
        return None;
    };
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

/// Euclid's algorithm, iterative so it is usable in const evaluation.
///
/// Answers one rather than zero when both inputs are zero, because the only
/// caller divides by the result: a zero divisor would fault during const
/// evaluation, and zero over any denominator is the zero delta that
/// caller wants.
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
    use core::{cmp::Ordering, num::NonZeroU64};

    use crate::property::{
        Accelerator, Always, Attributes, CUDA, ClockChoice, ClockEq, ClockOrd,
        ClockSchedule, CompilerEvidence, CompilerNegativeEvidence, DPA, EBPF,
        LLVMBridge, LinuxSafe, Native, NotAlways, P4, PTX, Proof, Property,
        Rust, StaticClock, StaticClockArchitecture, StaticClockProof,
        StaticMemory, StaticMemoryUpper, Verilog, Wasm, XDP, arch, offload,
        select_clock,
    };

    /// The body [`offloads_a_body_and_answers_the_same_callable`] moves.
    ///
    /// A named function and not a closure, because the marker exists to carry
    /// the identity of a body the compiler can resolve, and a test whose
    /// subject had no name could not assert that the same body came back.
    fn doubled(value: u32) -> u32 {
        value.wrapping_mul(2)
    }

    /// [`doubled`] named at the pointer type the witness below is attached to.
    ///
    /// An ascription rather than a cast, for the reason `callable`'s fixtures
    /// give: a cast would accept any body whose signature merely happened to
    /// be castable, and the ascription makes the compiler check this one.
    const DOUBLED: fn(u32) -> u32 = doubled;

    // SAFETY: This test-only witness stands for a body the analyzer proved on
    // the accelerator, which is what a call site off the PolyASM target has
    // no compiler to issue. It grants nothing at run time: the marker answers
    // its argument and the assertions below read that answer.
    unsafe impl CompilerEvidence<Accelerator, arch::Npu> for fn(u32) -> u32 {}

    /// A token standing for a body the analyzer concretely rejected.
    ///
    /// Needed because negative evidence cannot be manufactured from the absence
    /// of positive evidence (that is the rule `NotAlways` exists to enforce),
    /// so a test of the negative bound has to carry a rejection the same way
    /// real compiler output would.
    struct Rejected;

    // SAFETY: This test token models a concrete compiler rejection.
    unsafe impl CompilerNegativeEvidence<StaticMemory, arch::Polyasm> for Rejected {}

    /// Builds a schedule proof from a literal schedule, for tests only.
    ///
    /// `const` so the proofs below can be built at compile time, which is what
    /// lets the comparison test run entirely in const evaluation. The
    /// schedule is written by the caller as a named literal, so the cycle
    /// count and the clock rate cannot arrive in each other's place.
    const fn proof<Arch: super::Architecture>(
        schedule: ClockSchedule,
    ) -> StaticClockProof<Arch> {
        // SAFETY: Test evidence represents the literal schedule above.
        let property = unsafe { Proof::<StaticClock, Arch>::new_unchecked() };
        // SAFETY: Both values describe the same literal test schedule.
        unsafe { StaticClockProof::new_unchecked(property, schedule) }
    }

    /// The clock rate [`FAST`] runs at.
    const MHZ_300: NonZeroU64 = NonZeroU64::new(300_000_000).unwrap();

    /// The clock rate [`SLOW`] runs at.
    const MHZ_200: NonZeroU64 = NonZeroU64::new(200_000_000).unwrap();

    /// The clock rate [`EQUIVALENT`] runs at.
    const MHZ_100: NonZeroU64 = NonZeroU64::new(100_000_000).unwrap();

    /// Three cycles at 300 MHz, so ten nanoseconds. Equal in time to
    /// [`EQUIVALENT`] while differing in both cycles and clock, which is the
    /// case a comparison on cycles alone would get wrong.
    const FAST: StaticClockProof<arch::Fpga> = proof(ClockSchedule {
        clock_hz: MHZ_300,
        cycles: 3,
    });

    /// One cycle at 100 MHz, also ten nanoseconds, and on a different
    /// architecture, so equality has to hold with `LhsArch` and `RhsArch`
    /// differing.
    const EQUIVALENT: StaticClockProof<arch::Xdp> = proof(ClockSchedule {
        clock_hz: MHZ_100,
        cycles: 1,
    });

    /// Three cycles at 200 MHz, fifteen nanoseconds. The same cycle count as
    /// [`FAST`] at a different clock, which is the case a comparison on clock
    /// alone would get wrong.
    const SLOW: StaticClockProof<arch::Wasm32> = proof(ClockSchedule {
        clock_hz: MHZ_200,
        cycles: 3,
    });

    /// That this is a `const` at all is the assertion: a comparison that could
    /// not settle during const evaluation would fail to build rather than
    /// fail a test.
    const EQUAL: Option<bool> = FAST.clock_eq(&EQUIVALENT);

    /// The ordering of [`FAST`] against [`SLOW`], settled at compile time.
    const ORDERING: Option<Ordering> = FAST.clock_cmp(&SLOW);

    /// The exact difference between [`FAST`] and [`SLOW`], settled at compile
    /// time and reduced, five nanoseconds, spelled as one over two hundred
    /// million.
    const DELTA: Option<super::ClockDelta> = FAST.clock_delta(&SLOW);

    /// A selection between two schedules that differ, which must name the left.
    const FASTEST: Option<super::ClockSelection> = select_clock(&FAST, &SLOW);

    /// A selection between two schedules that tie, which must answer `Equal`
    /// with a zero delta rather than picking a side.
    const TIED: Option<super::ClockSelection> =
        select_clock(&FAST, &EQUIVALENT);

    /// Every value asserted on here is computed at compile time, so the body
    /// only reads them back: are the comparisons unable to run in const
    /// evaluation, this file would not build. The delta is checked as an
    /// exact reduced fraction because that is the property rounding would
    /// destroy.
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

    /// Each board type must point at the record `polyasm-format` declares, and
    /// at the target name in the position the shared list gives it. This is
    /// what stops a board being proven against one frequency here and
    /// synthesised against another there, both would otherwise still compile.
    #[test]
    fn public_board_types_are_bound_to_the_shared_abi() {
        /// Shortened locally so each assertion below reads as board against
        /// record, with no long path against another.
        type Zynq = arch::XilinxZynq7000At100Mhz;

        /// The second registered board, kept in the same order as
        /// `FPGA_TARGET_NAMES` so the index assertions read against it.
        type Alveo = arch::XilinxAlveoU250At250Mhz;

        /// The third registered board, and the one from a different vendor, so
        /// the list is checked across vendors and not only across parts.
        type Agilex = arch::IntelAgilexAt300Mhz;

        assert_eq!(
            <Zynq as StaticClockArchitecture>::BOARD,
            &::polyasm_format::board::XILINX_ZYNQ_7000_AT_100_MHZ
        );
        assert_eq!(
            <Alveo as StaticClockArchitecture>::BOARD,
            &::polyasm_format::board::XILINX_ALVEO_U250_AT_250_MHZ
        );
        assert_eq!(
            <Agilex as StaticClockArchitecture>::BOARD,
            &::polyasm_format::board::INTEL_AGILEX_AT_300_MHZ
        );
        assert_eq!(Zynq::TARGET, ::polyasm_format::board::FPGA_TARGET_NAMES[0]);
        assert_eq!(
            Alveo::TARGET,
            ::polyasm_format::board::FPGA_TARGET_NAMES[1]
        );
        assert_eq!(
            Agilex::TARGET,
            ::polyasm_format::board::FPGA_TARGET_NAMES[2]
        );
    }

    /// A proof satisfies the exact public bound it is issued for.
    ///
    /// Not a `#[test]`. The trait solver answers this while the crate is
    /// compiled, so there is no run in which it could pass or fail, and a
    /// harness line reporting it green would report work that no runtime did.
    /// It is spelled as an item the compiler has to accept, which is where the
    /// judgment already lived: putting [`Rejected`] in the argument position
    /// makes this item refuse with `E0277`, and that refusal is the whole of
    /// what it asserts.
    const _: () = {
        /// An empty function whose bound is the entire judgment.
        ///
        /// Naming it compiles only if the argument satisfies `Always`.
        const fn require<T: Always<StaticMemory, arch::Polyasm>>() {}

        require::<Proof<StaticMemory, arch::Polyasm>>()
    };

    /// A rejection satisfies `NotAlways` and nothing else.
    ///
    /// Paired with the item above because the two bounds must not collapse
    /// into each other: absence of a proof is not a rejection, and this is the
    /// half that says so. It is not a `#[test]` for the reason given there,
    /// and putting a [`Proof`] in the argument position is what makes it
    /// refuse.
    const _: () = {
        /// The negative mirror of the helper above, bound on `NotAlways` so
        /// that naming a mere absence of proof would fail to compile.
        const fn require<T: NotAlways<StaticMemory, arch::Polyasm>>() {}

        require::<Rejected>()
    };

    /// The marker stands at a call site, answers the callable it was handed,
    /// and the callable it answers computes what the original computes.
    ///
    /// Three assertions and not one. That it compiles is the request being
    /// accepted at all, which is what a guest writes. That the answer is the
    /// same function is what lets the request be written into the expression
    /// naming the body rather than beside it, so the two cannot drift apart.
    /// That the answer computes the same thing is what says the marker is a
    /// request and not a wrapper: nothing of it survives into the call, and a
    /// guest pays no dispatch for having asked.
    #[test]
    fn offloads_a_body_and_answers_the_same_callable() {
        // The ascription is half the assertion: the marker's answer is `F`,
        // so a wrapper type smuggled in here would fail to compile.
        let offloaded: fn(u32) -> u32 =
            offload::<Accelerator, arch::Npu, _>(DOUBLED);
        assert!(
            ::core::ptr::fn_addr_eq(offloaded, DOUBLED),
            "the marker answered some callable other than the one it took",
        );
        assert_eq!(offloaded(19), DOUBLED(19));
        assert_eq!(offloaded(19), 38);
        assert_eq!(offloaded(u32::MAX), DOUBLED(u32::MAX));
    }

    /// The compiler's diagnostic item and the property's own image claim
    /// remain one contract across the `polyasm` and `polyasm-format` crates.
    #[test]
    fn property_diagnostic_items_encode_their_declared_requests() {
        let declared = [
            ("polyasm_property_accelerator", Accelerator::REQUEST),
            ("polyasm_property_cuda", CUDA::REQUEST),
            ("polyasm_property_dpa", DPA::REQUEST),
            ("polyasm_property_ebpf", EBPF::REQUEST),
            ("polyasm_property_llvm_bridge", LLVMBridge::REQUEST),
            ("polyasm_property_linux_safe", LinuxSafe::REQUEST),
            ("polyasm_property_native", Native::REQUEST),
            ("polyasm_property_p4", P4::REQUEST),
            ("polyasm_property_ptx", PTX::REQUEST),
            ("polyasm_property_rust", Rust::REQUEST),
            ("polyasm_property_static_clock", StaticClock::REQUEST),
            ("polyasm_property_static_memory", StaticMemory::REQUEST),
            (
                "polyasm_property_static_memory_upper",
                StaticMemoryUpper::REQUEST,
            ),
            ("polyasm_property_verilog", Verilog::REQUEST),
            ("polyasm_property_wasm", Wasm::REQUEST),
            ("polyasm_property_xdp", XDP::REQUEST),
        ];
        for (name, requested) in declared {
            assert_eq!(
                Attributes::from_property_diagnostic_item(name),
                Some(requested)
            );
        }
        assert_eq!(
            Attributes::from_property_diagnostic_item("unregistered"),
            None
        );
    }

    /// The claim the marker's property is written into an image as.
    ///
    /// Not a `#[test]`, for the reason the two items below it are not: the
    /// constant is computed while this crate is compiled, so there is no run
    /// in which it could differ, and the assertion is that the bridge from a
    /// property the compiler proves to a claim an image carries exists at all.
    const _: () = assert!(
        <Accelerator as Property>::REQUEST.bits()
            == Attributes::ACCELERATOR.bits()
    );

    /// The edge of [`checked_ceil_div`]: one cycle at three hertz rounds up
    /// to 333_333_334 nanoseconds rather than down, which is the case that
    /// decides whether a schedule can claim a deadline it misses.
    ///
    /// The zero clock this test used to refuse is gone from the question:
    /// [`ClockSchedule::clock_hz`] is a [`NonZeroU64`], so there is no
    /// schedule to build and no refusal to check.
    #[test]
    fn rounds_cost_up_only_at_the_boundary() {
        assert_eq!(
            ClockSchedule {
                clock_hz: NonZeroU64::new(3).unwrap(),
                cycles: 1,
            }
            .nanoseconds_ceil(),
            Some(333_333_334)
        );
    }
}
