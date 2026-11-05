//! Compiler properties a guest requires of its code, and the requests that
//! carry them into a `.poly` image.

#[cfg(all(not(feature = "skip-verify"), target_abi = "polyasm"))]
mod assert;
mod callable;
mod function;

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
        approximate_dot, bind_static_clock, lower_marked_call_site, marker,
        offload, request_offload, require_always, require_not_always,
        require_statement, sigbpf,
    },
};

/// A marker implemented by compiler-checked code properties.
pub trait Property {
    /// How this property is spelled in one record's offload request.
    ///
    /// The bridge between a property, which is a type the compiler reasons
    /// about and which every image leaves out, and
    /// [`::polyasm_format::ir::Attributes`], which is a set of bits an image
    /// carries and every compiler leaves unread. [`offload`] is what crosses
    /// it: a guest names a property and a target in its source, the
    /// compiler proves `Always<P, Arch>` or stops the build, and what
    /// survives into the record is this constant.
    ///
    /// A property the record format states zero bits for answers
    /// [`::polyasm_format::ir::Attributes::NONE`], the same answer a frontend
    /// that proved zero properties gives: the format's claim set stays small,
    /// and a property outside it is proven at compile time and asks zero
    /// questions of a placement.
    const REQUEST: ::polyasm_format::ir::Attributes;

    /// Optional numerical request retained alongside the marked body.
    /// The compiler reads this from the concrete property's type parameter;
    /// a host proves the decoded function and target arithmetic separately.
    const APPROXIMATE_DOT: Option<
        ::polyasm_format::executable::ApproximateDot,
    > = None;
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
/// [`marker`] and the host checks the bound from the decoded body.
#[cfg_attr(
    target_abi = "polyasm",
    rustc_diagnostic_item = "polyasm_property_approximate_dot"
)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct ApproximateDot<const GAMMA_EXPONENT: u8, Accumulator = Fp32>(
    PhantomData<Accumulator>,
);

impl<const GAMMA_EXPONENT: u8> Property
    for ApproximateDot<GAMMA_EXPONENT, Fp32>
{
    const APPROXIMATE_DOT: Option<
        ::polyasm_format::executable::ApproximateDot,
    > = Some(
        match ::polyasm_format::executable::ApproximateDot::fp32(GAMMA_EXPONENT)
        {
            Some(request) => request,
            None => panic!("ApproximateDot exponent must be in 1..=127"),
        },
    );
    const REQUEST: Attributes = Attributes::ACCELERATOR;
}

/// A type-level execution architecture.
pub trait Architecture {
    /// How this architecture is spelled in one record's offload request.
    ///
    /// The other half of [`Property::REQUEST`], and the bridge the same kind
    /// of gap: an architecture is a type the compiler reasons about and every
    /// image leaves out, and [`::polyasm_format::ir::Architecture`] is a byte
    /// an image carries and every compiler leaves unread. [`offload`] is what
    /// crosses it. A guest names a property and a target in its source, the
    /// compiler proves `Always<P, Arch>` or stops the build, and what
    /// survives into the record is this constant beside that one.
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
    /// Private to this module and named in that trait's supertrait list, so
    /// this crate alone implements the public trait. A clock rate is target
    /// ABI data, and the seal keeps every schedule comparison downstream on
    /// the registered board frequencies.
    pub trait StaticClockArchitecture {}
}

/// An execution architecture with one compiler-registered machine clock.
///
/// This trait is sealed: a clock rate is target ABI data, so the registered
/// boards form the complete set of static-clock architectures and each keeps
/// its registered frequency.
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

    #[rustc_macro_transparency = "semiopaque"]
    macro architecture($($name:ident => $diagnostic:literal),+ $(,)?) {
        $(
            /// One type-level architecture, generated once per name.
            ///
            /// A unit struct, because it is a
            /// *type* argument to `Always<T, Arch>`: the same function
            /// holds a property on one architecture and fails it on
            /// another, and that difference is a compile error, with zero
            /// runtime comparison. The diagnostic item is what lets the
            /// compiler name the architecture in its own diagnostic message.
            #[cfg_attr(target_abi = "polyasm", rustc_diagnostic_item = $diagnostic)]
            #[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
            pub struct $name;

            impl Architecture for $name {
                /// The row the record format spells this architecture in.
                ///
                /// Named by this type's own name: the record format's rows
                /// carry the same spellings as the types here, so an
                /// architecture added in one place alone stops the build
                /// at this line.
                const REQUEST: ::polyasm_format::ir::Architecture =
                    ::polyasm_format::ir::Architecture::$name;
            }
        )+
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

    #[rustc_macro_transparency = "semiopaque"]
    macro fpga_architecture($(
        $name:ident, $constant:ident => {
            diagnostic_item: $diagnostic:literal,
            target: $target:literal,
            clock_hz: $clock_hz:literal,
            atomic: $atomic:ident,
            cycles: $cycles:expr
        }
    ),+ $(,)?) {
        $(
            /// One type-level FPGA board, generated once per registered
            /// board.
            ///
            /// Distinct from the plain architectures above because a board
            /// additionally carries a clock, which is what makes
            /// `StaticClock` provable on it at all. The board list comes
            /// from `polyasm_for_each_fpga_board!`,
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
                /// A reference to the shared constant, and zero copies of
                /// its fields, so the clock a schedule is proven against is
                /// the same value the emitter and the runtime read.
                /// Duplicating the frequency here would let a design be
                /// proven at one rate and synthesised at another, with
                /// zero checks to catch it.
                const BOARD: &'static ::polyasm_format::board::FpgaBoard =
                    &::polyasm_format::board::$constant;
            }

            impl $name {
                /// The stable Verilog board target represented by this type.
                pub const TARGET: &'static str =
                    ::polyasm_format::board::$constant.target();
            }
        )+
    }

    ::polyasm_format::polyasm_for_each_fpga_board!(fpga_architecture);

    cfg_select! {
        not(target_abi = "polyasm") => {
            /// The architecture selected by the active Rust compilation
            /// adapter.
            pub type Current = Host;
        }
        _ => {
            /// The architecture selected by `polyasm-unknown-unknown`.
            pub type Current = Polyasm;
        }
    }
}

pub use self::arch::Current;

cfg_select! {
    not(target_abi = "polyasm") => {
        /// Asserts that `Current` is `Host` off the PolyASM target.
        ///
        /// Anonymous, because the type check is the whole statement.
        /// `Current` is what every unparameterised certificate defaults to, so
        /// this holds every such certificate on the architecture the code
        /// builds for.
        const _: arch::Current = arch::Host;
    }
    _ => {
        /// The same assertion for the `polyasm-unknown-unknown` arm, so
        /// whichever arm is compiled is the one that gets checked.
        const _: arch::Current = arch::Polyasm;
    }
}

/// Unsafe compiler-certificate boundary backing [`Always`].
///
/// This trait is public so the separate `polytime-compiler` crate attaches a
/// certificate to the exact compiler-checked function, closure, or statement
/// value; application code leaves it to the compiler. As with an unsafe
/// manual implementation of `Send` or `Sync`, an incorrect implementation
/// breaks compiler guarantees.
///
/// # Safety
///
/// Implementors represent a scope for which the complete PolyASM analyzer
/// proved `T` on `Arch`, and the certificate stays tied to that scope.
#[doc(hidden)]
#[cfg_attr(target_abi = "polyasm", lang = "polyasm_compiler_certificate")]
#[diagnostic::on_unimplemented(
    message = "PolyASM leaves `Always<{T}, {Arch}>` unproven for `{Self}`",
    label = "this code falls outside the requested PolyASM property",
    note = "the compiler derives a certificate for each statement, closure, and function and reports its source-located diagnostic"
)]
pub unsafe trait CompilerCertificate<T: Property, Arch: Architecture> {}

/// Unsafe compiler-certificate boundary backing [`NotAlways`].
///
/// # Safety
///
/// Implementors represent a scope for which the complete PolyASM analyzer
/// produced a concrete counterexample to `Always<T, Arch>`.
#[doc(hidden)]
#[cfg_attr(target_abi = "polyasm", lang = "polyasm_compiler_counterexample")]
#[diagnostic::on_unimplemented(
    message = "PolyASM leaves `NotAlways<{T}, {Arch}>` unproven for `{Self}`",
    label = "this code lacks a compiler-issued negative property certificate",
    note = "a negative certificate comes from a concrete source-located diagnostic alone; a missing positive certificate leaves the property open"
)]
pub unsafe trait CompilerCounterexample<T: Property, Arch: Architecture> {}

/// Exact compiler-issued cycle and clock certificate for one callable body.
///
/// `CYCLES` is a const parameter, so that
/// two different counts are two different bounds: a callable proven at three
/// cycles fails a requirement for four, and the mismatch is a compile error,
/// with zero comparison someone has to remember to write.
///
/// # Safety
///
/// Implementors are the exact callable whose complete normalized graph
/// is proven to take `CYCLES` at the immutable clock registered for `Arch`.
#[doc(hidden)]
#[cfg_attr(
    target_abi = "polyasm",
    lang = "polyasm_compiler_static_clock_certificate"
)]
#[diagnostic::on_unimplemented(
    message = "PolyASM leaves the requested static schedule unbound for `{Self}`",
    label = "this callable lacks a compiler-issued exact schedule certificate",
    note = "the requested cycle count must exactly match the normalized compiler schedule for this concrete board architecture"
)]
pub unsafe trait CompilerStaticClockCertificate<
    Arch: StaticClockArchitecture,
    const CYCLES: u64,
>
{
}

cfg_select! {
    not(target_abi = "polyasm") => {
        /// Compiler-issued certificate that a scope always satisfies `T` on
        /// `Arch`.
        ///
        /// PolyASM owns its generic auto-trait lang item, and ordinary host
        /// Rust leaves it out. Host-side analyzers therefore return a typed,
        /// method-free checked function or scope value through this
        /// compatibility bound. The built-in `polyasm-unknown-unknown`
        /// target uses the compiler-owned [`Always`] auto trait below
        /// and derives it directly from normalized MIR. The exact property
        /// certificate remains the low-level token a certificate crosses the
        /// compiler/runtime crate boundary in.
        ///
        /// A certificate for one property stands for that property alone: a
        /// `Certificate<StaticClock, arch::Polyasm>` handed where
        /// `Always<StaticMemory, arch::Polyasm>` is required stops the build
        /// with `E0277`.
        #[diagnostic::on_unimplemented(
            message = "PolyASM leaves `Always<{T}, {Arch}>` unproven for `{Self}`",
            label = "this code falls outside the requested PolyASM property",
            note = "the compiler derives `Always` for each statement, closure, and function; inspect its source-located diagnostic, and repair the operation it names"
        )]
        pub trait Always<T: Property, Arch: Architecture = Current>:
            CompilerCertificate<T, Arch>
        {
        }

        impl<E, T, Arch> Always<T, Arch> for E
        where
            E: CompilerCertificate<T, Arch>,
            T: Property,
            Arch: Architecture,
        {
        }
    }
    _ => {
        /// Compiler-derived auto trait for a source scope on one architecture.
        ///
        /// Unlike structural auto traits, this compiler-owned generic auto
        /// trait is implemented only when rustc's normalized MIR
        /// analysis proves `T` for the concrete function item or
        /// closure on `Arch`.
        #[diagnostic::on_unimplemented(
            message = "PolyASM leaves `Always<{T}, {Arch}>` unproven for `{Self}`",
            label = "this code falls outside the requested PolyASM property",
            note = "the compiler derives `Always` for each statement, closure, and function; inspect its source-located diagnostic, and repair the operation it names"
        )]
        #[lang = "polyasm_always"]
        pub auto trait Always<T: Property, Arch: Architecture = Current> {}
    }
}

/// Compiler-issued certificate that a scope falls outside `Always<T, Arch>`.
#[diagnostic::on_unimplemented(
    message = "PolyASM leaves `NotAlways<{T}, {Arch}>` unproven for `{Self}`",
    label = "this code lacks a compiler-issued negative property certificate",
    note = "the compiler derives a negative certificate from a concrete source-located diagnostic alone; a missing positive certificate leaves the property open"
)]
pub trait NotAlways<T: Property, Arch: Architecture = Current>:
    CompilerCounterexample<T, Arch>
{
}

impl<E, T, Arch> NotAlways<T, Arch> for E
where
    E: CompilerCounterexample<T, Arch>,
    T: Property,
    Arch: Architecture,
{
}

#[rustc_macro_transparency = "semiopaque"]
macro properties($($(#[$attribute:meta])* $name:ident => $request:expr),+ $(,)?) {
    $(
        $(#[$attribute])*
        /// One provable property, generated once per name.
        ///
        /// A unit struct so it serves as a type argument to
        /// `Always<T, Arch>`. The attributes are forwarded from the
        /// invocation rather than written here, because each property
        /// carries its own doc comment and its own diagnostic item: the
        /// macro supplies the shape, and the invocation the meaning. The
        /// request is forwarded for the same reason: how a property is
        /// spelled in an image is part of what the property means, and the
        /// macro knows only that every property has one.
        #[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
        pub struct $name;

        impl Property for $name {
            const REQUEST: ::polyasm_format::ir::Attributes = $request;
        }
    )+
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
    /// Verilog eligibility with compiler-checked linear-memory accesses.
    ///
    /// Sized Rust references provide their pointee's alignment and extent.
    /// Integer atomics retain this certificate through their `UnsafeCell`
    /// storage. An unproven raw pointer provides zero such memory guarantees.
    #[cfg_attr(target_abi = "polyasm", rustc_diagnostic_item = "polyasm_property_verilog")]
    Verilog => Attributes::NONE,
    /// Wasm eligibility with ordinary runtime linear-memory checks.
    ///
    /// This property admits dynamic loops and indexing; [`StaticMemory`] stays a
    /// separate property, and every memory check stays in place. Concrete
    /// iterator and method bodies are checked after MIR normalization.
    #[cfg_attr(target_abi = "polyasm", rustc_diagnostic_item = "polyasm_property_wasm")]
    Wasm => Attributes::NONE,
    /// XDP eligibility.
    #[cfg_attr(target_abi = "polyasm", rustc_diagnostic_item = "polyasm_property_xdp")]
    XDP => Attributes::NONE,
);

/// Compiler-checked, zero-sized certificate for `Always<T>`.
///
/// The type deliberately offers zero safe constructors and zero `Default`
/// implementations: a certificate is issued by a checker, or explicitly assumed
/// at the unsafe boundary below.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Certificate<T: Property, Arch: Architecture = Current>(
    PhantomData<(T, Arch)>,
);

// SAFETY: the private field and absence of `Default` prevent safe
// fabrication. Construction is an explicit compiler/checker trust boundary.
unsafe impl<T: Property, Arch: Architecture> CompilerCertificate<T, Arch>
    for Certificate<T, Arch>
{
}

impl<T: Property, Arch: Architecture> Certificate<T, Arch> {
    /// Creates a certificate after a checker establishes `T`.
    ///
    /// # Safety
    ///
    /// The caller has checked that the complete graph always satisfies `T`.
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
    /// zero-frequency clock establishes zero static timing, and the type keeps
    /// every reader free of an error path for a figure outside the reader's
    /// reach.
    pub clock_hz: NonZeroU64,

    /// The statically bounded cycle count.
    pub cycles: u64,
}

impl ClockSchedule {
    /// Returns the conservative whole-nanosecond execution bound.
    ///
    /// The bound rounds up: a body that takes any part of a nanosecond takes
    /// that nanosecond. Exact comparison stays rational; this conversion
    /// serves integer-nanosecond cost interfaces.
    #[inline]
    pub const fn nanoseconds_ceil(&self) -> Option<u128> {
        match u128::from(self.cycles).checked_mul(NANOSECONDS_PER_SECOND) {
            Some(numerator) => {
                Some(numerator.div_ceil(u128::from(self.clock_hz.get())))
            }
            None => None,
        }
    }
}

/// Compiler-checked static-clock certificate for one execution architecture.
///
/// Construction consumes an existing graph certificate, so a schedule becomes
/// an `Always<StaticClock, Arch>` certificate through that graph certificate
/// alone.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct StaticClockCertificate<Arch: Architecture = Current> {
    certificate: Certificate<StaticClock, Arch>,
    schedule: ClockSchedule,
}

// SAFETY: construction requires a matching compiler-issued property
// certificate and a schedule for the same complete graph.
unsafe impl<Arch: Architecture> CompilerCertificate<StaticClock, Arch>
    for StaticClockCertificate<Arch>
{
}

impl<Arch: Architecture> StaticClockCertificate<Arch> {
    /// Attaches an exact schedule to a checked static-clock certificate.
    ///
    /// # Safety
    ///
    /// The schedule describes the complete graph represented by
    /// `certificate`.
    #[inline]
    pub const unsafe fn new_unchecked(
        certificate: Certificate<StaticClock, Arch>,
        schedule: ClockSchedule,
    ) -> Self {
        Self {
            certificate,
            schedule,
        }
    }

    /// Returns the underlying graph-property certificate.
    #[inline]
    pub const fn certificate(&self) -> &Certificate<StaticClock, Arch> {
        &self.certificate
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
/// are reduced to their lowest terms in integer arithmetic alone.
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

/// Const-evaluable elapsed-time equality for checked clock certificates.
pub const trait ClockEq<Rhs = Self>:
    CompilerCertificate<StaticClock, Self::LhsArch>
where
    Rhs: CompilerCertificate<StaticClock, Self::RhsArch>,
{
    /// The architecture of the left static-clock certificate.
    type LhsArch: Architecture;

    /// The architecture of the right static-clock certificate.
    type RhsArch: Architecture;

    /// Compares two exact `cycles / clock_hz` schedules.
    ///
    /// `None` fails closed if an intermediate exact calculation overflows.
    fn clock_eq(&self, rhs: &Rhs) -> Option<bool>;
}

/// Const-evaluable elapsed-time ordering for checked clock certificates.
pub const trait ClockOrd<Rhs = Self>: [const] ClockEq<Rhs>
where
    Rhs: CompilerCertificate<StaticClock, Self::RhsArch>,
{
    /// Orders exact elapsed times. `Less` means the left schedule is faster.
    fn clock_cmp(&self, rhs: &Rhs) -> Option<Ordering>;

    /// Computes the exact absolute elapsed-time difference.
    fn clock_delta(&self, rhs: &Rhs) -> Option<ClockDelta>;
}

/// The faster side selected from two checked static schedules.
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

/// Selects the faster checked schedule during const evaluation.
///
/// This is the clock-wise optimizer boundary: every certificate pair
/// implementing [`ClockOrd`] takes part with its timing kept exact, free of
/// floating point and rounded nanoseconds.
#[inline]
pub const fn select_clock<Lhs, Rhs>(
    lhs: &Lhs,
    rhs: &Rhs,
) -> Option<ClockSelection>
where
    Lhs: [const] ClockOrd<Rhs>,
    Rhs: CompilerCertificate<StaticClock, <Lhs as ClockEq<Rhs>>::RhsArch>,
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

/// Two checked schedules compare equal when they take the same wall time.
///
/// The architectures are free parameters: comparing a certificate on an FPGA
/// against one on XDP is the whole point, since a placement chooses between
/// them. What is compared is time rather than cycles, which is why this goes
/// through `compare_schedules` rather than reading `cycles` directly.
///
/// `const impl` so a comparison settles during const evaluation, which is
/// what lets a placement be decided at compile time.
const impl<LhsArch, RhsArch> ClockEq<StaticClockCertificate<RhsArch>>
    for StaticClockCertificate<LhsArch>
where
    LhsArch: Architecture,
    RhsArch: Architecture,
{
    /// The architecture the left schedule is proven on, carried so a caller
    /// names which side of a comparison came from where.
    type LhsArch = LhsArch;
    /// The architecture the right schedule is proven on.
    type RhsArch = RhsArch;

    /// Answers `None` where the comparison would overflow, rather than
    /// guessing.
    ///
    /// Equality is read off the same ordering the other two methods use, so
    /// `clock_eq`, `clock_cmp` and `clock_delta` agree about every pair of
    /// schedules.
    #[inline]
    fn clock_eq(&self, rhs: &StaticClockCertificate<RhsArch>) -> Option<bool> {
        let Some((ordering, _)) =
            compare_schedules(self.schedule, rhs.schedule)
        else {
            return None;
        };
        Some(matches!(ordering, Ordering::Equal))
    }
}

/// Checked schedules order by wall time, across architectures.
///
/// Faster is `Less`, because what is being compared is elapsed time rather
/// than speed. The order is total where the scaling stays within `u128`, which
/// is why every method answers an `Option`.
const impl<LhsArch, RhsArch> ClockOrd<StaticClockCertificate<RhsArch>>
    for StaticClockCertificate<LhsArch>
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
    fn clock_cmp(
        &self,
        rhs: &StaticClockCertificate<RhsArch>,
    ) -> Option<Ordering> {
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
        rhs: &StaticClockCertificate<RhsArch>,
    ) -> Option<ClockDelta> {
        let Some((_, delta)) = compare_schedules(self.schedule, rhs.schedule)
        else {
            return None;
        };
        Some(delta)
    }
}

/// Compares two schedules exactly, by cross-multiplication rather than by
/// dividing.
///
/// `lhs.cycles / lhs.clock_hz` against `rhs.cycles / rhs.clock_hz` is compared
/// as `lhs.cycles * rhs.clock_hz` against `rhs.cycles * lhs.clock_hz`, in
/// `u128`, so every product is exact and two distinct schedules always compare
/// distinct.
/// Every multiply is checked and answers `None` on overflow: an absent
/// comparison is the correct answer there, whereas a wrapped product would
/// order two schedules backwards and a placement would act on it.
///
/// The delta is reduced by its greatest common divisor, so the same difference
/// has one spelling however it is reached and two deltas compare for
/// equality directly.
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
