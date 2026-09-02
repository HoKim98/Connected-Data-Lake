extern crate alloc;

use alloc::vec::Vec;
use core::marker::PhantomData;

use crate::{
    capability::{
        Capability, FunctionCfg, MachineClockHint, Rejection, ScopeReport,
    },
    error::{Error, ErrorKind, Result},
    graph::Function,
    target::Target,
};

/// A complete set of conservative function proofs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapabilityReport {
    capabilities: u32,
    cfg: FunctionCfg,
    machine_clock: Option<MachineClockHint>,
    memory_pages: Option<u32>,
    native_abi: bool,
    rejections: Vec<Rejection>,
    runtime_hints: Vec<u64>,
    scopes: Vec<ScopeReport>,
    static_cycles: Option<u64>,
}

pub(super) struct AnalysisMetadata {
    pub runtime_hints: Vec<u64>,
    pub scopes: Vec<ScopeReport>,
}

macro_rules! capability_proofs {
    ($($method:ident: $capability:ident => $property:ident),+ $(,)?) => {
        $(
            #[doc = concat!(
                "Returns core PolyASM `Always<",
                stringify!($property),
                ">` evidence when proven."
            )]
            pub fn $method(
                &self,
            ) -> Option<
                ::polyasm::property::Proof<::polyasm::property::$property>,
            > {
                self.proves(Capability::$capability).then(|| {
                    // SAFETY: this report came from the complete CFG analyzer.
                    unsafe { ::polyasm::property::Proof::new_unchecked() }
                })
            }
        )+
    };
}

impl CapabilityReport {
    capability_proofs!(
        ebpf_proof: Ebpf => EBPF,
        linux_safe_proof: LinuxSafe => LinuxSafe,
        static_memory_proof: StaticMemory => StaticMemory,
        static_memory_upper_proof: StaticMemoryUpper => StaticMemoryUpper,
    );

    pub(super) fn new(
        capabilities: u32,
        cfg: FunctionCfg,
        machine_clock: Option<MachineClockHint>,
        memory_pages: Option<u32>,
        native_abi: bool,
        rejections: Vec<Rejection>,
        metadata: AnalysisMetadata,
        static_cycles: Option<u64>,
    ) -> Self {
        Self {
            capabilities,
            cfg,
            machine_clock,
            memory_pages,
            native_abi,
            rejections,
            runtime_hints: metadata.runtime_hints,
            scopes: metadata.scopes,
            static_cycles,
        }
    }

    /// Returns the validated CFG.
    #[inline]
    pub const fn cfg(&self) -> &FunctionCfg {
        &self.cfg
    }

    /// Returns whether a capability was proven.
    #[inline]
    pub const fn proves(&self, capability: Capability) -> bool {
        self.capabilities & capability.bit() != 0
    }

    /// Returns failed proof obligations.
    #[inline]
    pub fn rejections(&self) -> &[Rejection] {
        &self.rejections
    }

    /// Returns opaque keys selecting runtime telemetry for this function.
    #[inline]
    pub fn runtime_hints(&self) -> &[u64] {
        &self.runtime_hints
    }

    /// Returns automatic `Always` derivation for function and statements.
    #[inline]
    pub fn scopes(&self) -> &[ScopeReport] {
        &self.scopes
    }

    /// Returns typed evidence for an automatically derived compiler scope.
    pub fn verify_scope<C>(&self, index: usize) -> Result<VerifiedScope<'_, C>>
    where
        C: CapabilityMarker,
    {
        self.verify_scope_for::<C, arch::Current>(index)
    }

    /// Returns architecture-scoped evidence for one compiler scope.
    pub fn verify_scope_for<C, A>(
        &self,
        index: usize,
    ) -> Result<VerifiedScope<'_, C, A>>
    where
        C: CapabilityMarker,
        A: ArchitectureEligibility,
    {
        let scope = self
            .scopes
            .get(index)
            .ok_or(Error::new(ErrorKind::AlwaysViolation))?;
        if !scope.proves(C::CAPABILITY)
            || !A::accepts_machine_clock(C::CAPABILITY, self.machine_clock)
        {
            return Err(proof_error(scope.rejections(), C::CAPABILITY));
        }
        Ok(VerifiedScope {
            scope,
            capability: PhantomData,
        })
    }

    /// Returns the statically calculated cycles, when available.
    #[inline]
    pub const fn static_cycles(&self) -> Option<u64> {
        self.static_cycles
    }

    /// Returns the machine-clock table used by this analysis.
    #[inline]
    pub(super) const fn machine_clock(&self) -> Option<MachineClockHint> {
        self.machine_clock
    }

    /// Returns the verified static schedule, when all timing data is valid.
    #[inline]
    pub const fn static_clock_schedule(
        &self,
    ) -> Option<::polyasm::property::ClockSchedule> {
        if !self.proves(Capability::StaticClock) {
            return None;
        }
        let Some(clock) = self.machine_clock else {
            return None;
        };
        let Some(cycles) = self.static_cycles else {
            return None;
        };
        ::polyasm::property::ClockSchedule::new(cycles, clock.clock_hz())
    }

    /// Returns board-scoped `Always<StaticClock>` evidence.
    #[inline]
    pub const fn static_clock_proof_for<A>(
        &self,
    ) -> Option<::polyasm::property::StaticClockProof<A>>
    where
        A: ::polyasm::property::StaticClockArchitecture,
    {
        let Some(schedule) = self.static_clock_schedule() else {
            return None;
        };
        let Some(clock) = self.machine_clock else {
            return None;
        };
        if !clock.matches_fpga_board(A::BOARD) {
            return None;
        }
        // SAFETY: StaticClock is set only after complete CFG timing analysis.
        let proof = unsafe {
            ::polyasm::property::Proof::<
                ::polyasm::property::StaticClock,
                A,
            >::new_unchecked()
        };
        // SAFETY: The schedule and property proof come from this same report.
        Some(unsafe {
            ::polyasm::property::StaticClockProof::new_unchecked(
                proof, schedule,
            )
        })
    }

    /// Returns the guest-memory context used for target admission.
    #[inline]
    pub const fn memory_pages(&self) -> Option<u32> {
        self.memory_pages
    }

    /// Returns whether the native lane's fixed argument table admits this
    /// function.
    #[inline]
    pub const fn native_abi(&self) -> bool {
        self.native_abi
    }

    /// Returns whether a concrete target is eligible.
    pub fn supports_target(&self, target: &Target) -> bool {
        match target {
            Target::Wasm => self.proves(Capability::Wasm),
            Target::Rust => self.proves(Capability::Rust),
            // A native placement is entered through one fixed argument
            // table, so a function that table cannot carry is ineligible
            // even though it compiles: offering it would rank a lane that
            // only ever falls back.
            Target::Native(_) => {
                self.native_abi && self.proves(Capability::Native)
            }
            Target::Ebpf => self.proves(Capability::Ebpf),
            Target::Xdp => self.proves(Capability::Xdp),
            Target::Verilog(name) => {
                self.proves(Capability::Verilog)
                    && crate::emit::verilog::FpgaBoard::from_target(name)
                        .is_some_and(|board| {
                            self.machine_clock == Some(board.clock())
                        })
            }
            Target::Cxl => {
                self.proves(Capability::Wasm)
                    && self.proves(Capability::StaticMemoryUpper)
            }
            Target::Cuda => self.proves(Capability::Cuda),
            Target::Dpa => self.proves(Capability::Dpa),
            Target::Ptx => self.proves(Capability::Ptx),
            Target::P4 => self.proves(Capability::P4),
            Target::LlvmBridge => self.proves(Capability::LlvmBridge),
        }
    }

    #[inline]
    pub(super) fn proof_error(&self, capability: Capability) -> Error {
        proof_error(&self.rejections, capability)
    }
}

fn proof_error(rejections: &[Rejection], capability: Capability) -> Error {
    let mut error = Error::new(ErrorKind::AlwaysViolation);
    if let Some(rejection) = rejections
        .iter()
        .find(|rejection| rejection.capability == capability)
    {
        if let Some(block) = rejection.block {
            error = error.at_block(block);
        }
        if let Some(instruction) = rejection.instruction {
            error = error.at_instruction(instruction);
        }
    }
    error
}

/// A property selected for compiler-issued proof construction.
pub trait CapabilityMarker {
    const CAPABILITY: Capability;

    /// Public language property proven by this compiler capability.
    type Property: ::polyasm::property::Property;
}

/// Architecture marker types shared with the PolyASM language.
pub use polyasm::property::{Architecture as ArchitectureMarker, arch};

/// Architecture-scoped admission used by compiler-issued evidence.
pub trait ArchitectureEligibility: ArchitectureMarker {
    fn accepts(capability: Capability) -> bool;

    /// Returns whether architecture admission also accepts this clock table.
    #[inline]
    fn accepts_machine_clock(
        capability: Capability,
        _machine_clock: Option<MachineClockHint>,
    ) -> bool {
        Self::accepts(capability)
    }
}

macro_rules! architecture_eligibility {
    ($($architecture:ident => [$($capability:ident),* $(,)?]),+ $(,)?) => {
        $(
            impl ArchitectureEligibility for arch::$architecture {
                #[inline]
                fn accepts(capability: Capability) -> bool {
                    matches!(capability, $(Capability::$capability)|*)
                }
            }
        )+
    };
}

impl ArchitectureEligibility for arch::Host {
    #[inline]
    fn accepts(_capability: Capability) -> bool {
        true
    }
}

impl ArchitectureEligibility for arch::Polyasm {
    #[inline]
    fn accepts(_capability: Capability) -> bool {
        true
    }
}

architecture_eligibility! {
    Aarch64 => [Native, Rust, StaticClock, StaticMemory, StaticMemoryUpper, Wasm],
    Cxl => [StaticMemory, StaticMemoryUpper, Wasm],
    Dpu => [Accelerator, StaticClock, StaticMemory, StaticMemoryUpper],
    Ebpf => [Ebpf, LinuxSafe, StaticClock, StaticMemory, StaticMemoryUpper],
    Fpga => [StaticMemory, StaticMemoryUpper, Verilog],
    Gpu => [Accelerator, StaticClock, StaticMemory, StaticMemoryUpper],
    Riscv64 => [Native, Rust, StaticClock, StaticMemory, StaticMemoryUpper, Wasm],
    Wasm32 => [StaticClock, StaticMemory, StaticMemoryUpper, Wasm],
    X86_64 => [Native, Rust, StaticClock, StaticMemory, StaticMemoryUpper, Wasm],
    Xdp => [LinuxSafe, StaticClock, StaticMemory, StaticMemoryUpper, Xdp],
}

macro_rules! fpga_architecture_eligibility {
    ($(
        $architecture:ident, $constant:ident => {
            diagnostic_item: $diagnostic_item:literal,
            target: $target:literal,
            clock_hz: $clock_hz:literal,
            atomic: $atomic:ident,
            cycles: $cycles:expr
        }
    ),+ $(,)?) => {
        $(
            impl ArchitectureEligibility for arch::$architecture {
                #[inline]
                fn accepts(capability: Capability) -> bool {
                    matches!(
                        capability,
                        Capability::StaticClock
                            | Capability::StaticMemory
                            | Capability::StaticMemoryUpper
                            | Capability::Verilog
                    )
                }

                #[inline]
                fn accepts_machine_clock(
                    capability: Capability,
                    machine_clock: Option<MachineClockHint>,
                ) -> bool {
                    if !Self::accepts(capability) {
                        return false;
                    }
                    if !matches!(
                        capability,
                        Capability::StaticClock | Capability::Verilog
                    ) {
                        return true;
                    }
                    machine_clock.is_some_and(|clock| {
                        clock.matches_fpga_board(
                            &::polyasm_format::board::$constant,
                        )
                    })
                }
            }
        )+
    };
}

::polyasm_format::polyasm_for_each_fpga_board!(fpga_architecture_eligibility);

/// Capability marker types.
pub mod marker {
    use crate::capability::proof::{Capability, CapabilityMarker};

    macro_rules! marker {
        ($($name:ident => $property:ident),+ $(,)?) => {
            $(
                #[derive(Copy, Clone, Debug, PartialEq, Eq)]
                pub struct $name;

                impl CapabilityMarker for $name {
                    const CAPABILITY: Capability = Capability::$name;

                    type Property = ::polyasm::property::$property;
                }
            )+
        };
    }

    marker!(
        Accelerator => Accelerator,
        Cuda => CUDA,
        Dpa => DPA,
        Ebpf => EBPF,
        LinuxSafe => LinuxSafe,
        LlvmBridge => LLVMBridge,
        Native => Native,
        P4 => P4,
        Ptx => PTX,
        Rust => Rust,
        StaticClock => StaticClock,
        StaticMemory => StaticMemory,
        StaticMemoryUpper => StaticMemoryUpper,
        Verilog => Verilog,
        Wasm => Wasm,
        Xdp => XDP,
    );
}

/// A validated function carrying typed compiler evidence.
pub struct Verified<'a, C, A = arch::Current>
where
    C: CapabilityMarker,
    A: ArchitectureMarker,
{
    function: &'a Function,
    report: CapabilityReport,
    capability: PhantomData<(C, A)>,
}

// SAFETY: `Verified` is constructible only through the analyzer's `verify*`
// APIs, which establish the complete-function property and architecture
// admission before creating the value.
unsafe impl<C, A> ::polyasm::property::CompilerEvidence<C::Property, A>
    for Verified<'_, C, A>
where
    C: CapabilityMarker,
    A: ArchitectureEligibility,
{
}

/// One compiler scope carrying automatically derived typed evidence.
pub struct VerifiedScope<'a, C, A = arch::Current>
where
    C: CapabilityMarker,
    A: ArchitectureMarker,
{
    scope: &'a ScopeReport,
    capability: PhantomData<(C, A)>,
}

// SAFETY: `VerifiedScope` is constructible only through `verify_scope_for`,
// which checks both the automatically derived scope bit and architecture
// admission for `C`.
unsafe impl<C, A> ::polyasm::property::CompilerEvidence<C::Property, A>
    for VerifiedScope<'_, C, A>
where
    C: CapabilityMarker,
    A: ArchitectureEligibility,
{
}

impl<C, A> VerifiedScope<'_, C, A>
where
    C: CapabilityMarker,
    A: ArchitectureMarker,
{
    /// Returns the automatically verified compiler scope.
    #[inline]
    pub const fn scope(&self) -> &ScopeReport {
        self.scope
    }

    /// Returns the sealed public `Always<C::Property, A>` marker.
    #[inline]
    pub const fn always_proof(
        &self,
    ) -> ::polyasm::property::Proof<C::Property, A> {
        // SAFETY: This value exists only after automatic scope and
        // architecture verification for `C` succeeds.
        unsafe { ::polyasm::property::Proof::new_unchecked() }
    }
}

impl<A> VerifiedScope<'_, marker::StaticMemory, A>
where
    A: ArchitectureMarker,
{
    /// Returns core evidence for this statement, closure, or function scope.
    #[inline]
    pub const fn static_memory_proof(
        &self,
    ) -> ::polyasm::property::Proof<::polyasm::property::StaticMemory, A> {
        // SAFETY: `VerifiedScope<StaticMemory, A>` can only be constructed
        // from automatically derived scope metadata and architecture admission.
        unsafe { ::polyasm::property::Proof::new_unchecked() }
    }
}

impl<'a, C, A> Verified<'a, C, A>
where
    C: CapabilityMarker,
    A: ArchitectureMarker,
{
    pub(super) const fn new(
        function: &'a Function,
        report: CapabilityReport,
    ) -> Self {
        Self {
            function,
            report,
            capability: PhantomData,
        }
    }

    /// Returns the verified function.
    #[inline]
    pub const fn function(&self) -> &'a Function {
        self.function
    }

    /// Returns all proofs established during verification.
    #[inline]
    pub const fn report(&self) -> &CapabilityReport {
        &self.report
    }

    /// Returns the sealed public `Always<C::Property, A>` marker.
    #[inline]
    pub const fn always_proof(
        &self,
    ) -> ::polyasm::property::Proof<C::Property, A> {
        // SAFETY: `Verified<C, A>` is constructed only after complete graph
        // and architecture admission for `C` succeeds.
        unsafe { ::polyasm::property::Proof::new_unchecked() }
    }
}

impl<A> Verified<'_, marker::StaticClock, A>
where
    A: ::polyasm::property::StaticClockArchitecture,
{
    /// Returns architecture-scoped value-carrying static-clock evidence.
    #[inline]
    pub const fn static_clock_proof(
        &self,
    ) -> Option<::polyasm::property::StaticClockProof<A>> {
        self.report.static_clock_proof_for::<A>()
    }
}

impl<A> Verified<'_, marker::StaticMemory, A>
where
    A: ArchitectureMarker,
{
    /// Returns architecture-scoped core `Always<StaticMemory>` evidence.
    #[inline]
    pub const fn static_memory_proof(
        &self,
    ) -> ::polyasm::property::Proof<::polyasm::property::StaticMemory, A> {
        // SAFETY: `Verified<StaticMemory, A>` is constructed only after both
        // capability and architecture admission succeed.
        unsafe { ::polyasm::property::Proof::new_unchecked() }
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use crate::{
        capability::{
            AnalysisHints, Capability, FunctionAnalyzer, ScopeKind,
            proof::{
                ArchitectureEligibility, Verified, VerifiedScope, arch, marker,
            },
        },
        graph::{
            BasicBlock, CallableKind, Function, Immediate, Instruction,
            Signature, Terminator, ValueType,
        },
    };

    fn require_ebpf<
        T: ::polyasm::property::Always<::polyasm::property::EBPF, arch::Ebpf>,
    >(
        _scope: &T,
    ) {
    }

    #[test]
    fn architecture_admission_is_target_scoped() {
        assert!(arch::Fpga::accepts(Capability::Verilog));
        assert!(!arch::Fpga::accepts(Capability::StaticClock));
        assert!(!arch::Fpga::accepts(Capability::Ebpf));
        assert!(arch::Ebpf::accepts(Capability::Ebpf));
        assert!(arch::XilinxZynq7000At100Mhz::accepts(
            Capability::StaticClock
        ));
        let clock = super::MachineClockHint::from_fpga_board(
            &::polyasm_format::board::XILINX_ZYNQ_7000_AT_100_MHZ,
        );
        assert!(arch::XilinxZynq7000At100Mhz::accepts_machine_clock(
            Capability::StaticClock,
            Some(clock),
        ));
        assert!(!arch::XilinxAlveoU250At250Mhz::accepts_machine_clock(
            Capability::StaticClock,
            Some(clock),
        ));
    }

    #[test]
    fn verified_function_closure_and_statement_are_always_values() {
        let mut function = Function::new(
            "entry::{closure#0}",
            Signature {
                params: vec![],
                returns: vec![ValueType::U64],
            },
        );
        function.set_callable_kind(CallableKind::Closure);
        function.registers.push(ValueType::U64);
        function.blocks.push(BasicBlock::new(
            vec![Instruction::Const {
                dst: 0,
                value: Immediate::U64(42),
            }],
            Terminator::Return(vec![0]),
        ));
        let verified: Verified<'_, marker::Ebpf, arch::Ebpf> = FunctionAnalyzer
            .verify_for(&function, AnalysisHints::default())
            .unwrap();
        require_ebpf(&verified);
        assert_eq!(verified.report().scopes()[0].kind(), ScopeKind::Closure);

        let statement: VerifiedScope<'_, marker::Ebpf, arch::Ebpf> =
            verified.report().verify_scope_for(1).unwrap();
        require_ebpf(&statement);
        assert_eq!(
            statement.scope().kind(),
            ScopeKind::Statement {
                block: 0,
                instruction: 0,
            }
        );
    }
}
