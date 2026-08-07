extern crate alloc;

use alloc::vec::Vec;
use core::marker::PhantomData;

use super::{Capability, FunctionCfg, MachineClockHint, Rejection};
use crate::{graph::Function, target::Target};

/// A complete set of conservative function proofs.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CapabilityReport {
    capabilities: u32,
    cfg: FunctionCfg,
    machine_clock: Option<MachineClockHint>,
    memory_pages: Option<u32>,
    rejections: Vec<Rejection>,
    runtime_hints: Vec<u64>,
    static_cycles: Option<u64>,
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
                polyasm::property::Proof<polyasm::property::$property>,
            > {
                self.proves(Capability::$capability).then(|| {
                    // SAFETY: this report came from the complete CFG analyzer.
                    unsafe { polyasm::property::Proof::new_unchecked() }
                })
            }
        )+
    };
}

impl CapabilityReport {
    pub(super) fn new(
        capabilities: u32,
        cfg: FunctionCfg,
        machine_clock: Option<MachineClockHint>,
        memory_pages: Option<u32>,
        rejections: Vec<Rejection>,
        runtime_hints: Vec<u64>,
        static_cycles: Option<u64>,
    ) -> Self {
        Self {
            capabilities,
            cfg,
            machine_clock,
            memory_pages,
            rejections,
            runtime_hints,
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

    /// Returns the statically calculated cycles, when available.
    #[inline]
    pub const fn static_cycles(&self) -> Option<u64> {
        self.static_cycles
    }

    /// Returns the verified static schedule, when all timing data is valid.
    #[inline]
    pub const fn static_clock_schedule(
        &self,
    ) -> Option<polyasm::property::ClockSchedule> {
        if !self.proves(Capability::StaticClock) {
            return None;
        }
        let Some(clock) = self.machine_clock else {
            return None;
        };
        let Some(cycles) = self.static_cycles else {
            return None;
        };
        polyasm::property::ClockSchedule::new(cycles, clock.clock_hz())
    }

    /// Returns value-carrying `Always<StaticClock>` evidence.
    #[inline]
    pub const fn static_clock_proof(
        &self,
    ) -> Option<polyasm::property::StaticClockProof> {
        let Some(schedule) = self.static_clock_schedule() else {
            return None;
        };
        // SAFETY: StaticClock is set only after complete CFG timing analysis.
        let proof = unsafe {
            polyasm::property::Proof::<
                polyasm::property::StaticClock,
            >::new_unchecked()
        };
        // SAFETY: The schedule and property proof come from this same report.
        Some(unsafe {
            polyasm::property::StaticClockProof::new_unchecked(proof, schedule)
        })
    }

    /// Returns the guest-memory context used for target admission.
    #[inline]
    pub const fn memory_pages(&self) -> Option<u32> {
        self.memory_pages
    }

    /// Returns whether a concrete target is eligible.
    pub fn supports_target(&self, target: &Target) -> bool {
        match target {
            Target::Wasm => self.proves(Capability::Wasm),
            Target::Rust => self.proves(Capability::Rust),
            Target::Native(_) => self.proves(Capability::Native),
            Target::Ebpf => self.proves(Capability::Ebpf),
            Target::Xdp => self.proves(Capability::Xdp),
            Target::Verilog(name) => {
                self.proves(Capability::Verilog)
                    && crate::emit::verilog::FpgaBoard::from_target(name)
                        .is_some_and(|board| {
                            self.machine_clock == Some(board.clock)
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

    capability_proofs!(
        ebpf_proof: Ebpf => EBPF,
        linux_safe_proof: LinuxSafe => LinuxSafe,
        static_memory_proof: StaticMemory => StaticMemory,
        static_memory_upper_proof: StaticMemoryUpper => StaticMemoryUpper,
    );
}

/// A marker selected through `Always<C>` proof construction.
pub trait CapabilityMarker {
    const CAPABILITY: Capability;
}

/// Architecture marker types shared with the PolyASM language.
pub use polyasm::property::{Architecture as ArchitectureMarker, arch};

/// Architecture-scoped capability admission used by `Always<C, Arch>`.
pub trait ArchitectureEligibility: ArchitectureMarker {
    fn accepts(capability: Capability) -> bool;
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

impl ArchitectureEligibility for arch::Current {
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
    Fpga => [StaticClock, StaticMemory, StaticMemoryUpper, Verilog],
    Gpu => [Accelerator, StaticClock, StaticMemory, StaticMemoryUpper],
    Riscv64 => [Native, Rust, StaticClock, StaticMemory, StaticMemoryUpper, Wasm],
    Wasm32 => [StaticClock, StaticMemory, StaticMemoryUpper, Wasm],
    X86_64 => [Native, Rust, StaticClock, StaticMemory, StaticMemoryUpper, Wasm],
    Xdp => [LinuxSafe, StaticClock, StaticMemory, StaticMemoryUpper, Xdp],
}

/// Capability marker types.
pub mod marker {
    use super::{Capability, CapabilityMarker};

    macro_rules! marker {
        ($($name:ident),+ $(,)?) => {
            $(
                #[derive(Copy, Clone, Debug, Eq, PartialEq)]
                pub struct $name;

                impl CapabilityMarker for $name {
                    const CAPABILITY: Capability = Capability::$name;
                }
            )+
        };
    }

    marker!(
        Accelerator,
        Ebpf,
        LinuxSafe,
        Native,
        Rust,
        StaticClock,
        StaticMemory,
        StaticMemoryUpper,
        Verilog,
        Wasm,
        Xdp,
    );
}

/// A methodless proof trait analogous to the language-level auto trait.
pub trait Always<C, A = arch::Current>
where
    C: CapabilityMarker,
    A: ArchitectureMarker,
{
}

/// A validated function carrying an `Always<C>` proof.
pub struct Verified<'a, C, A = arch::Current>
where
    C: CapabilityMarker,
    A: ArchitectureMarker,
{
    function: &'a Function,
    report: CapabilityReport,
    capability: PhantomData<(C, A)>,
}

impl<C, A> Always<C, A> for Verified<'_, C, A>
where
    C: CapabilityMarker,
    A: ArchitectureMarker,
{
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
}

impl<A> Verified<'_, marker::StaticClock, A>
where
    A: ArchitectureMarker,
{
    /// Returns architecture-scoped value-carrying static-clock evidence.
    #[inline]
    pub const fn static_clock_proof(
        &self,
    ) -> Option<polyasm::property::StaticClockProof<A>> {
        let Some(schedule) = self.report.static_clock_schedule() else {
            return None;
        };
        // SAFETY: `Verified<StaticClock, A>` is constructed only after both
        // capability and architecture admission succeed.
        let proof = unsafe {
            polyasm::property::Proof::<polyasm::property::StaticClock, A>::new_unchecked()
        };
        // SAFETY: The schedule and architecture proof come from this same
        // verified function.
        Some(unsafe {
            polyasm::property::StaticClockProof::new_unchecked(proof, schedule)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{ArchitectureEligibility, arch};
    use crate::capability::Capability;

    #[test]
    fn architecture_admission_is_target_scoped() {
        assert!(arch::Fpga::accepts(Capability::Verilog));
        assert!(!arch::Fpga::accepts(Capability::Ebpf));
        assert!(arch::Ebpf::accepts(Capability::Ebpf));
    }
}
