//! The Runtime of Polytime and the redistribution of every component crate.
//!
//! [`Runtime`] binds a Frontend, a Plugin, a Backend and a Placement as its
//! types and runs on the Machines each call lends. The Frontend reads the
//! source into PolyASM IR, the Plugin rewrites PolyASM IR for the
//! capabilities of those Machines, and the Frontend carries PolyASM IR to the
//! target in the form the Backend defines, the Plugin guarding each record
//! and the Placement picking its Machine. The unit type fills each role the
//! caller leaves open with its identity component.
//!
//! Each `polytime-*` crate of the workspace dependencies is an optional
//! dependency behind the feature named after it, `frontend-llvm` for
//! `polytime-frontend-llvm`, and the module of that name, `frontend_llvm`,
//! holds it; the module `core` holds `polytime-core` in every build.

#![no_std]

extern crate alloc;

use ::alloc::vec::Vec;

#[cfg(feature = "backend-aot")]
pub use ::polytime_backend_aot as backend_aot;
#[cfg(feature = "backend-interpret")]
pub use ::polytime_backend_interpret as backend_interpret;
#[cfg(feature = "backend-jit")]
pub use ::polytime_backend_jit as backend_jit;
pub use ::polytime_core as core;
use ::polytime_core::{
    Result,
    backend::{Backend, Compile},
    frontend::Frontend,
    machine::Machine,
    placement::Placement,
    plugin::Plugin,
};
#[cfg(feature = "frontend-c")]
pub use ::polytime_frontend_c as frontend_c;
#[cfg(feature = "frontend-cranelift")]
pub use ::polytime_frontend_cranelift as frontend_cranelift;
#[cfg(feature = "frontend-llvm")]
pub use ::polytime_frontend_llvm as frontend_llvm;
#[cfg(feature = "frontend-polyasm")]
pub use ::polytime_frontend_polyasm as frontend_polyasm;
#[cfg(feature = "machine-device")]
pub use ::polytime_machine_device as machine_device;
#[cfg(feature = "machine-dpu")]
pub use ::polytime_machine_dpu as machine_dpu;
#[cfg(feature = "machine-ebpf")]
pub use ::polytime_machine_ebpf as machine_ebpf;
#[cfg(feature = "machine-gpu")]
pub use ::polytime_machine_gpu as machine_gpu;
#[cfg(feature = "machine-host")]
pub use ::polytime_machine_host as machine_host;
#[cfg(feature = "machine-linux")]
pub use ::polytime_machine_linux as machine_linux;
#[cfg(feature = "machine-npu")]
pub use ::polytime_machine_npu as machine_npu;
#[cfg(feature = "machine-polyasm")]
pub use ::polytime_machine_polyasm as machine_polyasm;
#[cfg(feature = "machine-qemu")]
pub use ::polytime_machine_qemu as machine_qemu;
#[cfg(feature = "machine-shader")]
pub use ::polytime_machine_shader as machine_shader;
#[cfg(feature = "machine-sigbpf")]
pub use ::polytime_machine_sigbpf as machine_sigbpf;
#[cfg(feature = "machine-ubpf")]
pub use ::polytime_machine_ubpf as machine_ubpf;
#[cfg(feature = "machine-verilog")]
pub use ::polytime_machine_verilog as machine_verilog;
#[cfg(feature = "machine-wasm")]
pub use ::polytime_machine_wasm as machine_wasm;
#[cfg(feature = "plugin-admission")]
pub use ::polytime_plugin_admission as plugin_admission;
#[cfg(feature = "plugin-bounds")]
pub use ::polytime_plugin_bounds as plugin_bounds;
#[cfg(feature = "plugin-cost")]
pub use ::polytime_plugin_cost as plugin_cost;
#[cfg(feature = "plugin-fuel")]
pub use ::polytime_plugin_fuel as plugin_fuel;
#[cfg(feature = "plugin-loops")]
pub use ::polytime_plugin_loops as plugin_loops;
#[cfg(feature = "plugin-signal")]
pub use ::polytime_plugin_signal as plugin_signal;

/// One composition of the four roles, each component a type of the Runtime.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Runtime<F = (), G = (), B = (), L = ()> {
    /// The source and the target of PolyASM IR.
    pub frontend: F,
    /// The rewrite of PolyASM IR and the guard of each record.
    pub plugin: G,
    /// The form the target takes.
    pub backend: B,
    /// The pick of the Machine of each record.
    pub placement: L,
}

impl<F: Frontend, G: Plugin, B: Backend, L: Placement> Runtime<F, G, B, L> {
    /// Reads `source` into PolyASM IR, rewrites the program for the
    /// capabilities of `machines`, carries it to the target on `machines`, and
    /// answers the artifact of the Backend.
    pub fn run(
        &self,
        source: &[u8],
        machines: &mut [&mut dyn Machine],
    ) -> Result<B::Artifact> {
        let mut program = self.frontend.translate(source)?;
        let offers: Vec<_> =
            machines.iter().map(|each| each.capabilities()).collect();
        self.plugin.transform(&mut program, &offers)?;
        let (program, guard, placement) =
            (&program, &self.plugin, &self.placement);
        let compile = Compile {
            program,
            guard,
            placement,
            machines,
        };
        self.frontend.target(&self.backend, compile)
    }
}
