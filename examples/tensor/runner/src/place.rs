//! Where the runtime places every record of the guest among the machines a
//! deployment makes available.
//!
//! The runner names availability alone: every machine crate it names answers
//! what it offers through the capabilities of its impl struct, and the
//! placement crate composed into a `polytime::Runtime` chooses one machine per
//! record from those offers. The runtime's plugin chain reads every record
//! before it is placed: the loops plugin establishes which records end, and
//! the bounds plugin guards every access against linear memory, so a machine
//! that stands on both (a kernel launch, an eBPF program) takes the records
//! the walk established for it.

use std::{collections::BTreeSet, fs, path::Path};

use clap::ValueEnum;
use polylogy_graph::placement::{Inspected, Journal, Requested};
use polytime::Runtime;
use polytime::core::{
    frontend::Frontend,
    ir::Program,
    placement::Placement,
    plugin::{Guard, Plugin},
};
use polytime::frontend_polyasm::PolyasmFrontend;
use polytime::plugin_bounds::BoundsPlugin;
use polytime::plugin_loops::LoopsPlugin;
use polytime::{
    machine_device::DeviceMachine, machine_dpu::DpuMachine,
    machine_ebpf::EbpfMachine, machine_gpu::GpuMachine,
    machine_host::HostMachine, machine_linux::LinuxMachine,
    machine_npu::RngdMachine, machine_polyasm::PolyasmMachine,
    machine_qemu::QemuMachine, machine_shader::ShaderMachine,
    machine_ubpf::UbpfMachine, machine_verilog::VerilogMachine,
    machine_wasm::WasmMachine,
};
use wasm_direct_core::result::Result;

/// One machine crate a deployment makes available.
#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum Machine {
    /// The x86-64 processor running the process (`polytime-machine-host`)
    Host,
    /// The Furiosa RNGD card, lowering a record whole into its command image
    /// (`polytime-machine-npu`)
    Npu,
    /// A PTX kernel (`polytime-machine-gpu`)
    Gpu,
    /// A PTX kernel the device runner launches (`polytime-machine-device`)
    Cuda,
    /// A DPA kernel (`polytime-machine-dpu`)
    Dpu,
    /// An eBPF program (`polytime-machine-ebpf`)
    Ebpf,
    /// An eBPF program the kernel loads (`polytime-machine-linux`)
    Linux,
    /// An eBPF program the userspace machine steps (`polytime-machine-ubpf`)
    Ubpf,
    /// A synthesised design (`polytime-machine-verilog`)
    Verilog,
    /// A WebAssembly module (`polytime-machine-wasm`)
    Wasm,
    /// A WGSL compute pipeline (`polytime-machine-shader`)
    Shader,
    /// A PolyASM container (`polytime-machine-polyasm`)
    Polyasm,
    /// An image the QEMU board `virt` boots (`polytime-machine-qemu`)
    Qemu,
}

impl Machine {
    /// Answers the impl struct of this machine crate at its defaults.
    fn machine(self) -> Box<dyn polytime::core::machine::Machine> {
        match self {
            Self::Host => Box::new(HostMachine::default()),
            Self::Npu => Box::new(RngdMachine::default()),
            Self::Gpu => Box::new(GpuMachine::default()),
            Self::Cuda => Box::new(DeviceMachine::<GpuMachine>::default()),
            Self::Dpu => Box::new(DpuMachine::default()),
            Self::Ebpf => Box::new(EbpfMachine::default()),
            Self::Linux => Box::new(LinuxMachine::default()),
            Self::Ubpf => Box::new(UbpfMachine::default()),
            Self::Verilog => Box::new(VerilogMachine::default()),
            Self::Wasm => Box::new(WasmMachine::default()),
            Self::Shader => Box::new(ShaderMachine::default()),
            Self::Polyasm => Box::new(PolyasmMachine::default()),
            Self::Qemu => Box::new(QemuMachine::default()),
        }
    }
}

/// The plugin chain every record is read through before it is placed: the
/// loops walk, then the bound guards over linear memory.
pub(crate) type Proving = (LoopsPlugin, BoundsPlugin);

/// The runtime that reads a PolyASM container, reads every record through
/// the proving chain and places it under `B`, writing each decision into its
/// journal.
pub(crate) type Placing<'a, B> =
    Runtime<PolyasmFrontend, Proving, B, Inspected<'a, Requested>>;

/// Answers the runtime of `backend` over `journal`.
pub(crate) fn placing<B>(backend: B, journal: &Journal) -> Placing<'_, B> {
    Runtime {
        frontend: PolyasmFrontend,
        plugin: Proving::default(),
        backend,
        placement: Inspected::over(Requested, journal),
    }
}

/// Where the placement settled every record of one guest.
pub(crate) struct Settled {
    /// The container's bytes.
    pub(crate) source: Vec<u8>,
    /// The program the container spells.
    pub(crate) image: Program,
    /// The records the placement put on the RNGD card.
    pub(crate) npu: BTreeSet<u32>,
}

/// Places every record of the guest at `path` among the offers of
/// `available` under the proving chain, and reports how many records each
/// offer takes.
pub(crate) fn place(path: &Path, available: &[Machine]) -> Result<Settled> {
    let source = fs::read(path)?;
    let journal = Journal::new();
    let runtime = self::placing((), &journal);
    let mut image = runtime.frontend.translate(&source)?;
    let names: Vec<_> = available
        .iter()
        .map(|machine| format!("{machine:?}").to_lowercase())
        .collect();
    let offers: Vec<_> = available
        .iter()
        .map(|machine| machine.machine().capabilities())
        .collect();
    // The chain reads each record's own steps, so one walk serves every
    // offer.
    runtime.plugin.transform(&mut image, &offers)?;
    let placed: Vec<_> = (0..)
        .zip(&image.records)
        .map(|(record, _)| {
            let established = runtime.plugin.establish(record);
            runtime
                .placement
                .machine_for(&image, record, established, &offers)
        })
        .collect();
    let mut npu = BTreeSet::new();
    for (index, name) in names.iter().enumerate() {
        let records = placed
            .iter()
            .filter(|placed| **placed == Some(index))
            .count();
        ::wasm_direct_core::tracing::info!(
            machine = %name,
            records,
            "the placement settles records on one offered machine"
        );
        if name == "npu" {
            npu.extend(
                (0..)
                    .zip(&placed)
                    .filter(|(_, placed)| **placed == Some(index))
                    .map(|(record, _)| record),
            );
        }
    }
    let stepped = placed.iter().filter(|placed| placed.is_none()).count();
    let decisions = journal.read().unwrap_or_default();
    let proven = decisions
        .iter()
        .filter(|decision| !decision.proven.is_empty())
        .count();
    for decision in decisions {
        if let Some(index) = decision.placed {
            let record = usize::try_from(decision.record).ok();
            let record = record.and_then(|record| image.records.get(record));
            ::wasm_direct_core::tracing::debug!(
                record = %record.map_or("", |record| record.name.as_str()),
                machine = %names.get(index).map_or("", String::as_str),
                %decision,
                "one record placed"
            );
        }
    }
    ::wasm_direct_core::tracing::info!(
        records = image.records.len(),
        stepped,
        proven,
        offers = offers.len(),
        policy = "requested",
        "the placement settles every record of the guest"
    );
    Ok(Settled { source, image, npu })
}
