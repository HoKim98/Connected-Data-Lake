//! Where the runtime places every record of the guest among the machines a
//! deployment makes available.
//!
//! The runner names availability alone: every machine crate it names answers
//! what it offers through the capabilities of its impl struct, and the
//! placement crate composed into a `polytime::Runtime` chooses one machine per
//! record from those offers. The runtime's plugin chain reads every record
//! before it is placed: the loops plugin establishes which records end, and
//! the bounds plugin guards every access against the guest window, so a
//! machine that stands on both (a kernel launch, an eBPF program) takes the
//! records the walk established for it.

use std::{collections::BTreeSet, fs, path::Path};

use clap::ValueEnum;
use polyasm_format::ir::Program;
use polytime::core::{
    capability::Capabilities, environment::Environment,
    geometry::stack_base_for, ir::Image, placement::Placed,
    plugin::ChainPlugin,
};
use polytime::placement::placement::{Inspected, Journal, Requested};
use polytime::plugin_bounds::BoundsPlugin;
use polytime::plugin_loops::LoopsPlugin;
use wasm_direct_core::{error::error, result::Result};

/// One machine crate a deployment makes available.
#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum Machine {
    /// The host lane that steps the guest window (`polytime-machine-host`)
    Host,
    /// The PE cores of a Furiosa RNGD card, lowering a record whole into
    /// device stages from its warm-up calls (`polytime-machine-npu`)
    Npu,
    /// A PTX kernel (`polytime-machine-gpu`)
    Gpu,
    /// A PTX kernel the device runner launches, one offer per CUDA device
    /// the device crate finds (`polytime-machine-device`)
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
    /// An executable a QEMU user emulator runs, one offer per instruction set
    /// (`polytime-machine-qemu`)
    Qemu,
}

impl Machine {
    /// Answers every offer this machine crate makes for `image`, each named
    /// by the crate and the device or instruction set it stands for.
    fn offers(self, image: &Image) -> Result<Vec<(String, Capabilities)>> {
        let name = format!("{self:?}").to_lowercase();
        let offer =
            match self {
                Self::Host => {
                    polytime::machine_host::portable::window(
                        polytime::machine_host::portable::Windowing {
                            data: image.data(),
                            memory_bytes: image.memory_bytes(),
                            read_only: image.read_only(),
                            width: image.pointer_width(),
                        },
                    )
                    .map_err(|stopped| {
                        error!(InvalidData, "the host window stops: {stopped}")
                    })?
                    .capabilities
                }
                Self::Npu => <polytime::machine_npu::RngdMachine>::default()
                    .capabilities(),
                Self::Gpu => <polytime::machine_gpu::GpuMachine>::default()
                    .capabilities(),
                Self::Cuda => {
                    let gpu = <polytime::machine_gpu::GpuMachine>::default()
                        .capabilities();
                    return Ok(
                        match polytime::machine_device::gpu::launched(gpu) {
                            Ok(devices) => devices
                                .into_iter()
                                .map(|(ordinal, capabilities)| {
                                    (format!("{name}-{ordinal}"), capabilities)
                                })
                                .collect(),
                            Err(stopped) => {
                                ::wasm_direct_core::tracing::info!(
                                    %stopped,
                                    "the device crate finds zero CUDA devices"
                                );
                                Vec::new()
                            }
                        },
                    );
                }
                Self::Dpu => <polytime::machine_dpu::DpuMachine>::default()
                    .capabilities(),
                Self::Ebpf => <polytime::machine_ebpf::BpfMachine>::default()
                    .capabilities(),
                Self::Linux => polytime::machine_linux::CAPABILITIES,
                Self::Ubpf => <polytime::machine_ubpf::UbpfMachine>::default()
                    .capabilities(),
                Self::Verilog => {
                    <polytime::machine_verilog::VerilogMachine>::default()
                        .capabilities()
                }
                Self::Wasm => <polytime::machine_wasm::WasmMachine>::default()
                    .capabilities(),
                Self::Shader => {
                    polytime::machine_shader::ShaderMachine::default()
                        .capabilities()
                }
                Self::Polyasm => {
                    <polytime::machine_polyasm::PolyasmMachine>::default()
                        .capabilities()
                }
                Self::Qemu => {
                    return Ok([
                        polytime::machine_qemu::Architecture::Aarch64,
                        polytime::machine_qemu::Architecture::Riscv64,
                        polytime::machine_qemu::Architecture::X86_64,
                    ]
                    .into_iter()
                    .map(|architecture| {
                        (
                            format!("{name}-{architecture:?}").to_lowercase(),
                            architecture.capabilities(),
                        )
                    })
                    .collect());
                }
            };
        Ok(vec![(name, offer)])
    }
}

/// The plugin chain every record is read through before it is placed: the
/// loops walk, then the bound guards over the guest window.
pub(crate) type Proving = ChainPlugin<LoopsPlugin, BoundsPlugin>;

/// Answers the proving chain over `image`, the loops walk tuned as `loops`
/// says and the bound guards over the window the image is linked with.
pub(crate) fn proving(loops: &LoopsPlugin, image: &Image) -> Proving {
    ChainPlugin {
        first: loops.clone(),
        second: BoundsPlugin::from(image.memory_bytes()),
    }
}

/// Answers the heap ceiling the container at `source` is linked against.
pub(crate) fn heap_end(source: &[u8]) -> Result<Option<u64>> {
    let width = polytime::pointer_width(source).map_err(|stopped| {
        error!(InvalidData, "the guest container stops: {stopped}")
    })?;
    Ok(stack_base_for(width))
}

/// Where the placement settled every record of one guest.
pub(crate) struct Settled {
    /// The container's bytes.
    pub(crate) source: Vec<u8>,
    /// The program the container spells.
    pub(crate) image: Image,
    /// The records the placement put on the RNGD card.
    pub(crate) npu: BTreeSet<u32>,
}

/// Places every record of the guest at `path` among the offers of
/// `available` under the proving chain `loops` tunes, and reports how many
/// records each offer takes.
pub(crate) fn place(
    path: &Path,
    available: &[Machine],
    loops: &LoopsPlugin,
) -> Result<Settled> {
    let source = fs::read(path)?;
    let reading = polytime::Runtime::polyasm(heap_end(&source)?);
    let mut image = reading.translate(&source)?;
    let journal = Journal::new();
    let runtime = reading
        .with_plugin(proving(loops, &image))
        .with_backend(
            polytime::backend_jit::JitBackend::default()
                .composed::<(), Inspected<'_, Requested>>(),
        )
        .with_placement(Inspected::over(Requested, &journal));
    let mut names = Vec::new();
    let mut offers = Vec::new();
    for machine in available {
        for (name, capabilities) in machine.offers(&image)? {
            names.push(name);
            offers.push(capabilities);
        }
    }
    // The chain reads each record's own steps, so one walk serves every
    // offer and no single machine's capabilities stand for the rest.
    runtime.transform(&mut image, &Capabilities::default())?;
    let placed = runtime.place(&image, &offers)?;
    let mut npu = BTreeSet::new();
    for (index, name) in names.iter().enumerate() {
        let records = placed
            .iter()
            .filter(|placed| **placed == Placed::Machine(index))
            .count();
        ::wasm_direct_core::tracing::info!(
            machine = %name,
            records,
            "the placement settles records on one offered machine"
        );
        if name == "npu" {
            npu.extend(
                placed
                    .iter()
                    .enumerate()
                    .filter(|(_, placed)| **placed == Placed::Machine(index))
                    .filter_map(|(record, _)| u32::try_from(record).ok()),
            );
        }
    }
    let stepped = placed
        .iter()
        .filter(|placed| **placed == Placed::Interpreted)
        .count();
    let decisions = journal.read().unwrap_or_default();
    let proven = decisions
        .iter()
        .filter(|decision| !decision.proven.is_empty())
        .count();
    for decision in decisions {
        let Some(record) = decision.record else {
            continue;
        };
        if let Placed::Machine(index) = decision.placed {
            ::wasm_direct_core::tracing::debug!(
                record = %image.record_name(record),
                machine = %names.get(index).map_or("", String::as_str),
                %decision,
                "one record placed"
            );
        }
    }
    ::wasm_direct_core::tracing::info!(
        records = image.records(),
        stepped,
        proven,
        offers = offers.len(),
        policy = "requested",
        "the placement settles every record of the guest"
    );
    Ok(Settled { source, image, npu })
}
