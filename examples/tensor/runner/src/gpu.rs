//! The guest image on a GPU: PTX through `Runtime<PolyasmFrontend, (),
//! AheadOfTime, ()>` and `GpuMachine`, and a CUDA launch through
//! `polytime-machine-device`.

use std::{ffi::OsString, io::Write, path::PathBuf};

use clap::Args;
use polyasm_format::{executable::Opcode, frame::frames_cell};
use polytime::Runtime;
use polytime_backend_aot::{
    AotBackend, JitBackend, Reach, options::AotBackendOptions,
};
use polytime_frontend_polyasm::{PolyasmFrontend, PolyasmFrontendOptions};
use polytime_machine_device::{
    ExternalCommand,
    gpu::{CudaRun, CudaTools, PtxAssemble, run_cuda},
    target::{ComputeCapability, ExpectedExit, Identifier, PtxOptimization},
};
use polytime_machine_gpu::{Environment, GpuMachine, GpuMachineOptions};
use wasm_direct_core::{
    error::{ErrorKind, bail, error},
    math::consts::BENCH_MEMORY_BYTES,
    result::Result,
};
use wasm_direct_example_tensor_guest::kernels;

use crate::{
    consts::{
        DEFAULT_CUBIN, DEFAULT_DEVICE, DEFAULT_GPU_MEMORY, DEFAULT_PTX,
        GPU_ENTRY_SUFFIX, GPU_OBJECT_BYTES, GPU_RECORDS, GPU_REGISTERS,
        GPU_STACK_ALIGNMENT, PTX_TARGET_PREFIX,
    },
    works::{Image, memory},
};

/// Options of the GPU command.
#[derive(Clone, Debug, Args)]
pub struct Gpu {
    #[command(flatten)]
    image: Image,
    /// PTX the GPU machine writes.
    #[arg(long, default_value = DEFAULT_PTX)]
    ptx: PathBuf,
    /// Linear memory the launch maps: linked data, then the stack below its
    /// top.
    #[arg(long, default_value = DEFAULT_GPU_MEMORY)]
    memory: PathBuf,
    /// Bytes of that linear memory.
    #[arg(long, default_value_t = BENCH_MEMORY_BYTES)]
    memory_bytes: usize,
    /// Record the launch enters; the image's entry record otherwise.
    #[arg(long)]
    record: Option<u32>,
    /// `sm_MM` architecture the PTX names; the machine's own otherwise.
    #[arg(long)]
    architecture: Option<String>,
    /// Bytes of per-thread frame one body reserves; the machine's own
    /// otherwise.
    #[arg(long)]
    frame_bytes: Option<u32>,
    /// CUDA launcher executable; emission runs alone otherwise.
    ///
    /// The launcher receives `--device N --module CUBIN --entry NAME --
    /// MEMORY ORDINAL` and writes the entry's answer.
    #[arg(long)]
    launcher: Option<PathBuf>,
    /// CUDA binary `ptxas` assembles for the launch.
    #[arg(long, default_value = DEFAULT_CUBIN)]
    cubin: PathBuf,
    /// CUDA device ordinal of the launch.
    #[arg(long, default_value_t = DEFAULT_DEVICE)]
    device: u32,
    /// PolyASM frontend options.
    #[command(flatten)]
    frontend: PolyasmFrontendOptions,
    /// Ahead-of-time backend options.
    #[command(flatten)]
    backend: AotBackendOptions,
}

/// Answers the compute capability an `sm_MM` architecture names.
fn capability(architecture: &str) -> Result<ComputeCapability> {
    match architecture
        .strip_prefix(PTX_TARGET_PREFIX)
        .map(str::as_bytes)
    {
        Some(&[major, minor]) => ComputeCapability::checked(
            major.wrapping_sub(b'0'),
            minor.wrapping_sub(b'0'),
        )
        .ok_or_else(|| error!(InvalidInput, "{architecture} names sm_MM")),
        _ => bail!(InvalidInput, "{architecture} names sm_MM"),
    }
}

impl Gpu {
    /// Emits the image as PTX, writes its memory, and launches the entry
    /// where a launcher stands.
    pub fn run(self, output: &mut dyn Write) -> Result<()> {
        let (bytes, image) = self.image.open(self.frontend.heap_end)?;
        let record = match self.record.or(image.entry()) {
            Some(record) => record,
            None => bail!(InvalidInput, "the image names an entry record"),
        };
        let linear = memory(&image, self.memory_bytes)?;
        let stack_top = u64::try_from(linear.len())
            .map_err(|_| ErrorKind::InvalidInput)?
            & !(GPU_STACK_ALIGNMENT - 1);
        let mut options = GpuMachineOptions::default();
        if let Some(architecture) = &self.architecture {
            options.target.clone_from(architecture);
        }
        if let Some(frame_bytes) = self.frame_bytes {
            options.frame_bytes = frame_bytes;
        }
        let entry = format!("{}{GPU_ENTRY_SUFFIX}", options.module_prefix);
        let architecture = options.target.clone();
        let runtime = Runtime::new(
            PolyasmFrontend::new(self.frontend),
            (),
            AotBackend::new(JitBackend::default(), self.backend),
            (),
        );
        let mut object = vec![u8::MIN; GPU_OBJECT_BYTES];
        let mut machine = GpuMachine::<GPU_REGISTERS, GPU_RECORDS>::new(
            &mut object,
            options,
        )?;
        let stack_pointer = frames_cell(Opcode::PushFrame)
            .ok_or_else(|| error!(InvalidData, "PushFrame names a cell"))?;
        *machine
            .registers()
            .get_mut(usize::from(stack_pointer.number()))
            .ok_or(ErrorKind::InvalidData)? = stack_top;
        let records = runtime.run(&bytes, Reach::Loaded, &mut machine)?;
        machine.emit_entry()?;
        let ordinal = machine.entry_ordinal(record)?;
        std::fs::write(&self.ptx, machine.emitted())?;
        std::fs::write(&self.memory, &linear)?;
        let native = kernels::combined();
        ::wasm_direct_core::tracing::info!(
            records,
            record,
            ordinal,
            native,
            ptx = %self.ptx.display(),
            "GPU machine emitted the guest image"
        );
        writeln!(
            output,
            "{{\"ptx\":\"{}\",\"memory\":\"{}\",\"records\":{records},\
             \"record\":{record},\"ordinal\":{ordinal},\"native\":{native}}}",
            self.ptx.display(),
            self.memory.display(),
        )?;
        let Some(launcher) = self.launcher else {
            return Ok(());
        };
        let tools = CudaTools::default();
        let device_error = |error| error!(Other, "{error}");
        let module = tools
            .assemble(PtxAssemble {
                source: &self.ptx,
                output: &self.cubin,
                capability: capability(&architecture)?,
                optimization: PtxOptimization::O3,
                relocatable: false,
            })
            .map_err(device_error)?
            .module;
        let devices = tools.devices().map_err(device_error)?;
        let Some(device) = devices
            .iter()
            .find(|device| device.ordinal() == self.device)
        else {
            bail!(NotFound, "the CUDA inventory names device {}", self.device)
        };
        let launched = run_cuda(CudaRun {
            launcher: &ExternalCommand {
                executable: launcher,
                ..ExternalCommand::default()
            },
            module: &module,
            entry: &Identifier::checked(&entry).ok_or_else(|| {
                error!(InvalidInput, "{entry} names an entry")
            })?,
            device,
            arguments: &[
                OsString::from(&self.memory),
                OsString::from(ordinal.to_string()),
            ],
            expected: ExpectedExit::Success,
        })
        .map_err(device_error)?;
        ::wasm_direct_core::tracing::info!(
            device = launched.device_ordinal,
            native,
            "CUDA launch answered"
        );
        output.write_all(&launched.process.stdout)?;
        Ok(())
    }
}
