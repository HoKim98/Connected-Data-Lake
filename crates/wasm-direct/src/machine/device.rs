//! Typed compilation and execution at physical and virtual device boundaries.

use super::*;
use polytime_machine_device::{
    Artifact as DeviceArtifact, ExternalCommand,
    dpu::{AssembleDpu, DpuTools, LinkDpu, RunDpu, run as run_dpu},
    error::Error as DeviceError,
    fpga::{
        BitstreamBuild, BoardBitstream, ProgramFpga, VerilogTools,
        YosysSynthesis, build_bitstream, program as program_fpga,
    },
    gpu::{CudaRun, CudaTools, PtxAssemble, run_cuda},
    p4::{
        CompileP4, CompileP4Custom, P4Pipeline, P4Program, P4Tools,
        RunP4Custom, compile_custom, run_custom,
    },
    target::{
        ComputeCapability, DpuArchitecture, ExecutionPlace, ExpectedExit,
        FpgaBoard, Identifier, P4Architecture, PtxOptimization,
    },
};
use std::{
    ffi::OsString,
    fmt::Write as _,
    path::{Path, PathBuf},
};

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, ValueEnum)]
enum Place {
    #[default]
    VirtualMachine,
    BareMetal,
}

impl From<Place> for ExecutionPlace {
    #[inline]
    fn from(place: Place) -> Self {
        match place {
            Place::VirtualMachine => Self::VirtualMachine,
            Place::BareMetal => Self::BareMetal,
        }
    }
}

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, ValueEnum)]
enum P4Target {
    #[default]
    Bmv2V1Model,
    Bmv2Psa,
    DpdkPna,
}

impl From<P4Target> for P4Architecture {
    #[inline]
    fn from(target: P4Target) -> Self {
        match target {
            P4Target::Bmv2V1Model => Self::Bmv2V1Model,
            P4Target::Bmv2Psa => Self::Bmv2Psa,
            P4Target::DpdkPna => Self::DpdkPna,
        }
    }
}

/// External compilers and runners named explicitly by the operator.
#[derive(Debug, Args)]
#[group(skip)]
pub(super) struct Options {
    /// Vendor compiler prefix for P4 or FPGA bitstream generation.
    #[arg(long, value_name = "PATH")]
    machine_device_compiler: Option<PathBuf>,
    /// Vendor compiler prefix argument, repeated in exact argv order.
    #[arg(long, allow_hyphen_values = true)]
    machine_device_compiler_arg: Vec<OsString>,
    /// CUDA, DPA/DPU, P4, or FPGA execution/programming binary.
    #[arg(long, value_name = "PATH")]
    machine_device_runner: Option<PathBuf>,
    /// Runner prefix argument placed before the selected artifact.
    #[arg(long, allow_hyphen_values = true)]
    machine_device_runner_arg: Vec<OsString>,
    /// Workload argument placed after the selected artifact.
    #[arg(long, allow_hyphen_values = true)]
    machine_device_arg: Vec<OsString>,
    /// Declare whether an explicit runner owns a VM or physical device.
    #[arg(long, value_enum)]
    machine_device_place: Option<Place>,
    /// Required normal exit code from an external device runner.
    #[arg(long, default_value_t = 0)]
    machine_device_expect_exit: i32,
    /// CUDA device ordinal reported by nvidia-smi.
    #[arg(long, default_value_t = 0)]
    machine_cuda_device: u32,
    /// Override the nvidia-smi inventory executable.
    #[arg(long, value_name = "PATH")]
    machine_nvidia_smi: Option<PathBuf>,
    /// Override NVIDIA's PTX assembler executable.
    #[arg(long, value_name = "PATH")]
    machine_ptxas: Option<PathBuf>,
    /// Override the DPA/DPU AArch64 assembler.
    #[arg(long, value_name = "PATH")]
    machine_dpu_assembler: Option<PathBuf>,
    /// Override the DPA/DPU AArch64 linker.
    #[arg(long, value_name = "PATH")]
    machine_dpu_linker: Option<PathBuf>,
    /// P4 architecture passed to the compiler and switch runner.
    #[arg(long, value_enum, default_value_t)]
    machine_p4_architecture: P4Target,
    /// Override Yosys for FPGA synthesis.
    #[arg(long, value_name = "PATH")]
    machine_yosys: Option<PathBuf>,
}

pub(super) struct Execution<'a> {
    pub artifact: &'a [u8],
    pub board: &'a str,
    pub memory: &'a [u8],
    pub record: u32,
    pub samples: usize,
    pub target: Target,
    pub vm: &'a vm::Options,
}

impl Options {
    pub(super) fn check(&self, target: Target) -> Result<()> {
        let device = matches!(
            target,
            Target::Verilog
                | Target::Ptx
                | Target::Cuda
                | Target::Dpu
                | Target::P4
        );
        let configured = self.machine_device_compiler.is_some()
            || !self.machine_device_compiler_arg.is_empty()
            || self.machine_device_runner.is_some()
            || !self.machine_device_runner_arg.is_empty()
            || !self.machine_device_arg.is_empty()
            || self.machine_device_place.is_some()
            || self.machine_device_expect_exit != 0
            || self.machine_cuda_device != 0
            || self.machine_nvidia_smi.is_some()
            || self.machine_ptxas.is_some()
            || self.machine_dpu_assembler.is_some()
            || self.machine_dpu_linker.is_some()
            || self.machine_yosys.is_some();
        if configured && !device {
            bail!(
                InvalidInput,
                "device execution options require verilog, ptx, dpu or p4"
            )
        }
        if !self.machine_device_compiler_arg.is_empty()
            && self.machine_device_compiler.is_none()
        {
            bail!(
                InvalidInput,
                "--machine-device-compiler-arg requires a compiler"
            )
        }
        if (!self.machine_device_runner_arg.is_empty()
            || !self.machine_device_arg.is_empty()
            || self.machine_device_place.is_some())
            && self.machine_device_runner.is_none()
            && target != Target::Dpu
        {
            bail!(
                InvalidInput,
                "device runner arguments and placement require a runner"
            )
        }
        if self.machine_device_compiler.is_some()
            && !matches!(target, Target::Verilog | Target::P4)
        {
            bail!(
                InvalidInput,
                "a vendor compiler is used only by FPGA and P4 targets"
            )
        }
        if (self.machine_nvidia_smi.is_some()
            || self.machine_ptxas.is_some()
            || self.machine_cuda_device != 0)
            && !matches!(target, Target::Ptx | Target::Cuda)
        {
            bail!(
                InvalidInput,
                "CUDA tool options require the ptx or cuda target"
            )
        }
        if (self.machine_dpu_assembler.is_some()
            || self.machine_dpu_linker.is_some())
            && target != Target::Dpu
        {
            bail!(InvalidInput, "DPU tool options require the dpu target")
        }
        if self.machine_yosys.is_some() && target != Target::Verilog {
            bail!(InvalidInput, "Yosys selection requires the verilog target")
        }
        if target == Target::Dpu
            && self.machine_device_runner.is_none()
            && (!self.machine_device_runner_arg.is_empty()
                || !self.machine_device_arg.is_empty()
                || self.machine_device_place.is_some()
                || self.machine_device_expect_exit != 0)
        {
            bail!(
                InvalidInput,
                "DPU CPU execution uses --machine-executor, --machine-arg \
                 and --machine-expect-exit; device options require an \
                 explicit runner"
            )
        }
        Ok(())
    }

    pub(super) fn runner_selected(&self) -> bool {
        self.machine_device_runner.is_some()
    }

    #[inline]
    pub(super) fn external(&self, target: Target) -> bool {
        match target {
            Target::Ptx | Target::Cuda | Target::Dpu | Target::P4 => true,
            Target::Verilog => self.machine_device_runner.is_some(),
            _ => false,
        }
    }

    #[inline]
    pub(super) fn compiles(&self, target: Target) -> bool {
        target == Target::Verilog && self.machine_device_compiler.is_some()
    }

    #[inline]
    pub(super) fn output_extension(&self, target: Target) -> &'static str {
        match target {
            Target::P4 => "json",
            Target::Verilog if self.machine_device_compiler.is_some() => "bit",
            _ => target.extension(),
        }
    }

    pub(super) fn build_fpga(
        &self,
        artifact: &[u8],
        board: &str,
        output: &Path,
    ) -> Result<()> {
        let directory = tempfile::tempdir()?;
        let bitstream = self.fpga_bitstream(
            artifact,
            board,
            directory.path(),
            Some(output),
        )?;
        std::hint::black_box(bitstream);
        Ok(())
    }

    pub(super) fn build_cuda(
        &self,
        artifact: &[u8],
        output: &Path,
    ) -> Result<()> {
        let directory = tempfile::tempdir()?;
        let source = directory.path().join("module.ptx");
        std::fs::write(&source, artifact)?;
        let module = self.assemble_cuda(&source, output)?;
        std::hint::black_box(module);
        Ok(())
    }

    pub(super) fn build_p4(&self, source: &Path, output: &Path) -> Result<()> {
        let pipeline = self.compile_p4(source, output)?;
        std::hint::black_box(pipeline);
        Ok(())
    }

    pub(super) fn execute(&self, execution: Execution<'_>) -> Result<Vec<f64>> {
        match execution.target {
            Target::Verilog => self.execute_fpga(execution),
            Target::Ptx | Target::Cuda => self.execute_cuda(execution),
            Target::Dpu => self.execute_dpu(execution),
            _ => bail!(InvalidInput, "no external artifact target selected"),
        }
    }

    pub(super) fn execute_p4(
        &self,
        source: &Path,
        samples: usize,
    ) -> Result<Vec<f64>> {
        let Some(_) = self.machine_device_runner else {
            bail!(Unsupported, "P4 execution requires --machine-device-runner")
        };
        let directory = tempfile::tempdir()?;
        let architecture = self.machine_p4_architecture.into();
        let pipeline = if source.extension().is_some_and(|value| value == "p4")
        {
            self.compile_p4(source, &directory.path().join("pipeline.json"))?
        } else {
            P4Pipeline {
                artifact: DeviceArtifact::<P4Program>::existing(source)
                    .map_err(device_error)?,
                architecture,
            }
        };
        let runner = self.runner()?;
        self.measure(samples, || {
            run_custom(RunP4Custom {
                runner: &runner,
                pipeline: &pipeline,
                arguments: &self.machine_device_arg,
                place: self.place().into(),
                expected: self.expected(),
            })
            .map(std::hint::black_box)
            .map_err(device_error)
        })
    }

    fn compile_p4(&self, source: &Path, output: &Path) -> Result<P4Pipeline> {
        let architecture = self.machine_p4_architecture.into();
        if let Some(compiler) = &self.machine_device_compiler {
            let command = ExternalCommand {
                executable: compiler.clone(),
                arguments: self.machine_device_compiler_arg.clone(),
                environment: Vec::new(),
                current_directory: None,
            };
            return compile_custom(CompileP4Custom {
                command: &command,
                source,
                output,
                architecture,
            })
            .map(|built| built.pipeline)
            .map_err(device_error);
        }
        P4Tools::default()
            .compile(CompileP4 {
                source,
                output,
                architecture,
            })
            .map(|built| built.pipeline)
            .map_err(device_error)
    }

    fn execute_cuda(&self, execution: Execution<'_>) -> Result<Vec<f64>> {
        let Some(_) = self.machine_device_runner else {
            bail!(
                Unsupported,
                "PTX execution requires --machine-device-runner"
            )
        };
        let directory = tempfile::tempdir()?;
        let source = directory.path().join("module.ptx");
        let output = directory.path().join("module.cubin");
        std::fs::write(&source, execution.artifact)?;
        let options = polytime_machine_gpu::GpuMachineOptions::default();
        let tools = self.cuda_tools();
        let module = self.assemble_cuda(&source, &output)?;
        let devices = tools.devices().map_err(device_error)?;
        let Some(device) = devices
            .iter()
            .find(|device| device.ordinal() == self.machine_cuda_device)
        else {
            bail!(
                NotFound,
                "CUDA inventory has no device {}",
                self.machine_cuda_device
            )
        };
        let entry =
            Identifier::checked(&format!("{}_entry", options.module_prefix))
                .ok_or_else(|| Error::from_kind(ErrorKind::InvalidInput))?;
        let runner = self.runner()?;
        self.measure(execution.samples, || {
            run_cuda(CudaRun {
                launcher: &runner,
                module: &module,
                entry: &entry,
                device,
                arguments: &self.machine_device_arg,
                expected: self.expected(),
            })
            .map(std::hint::black_box)
            .map_err(device_error)
        })
    }

    fn assemble_cuda(
        &self,
        source: &Path,
        output: &Path,
    ) -> Result<polytime_machine_device::gpu::CudaModule> {
        let options = polytime_machine_gpu::GpuMachineOptions::default();
        let capability = capability(&options.target)?;
        self.cuda_tools()
            .assemble(PtxAssemble {
                source,
                output,
                capability,
                optimization: PtxOptimization::O3,
                relocatable: false,
            })
            .map(|built| built.module)
            .map_err(device_error)
    }

    fn cuda_tools(&self) -> CudaTools {
        let mut tools = CudaTools::default();
        if let Some(path) = &self.machine_nvidia_smi {
            tools.nvidia_smi.clone_from(path);
        }
        if let Some(path) = &self.machine_ptxas {
            tools.ptxas.clone_from(path);
        }
        tools
    }

    fn execute_dpu(&self, execution: Execution<'_>) -> Result<Vec<f64>> {
        let directory = tempfile::tempdir()?;
        let source = directory.path().join("image.s");
        let memory = directory.path().join("memory.bin");
        let object = directory.path().join("image.o");
        let executable = directory.path().join("image.elf");
        let options = polytime_machine_dpu::DpuMachineOptions::default();
        let mut assembly = String::from_utf8(execution.artifact.to_vec())
            .map_err(|_| Error::from_kind(ErrorKind::InvalidData))?;
        std::fs::write(&memory, execution.memory)?;
        let memory = assembler_path(&memory)?;
        write!(
            assembly,
            ".text\n.globl _start\n.type _start, %function\n_start:\n    \
             adrp x19, polytime_memory\n    add x19, x19, \
             :lo12:polytime_memory\n    bl {}_r{}\n    mov x8, #93\n    \
             svc #0\n.size _start, . - _start\n.data\n.balign 16\n\
             polytime_memory:\n    .incbin \"{memory}\"\n",
            options.module_prefix, execution.record,
        )
        .map_err(|_| Error::from_kind(ErrorKind::WriteZero))?;
        std::fs::write(&source, assembly)?;
        let mut tools = DpuTools::default();
        if let Some(path) = &self.machine_dpu_assembler {
            tools.assembler.clone_from(path);
        }
        if let Some(path) = &self.machine_dpu_linker {
            tools.linker.clone_from(path);
        }
        let object = tools
            .assemble(AssembleDpu {
                source: &source,
                output: &object,
                architecture: DpuArchitecture::Armv8_1AWithLse,
            })
            .map_err(device_error)?;
        let entry = Identifier::checked("_start")
            .ok_or_else(|| Error::from_kind(ErrorKind::InvalidInput))?;
        let executable = tools
            .link(LinkDpu {
                objects: core::slice::from_ref(&object.artifact),
                output: &executable,
                entry: &entry,
            })
            .map(|built| built.artifact)
            .map_err(device_error)?;
        if self.machine_device_runner.is_none() {
            return execution.vm.execute(vm::Execution {
                source: executable.path(),
                target: Target::Aarch64,
                samples: execution.samples,
            });
        }
        let runner = self.runner()?;
        self.measure(execution.samples, || {
            run_dpu(RunDpu {
                runner: &runner,
                executable: &executable,
                arguments: &self.machine_device_arg,
                place: self.place().into(),
                expected: self.expected(),
            })
            .map(std::hint::black_box)
            .map_err(device_error)
        })
    }

    fn execute_fpga(&self, execution: Execution<'_>) -> Result<Vec<f64>> {
        let directory = tempfile::tempdir()?;
        let bitstream = self.fpga_bitstream(
            execution.artifact,
            execution.board,
            directory.path(),
            None,
        )?;
        let runner = self.runner()?;
        if !self.machine_device_arg.is_empty() {
            bail!(
                InvalidInput,
                "FPGA programmer arguments are prefix arguments"
            )
        }
        self.measure(execution.samples, || {
            program_fpga(ProgramFpga {
                command: &runner,
                bitstream: &bitstream,
                expected: self.expected(),
            })
            .map(std::hint::black_box)
            .map_err(device_error)
        })
    }

    fn fpga_bitstream(
        &self,
        artifact: &[u8],
        board: &str,
        directory: &Path,
        output: Option<&Path>,
    ) -> Result<BoardBitstream> {
        let Some(compiler) = &self.machine_device_compiler else {
            bail!(
                Unsupported,
                "FPGA deployment requires --machine-device-compiler"
            )
        };
        let source = directory.join("design.v");
        let netlist = directory.join("design.json");
        let bitstream = output
            .map(Path::to_path_buf)
            .unwrap_or_else(|| directory.join("design.bit"));
        std::fs::write(&source, artifact)?;
        let board = fpga_board(board)?;
        let top = Identifier::checked("polytime_top")
            .ok_or_else(|| Error::from_kind(ErrorKind::InvalidInput))?;
        let mut tools = VerilogTools::default();
        if let Some(path) = &self.machine_yosys {
            tools.yosys.clone_from(path);
        }
        let synthesis = tools
            .synthesize_yosys(YosysSynthesis {
                sources: &[source],
                output: &netlist,
                top: &top,
                board,
            })
            .map_err(device_error)?;
        let command = ExternalCommand {
            executable: compiler.clone(),
            arguments: self.machine_device_compiler_arg.clone(),
            environment: Vec::new(),
            current_directory: None,
        };
        build_bitstream(BitstreamBuild {
            command: &command,
            netlist: &synthesis.netlist,
            output: &bitstream,
        })
        .map(|built| built.bitstream)
        .map_err(device_error)
    }

    fn measure<T>(
        &self,
        samples: usize,
        mut execute: impl FnMut() -> Result<T>,
    ) -> Result<Vec<f64>> {
        let mut timings = Vec::with_capacity(samples);
        for _ in 0..samples {
            let started = std::time::Instant::now();
            std::hint::black_box(execute()?);
            timings.push(started.elapsed().as_secs_f64() * 1_000_000_000.0);
        }
        Ok(timings)
    }

    fn runner(&self) -> Result<ExternalCommand> {
        let executable = self
            .machine_device_runner
            .as_deref()
            .ok_or_else(|| Error::from_kind(ErrorKind::InvalidInput))?;
        Ok(ExternalCommand {
            executable: executable.into(),
            arguments: self.machine_device_runner_arg.clone(),
            environment: Vec::new(),
            current_directory: None,
        })
    }

    #[inline]
    fn expected(&self) -> ExpectedExit {
        if self.machine_device_expect_exit == 0 {
            ExpectedExit::Success
        } else {
            ExpectedExit::Code(self.machine_device_expect_exit)
        }
    }

    #[inline]
    fn place(&self) -> Place {
        self.machine_device_place.unwrap_or_default()
    }
}

fn capability(target: &str) -> Result<ComputeCapability> {
    let Some(digits) = target.strip_prefix("sm_") else {
        bail!(
            InvalidInput,
            "the emitted PTX target names a target other than sm_MM"
        )
    };
    let bytes = digits.as_bytes();
    let [major, minor] = bytes else {
        bail!(
            InvalidInput,
            "the emitted PTX target names a target other than sm_MM"
        )
    };
    ComputeCapability::checked(
        major.wrapping_sub(b'0'),
        minor.wrapping_sub(b'0'),
    )
    .ok_or_else(|| Error::from_kind(ErrorKind::InvalidInput))
}

fn fpga_board(target: &str) -> Result<FpgaBoard> {
    match target {
        "xilinx-zynq-7000-100mhz" => Ok(FpgaBoard::XilinxZynq7000At100Mhz),
        "xilinx-alveo-u250-250mhz" => Ok(FpgaBoard::XilinxAlveoU250At250Mhz),
        "intel-agilex-300mhz" => Ok(FpgaBoard::IntelAgilexAt300Mhz),
        _ => bail!(InvalidInput, "unregistered FPGA board {target}"),
    }
}

fn assembler_path(path: &Path) -> Result<String> {
    let Some(path) = path.to_str() else {
        bail!(InvalidInput, "an assembler input path must be UTF-8")
    };
    if path.chars().any(char::is_control) {
        bail!(
            InvalidInput,
            "an assembler input path contains a control byte"
        )
    }
    let mut quoted = String::with_capacity(path.len());
    for character in path.chars() {
        if matches!(character, '\\' | '"') {
            quoted.push('\\');
        }
        quoted.push(character);
    }
    Ok(quoted)
}

fn device_error(error: DeviceError) -> Error {
    ::wasm_direct_core::tracing::warn!(
        %error, "device boundary stopped the request"
    );
    let kind = match error {
        DeviceError::InvalidRequest { .. } => ErrorKind::InvalidInput,
        DeviceError::InputUnavailable { .. }
        | DeviceError::ToolUnavailable { .. } => ErrorKind::NotFound,
        DeviceError::OutputAlreadyExists { .. } => ErrorKind::AlreadyExists,
        DeviceError::OutputUnavailable { .. }
        | DeviceError::EmptyOutput { .. }
        | DeviceError::SpawnFailed { .. }
        | DeviceError::ChildFailed { .. }
        | DeviceError::MalformedCapability { .. } => ErrorKind::InvalidData,
        DeviceError::UnsupportedTarget { .. } => ErrorKind::Unsupported,
    };
    Error::from_kind(kind)
}
