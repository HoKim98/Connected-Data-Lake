//! Explicit execution and AOT artifacts on the machine owning each target.

use clap::{Args, ValueEnum};
use polyasm_format::{register::Register, syscall::PointerWidth};
use polytime_core::{capability::Capabilities, environment::Environment};
use std::{
    path::{Path, PathBuf},
    str::FromStr,
};
use wasm_direct_core::{
    error::{Error, ErrorKind, bail},
    result::Result,
};

use crate::consts::machine::{GPU_STACK_ALIGNMENT, OBJECT_BYTES, PERF_HEADER};

mod bpf;
mod cpu;
mod device;
mod packet;
mod program;
mod shader;
mod sigbpf;
mod ubpf;
mod vm;

use program::Program;

/// The machine one artifact is emitted for and executed on.
#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
enum Target {
    #[value(alias = "linux-ebpf")]
    Ebpf,
    Sigbpf,
    #[value(alias = "linux-xdp")]
    Xdp,
    Ubpf,
    #[value(alias = "fpga", alias = "fpga-atomics")]
    Verilog,
    Ptx,
    #[value(alias = "gpu")]
    Cuda,
    #[value(alias = "dpa")]
    Dpu,
    P4,
    Shader,
    #[value(name = "x86_64", alias = "x86-64")]
    X86_64,
    Aarch64,
    #[value(alias = "riscv64")]
    Rv64,
}

impl Target {
    /// The file extension of this machine's artifact.
    fn extension(self) -> &'static str {
        match self {
            Self::Ebpf | Self::Sigbpf | Self::Xdp | Self::Ubpf => "bpf",
            Self::Verilog => "v",
            Self::Ptx => "ptx",
            Self::Cuda => "cubin",
            Self::Dpu => "s",
            Self::P4 => "p4",
            Self::Shader => "wgsl",
            Self::X86_64 | Self::Aarch64 | Self::Rv64 => "elf",
        }
    }

    /// The name a report row carries for this machine.
    fn name(self) -> &'static str {
        match self {
            Self::Ebpf => "ebpf",
            Self::Sigbpf => "sigbpf",
            Self::Xdp => "xdp",
            Self::Ubpf => "ubpf",
            Self::Verilog => "verilog",
            Self::Ptx => "ptx",
            Self::Cuda => "cuda",
            Self::Dpu => "dpu",
            Self::P4 => "p4",
            Self::Shader => "shader",
            Self::X86_64 => "x86_64",
            Self::Aarch64 => "aarch64",
            Self::Rv64 => "rv64",
        }
    }

    fn cpu(self) -> bool {
        matches!(self, Self::X86_64 | Self::Aarch64 | Self::Rv64)
    }

    /// The pointer width this machine addresses at.
    ///
    /// A width-unfixed `polyasm-unknown-unknown` image lands here as its port
    /// of this width (`polyasm_format::port`), and every stage after the
    /// opener reads that fixed-width image. Each width is the one the
    /// machine's own capabilities state; P4 compiles a switch program of its
    /// own and states the host width.
    fn width(self) -> PointerWidth {
        match self {
            Self::Ebpf | Self::Sigbpf | Self::Xdp | Self::Ubpf => {
                Capabilities::BPF.pointer_width
            }
            Self::Verilog => Capabilities::VERILOG.pointer_width,
            Self::Ptx | Self::Cuda => Capabilities::GPU.pointer_width,
            Self::Dpu => Capabilities::DPU.pointer_width,
            Self::Shader => {
                polytime_machine_shader::ShaderMachine::default()
                    .capabilities()
                    .pointer_width
            }
            Self::P4 | Self::X86_64 | Self::Aarch64 | Self::Rv64 => {
                Capabilities::NATIVE.pointer_width
            }
        }
    }
}

/// Answers the register `name` spells, in any letter case.
fn register(name: &str) -> Result<Register> {
    Register::EVERY
        .into_iter()
        .find(|register| format!("{register:?}").eq_ignore_ascii_case(name))
        .ok_or_else(|| Error::from_kind(ErrorKind::InvalidInput))
}

/// Answers whether `left` and `right` designate one file.
///
/// A missing path resolves through its parent: two new output names designate
/// one file through a symlinked directory before either file exists.
fn aliases(left: &Path, right: &Path) -> Result<bool> {
    fn resolved(path: &Path) -> Result<PathBuf> {
        match std::fs::canonicalize(path) {
            Ok(path) => Ok(path),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                if std::fs::symlink_metadata(path)
                    .is_ok_and(|metadata| metadata.file_type().is_symlink())
                {
                    bail!(
                        InvalidInput,
                        "an output path names a dangling symlink: {}",
                        path.display()
                    )
                }
                let parent = path
                    .parent()
                    .filter(|parent| !parent.as_os_str().is_empty())
                    .unwrap_or_else(|| Path::new("."));
                let name = path
                    .file_name()
                    .ok_or_else(|| Error::from_kind(ErrorKind::InvalidInput))?;
                Ok(std::fs::canonicalize(parent)?.join(name))
            }
            Err(error) => Err(error.into()),
        }
    }
    if resolved(left)? == resolved(right)? {
        return Ok(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let (Ok(left), Ok(right)) =
            (std::fs::metadata(left), std::fs::metadata(right))
        {
            return Ok(left.dev() == right.dev() && left.ino() == right.ino());
        }
    }
    Ok(false)
}

/// Nanoseconds since `started`, the unit every timing row carries.
#[inline]
fn elapsed_ns(started: std::time::Instant) -> f64 {
    started.elapsed().as_secs_f64() * 1e9
}

/// One integer register and the value it holds.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct RegisterValue {
    register: Register,
    value: u64,
}

impl FromStr for RegisterValue {
    type Err = Error;

    fn from_str(input: &str) -> Result<Self> {
        let Some((name, value)) = input.split_once('=') else {
            bail!(InvalidInput, "a register value is written r0=42")
        };
        let register = self::register(name)?;
        let parsed = match value.strip_prefix("0x") {
            Some(hex) => u64::from_str_radix(hex, 16),
            None => value.parse(),
        };
        let Ok(value) = parsed else {
            bail!(
                InvalidInput,
                "register values are unsigned decimal or hexadecimal integers"
            )
        };
        Ok(Self { register, value })
    }
}

/// Shared named machine arguments on build, run and bench.
#[derive(Debug, Args)]
#[group(skip)]
pub(super) struct Selection {
    #[cfg(feature = "polyverse")]
    #[command(flatten)]
    gui: shader::Gui,
    /// Select the machine that emits and executes the supplied artifact.
    #[arg(long, value_enum)]
    machine: Option<Target>,
    #[command(flatten)]
    device: device::Options,
    #[command(flatten)]
    shader: shader::Options,
    #[command(flatten)]
    vm: vm::Options,
    #[command(flatten)]
    linux: bpf::Linux,
    #[command(flatten)]
    sigbpf: sigbpf::Options,
    #[command(flatten)]
    packet: packet::Options,
    #[command(flatten)]
    checks: program::Checks,
    #[cfg(feature = "machine-sources")]
    #[command(flatten)]
    sources: program::Sources,
    /// Exact FPGA board target from the PolyASM board ABI.
    #[arg(long, requires = "machine")]
    machine_board: Option<String>,
    /// Expected integer register after execution, repeatable: r0=42.
    #[arg(long, requires = "machine", value_name = "REGISTER=VALUE")]
    machine_expect: Vec<RegisterValue>,
    /// Overlay initial linear memory starting at byte zero.
    #[arg(long, requires = "machine", value_name = "FILE")]
    machine_memory: Option<PathBuf>,
    /// Save final linear memory after successful execution.
    #[arg(long, requires = "machine", value_name = "FILE")]
    machine_memory_output: Option<PathBuf>,
    /// Output AOT artifact path for one input.
    #[arg(long, value_name = "FILE")]
    machine_output: Option<PathBuf>,
    /// Enter this record instead of the container's declared entry.
    #[arg(long, value_name = "RECORD")]
    machine_record: Option<u32>,
    /// Initial integer register, repeatable: r1=64.
    #[arg(long, requires = "machine", value_name = "REGISTER=VALUE")]
    machine_register: Vec<RegisterValue>,
}

/// The inputs of one machine build.
pub(super) struct Building<'a> {
    pub(super) files: &'a [PathBuf],
    pub(super) directory: Option<&'a Path>,
}

impl Selection {
    /// Answers whether the request selects a machine.
    pub(super) fn selected(&self) -> bool {
        #[cfg(feature = "polyverse")]
        if self.gui.selected() {
            return true;
        }
        self.machine.is_some()
    }

    /// Answers the selected machine once every option agrees with it.
    fn target(&self, files: &[PathBuf]) -> Result<Target> {
        let selected = cfg_select! {
            feature = "polyverse" => self
                .machine
                .or(self.gui.selected().then_some(Target::Shader)),
            _ => self.machine,
        };
        let Some(target) = selected else {
            bail!(InvalidInput, "no machine was selected")
        };
        if files.is_empty() {
            bail!(InvalidInput, "a machine needs an input artifact")
        }
        if files.len() != 1
            && (self.machine_output.is_some()
                || self.machine_memory_output.is_some()
                || self.packet.output_selected())
        {
            bail!(InvalidInput, "an explicit output path requires one input")
        }
        if self.machine_board.is_some() && target != Target::Verilog {
            bail!(InvalidInput, "--machine-board requires verilog")
        }
        if !self.machine_register.is_empty()
            && !matches!(
                target,
                Target::Ubpf
                    | Target::Sigbpf
                    | Target::Verilog
                    | Target::Shader
                    | Target::X86_64
            )
        {
            bail!(
                InvalidInput,
                "initial register values require ubpf, verilog, shader or an \
                 x86_64 packet invocation"
            )
        }
        if self.machine_memory.is_some()
            && !matches!(
                target,
                Target::Ubpf | Target::Verilog | Target::Ptx | Target::Cuda
            )
        {
            bail!(
                InvalidInput,
                "linear memory input requires ubpf, verilog, ptx or cuda"
            )
        }
        if self.machine_memory_output.is_some()
            && !matches!(target, Target::Ubpf | Target::Verilog)
        {
            bail!(
                InvalidInput,
                "linear memory output requires ubpf or verilog"
            )
        }
        if (target.cpu() || target == Target::Dpu)
            && !self.machine_expect.is_empty()
        {
            bail!(
                InvalidInput,
                "CPU executables return integer R0 through \
                 --machine-expect-exit"
            )
        }
        self.shader.check(target)?;
        self.device.check(target)?;
        self.vm.check(vm::Checking {
            target,
            external_runner: self.device.runner_selected(),
        })?;
        self.linux.check(target)?;
        self.packet.check(target)?;
        self.packet.check_files(
            files,
            self.machine_memory.as_deref(),
            self.machine_memory_output.as_deref(),
        )?;
        if target == Target::Ubpf
            && self.packet.input_selected()
            && self
                .machine_register
                .iter()
                .any(|value| value.register == Register::R0)
        {
            bail!(
                InvalidInput,
                "uBPF packet execution supplies its context in R0"
            )
        }
        if target == Target::P4
            && (self.machine_record.is_some()
                || !self.machine_expect.is_empty())
        {
            bail!(
                InvalidInput,
                "P4 source has no PolyASM record or register-result ABI"
            )
        }
        if self.device.external(target)
            && (!self.machine_register.is_empty()
                || !self.machine_expect.is_empty())
        {
            bail!(
                InvalidInput,
                "external devices receive inputs through their runner \
                 arguments and report results through \
                 --machine-device-expect-exit"
            )
        }
        #[cfg(feature = "polyverse")]
        {
            self.gui.check(target)?;
            if self.gui.selected()
                && (!self.machine_register.is_empty()
                    || !self.machine_expect.is_empty()
                    || self.shader.invocation_options())
            {
                bail!(
                    InvalidInput,
                    "GUI fragments receive pixel coordinates; register inputs \
                     and expectations belong to compute execution"
                )
            }
        }
        Ok(target)
    }

    /// Opens one container for `target`.
    fn open(&self, source: &Path, target: Target) -> Result<Program> {
        Program::open(program::Opening {
            source,
            entry: self.machine_record,
            memory: self.machine_memory.as_deref(),
            width: target.width(),
            checks: &self.checks,
            #[cfg(feature = "machine-sources")]
            sources: &self.sources,
        })
    }

    /// The Verilog machine settings, with the selected board.
    fn verilog_options(
        &self,
    ) -> polytime_machine_verilog::VerilogMachine<'static, 32> {
        let mut options =
            polytime_machine_verilog::VerilogMachine::<32>::default();
        if let Some(board) = &self.machine_board {
            options.target.clone_from(board);
        }
        options
    }

    /// Emits one artifact per input.
    pub(super) fn build(&self, building: Building<'_>) -> Result<()> {
        let Building { files, directory } = building;
        let target = self.target(files)?;
        if !self.machine_expect.is_empty()
            || self.machine_memory_output.is_some()
            || self.packet.output_selected()
        {
            bail!(
                InvalidInput,
                "register expectations and final memory output belong to run \
                 and bench"
            )
        }
        if let Some(directory) = directory {
            std::fs::create_dir_all(directory)?;
        }
        for source in files {
            let named =
                source.with_extension(self.device.output_extension(target));
            let output = match (&self.machine_output, directory) {
                (Some(output), _) => output.clone(),
                (None, Some(directory)) => {
                    directory.join(named.file_name().ok_or_else(|| {
                        Error::from_kind(ErrorKind::InvalidInput)
                    })?)
                }
                (None, None) => named,
            };
            self.packet.check_artifact_output(packet::ArtifactOutput {
                output: &output,
                sources: files,
                memory: self.machine_memory.as_deref(),
            })?;
            if target == Target::P4 {
                self.device.build_p4(source, &output)?;
                continue;
            }
            if target.cpu() {
                cpu::build(cpu::Building {
                    source,
                    output: &output,
                    target,
                    entry: self.machine_record,
                    inputs: cpu::Inputs {
                        packet: &self.packet,
                        registers: &self.machine_register,
                    },
                })?;
                continue;
            }
            let program = self.open(source, target)?;
            let artifact = cfg_select! {
                feature = "polyverse" => {
                    if self.gui.selected() {
                        self.gui.artifact(&program)?
                    } else {
                        self.artifact(Artifact {
                            program: &program,
                            target,
                        })?
                    }
                }
                _ => self.artifact(Artifact {
                    program: &program,
                    target,
                })?,
            };
            if target == Target::Cuda {
                self.device.build_cuda(&artifact, &output)?;
            } else if self.device.compiles(target) {
                self.device.build_fpga(
                    &artifact,
                    &self.verilog_options().target,
                    &output,
                )?;
            } else {
                std::fs::write(&output, artifact)?;
            }
            ::wasm_direct_core::tracing::info!(
                machine = target.name(),
                output = %output.display(),
                "emitted machine artifact",
            );
        }
        Ok(())
    }

    /// Runs `body` on a Verilog machine over a copy of `program`'s memory.
    fn verilog<T>(
        &self,
        program: &Program,
        body: impl FnOnce(
            &mut polytime_machine_verilog::VerilogMachine<'_, 32>,
        ) -> Result<T>,
    ) -> Result<T> {
        let Some(image) = &program.image else {
            bail!(
                Unsupported,
                "a Verilog design reads the record table of a linked container"
            )
        };
        let mut object = vec![0; OBJECT_BYTES];
        let mut memory = program.memory.clone();
        let mut machine =
            polytime_machine_verilog::VerilogMachine::<32>::try_from((
                &self.verilog_options(),
                image,
                &mut memory[..],
                &mut object[..],
            ))?;
        body(&mut machine)
    }

    /// Admits one source through the eBPF and FPGA signal representations.
    fn emit_sigbpf(&self, program: &Program) -> Result<Vec<u8>> {
        let reference = if self.sigbpf.emits_verilog() {
            Some(self.verilog(program, |machine| {
                program.emit(machine)?;
                machine.emit_top()?;
                Ok(machine.emitted().to_vec())
            })?)
        } else {
            None
        };
        self.sigbpf.artifact(program, reference.as_deref())
    }

    /// Emits the artifact `target` executes for one program.
    fn artifact(&self, artifact: Artifact<'_>) -> Result<Vec<u8>> {
        let Artifact { program, target } = artifact;
        match target {
            Target::Ebpf | Target::Xdp => bpf::artifact(program),
            Target::Sigbpf => self.emit_sigbpf(program),
            Target::Ubpf => ubpf::artifact(program),
            Target::Verilog => self.verilog(program, |machine| {
                program.emit(machine)?;
                machine.emit_top()?;
                Ok(machine.emitted().to_vec())
            }),
            Target::Ptx | Target::Cuda => {
                let mut object = vec![0; OBJECT_BYTES];
                let mut settings =
                    polytime_machine_gpu::GpuMachine::<32, 1024>::default();
                let frame_bytes = program.frame_bytes()?;
                let memory_bytes = u64::try_from(program.memory.len())
                    .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))?;
                let data_bytes = u64::try_from(program.linked_data_bytes)
                    .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))?;
                let stack_top = memory_bytes & !(GPU_STACK_ALIGNMENT - 1);
                if stack_top.saturating_sub(data_bytes) < u64::from(frame_bytes)
                {
                    bail!(
                        InvalidInput,
                        "PTX linear memory has insufficient stack space; \
                         supply --machine-memory with room for guest data and \
                         call frames"
                    )
                }
                settings.frame_bytes = settings.frame_bytes.max(frame_bytes);
                let mut machine =
                    polytime_machine_gpu::GpuMachine::<32, 1024>::try_from((
                        &settings,
                        &mut object[..],
                    ))?;
                let stack_pointer = polyasm_format::frame::frames_cell(
                    polyasm_format::executable::Opcode::PushFrame,
                )
                .ok_or_else(|| Error::from_kind(ErrorKind::InvalidData))?;
                machine.registers()[usize::from(stack_pointer.number())] =
                    stack_top;
                program.emit(&mut machine)?;
                machine.emit_entry()?;
                Ok(machine.emitted().to_vec())
            }
            Target::Dpu => {
                let allocated = program.allocated(
                    polytime::backend_jit::allocation::RegisterMap {
                        kernel: polytime_machine_dpu::KERNEL_CALLS,
                        parameters: polytime_machine_dpu::ARGUMENT_REGISTERS,
                        registers: polytime_machine_dpu::ALLOCATED_REGISTERS,
                    },
                )?;
                let mut object = vec![0; OBJECT_BYTES];
                let mut machine =
                    polytime_machine_dpu::DpuMachine::<19, 1024>::try_from((
                        &polytime_machine_dpu::DpuMachine::default(),
                        &mut object[..],
                    ))?;
                program.emit_bodies(program::Emission {
                    bodies: &allocated.program,
                    machine: &mut machine,
                })?;
                machine.emit_table()?;
                Ok(machine.emitted().to_vec())
            }
            Target::Shader => self.shader.artifact(program),
            Target::P4 => bail!(
                Unsupported,
                "P4 requires a switch-specific compiler and device runtime; no \
                 switch target is configured"
            ),
            Target::X86_64 | Target::Aarch64 | Target::Rv64 => bail!(
                Unsupported,
                "this machine requires a compiled ELF or boot image"
            ),
        }
    }

    /// Executes every input once.
    pub(super) fn run(&self, files: &[PathBuf]) -> Result<()> {
        let target = self.target(files)?;
        #[cfg(feature = "polyverse")]
        if self.gui.selected() && files.len() != 1 {
            bail!(InvalidInput, "one GUI session presents one shader input")
        }
        if self.machine_output.is_some() {
            bail!(InvalidInput, "--machine-output belongs to build")
        }
        for source in files {
            if target.cpu() {
                cpu::execute(cpu::Execution {
                    source,
                    target,
                    samples: 1,
                    entry: self.machine_record,
                    vm: &self.vm,
                    inputs: cpu::Inputs {
                        packet: &self.packet,
                        registers: &self.machine_register,
                    },
                })?;
                continue;
            }
            if target == Target::P4 {
                self.device.execute_p4(source, 1)?;
                continue;
            }
            if target == Target::Ubpf && raw_bpf(source) {
                self.execute_ubpf_artifact(ubpf::Execution {
                    source,
                    samples: 1,
                })?;
                continue;
            }
            if matches!(target, Target::Ebpf | Target::Xdp) && raw_bpf(source) {
                self.execute_kernel_bpf(source, target, 1)?;
                continue;
            }
            if target == Target::Sigbpf && raw_bpf(source) {
                self.sigbpf.execute(
                    &std::fs::read(source)?,
                    &self.machine_register,
                    &self.machine_expect,
                    1,
                )?;
                continue;
            }
            #[cfg(feature = "polyverse")]
            if self.gui.selected() {
                if source
                    .extension()
                    .is_some_and(|extension| extension == "wgsl")
                {
                    self.gui.present(
                        polytime_machine_shader::FragmentShader {
                            wgsl: std::fs::read_to_string(source)?,
                        },
                    )?;
                } else {
                    self.gui.run(&self.open(source, target)?)?;
                }
                continue;
            }
            if target == Target::Shader
                && source
                    .extension()
                    .is_some_and(|extension| extension == "wgsl")
            {
                self.shader.execute_artifact(shader::ArtifactExecution {
                    source,
                    samples: 1,
                    registers: &self.machine_register,
                    expected: &self.machine_expect,
                })?;
                continue;
            }
            self.execute(Execution {
                program: &self.open(source, target)?,
                target,
                samples: 1,
            })?;
        }
        Ok(())
    }

    /// Runs one raw BPF artifact through the kernel `samples` times.
    fn execute_kernel_bpf(
        &self,
        source: &Path,
        target: Target,
        samples: usize,
    ) -> Result<Vec<f64>> {
        if self.machine_record.is_some() {
            bail!(
                InvalidInput,
                "a raw BPF artifact starts at its first instruction and has no \
                 record table"
            )
        }
        self.linux.execute(bpf::Execution {
            packet: &self.packet,
            bytes: &std::fs::read(source)?,
            target,
            samples,
            expected: &self.machine_expect,
        })
    }

    /// Executes one program `samples` times and answers each timing.
    fn execute(&self, execution: Execution<'_>) -> Result<Vec<f64>> {
        let Execution {
            program,
            target,
            samples,
        } = execution;
        if self.device.external(target) {
            let artifact = self.artifact(Artifact { program, target })?;
            return self.device.execute(device::Execution {
                artifact: &artifact,
                board: &self.verilog_options().target,
                memory: &program.memory,
                record: program.entry,
                samples,
                target,
                vm: &self.vm,
            });
        }
        match target {
            Target::Ubpf => {
                self.execute_ubpf(ubpf::ProgramExecution { program, samples })
            }
            Target::Verilog => self.verilog(program, |machine| {
                let measured = self.measure(Measuring {
                    machine: &mut *machine,
                    entry: program.entry,
                    initial: None,
                    registers: &self.machine_register,
                    memory: &program.memory,
                    samples,
                })?;
                ::wasm_direct_core::tracing::info!(
                    cycles = machine.cycles(),
                    retired = polytime_machine_verilog::VerilogMachine::retired(
                        machine
                    ),
                    board = machine.board().target(),
                    "Verilog record completed"
                );
                Ok(measured)
            }),
            Target::Shader => self.shader.execute(shader::Execution {
                program,
                samples,
                registers: &self.machine_register,
                expected: &self.machine_expect,
            }),
            Target::Ebpf | Target::Xdp => self.linux.execute(bpf::Execution {
                packet: &self.packet,
                bytes: &bpf::artifact(program)?,
                target,
                samples,
                expected: &self.machine_expect,
            }),
            Target::Sigbpf => self.sigbpf.execute(
                &self.emit_sigbpf(program)?,
                &self.machine_register,
                &self.machine_expect,
                samples,
            ),
            Target::Ptx | Target::Cuda | Target::Dpu => {
                bail!(InvalidInput, "external device dispatch was bypassed")
            }
            Target::P4 => bail!(
                Unsupported,
                "P4 requires a switch-specific compiler and device runtime"
            ),
            Target::X86_64 | Target::Aarch64 | Target::Rv64 => bail!(
                InvalidInput,
                "a CPU machine requires a compiled executable"
            ),
        }
    }

    /// Enters one record `samples` times from the same initial state and
    /// answers each timing.
    fn measure(
        &self,
        measuring: Measuring<'_, impl Environment>,
    ) -> Result<Vec<f64>> {
        let Measuring {
            machine,
            entry,
            initial,
            registers,
            memory,
            samples,
        } = measuring;
        let mut timings = Vec::with_capacity(samples);
        for _ in 0..samples {
            machine.linear().copy_from_slice(memory);
            machine.registers().fill(0);
            for RegisterValue { register, value } in
                initial.into_iter().chain(registers.iter().copied())
            {
                let Some(slot) =
                    machine.registers().get_mut(usize::from(register.number()))
                else {
                    bail!(
                        InvalidInput,
                        "{register:?} is outside this machine's register file"
                    )
                };
                *slot = value;
            }
            let started = std::time::Instant::now();
            std::hint::black_box(machine.enter(entry)?);
            timings.push(elapsed_ns(started));
            for &RegisterValue { register, value } in &self.machine_expect {
                let Some(&actual) =
                    machine.registers().get(usize::from(register.number()))
                else {
                    bail!(
                        InvalidInput,
                        "{register:?} is outside this machine's register file"
                    )
                };
                if actual != value {
                    bail!(
                        InvalidData,
                        "machine returned {register:?}={actual}, expected \
                         {value}"
                    )
                }
            }
        }
        if let Some(output) = &self.machine_memory_output {
            std::fs::write(output, machine.linear())?;
        }
        ::wasm_direct_core::tracing::info!(
            record = entry,
            r0 = machine.registers()[0],
            samples,
            "machine record completed"
        );
        Ok(timings)
    }
}

/// One program and the machine its artifact is emitted for.
struct Artifact<'a> {
    program: &'a Program,
    target: Target,
}

/// One program, its machine and the number of timed executions.
struct Execution<'a> {
    program: &'a Program,
    target: Target,
    samples: usize,
}

/// One machine and the state every timed entry starts from.
struct Measuring<'a, M> {
    machine: &'a mut M,
    entry: u32,
    initial: Option<RegisterValue>,
    registers: &'a [RegisterValue],
    memory: &'a [u8],
    samples: usize,
}

/// The inputs, the report file and the sample count of one machine
/// benchmark.
#[cfg(feature = "bench")]
pub(super) struct Benchmarking<'a> {
    pub(super) files: &'a [PathBuf],
    pub(super) output: &'a Path,
    pub(super) samples: usize,
}

#[cfg(feature = "bench")]
impl Selection {
    /// Measures every input and appends one row per input to `PERF.csv`.
    pub(super) fn bench(&self, benchmarking: Benchmarking<'_>) -> Result<()> {
        use std::io::Write;
        let Benchmarking {
            files,
            output,
            samples,
        } = benchmarking;
        let target = self.target(files)?;
        if samples == 0 {
            bail!(InvalidInput, "a machine benchmark needs samples")
        }
        if self.machine_output.is_some() {
            bail!(InvalidInput, "--machine-output belongs to build")
        }
        #[cfg(feature = "polyverse")]
        if self.gui.selected() {
            bail!(
                InvalidInput,
                "GUI presentation uses run --gui; benchmark compute with \
                 --machine shader"
            )
        }
        if output.file_name().is_none_or(|name| name != "PERF.csv") {
            bail!(
                InvalidInput,
                "machine benchmarks must be written to PERF.csv"
            )
        }
        let existing = match std::fs::read_to_string(output) {
            Ok(existing) => existing,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                String::new()
            }
            Err(error) => return Err(error.into()),
        };
        if !existing.is_empty()
            && (!existing.starts_with(PERF_HEADER) || !existing.ends_with('\n'))
        {
            bail!(
                InvalidData,
                "PERF.csv has a different schema or an incomplete last row"
            )
        }
        let mut rows = Vec::new();
        for source in files {
            let (timings, case) = if target.cpu() {
                (
                    cpu::execute(cpu::Execution {
                        source,
                        target,
                        samples,
                        entry: self.machine_record,
                        vm: &self.vm,
                        inputs: cpu::Inputs {
                            packet: &self.packet,
                            registers: &self.machine_register,
                        },
                    })?,
                    "process-including-startup".to_string(),
                )
            } else if target == Target::Shader
                && source
                    .extension()
                    .is_some_and(|extension| extension == "wgsl")
            {
                (
                    self.shader.execute_artifact(
                        shader::ArtifactExecution {
                            source,
                            samples,
                            registers: &self.machine_register,
                            expected: &self.machine_expect,
                        },
                    )?,
                    "wgsl-compute-dispatch-submit-wait".to_string(),
                )
            } else if target == Target::Ubpf && raw_bpf(source) {
                (
                    self.execute_ubpf_artifact(ubpf::Execution {
                        source,
                        samples,
                    })?,
                    String::from("bpf-independent-runtime"),
                )
            } else if target == Target::Sigbpf && raw_bpf(source) {
                (
                    self.sigbpf.execute(
                        &std::fs::read(source)?,
                        &self.machine_register,
                        &self.machine_expect,
                        samples,
                    )?,
                    String::from("sigbpf-kernel-load-attach-invoke"),
                )
            } else if matches!(target, Target::Ebpf | Target::Xdp)
                && raw_bpf(source)
            {
                (
                    self.execute_kernel_bpf(source, target, samples)?,
                    String::from("bpf-kernel-prog-run"),
                )
            } else if target == Target::P4 {
                (
                    self.device.execute_p4(source, samples)?,
                    String::from("external-pipeline"),
                )
            } else {
                let program = self.open(source, target)?;
                let case = if target == Target::Shader {
                    format!("record-{}-dispatch-submit-wait", program.entry)
                } else {
                    format!("record-{}", program.entry)
                };
                (
                    self.execute(Execution {
                        program: &program,
                        target,
                        samples,
                    })?,
                    case,
                )
            };
            let total = timings.iter().sum::<f64>();
            let lower = timings.iter().copied().fold(f64::INFINITY, f64::min);
            let upper = timings.iter().copied().fold(0.0, f64::max);
            let Ok(sample_count) = u32::try_from(samples) else {
                bail!(InvalidInput, "machine sample count exceeds 32 bits")
            };
            let mean = total / f64::from(sample_count);
            let guest = source.display().to_string().replace('"', "\"\"");
            let date = jiff::Timestamp::now().strftime("%Y-%m-%d");
            writeln!(
                &mut rows,
                "{date},\"{guest}\",polytime-machine-{},not-applicable,\
                 machine-runtime,{case},{lower:.3},{mean:.3},{upper:.3},\
                 {samples},{:.9},,,measured-min-mean-max",
                target.name(),
                total / 1e9
            )?;
        }
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(output)?;
        if existing.is_empty() {
            file.write_all(PERF_HEADER.as_bytes())?;
        }
        file.write_all(&rows)?;
        Ok(())
    }
}

/// Answers whether `source` is a raw BPF artifact.
fn raw_bpf(source: &Path) -> bool {
    source
        .extension()
        .is_some_and(|extension| extension == "bpf")
}
