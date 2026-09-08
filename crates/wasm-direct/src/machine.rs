//! Explicit execution and AOT artifacts on the machine owning each target.

use clap::{Args, ValueEnum};
use polyasm_format::register::Register;
use polytime_core::environment::Environment;
use std::{
    path::{Path, PathBuf},
    str::FromStr,
};
use wasm_direct_core::{
    error::{Error, ErrorKind, bail},
    result::Result,
};

mod bpf;
mod cpu;
mod device;
mod packet;
mod program;
mod shader;
mod ubpf;
mod vm;

use program::Program;

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
enum Target {
    #[value(alias = "linux-ebpf")]
    Ebpf,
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
    fn extension(self) -> &'static str {
        match self {
            Self::Ebpf | Self::Xdp | Self::Ubpf => "bpf",
            Self::Verilog => "v",
            Self::Ptx => "ptx",
            Self::Cuda => "cubin",
            Self::Dpu => "s",
            Self::P4 => "p4",
            Self::Shader => "wgsl",
            Self::X86_64 | Self::Aarch64 | Self::Rv64 => "elf",
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Ebpf => "ebpf",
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
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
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
        let register = Register::EVERY
            .into_iter()
            .find(|register| format!("{register:?}").eq_ignore_ascii_case(name))
            .ok_or_else(|| Error::from_kind(ErrorKind::InvalidInput))?;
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
    packet: packet::Options,
    /// Exact FPGA board target from the PolyASM board ABI.
    #[arg(long, requires = "machine")]
    machine_board: Option<String>,
    /// Verify an integer register after execution, repeatable: r0=42.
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

pub(super) struct Building<'a> {
    pub(super) files: &'a [PathBuf],
    pub(super) directory: Option<&'a Path>,
}

impl Selection {
    pub(super) fn selected(&self) -> bool {
        #[cfg(feature = "polyverse")]
        if self.gui.selected() {
            return true;
        }
        self.machine.is_some()
    }

    fn validate(&self, files: &[PathBuf]) -> Result<Target> {
        #[cfg(feature = "polyverse")]
        let selected = self
            .machine
            .or(self.gui.selected().then_some(Target::Shader));
        #[cfg(not(feature = "polyverse"))]
        let selected = self.machine;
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
                Target::Ubpf | Target::Verilog | Target::Shader
            )
        {
            bail!(
                InvalidInput,
                "initial register values require ubpf, verilog or shader"
            )
        }
        if (self.machine_memory.is_some()
            || self.machine_memory_output.is_some())
            && !matches!(target, Target::Ubpf | Target::Verilog)
        {
            bail!(
                InvalidInput,
                "linear memory input/output requires ubpf or verilog"
            )
        }
        if (target.cpu() || target == Target::Dpu)
            && !self.machine_expect.is_empty()
        {
            bail!(
                InvalidInput,
                "CPU executables return integer R0 through --machine-expect-exit"
            )
        }
        self.shader.validate(target)?;
        self.device.validate(target)?;
        self.vm.validate(vm::Validation {
            target,
            external_runner: self.device.runner_selected(),
        })?;
        self.linux.validate(target)?;
        self.packet.validate(target)?;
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
                "external devices receive inputs through their runner arguments and validate results through --machine-device-expect-exit"
            )
        }
        #[cfg(feature = "polyverse")]
        {
            self.gui.validate(target)?;
            if self.gui.selected()
                && (!self.machine_register.is_empty()
                    || !self.machine_expect.is_empty()
                    || self.shader.invocation_options())
            {
                bail!(
                    InvalidInput,
                    "GUI fragments receive pixel coordinates; register inputs and expectations belong to compute execution"
                )
            }
        }
        Ok(target)
    }

    fn open(&self, source: &Path) -> Result<Program> {
        Program::open(program::Opening {
            source,
            entry: self.machine_record,
            memory: self.machine_memory.as_deref(),
        })
    }

    fn verilog_options(
        &self,
    ) -> polytime_machine_verilog::VerilogMachineOptions {
        let mut options =
            polytime_machine_verilog::VerilogMachineOptions::default();
        if let Some(board) = &self.machine_board {
            options.target.clone_from(board);
        }
        options
    }

    pub(super) fn build(&self, building: Building<'_>) -> Result<()> {
        let Building { files, directory } = building;
        let target = self.validate(files)?;
        if !self.machine_expect.is_empty()
            || self.machine_memory_output.is_some()
            || self.packet.output_selected()
        {
            bail!(
                InvalidInput,
                "build does not execute register expectations or final memory output"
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
                })?;
                continue;
            }
            let program = self.open(source)?;
            #[cfg(feature = "polyverse")]
            let artifact = if self.gui.selected() {
                self.gui.artifact(&program)?
            } else {
                self.artifact(Artifact {
                    program: &program,
                    target,
                })?
            };
            #[cfg(not(feature = "polyverse"))]
            let artifact = self.artifact(Artifact {
                program: &program,
                target,
            })?;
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
            #[cfg(feature = "tracing")]
            tracing::info!(machine = target.name(), output = %output.display(), "emitted machine artifact");
        }
        Ok(())
    }

    fn artifact(&self, artifact: Artifact<'_>) -> Result<Vec<u8>> {
        let Artifact { program, target } = artifact;
        match target {
            Target::Ebpf | Target::Xdp => bpf::artifact(program),
            Target::Ubpf => {
                let mut memory = program.memory.clone();
                let mut machine =
                    polytime_machine_ubpf::UbpfMachine::<8, 4096, 64>::new(
                        &mut memory,
                        polytime_machine_ubpf::UbpfMachineOptions::default(),
                    );
                program.emit(&mut machine)?;
                bpf::relocate(bpf::Relocating {
                    instructions: machine.instructions(),
                    opened: machine.opened(),
                    relocations: machine.relocations(),
                    entry: program.entry,
                })
            }
            Target::Verilog => {
                let mut object = vec![0; 16 * 1024 * 1024];
                let mut memory = program.memory.clone();
                let mut machine =
                    polytime_machine_verilog::VerilogMachine::<32>::new(
                        &program.code,
                        &program.records,
                        &mut memory,
                        &mut object,
                        self.verilog_options(),
                    )?;
                program.emit(&mut machine)?;
                machine.emit_top()?;
                Ok(machine.emitted().to_vec())
            }
            Target::Ptx | Target::Cuda => {
                let mut object = vec![0; 16 * 1024 * 1024];
                let mut machine =
                    polytime_machine_gpu::GpuMachine::<32, 1024>::new(
                        &mut object,
                        polytime_machine_gpu::GpuMachineOptions::default(),
                    )?;
                program.emit(&mut machine)?;
                machine.emit_entry()?;
                Ok(machine.emitted().to_vec())
            }
            Target::Dpu => {
                let mut object = vec![0; 16 * 1024 * 1024];
                let mut machine =
                    polytime_machine_dpu::DpuMachine::<16, 1024>::new(
                        &mut object,
                        polytime_machine_dpu::DpuMachineOptions::default(),
                    )?;
                program.emit(&mut machine)?;
                machine.emit_table()?;
                Ok(machine.emitted().to_vec())
            }
            Target::Shader => self.shader.artifact(program),
            Target::P4 => bail!(
                Unsupported,
                "P4 requires a switch-specific compiler and device runtime; no switch target is configured"
            ),
            Target::X86_64 | Target::Aarch64 | Target::Rv64 => bail!(
                Unsupported,
                "this machine requires a compiled ELF or boot image"
            ),
        }
    }

    pub(super) fn run(&self, files: &[PathBuf]) -> Result<()> {
        let target = self.validate(files)?;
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
                })?;
                continue;
            }
            if target == Target::P4 {
                self.device.execute_p4(source, 1)?;
                continue;
            }
            if target == Target::Ubpf
                && source
                    .extension()
                    .is_some_and(|extension| extension == "bpf")
            {
                self.execute_ubpf_artifact(ubpf::Execution {
                    source,
                    samples: 1,
                })?;
                continue;
            }
            if matches!(target, Target::Ebpf | Target::Xdp)
                && source
                    .extension()
                    .is_some_and(|extension| extension == "bpf")
            {
                if self.machine_record.is_some() {
                    bail!(
                        InvalidInput,
                        "a raw BPF artifact starts at its first instruction and has no record table"
                    )
                }
                self.linux.execute(bpf::Execution {
                    packet: &self.packet,
                    bytes: &std::fs::read(source)?,
                    target,
                    samples: 1,
                    expected: &self.machine_expect,
                })?;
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
                    self.gui.run(&self.open(source)?)?;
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
                program: &self.open(source)?,
                target,
                samples: 1,
            })?;
        }
        Ok(())
    }

    fn execute(&self, execution: Execution<'_>) -> Result<Vec<f64>> {
        let Execution {
            program,
            target,
            samples,
        } = execution;
        let mut memory = program.memory.clone();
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
                let packet = self.packet.read()?;
                let contexts: Vec<_> = packet
                    .as_deref()
                    .map(|bytes| self.packet.context(bytes))
                    .into_iter()
                    .collect();
                let mut machine =
                    polytime_machine_ubpf::UbpfMachine::<8, 4096, 64>::new(
                        &mut memory,
                        polytime_machine_ubpf::UbpfMachineOptions::default(),
                    );
                program.emit(&mut machine)?;
                machine.bind_packets(polytime_machine_ubpf::Packets {
                    contexts: &contexts,
                })?;
                let timings = self.measure(Measuring {
                    machine: &mut machine,
                    entry: program.entry,
                    initial: contexts.first().map(|context| RegisterValue {
                        register: Register::R0,
                        value: context.address.value,
                    }),
                    memory: &program.memory,
                    samples,
                })?;
                if let Some(packet) = packet.as_deref() {
                    self.packet.save(packet)?;
                }
                Ok(timings)
            }
            Target::Verilog => {
                let mut object = vec![0; 16 * 1024 * 1024];
                let mut machine =
                    polytime_machine_verilog::VerilogMachine::<32>::new(
                        &program.code,
                        &program.records,
                        &mut memory,
                        &mut object,
                        self.verilog_options(),
                    )?;
                let measured = self.measure(Measuring {
                    machine: &mut machine,
                    entry: program.entry,
                    initial: None,
                    memory: &program.memory,
                    samples,
                })?;
                #[cfg(feature = "tracing")]
                tracing::info!(
                    cycles = machine.cycles(),
                    retired = machine.retired(),
                    board = machine.board().target(),
                    "Verilog record completed"
                );
                Ok(measured)
            }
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

    fn measure(
        &self,
        measuring: Measuring<'_, impl Environment>,
    ) -> Result<Vec<f64>> {
        let Measuring {
            machine,
            entry,
            initial,
            memory,
            samples,
        } = measuring;
        let mut timings = Vec::with_capacity(samples);
        for _ in 0..samples {
            machine.linear().copy_from_slice(memory);
            machine.registers().fill(0);
            for RegisterValue { register, value } in initial
                .into_iter()
                .chain(self.machine_register.iter().copied())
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
            timings.push(started.elapsed().as_secs_f64() * 1_000_000_000.0);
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
                        "machine returned {register:?}={actual}, expected {value}"
                    )
                }
            }
        }
        if let Some(output) = &self.machine_memory_output {
            std::fs::write(output, machine.linear())?;
        }
        #[cfg(feature = "tracing")]
        tracing::info!(
            record = entry,
            r0 = machine.registers()[0],
            samples,
            "machine record completed"
        );
        Ok(timings)
    }
}

struct Artifact<'a> {
    program: &'a Program,
    target: Target,
}
struct Execution<'a> {
    program: &'a Program,
    target: Target,
    samples: usize,
}
struct Measuring<'a, M> {
    machine: &'a mut M,
    entry: u32,
    initial: Option<RegisterValue>,
    memory: &'a [u8],
    samples: usize,
}

#[cfg(feature = "bench")]
pub(super) struct Benchmarking<'a> {
    pub(super) files: &'a [PathBuf],
    pub(super) output: &'a Path,
    pub(super) samples: usize,
}
#[cfg(feature = "bench")]
impl Selection {
    pub(super) fn bench(&self, benchmarking: Benchmarking<'_>) -> Result<()> {
        use std::io::Write;
        let Benchmarking {
            files,
            output,
            samples,
        } = benchmarking;
        let target = self.validate(files)?;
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
                "GUI presentation uses run --gui; benchmark compute with --machine shader"
            )
        }
        if output.file_name().is_none_or(|name| name != "PERF.csv") {
            bail!(
                InvalidInput,
                "machine benchmarks must be written to PERF.csv"
            )
        }
        const HEADER: &str = "date,guest,lane,rustc,toolchain,case,lower_ns,estimate_ns,upper_ns,samples,measurement_s,poly_md5,so_md5,outcome\n";
        let existing = match std::fs::read_to_string(output) {
            Ok(existing) => existing,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                String::new()
            }
            Err(error) => return Err(error.into()),
        };
        if !existing.is_empty()
            && (!existing.starts_with(HEADER) || !existing.ends_with('\n'))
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
            } else if target == Target::Ubpf
                && source
                    .extension()
                    .is_some_and(|extension| extension == "bpf")
            {
                (
                    self.execute_ubpf_artifact(ubpf::Execution {
                        source,
                        samples,
                    })?,
                    String::from("bpf-independent-runtime"),
                )
            } else if matches!(target, Target::Ebpf | Target::Xdp)
                && source
                    .extension()
                    .is_some_and(|extension| extension == "bpf")
            {
                if self.machine_record.is_some() {
                    bail!(
                        InvalidInput,
                        "a raw BPF artifact starts at its first instruction and has no record table"
                    )
                }
                (
                    self.linux.execute(bpf::Execution {
                        packet: &self.packet,
                        bytes: &std::fs::read(source)?,
                        target,
                        samples,
                        expected: &self.machine_expect,
                    })?,
                    String::from("bpf-kernel-test-run"),
                )
            } else if target == Target::P4 {
                (
                    self.device.execute_p4(source, samples)?,
                    String::from("external-pipeline"),
                )
            } else {
                let program = self.open(source)?;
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
                "{date},\"{guest}\",polytime-machine-{},not-applicable,machine-runtime,{case},{lower:.3},{mean:.3},{upper:.3},{samples},{:.9},,,measured-min-mean-max",
                target.name(),
                total / 1_000_000_000.0
            )?;
        }
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(output)?;
        if existing.is_empty() {
            file.write_all(HEADER.as_bytes())?;
        }
        file.write_all(&rows)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn register_values_use_declared_names_and_unsigned_words() {
        assert_eq!(
            "r1=0x40".parse::<RegisterValue>().unwrap(),
            RegisterValue {
                register: Register::R1,
                value: 64
            }
        );
        for invalid in
            ["1=64", "r32=64", "r0=-1", "r0=18446744073709551616", "r0"]
        {
            assert!(invalid.parse::<RegisterValue>().is_err());
        }
    }
}
