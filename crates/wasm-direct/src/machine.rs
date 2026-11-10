//! Explicit execution and AOT artifacts on the machine owning each target.
//!
//! Each input is a PolyASM container. A `polytime::Runtime` reads it through
//! the PolyASM frontend, the bounds, cost, fuel and loops plugins establish
//! what each record holds, and the ahead-of-time backend lowers every record
//! onto the machine crate of the selected target, which writes the artifact
//! and runs the entry record on its own device. The `Fleet` of
//! `polylogy-graph` places the records of each input as one instance, the
//! selected machine its seat, and each run of a record a hinted call enters
//! lands in its measured seconds. `run --gui` presents the
//! entry record in a Polyverse window: the `Entered` placement keeps the entry
//! on the shader machine, and its render module paints each pixel.

#[cfg(feature = "polyverse")]
use std::num::{NonZeroU32, NonZeroU64};
use std::{
    path::{Path, PathBuf},
    str::FromStr,
};

use clap::{Args, ValueEnum};
#[cfg(feature = "polyverse")]
use polylogy_graph::placement::Entered;
use polylogy_graph::placement::{Fleet, Instance};
use polytime::{
    Runtime,
    backend_aot::AotBackend,
    core::{
        frontend::Frontend,
        ir::{Program, Type, Value},
        machine::{Environment, Machine},
    },
    frontend_polyasm::PolyasmFrontend,
    machine_device::DeviceMachine,
    machine_dpu::DpuMachine,
    machine_ebpf::EbpfMachine,
    machine_gpu::GpuMachine,
    machine_host::HostMachine,
    machine_linux::LinuxMachine,
    machine_qemu::QemuMachine,
    machine_shader::ShaderMachine,
    machine_sigbpf::SigbpfMachine,
    machine_ubpf::UbpfMachine,
    machine_verilog::VerilogMachine,
    plugin_bounds::BoundsPlugin,
    plugin_cost::CostPlugin,
    plugin_fuel::FuelPlugin,
    plugin_loops::LoopsPlugin,
};
#[cfg(feature = "polyverse")]
use polyverse::{
    render::FragmentShader,
    window::{Status, View},
};
use wasm_direct_core::{
    error::{Error, ErrorKind, bail},
    result::Result,
};

#[cfg(feature = "bench")]
use crate::consts::machine::PERF_HEADER;
use crate::consts::machine::{ENTRY, HOME, INSTANCE};

/// The plugins every record is read through: the bounds the machines that
/// reach linear memory unguarded demand, the cost, the fuel and the loops.
type Checks = (BoundsPlugin, (CostPlugin, (FuelPlugin, LoopsPlugin)));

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
    Shader,
    #[value(name = "x86_64", alias = "x86-64")]
    X86_64,
    Aarch64,
}

impl Target {
    /// The file extension of this machine's artifact.
    fn extension(self) -> &'static str {
        match self {
            Self::Ebpf | Self::Sigbpf | Self::Xdp | Self::Ubpf => "bpf",
            Self::Verilog => "v",
            Self::Ptx | Self::Cuda => "ptx",
            Self::Dpu => "s",
            Self::Shader => "wgsl",
            Self::X86_64 | Self::Aarch64 => "elf",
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
            Self::Shader => "shader",
            Self::X86_64 => "x86_64",
            Self::Aarch64 => "aarch64",
        }
    }
}

/// Nanoseconds since `started`, the unit every timing row carries.
#[inline]
fn elapsed_ns(started: std::time::Instant) -> f64 {
    started.elapsed().as_secs_f64() * 1e9
}

/// One value of the entry record by its position: an argument it takes, or
/// a result it answers.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct RegisterValue {
    register: usize,
    value: u64,
}

impl FromStr for RegisterValue {
    type Err = Error;

    fn from_str(input: &str) -> Result<Self> {
        let Some((name, value)) = input.split_once('=') else {
            bail!(InvalidInput, "a register value is written r0=42")
        };
        let register = name
            .strip_prefix(['r', 'R'])
            .and_then(|position| position.parse().ok())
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
    /// Select the machine that emits and executes the supplied artifact.
    #[arg(long, value_enum)]
    machine: Option<Target>,
    /// The runner program and its arguments that launch a CUDA artifact.
    #[arg(long, requires = "machine", value_name = "PROGRAM")]
    machine_runner: Vec<String>,
    /// Expected result of the entry record after execution, repeatable:
    /// r0=42.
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
    /// Initial argument of the entry record, repeatable: r1=64.
    #[arg(long, requires = "machine", value_name = "REGISTER=VALUE")]
    machine_register: Vec<RegisterValue>,
    /// The seats of the records of every input and their measured seconds.
    #[arg(skip)]
    fleet: Fleet,
    #[cfg(feature = "polyverse")]
    #[command(flatten)]
    gui: Gui,
}

/// The Polyverse window that presents the entry record.
#[cfg(feature = "polyverse")]
#[derive(Debug, Args)]
#[group(skip)]
struct Gui {
    /// Present the entry record in a Polyverse window, the shader machine
    /// painting each pixel; `build` writes its render module.
    #[arg(long)]
    gui: bool,
    /// Title of the window.
    #[arg(long, default_value = "Polyverse")]
    gui_title: String,
    /// Window width in pixels.
    #[arg(long, default_value = "960")]
    gui_width: NonZeroU32,
    /// Window height in pixels.
    #[arg(long, default_value = "540")]
    gui_height: NonZeroU32,
    /// Close the window after this many presented frames.
    #[arg(long)]
    gui_frames: Option<NonZeroU64>,
    /// Present through the software fallback adapter.
    #[arg(long)]
    gui_fallback_adapter: bool,
}

/// The inputs of one machine build.
pub(super) struct Building<'a> {
    pub(super) files: &'a [PathBuf],
    pub(super) directory: Option<&'a Path>,
}

/// One container: its bytes, its program and the record a run enters.
struct Image {
    source: Vec<u8>,
    program: Program,
    entry: u32,
}

impl Selection {
    /// Answers whether the request selects a machine or the window.
    pub(super) fn selected(&self) -> bool {
        let gui = cfg_select! {
            feature = "polyverse" => self.gui.gui,
            _ => false,
        };
        self.machine.is_some() || gui
    }

    /// Answers the selected machine once every option agrees with it.
    fn target(&self, files: &[PathBuf]) -> Result<Target> {
        let Some(target) = self.machine else {
            bail!(InvalidInput, "no machine was selected")
        };
        if files.is_empty() {
            bail!(InvalidInput, "a machine needs an input artifact")
        }
        if files.len() != 1
            && (self.machine_output.is_some()
                || self.machine_memory_output.is_some())
        {
            bail!(InvalidInput, "an explicit output path requires one input")
        }
        Ok(target)
    }

    /// Opens one container.
    fn open(&self, source: &Path) -> Result<Image> {
        let source = std::fs::read(source)?;
        let program = PolyasmFrontend.translate(&source)?;
        let mut records = program.records.iter();
        let named = records.position(|each| each.name.ends_with(ENTRY));
        let named = named.and_then(|at| u32::try_from(at).ok());
        let Some(entry) = self.machine_record.or(program.entry).or(named)
        else {
            bail!(InvalidInput, "the container names zero entry records")
        };
        Ok(Image {
            source,
            program,
            entry,
        })
    }

    /// Answers the placement of the instance of every input, which stands at
    /// the host and offers the selected machine on its own seat.
    fn instance(&self) -> Instance<'_> {
        let seat = self.machine.map_or(HOME, Target::name);
        let (user, instance) = INSTANCE;
        self.fleet.instance(user, instance, HOME, vec![seat.into()])
    }

    /// Lowers every record of `image` onto `machine` and answers it.
    fn lower<M: Machine>(&self, image: &Image, mut machine: M) -> Result<M> {
        let runtime = Runtime {
            frontend: PolyasmFrontend,
            plugin: Checks::default(),
            backend: AotBackend,
            placement: self.instance(),
        };
        runtime.run(&image.source, &mut [&mut machine])?;
        for each in self.fleet.seated() {
            ::wasm_direct_core::tracing::info!(
                record = %each.record,
                seat = %each.seat,
                stage = ?each.stage,
                "the fleet seats a record"
            );
        }
        Ok(machine)
    }

    /// Emits one artifact per input, the render module of its entry record
    /// under `--gui`.
    pub(super) fn build(&self, building: Building<'_>) -> Result<()> {
        let Building { files, directory } = building;
        #[cfg(feature = "polyverse")]
        if self.gui.gui {
            for source in files {
                let named = source.with_extension("wgsl");
                let output = self.machine_output.clone().unwrap_or(named);
                std::fs::write(output, self.render(source)?)?;
            }
            return Ok(());
        }
        let target = self.target(files)?;
        if !self.machine_expect.is_empty()
            || self.machine_memory_output.is_some()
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
            let named = source.with_extension(target.extension());
            let output = match (&self.machine_output, directory) {
                (Some(output), _) => output.clone(),
                (None, Some(directory)) => {
                    directory.join(named.file_name().ok_or_else(|| {
                        Error::from_kind(ErrorKind::InvalidInput)
                    })?)
                }
                (None, None) => named,
            };
            let image = self.open(source)?;
            let program = &image.program;
            let artifact = match target {
                Target::Ebpf | Target::Xdp => Vec::<u8>::try_from(
                    &self.lower(&image, EbpfMachine::default())?,
                )?,
                Target::Sigbpf => Vec::<u8>::try_from(
                    &self.lower(&image, SigbpfMachine::default())?,
                )?,
                Target::Verilog => Vec::<u8>::from(
                    &self.lower(&image, VerilogMachine::try_from(program)?)?,
                ),
                Target::Ptx | Target::Cuda => Vec::<u8>::from(
                    &self.lower(&image, GpuMachine::try_from(program)?)?,
                ),
                Target::Dpu => Vec::<u8>::from(
                    &self.lower(&image, DpuMachine::try_from(program)?)?,
                ),
                Target::Shader => Vec::<u8>::from(
                    &self.lower(&image, ShaderMachine::default())?,
                ),
                Target::Ubpf | Target::X86_64 | Target::Aarch64 => bail!(
                    Unsupported,
                    "the {} machine runs the code it writes in place",
                    target.name()
                ),
            };
            std::fs::write(&output, artifact)?;
            ::wasm_direct_core::tracing::info!(
                machine = target.name(),
                output = %output.display(),
                "emitted machine artifact",
            );
        }
        Ok(())
    }

    /// Executes every input once.
    pub(super) fn run(&self, files: &[PathBuf]) -> Result<()> {
        #[cfg(feature = "polyverse")]
        if self.gui.gui {
            return self.present(files);
        }
        let target = self.target(files)?;
        if self.machine_output.is_some() {
            bail!(InvalidInput, "--machine-output belongs to build")
        }
        for source in files {
            self.execute(&self.open(source)?, target, 1)?;
            self.fleet.release(INSTANCE.0, INSTANCE.1);
        }
        Ok(())
    }

    /// Presents the entry record of every input in a Polyverse window until
    /// the window closes: the program enters that record, the `Entered`
    /// placement keeps it on the shader machine, and the render module of the
    /// machine paints each pixel.
    #[cfg(feature = "polyverse")]
    fn present(&self, files: &[PathBuf]) -> Result<()> {
        let gui = &self.gui;
        for source in files {
            let view = View {
                shader: FragmentShader {
                    wgsl: self.render(source)?,
                },
                title: gui.gui_title.clone(),
                width: gui.gui_width,
                height: gui.gui_height,
                fallback_adapter: gui.gui_fallback_adapter,
                frame_limit: gui.gui_frames,
            };
            match polyverse::window::run(view).map(|each| each.status()) {
                Ok(Status::Closed { frames }) if frames > 0 => {
                    ::wasm_direct_core::tracing::info!(frames, "window closes");
                }
                status => bail!(Interrupted, "the window stops at {status:?}"),
            }
        }
        Ok(())
    }

    /// Answers the render module of the entry record of the container at
    /// `source`: the program enters that record, and the `Entered` placement
    /// keeps it on the shader machine.
    #[cfg(feature = "polyverse")]
    fn render(&self, source: &Path) -> Result<String> {
        let Image { program, entry, .. } = self.open(source)?;
        let entry = Some(entry);
        let source = polyasm_format::encode(&Program { entry, ..program });
        let runtime = Runtime {
            frontend: PolyasmFrontend,
            plugin: Checks::default(),
            backend: AotBackend,
            placement: Entered,
        };
        let mut machine = ShaderMachine::default();
        runtime.run(&source, &mut [&mut machine])?;
        String::try_from(&machine)
    }

    /// Lowers `image` onto the machine of `target`, runs its entry `samples`
    /// times and answers each timing.
    fn execute(
        &self,
        image: &Image,
        target: Target,
        samples: usize,
    ) -> Result<Vec<f64>> {
        let program = &image.program;
        match target {
            Target::Ebpf | Target::Xdp => {
                let machine = self.lower(image, LinuxMachine::default())?;
                self.measure(image, machine, samples)
            }
            Target::Sigbpf => {
                let machine = self.lower(image, SigbpfMachine::default())?;
                self.measure(image, machine, samples)
            }
            Target::Ubpf => {
                let machine = UbpfMachine::try_from(program)?;
                self.measure(image, self.lower(image, machine)?, samples)
            }
            Target::Verilog => {
                let machine = VerilogMachine::try_from(program)?;
                self.measure(image, self.lower(image, machine)?, samples)
            }
            Target::Ptx => {
                let machine = GpuMachine::try_from(program)?;
                self.measure(image, self.lower(image, machine)?, samples)
            }
            Target::Cuda => {
                let runner = self.machine_runner.clone();
                let machine = (GpuMachine::try_from(program)?, runner);
                let machine = DeviceMachine::from(machine);
                self.measure(image, self.lower(image, machine)?, samples)
            }
            Target::Dpu => {
                let machine = DpuMachine::try_from(program)?;
                self.measure(image, self.lower(image, machine)?, samples)
            }
            Target::Shader => {
                let machine = self.lower(image, ShaderMachine::default())?;
                self.measure(image, machine, samples)
            }
            Target::X86_64 => {
                let machine = HostMachine::try_from(program)?;
                self.measure(image, self.lower(image, machine)?, samples)
            }
            Target::Aarch64 => {
                let machine = self.lower(image, QemuMachine::default())?;
                self.measure(image, machine, samples)
            }
        }
    }

    /// Enters the entry record of `image` on `machine` `samples` times from
    /// the same initial state and answers each timing.
    fn measure(
        &self,
        image: &Image,
        mut machine: impl Environment,
        samples: usize,
    ) -> Result<Vec<f64>> {
        let Image { program, entry, .. } = image;
        if let Some(memory) = &self.machine_memory {
            let overlay = std::fs::read(memory)?;
            let Some(place) = machine.memory().get_mut(..overlay.len()) else {
                bail!(InvalidInput, "the memory overlay passes linear memory")
            };
            place.copy_from_slice(&overlay);
        }
        let Some(record) = usize::try_from(*entry)
            .ok()
            .and_then(|at| program.records.get(at))
        else {
            bail!(InvalidInput, "record {entry} lies outside the program")
        };
        let mut arguments: Vec<_> =
            record.parameters.iter().map(|each| zero(each.ty)).collect();
        for &RegisterValue { register, value } in &self.machine_register {
            let Some(slot) = arguments.get_mut(register) else {
                bail!(
                    InvalidInput,
                    "r{register} lies past the arguments of record {entry}"
                )
            };
            *slot = self::typed(slot.ty(), value);
        }
        let mut results: Vec<_> =
            record.results.iter().map(|&ty| zero(ty)).collect();
        let initial = machine.memory().to_vec();
        let instance = self.instance();
        let mut timings = Vec::with_capacity(samples);
        for _ in 0..samples {
            let memory = machine.memory();
            let kept = memory.len().min(initial.len());
            memory[..kept].copy_from_slice(&initial[..kept]);
            let started = std::time::Instant::now();
            std::hint::black_box(machine.enter(
                *entry,
                &arguments,
                &mut results,
            )?);
            let ns = elapsed_ns(started);
            instance.observe(&record.name, ns / 1e9);
            timings.push(ns);
            for &RegisterValue { register, value } in &self.machine_expect {
                let Some(&actual) = results.get(register) else {
                    bail!(
                        InvalidInput,
                        "r{register} lies past the results of record {entry}"
                    )
                };
                if self::bits(actual) != value {
                    bail!(
                        InvalidData,
                        "machine returned r{register}={actual:?}, expected \
                         {value}"
                    )
                }
            }
        }
        if let Some(output) = &self.machine_memory_output {
            std::fs::write(output, machine.memory())?;
        }
        ::wasm_direct_core::tracing::info!(
            record = entry,
            results = ?results,
            samples,
            "machine record completed"
        );
        Ok(timings)
    }
}

/// Answers the zero of `ty`.
const fn zero(ty: Type) -> Value {
    self::typed(ty, 0)
}

/// Answers the value of `ty` whose low bits `bits` holds.
const fn typed(ty: Type, bits: u64) -> Value {
    let [a, b, c, d, ..] = bits.to_le_bytes();
    let narrow = u32::from_le_bytes([a, b, c, d]);
    match ty {
        Type::I32 => Value::I32(narrow),
        Type::I64 => Value::I64(bits),
        Type::F32 => Value::F32(narrow),
        Type::F64 => Value::F64(bits),
    }
}

/// Answers the bits of `value`.
fn bits(value: Value) -> u64 {
    match value {
        Value::I32(bits) | Value::F32(bits) => u64::from(bits),
        Value::I64(bits) | Value::F64(bits) => bits,
    }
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
            let image = self.open(source)?;
            let case = format!("record-{}", image.entry);
            let timings = self.execute(&image, target, samples)?;
            self.fleet.release(INSTANCE.0, INSTANCE.1);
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
