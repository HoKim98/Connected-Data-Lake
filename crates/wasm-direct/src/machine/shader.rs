//! Wgpu execution and optional Polyverse presentation of compiled records.

use super::*;
use polytime_machine_shader::{
    Compute, ExecutionStatus, Invocation, LinearMemory, NativeMachine,
    engine::{Dispatch, Download, Engine, Request, Upload},
};
#[cfg(feature = "polyverse")]
use polytime_machine_shader::{Fragment, FragmentShader};
use std::num::NonZeroU32;
#[cfg(feature = "polyverse")]
use std::num::NonZeroU64;
use wasm_direct_core::{RuntimeBuilder, default::TryDefault};

#[derive(Clone, Copy, Debug)]
struct FloatValue {
    register: Register,
    value: f32,
}
impl FromStr for FloatValue {
    type Err = Error;

    fn from_str(input: &str) -> Result<Self> {
        let Some((name, value)) = input.split_once('=') else {
            bail!(InvalidInput, "a floating register value is written r0=0.5")
        };
        let register = Register::EVERY
            .into_iter()
            .find(|register| format!("{register:?}").eq_ignore_ascii_case(name))
            .ok_or_else(|| Error::from_kind(ErrorKind::InvalidInput))?;
        let Ok(value) = value.parse::<f32>() else {
            bail!(InvalidInput, "floating register values must be f32 numbers")
        };
        if !value.is_finite() {
            bail!(InvalidInput, "floating register values must be finite")
        }
        Ok(Self { register, value })
    }
}

#[derive(Debug, Args)]
#[group(skip)]
pub(super) struct Options {
    /// Require the software wgpu adapter, useful for deterministic validation.
    #[arg(long)]
    shader_fallback_adapter: bool,
    /// Initial f32 register, repeatable: r0=0.5.
    #[arg(long, value_name = "REGISTER=VALUE")]
    machine_float: Vec<FloatValue>,
    /// Expected f32 register after execution, checked exactly.
    #[arg(long, value_name = "REGISTER=VALUE")]
    machine_expect_float: Vec<FloatValue>,
    /// Number of independent compute invocations.
    #[arg(long, default_value = "1")]
    shader_invocations: NonZeroU32,
    /// Static width of each compute workgroup, at most 256.
    #[arg(long, default_value = "64")]
    shader_workgroup_size: NonZeroU32,
}
pub(super) struct Execution<'a> {
    pub program: &'a Program,
    pub samples: usize,
    pub registers: &'a [RegisterValue],
    pub expected: &'a [RegisterValue],
}
pub(super) struct ArtifactExecution<'a> {
    pub source: &'a Path,
    pub samples: usize,
    pub registers: &'a [RegisterValue],
    pub expected: &'a [RegisterValue],
}
struct CompiledExecution<'a> {
    artifact: &'a polytime_machine_shader::ComputeShader,
    samples: usize,
    registers: &'a [RegisterValue],
    expected: &'a [RegisterValue],
}
impl Options {
    pub(super) fn invocation_options(&self) -> bool {
        !self.machine_float.is_empty()
            || !self.machine_expect_float.is_empty()
            || self.shader_invocations.get() != 1
    }

    pub(super) fn validate(&self, target: Target) -> Result<()> {
        if target != Target::Shader
            && (self.shader_fallback_adapter
                || !self.machine_float.is_empty()
                || !self.machine_expect_float.is_empty()
                || self.shader_invocations.get() != 1
                || self.shader_workgroup_size.get() != 64)
        {
            bail!(
                InvalidInput,
                "shader options require --machine shader or --gui"
            )
        }
        if self.shader_workgroup_size.get() > 256 {
            bail!(InvalidInput, "shader workgroup width must be at most 256")
        }
        Ok(())
    }

    pub(super) fn artifact(&self, program: &Program) -> Result<Vec<u8>> {
        if self.invocation_options() {
            bail!(
                InvalidInput,
                "compute invocation inputs and expectations belong to run or bench"
            )
        }
        let mut machine = NativeMachine::default();
        machine.memory(LinearMemory {
            bytes: u32::try_from(program.memory.len())
                .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))?,
            initial: &program.memory,
        })?;
        program.emit(&mut machine)?;
        Ok(machine
            .compute(Compute {
                record: program.entry,
                workgroup_size: self.shader_workgroup_size,
            })?
            .wgsl
            .into_bytes())
    }

    pub(super) fn execute(&self, execution: Execution<'_>) -> Result<Vec<f64>> {
        let Execution {
            program,
            samples,
            registers,
            expected,
        } = execution;
        let mut machine = NativeMachine::default();
        machine.memory(LinearMemory {
            bytes: u32::try_from(program.memory.len())
                .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))?,
            initial: &program.memory,
        })?;
        program.emit(&mut machine)?;
        let artifact = machine.compute(Compute {
            record: program.entry,
            workgroup_size: self.shader_workgroup_size,
        })?;
        self.dispatch(CompiledExecution {
            artifact: &artifact,
            samples,
            registers,
            expected,
        })
    }

    pub(super) fn execute_artifact(
        &self,
        execution: ArtifactExecution<'_>,
    ) -> Result<Vec<f64>> {
        let ArtifactExecution {
            source,
            samples,
            registers,
            expected,
        } = execution;
        let wgsl = std::fs::read_to_string(source)?;
        let module = match naga::front::wgsl::parse_str(&wgsl) {
            Ok(module) => module,
            Err(error) => bail!(InvalidData, "invalid WGSL artifact: {error}"),
        };
        let Some(entry) = module.entry_points.iter().find(|entry| {
            entry.name == "polyasm_compute"
                && entry.stage == naga::ShaderStage::Compute
        }) else {
            bail!(InvalidInput, "WGSL artifact has no polyasm_compute entry")
        };
        let [width, height, depth] = entry.workgroup_size;
        let Some(workgroup_size) = NonZeroU32::new(width) else {
            bail!(InvalidInput, "compute workgroup width is zero")
        };
        if height != 1
            || depth != 1
            || width > 256
            || entry.workgroup_size_overrides.is_some()
        {
            bail!(
                InvalidInput,
                "PolyASM compute artifacts need a fixed one-dimensional workgroup of at most 256 invocations"
            )
        }
        let artifact = polytime_machine_shader::ComputeShader {
            wgsl,
            workgroup_size,
        };
        self.dispatch(CompiledExecution {
            artifact: &artifact,
            samples,
            registers,
            expected,
        })
    }

    fn dispatch(&self, execution: CompiledExecution<'_>) -> Result<Vec<f64>> {
        let CompiledExecution {
            artifact,
            samples,
            registers,
            expected,
        } = execution;
        let runtime = RuntimeBuilder::try_default()?.build_local()?;
        let engine = match runtime.block_on(Engine::request(Request {
            fallback_adapter: self.shader_fallback_adapter,
        })) {
            Ok(engine) => engine,
            Err(error) => bail!(
                Unsupported,
                "wgpu adapter/device request failed: {error:?}"
            ),
        };
        let kernel = match runtime.block_on(engine.kernel(artifact)) {
            Ok(kernel) => kernel,
            Err(error) => {
                bail!(InvalidData, "WGSL compute validation failed: {error:?}")
            }
        };
        let mut initial = Invocation::default();
        for &RegisterValue { register, value } in registers {
            let Ok(value) = u32::try_from(value) else {
                bail!(InvalidInput, "WGSL integer registers have 32 bits")
            };
            initial.integer[register] = value;
        }
        for &FloatValue { register, value } in &self.machine_float {
            initial.floating[register] = value;
        }
        let Ok(invocations) = usize::try_from(self.shader_invocations.get())
        else {
            bail!(OutOfMemory, "shader invocation count exceeds the host")
        };
        let inputs = vec![initial; invocations];
        let mut timings = Vec::with_capacity(samples);
        for _ in 0..samples {
            let partition = match engine.upload(Upload {
                invocations: &inputs,
            }) {
                Ok(partition) => partition,
                Err(error) => bail!(
                    InvalidInput,
                    "wgpu invocation upload failed: {error:?}"
                ),
            };
            let started = std::time::Instant::now();
            let mut encoder = engine.device.create_command_encoder(
                &wgpu::CommandEncoderDescriptor::default(),
            );
            if let Err(error) = engine.dispatch(Dispatch {
                encoder: &mut encoder,
                kernel: &kernel,
                partition: &partition,
            }) {
                bail!(InvalidInput, "wgpu dispatch failed: {error:?}")
            }
            engine.queue.submit([encoder.finish()]);
            complete(&engine)?;
            timings.push(started.elapsed().as_secs_f64() * 1_000_000_000.0);
            let (sender, receiver) = std::sync::mpsc::channel();
            engine.download(Download {
                partition: &partition,
                completed: move |result| {
                    let _ = sender.send(result);
                },
            });
            complete(&engine)?;
            let Ok(downloaded) =
                receiver.recv_timeout(std::time::Duration::from_secs(30))
            else {
                bail!(TimedOut, "wgpu readback callback did not complete")
            };
            let outputs = match downloaded {
                Ok(outputs) => outputs,
                Err(error) => {
                    bail!(InvalidData, "wgpu readback failed: {error:?}")
                }
            };
            if outputs.len() != inputs.len() {
                bail!(InvalidData, "wgpu returned the wrong invocation count")
            }
            for output in &outputs {
                if output.status != ExecutionStatus::Returned {
                    bail!(
                        InvalidData,
                        "shader invocation failed: {:?}",
                        output.status
                    )
                }
                for &RegisterValue { register, value } in expected {
                    let actual = u64::from(output.integer[register]);
                    if actual != value {
                        bail!(
                            InvalidData,
                            "shader returned {register:?}={actual}, expected {value}"
                        )
                    }
                }
                for &FloatValue { register, value } in
                    &self.machine_expect_float
                {
                    let actual = output.floating[register];
                    if actual != value {
                        bail!(
                            InvalidData,
                            "shader returned floating {register:?}={actual}, expected {value}"
                        )
                    }
                }
            }
            #[cfg(feature = "tracing")]
            tracing::info!(
                invocations = outputs.len(),
                r0 = outputs[0].integer[Register::R0],
                "wgpu compute completed and read back"
            );
        }
        Ok(timings)
    }
}
fn complete(engine: &Engine) -> Result<()> {
    if let Err(error) = engine.device.poll(wgpu::PollType::Wait {
        submission_index: None,
        timeout: Some(std::time::Duration::from_secs(30)),
    }) {
        bail!(TimedOut, "wgpu completion failed: {error:?}")
    }
    Ok(())
}

#[cfg(feature = "polyverse")]
#[derive(Clone, Copy, Debug, ValueEnum)]
enum GuiEngine {
    Polyverse,
}
#[cfg(feature = "polyverse")]
#[derive(Clone, Copy, Debug, Default, ValueEnum)]
enum GuiColor {
    #[default]
    Luminance,
    Rgba,
}
#[cfg(feature = "polyverse")]
#[derive(Debug, Args)]
#[group(skip)]
pub(super) struct Gui {
    /// Fragment return ABI: scalar f32 or a repr(C) structure of four f32
    /// fields.
    #[arg(long, value_enum, default_value = "luminance")]
    gui_color: GuiColor,
    /// Floating register receiving the horizontal coordinate for an RGBA
    /// function.
    #[arg(long, default_value = "r0", value_parser = gui_register)]
    gui_horizontal_register: Register,
    /// Floating register receiving the vertical coordinate for an RGBA
    /// function.
    #[arg(long, default_value = "r1", value_parser = gui_register)]
    gui_vertical_register: Register,
    /// Present the guest fragment shader with Polyverse.
    #[arg(long)]
    gui: bool,
    /// Select the GUI engine; selecting polyverse also enables the GUI.
    #[arg(long, value_enum)]
    gui_engine: Option<GuiEngine>,
    /// Title of the native window or browser canvas.
    #[arg(long, default_value = "Polyverse")]
    gui_title: String,
    /// Initial window width in pixels.
    #[arg(long, default_value = "960")]
    gui_width: NonZeroU32,
    /// Initial window height in pixels.
    #[arg(long, default_value = "540")]
    gui_height: NonZeroU32,
    /// Close after this many successfully presented frames.
    #[arg(long)]
    gui_frames: Option<NonZeroU64>,
    /// Require a software wgpu adapter for presentation.
    #[arg(long)]
    gui_fallback_adapter: bool,
}
#[cfg(feature = "polyverse")]
impl Gui {
    pub(super) fn selected(&self) -> bool {
        self.gui || self.gui_engine.is_some()
    }

    pub(super) fn validate(&self, target: Target) -> Result<()> {
        if self.selected() && target != Target::Shader {
            bail!(InvalidInput, "Polyverse renders a shader target")
        }
        if !self.selected()
            && (self.gui_frames.is_some() || self.gui_fallback_adapter)
        {
            bail!(
                InvalidInput,
                "GUI presentation options require --gui or --gui-engine polyverse"
            )
        }
        Ok(())
    }

    pub(super) fn artifact(&self, program: &Program) -> Result<Vec<u8>> {
        Ok(self.fragment(program)?.wgsl.into_bytes())
    }

    pub(super) fn run(&self, program: &Program) -> Result<()> {
        self.present(self.fragment(program)?)
    }

    fn fragment(&self, program: &Program) -> Result<FragmentShader> {
        use polytime_machine_shader::{FragmentColor, RgbaReturn};

        let memory_bytes = u32::try_from(program.memory.len())
            .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))?;
        let (color, bytes) = match self.gui_color {
            GuiColor::Luminance => (FragmentColor::Luminance, memory_bytes),
            GuiColor::Rgba => {
                let offset = memory_bytes
                    .checked_add(3)
                    .map(|offset| offset & !3)
                    .ok_or_else(|| Error::from_kind(ErrorKind::OutOfMemory))?;
                let bytes = offset
                    .checked_add(16)
                    .ok_or_else(|| Error::from_kind(ErrorKind::OutOfMemory))?;
                (
                    FragmentColor::Rgba(RgbaReturn {
                        address: Register::R0,
                        horizontal: self.gui_horizontal_register,
                        offset,
                        vertical: self.gui_vertical_register,
                    }),
                    bytes,
                )
            }
        };
        let mut machine = NativeMachine::default();
        machine.memory(LinearMemory {
            bytes,
            initial: &program.memory,
        })?;
        program.emit(&mut machine)?;
        machine.fragment(Fragment {
            color,
            record: program.entry,
        })
    }

    pub(super) fn present(&self, shader: FragmentShader) -> Result<()> {
        let session = match polyverse::window::run(polyverse::window::View {
            shader,
            title: self.gui_title.clone(),
            width: self.gui_width,
            height: self.gui_height,
            fallback_adapter: self.gui_fallback_adapter,
            frame_limit: self.gui_frames,
        }) {
            Ok(session) => session,
            Err(error) => {
                bail!(Other, "Polyverse presentation failed: {error}")
            }
        };
        match session.status() {
            polyverse::window::Status::Closed { frames } if frames > 0 => {
                #[cfg(feature = "tracing")]
                tracing::info!(frames, "Polyverse presentation completed");
                Ok(())
            }
            status => bail!(
                InvalidData,
                "Polyverse did not present a frame: {status:?}"
            ),
        }
    }
}

#[cfg(feature = "polyverse")]
fn gui_register(name: &str) -> Result<Register> {
    Register::EVERY
        .into_iter()
        .find(|register| format!("{register:?}").eq_ignore_ascii_case(name))
        .ok_or_else(|| Error::from_kind(ErrorKind::InvalidInput))
}
