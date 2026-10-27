//! Signal-checked PolyASM bodies admitted and invoked by the Linux subsystem.
use super::*;
use clap::Parser;
use polytime::{
    Runtime, backend_aot::AotBackend, backend_jit::JitBackend,
    core::plugin::ChainPlugin, frontend_polyasm::PolyasmFrontend,
    plugin_loops::LoopsPlugin, plugin_signal::SignalPlugin,
};
use polytime_machine_sigbpf::SigBpfMachine;

#[derive(Copy, Clone, Debug, ValueEnum)]
enum Relation {
    Hold,
    Paired,
}

impl Relation {
    fn name(self) -> &'static str {
        match self {
            Self::Hold => "hold",
            Self::Paired => "paired",
        }
    }
}

#[derive(Debug, Args)]
#[group(skip)]
pub(super) struct Options {
    /// Signal relation applied to the emitted transition body.
    #[arg(long, value_enum, default_value = "hold")]
    sigbpf_relation: Relation,
    /// Portable signal declarations applied together to this device
    /// transition.
    #[arg(long)]
    sigbpf_rules: Option<PathBuf>,
    /// Loader owning the Linux struct_ops attachment and invocation.
    #[arg(long, default_value = "sigbpf-load")]
    sigbpf_loader: PathBuf,
    /// Directory holding the images passed to the kernel loader.
    #[arg(long, env = "TMPDIR", default_value = "/tmp")]
    sigbpf_scratch: PathBuf,
    /// Destination for the admitted eBPF transition's Verilog circuit.
    #[arg(long)]
    sigbpf_verilog: Option<PathBuf>,
    /// Destination for the admitted transition's gate circuit.
    #[arg(long)]
    sigbpf_circuit: Option<PathBuf>,
    /// State bits fixed throughout the generated circuit's execution.
    #[arg(long)]
    sigbpf_state_mask: Option<u64>,
    /// Value of the fixed state bits.
    #[arg(long, requires = "sigbpf_state_mask", default_value_t = 0)]
    sigbpf_state_value: u64,
    /// First state of the generated circuit; defaults to the fixed value.
    #[arg(long, requires = "sigbpf_state_mask")]
    sigbpf_state_initial: Option<u64>,
}

impl Options {
    pub(super) fn artifact(&self, program: &Program) -> Result<Vec<u8>> {
        use std::fmt::Write as _;

        if let Some(mask) = self.sigbpf_state_mask {
            let value = self.sigbpf_state_value;
            let initial = self.sigbpf_state_initial.unwrap_or(value);
            if value & !mask != 0 || initial & mask != value {
                bail!(
                    InvalidInput,
                    "the initial state and fixed value must satisfy the state mask"
                )
            }
            if self.sigbpf_circuit.is_none() && self.sigbpf_verilog.is_none() {
                bail!(
                    InvalidInput,
                    "a fixed state region requires a circuit or Verilog destination"
                )
            }
        }
        let mut arguments = vec![String::from("signal")];
        arguments.extend([
            String::from("--signal-record"),
            program.entry.to_string(),
        ]);
        if let Some(path) = &self.sigbpf_rules {
            let declarations = std::fs::read(path)?;
            if declarations.is_empty()
                || !declarations.len().is_multiple_of(176)
                || declarations.len() / 176
                    + usize::from(self.sigbpf_state_mask.is_some())
                    > 64
            {
                bail!(
                    InvalidData,
                    "signal declarations use 1 through 64 rows of 176 bytes"
                )
            }
            for declaration in declarations.chunks_exact(176) {
                let mut hex = String::with_capacity(352);
                for byte in declaration {
                    write!(&mut hex, "{byte:02x}").expect("String formatting");
                }
                arguments.extend([String::from("--signal-rule"), hex]);
            }
        } else {
            arguments.extend([
                String::from("--signal-rule"),
                self.sigbpf_relation.name().to_owned(),
            ]);
        }
        if let Some(mask) = self.sigbpf_state_mask {
            let mut declaration = [0_u8; 176];
            declaration[..8].copy_from_slice(&mask.to_le_bytes());
            declaration[8..16]
                .copy_from_slice(&self.sigbpf_state_value.to_le_bytes());
            declaration[96..104].copy_from_slice(&mask.to_le_bytes());
            declaration[104..108].copy_from_slice(&5_u32.to_le_bytes());
            declaration[160..168]
                .copy_from_slice(&self.sigbpf_state_value.to_le_bytes());
            declaration[168..172].copy_from_slice(&1_u32.to_le_bytes());
            declaration[172..176].copy_from_slice(&1_u32.to_le_bytes());
            let mut hex = String::with_capacity(352);
            for byte in declaration {
                write!(&mut hex, "{byte:02x}").expect("String formatting");
            }
            arguments.extend([String::from("--signal-rule"), hex]);
        }
        let signal =
            SignalPlugin::try_parse_from(arguments).map_err(|error| {
                ::wasm_direct_core::error::error!(InvalidInput, "{error}")
            })?;
        let mut allocated = program.allocated(bpf::map())?.program;
        let runtime = Runtime::new(
            PolyasmFrontend::default(),
            ChainPlugin {
                first: ChainPlugin {
                    first: LoopsPlugin::default(),
                    second: signal,
                },
                second: program.checks.chain(),
            },
            AotBackend::from(
                JitBackend::default().composed::<(SigBpfMachine,), ()>(),
            ),
            (),
        );
        let mut machines = (SigBpfMachine::default(),);
        runtime.transform(&mut allocated, &machines.0.capabilities())?;
        let object = runtime.compile(&allocated, &mut machines)?.object;
        let bytes = target_record(&object, program.entry)?.to_vec();
        for (format, destination) in [
            ("circuit", &self.sigbpf_circuit),
            ("verilog", &self.sigbpf_verilog),
        ] {
            let Some(destination) = destination else { continue };
            let mut settings = vec![
                String::from("sigbpf"),
                String::from("--sigbpf-format"),
                String::from(format),
            ];
            if let Some(mask) = self.sigbpf_state_mask {
                settings.extend([
                    String::from("--sigbpf-state-mask"),
                    mask.to_string(),
                    String::from("--sigbpf-state-value"),
                    self.sigbpf_state_value.to_string(),
                    String::from("--sigbpf-state-initial"),
                    self.sigbpf_state_initial
                        .unwrap_or(self.sigbpf_state_value)
                        .to_string(),
                ]);
            }
            let mut machines = (SigBpfMachine::try_parse_from(settings)
                .map_err(|error| {
                    ::wasm_direct_core::error::error!(InvalidInput, "{error}")
                })?,);
            let object = runtime.compile(&allocated, &mut machines)?.object;
            std::fs::write(
                destination,
                target_record(&object, program.entry)?,
            )?;
        }
        ::wasm_direct_core::tracing::info!(
            record = program.entry,
            relation = if self.sigbpf_rules.is_some() {
                "declared"
            } else {
                self.sigbpf_relation.name()
            },
            "sigBPF eBPF image and gate-circuit emission completed"
        );
        Ok(bytes)
    }

    pub(super) fn execute(
        &self,
        bytes: &[u8],
        registers: &[RegisterValue],
        expected: &[RegisterValue],
        samples: usize,
    ) -> Result<Vec<f64>> {
        let mut arguments = [0_u64; 5];
        for value in registers {
            let index = match value.register {
                Register::R1 => 0,
                Register::R2 => 1,
                Register::R3 => 2,
                Register::R4 => 3,
                Register::R5 => 4,
                _ => bail!(
                    InvalidInput,
                    "sigBPF scalar arguments occupy R1 through R5"
                ),
            };
            arguments[index] = value.value;
        }
        for value in expected {
            if value.register != Register::R0 {
                bail!(InvalidInput, "sigBPF returns its signal word in R0")
            }
        }
        let file = tempfile::NamedTempFile::new_in(&self.sigbpf_scratch)?;
        std::fs::write(file.path(), bytes)?;
        let declarations = if let Some(source) = &self.sigbpf_rules {
            let file = tempfile::NamedTempFile::new_in(&self.sigbpf_scratch)?;
            std::fs::copy(source, file.path())?;
            Some(file)
        } else {
            None
        };
        let mut elapsed = Vec::with_capacity(samples);
        for _ in 0..samples {
            let started = std::time::Instant::now();
            let mut command = std::process::Command::new(&self.sigbpf_loader);
            if let Some(declarations) = &declarations {
                command
                    .arg("rules")
                    .arg(file.path())
                    .arg(declarations.path());
            } else {
                command.arg(self.sigbpf_relation.name()).arg(file.path());
            }
            let output = command
                .args(arguments.map(|value| value.to_string()))
                .output()?;
            let text = String::from_utf8_lossy(&output.stdout);
            if !output.status.success() {
                bail!(
                    InvalidData,
                    "sigBPF kernel load/invocation status={:?}: {} {}",
                    output.status.code(),
                    text,
                    String::from_utf8_lossy(&output.stderr)
                )
            }
            let returned = text
                .lines()
                .find_map(|line| line.strip_prefix("admitted=1 output="))
                .and_then(|value| value.parse::<u64>().ok())
                .ok_or_else(|| Error::from_kind(ErrorKind::InvalidData))?;
            for value in expected {
                if returned != value.value {
                    bail!(
                        InvalidData,
                        "sigBPF R0={returned}, requested={}",
                        value.value
                    )
                }
            }
            elapsed.push(elapsed_ns(started));
            ::wasm_direct_core::tracing::info!(
                r0 = returned,
                "sigBPF kernel transition completed"
            );
        }
        if !elapsed.is_empty() && self.sigbpf_state_mask.is_none() {
            if let Some(destination) = &self.sigbpf_verilog {
                use polytime_core::machine::{
                    Bounding, Emitter, Finishing, Machine,
                };
                let machine = SigBpfMachine::try_parse_from([
                    "sigbpf",
                    "--sigbpf-format",
                    "verilog",
                ])
                .map_err(|error| {
                    ::wasm_direct_core::error::error!(InvalidInput, "{error}")
                })?;
                let mut design = vec![
                    0;
                    machine.upper_bound(Bounding {
                        program: &(),
                        record: 0,
                    })
                ];
                let length = machine.finish(Finishing {
                    emits: bytes,
                    into: &mut design,
                })?;
                std::fs::write(destination, &design[..length])?;
            }
        }
        Ok(elapsed)
    }

    pub(super) fn execute_raw(
        &self,
        bytes: &[u8],
        registers: &[RegisterValue],
        expected: &[RegisterValue],
        samples: usize,
    ) -> Result<Vec<f64>> {
        if self.sigbpf_state_mask.is_some() || self.sigbpf_circuit.is_some() {
            bail!(
                InvalidInput,
                "state-region and circuit settings require a PolyASM source"
            )
        }
        self.execute(bytes, registers, expected, samples)
    }
}

fn target_record(object: &[u8], entry: u32) -> Result<&[u8]> {
    let field = |offset: usize| {
        object
            .get(offset..offset.checked_add(4)?)
            .and_then(|bytes| bytes.try_into().ok())
            .map(u32::from_le_bytes)
    };
    if object.get(..4) != Some(b"PAOT") {
        bail!(InvalidData, "the target uses a PAOT record table")
    }
    let count =
        field(8).ok_or_else(|| Error::from_kind(ErrorKind::InvalidData))?;
    for index in 0..count as usize {
        let at = index
            .checked_mul(12)
            .and_then(|at| at.checked_add(24))
            .ok_or_else(|| Error::from_kind(ErrorKind::InvalidData))?;
        if field(at) != Some(entry) {
            continue;
        }
        let start = field(at + 4)
            .ok_or_else(|| Error::from_kind(ErrorKind::InvalidData))?
            as usize;
        let length = field(at + 8)
            .ok_or_else(|| Error::from_kind(ErrorKind::InvalidData))?
            as usize;
        return start
            .checked_add(length)
            .and_then(|end| object.get(start..end))
            .ok_or_else(|| Error::from_kind(ErrorKind::InvalidData));
    }
    bail!(
        InvalidData,
        "the target object requires entry record {entry}"
    )
}
