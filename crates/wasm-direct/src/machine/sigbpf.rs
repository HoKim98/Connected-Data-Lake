//! Signal-checked PolyASM bodies admitted and invoked by the Linux subsystem.
use super::*;
use polytime_machine_sigbpf::{Rule, SigBpfImage};

#[derive(Copy, Clone, Debug, ValueEnum)]
enum Relation {
    Hold,
    Paired,
}

impl Relation {
    fn rule(self) -> Rule {
        match self {
            Self::Hold => Rule::hold(),
            Self::Paired => Rule::paired(),
        }
    }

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
    /// Open-source EBMC executable for the emitted Verilog circuit.
    #[arg(long, env = "SIGBPF_EBMC", default_value = "ebmc")]
    sigbpf_ebmc: PathBuf,
    /// Maximum clock transitions for completing one circuit invocation.
    #[arg(long, default_value = "64")]
    sigbpf_completion: u32,
}

impl Options {
    fn rules(&self) -> Result<Vec<Rule>> {
        let Some(path) = &self.sigbpf_rules else {
            return Ok(vec![self.sigbpf_relation.rule()]);
        };
        polytime_machine_sigbpf::decode_rules(&std::fs::read(path)?)
            .ok_or_else(|| Error::from_kind(ErrorKind::InvalidData))
    }

    pub(super) fn emits_verilog(&self) -> bool {
        self.sigbpf_verilog.is_some()
    }

    fn circuit_configuration(
        &self,
    ) -> Result<polytime_machine_sigbpf::rtl::ebmc::Configuration> {
        if !(2..=4094).contains(&self.sigbpf_completion) {
            bail!(
                InvalidInput,
                "sigBPF circuit completion spans 2 through 4094 clocks"
            )
        }
        Ok(polytime_machine_sigbpf::rtl::ebmc::Configuration {
            executable: self.sigbpf_ebmc.clone(),
            depth: self.sigbpf_completion + 2,
            ..Default::default()
        })
    }

    fn circuit_outcome(
        &self,
        outcome: polytime_machine_sigbpf::rtl::Outcome,
    ) -> Result<()> {
        if outcome.status != 0 {
            bail!(
                InvalidData,
                "sigBPF Verilog admission status={}: {}",
                outcome.status,
                outcome.log
            )
        }
        Ok(())
    }

    pub(super) fn artifact(
        &self,
        program: &Program,
        reference: Option<&[u8]>,
    ) -> Result<Vec<u8>> {
        let body =
            polytime_machine_linux::Program::decode(&bpf::artifact(program)?)?;
        if body.linked_data().is_some() {
            bail!(
                Unsupported,
                "sigBPF scalar transitions use register arguments and private stack state"
            )
        }
        let image = match SigBpfImage::from_scalar_body(
            &body.encode(),
            self.rules()?,
            Default::default(),
        ) {
            Ok(image) => image,
            Err(outcome) => bail!(
                InvalidData,
                "sigBPF admission status={} instruction={} rule={} arguments={:?} output={}",
                outcome.status,
                outcome.instruction,
                outcome.rule,
                outcome.arguments,
                outcome.output
            ),
        };
        let circuit = image.circuit(Default::default()).map_err(|outcome| {
            ::wasm_direct_core::error::error!(
                InvalidData,
                "sigBPF circuit status={} instruction={} rule={}",
                outcome.status,
                outcome.instruction,
                outcome.rule
            )
        })?;
        if let Some(destination) = &self.sigbpf_verilog {
            let design = circuit.verilog().map_err(|outcome| {
                ::wasm_direct_core::error::error!(
                    InvalidData,
                    "sigBPF circuit emission status={}",
                    outcome.status
                )
            })?;
            let reference = reference
                .ok_or_else(|| Error::from_kind(ErrorKind::InvalidInput))?;
            let configuration = self.circuit_configuration()?;
            self.circuit_outcome(
                polytime_machine_sigbpf::rtl::ebmc::equivalent(
                    &self.sigbpf_scratch,
                    reference,
                    program.entry,
                    &design,
                    self.sigbpf_completion,
                    &configuration,
                )?,
            )?;
            self.circuit_outcome(polytime_machine_sigbpf::rtl::ebmc::admit(
                &self.sigbpf_scratch,
                &design,
                0,
                image.rules(),
                self.sigbpf_completion,
                &configuration,
            )?)?;
            std::fs::write(destination, design)?;
        }
        ::wasm_direct_core::tracing::info!(
            record = program.entry,
            gates = circuit.gates().len(),
            relation = if self.sigbpf_rules.is_some() {
                "declared"
            } else {
                self.sigbpf_relation.name()
            },
            "sigBPF eBPF and gate-circuit signal admission and full output equivalence completed"
        );
        Ok(image.bytes().to_vec())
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
        let image =
            SigBpfImage::new(bytes.to_vec(), self.rules()?, Default::default())
                .map_err(|outcome| {
                    ::wasm_direct_core::error::error!(
                        InvalidData,
                        "sigBPF admission status={} instruction={} rule={}",
                        outcome.status,
                        outcome.instruction,
                        outcome.rule
                    )
                })?;
        if let Some(destination) = &self.sigbpf_verilog {
            let circuit =
                image.verilog(Default::default()).map_err(|outcome| {
                    ::wasm_direct_core::error::error!(
                        InvalidData,
                        "sigBPF circuit status={} instruction={} rule={}",
                        outcome.status,
                        outcome.instruction,
                        outcome.rule
                    )
                })?;
            let configuration = self.circuit_configuration()?;
            self.circuit_outcome(polytime_machine_sigbpf::rtl::ebmc::admit(
                &self.sigbpf_scratch,
                &circuit,
                0,
                image.rules(),
                self.sigbpf_completion,
                &configuration,
            )?)?;
            std::fs::write(destination, circuit)?;
        }
        let file = tempfile::NamedTempFile::new_in(&self.sigbpf_scratch)?;
        std::fs::write(file.path(), image.bytes())?;
        let declarations = if self.sigbpf_rules.is_some() {
            let file = tempfile::NamedTempFile::new_in(&self.sigbpf_scratch)?;
            let bytes: Vec<_> = image
                .rules()
                .iter()
                .flat_map(|rule| rule.to_le_bytes())
                .collect();
            std::fs::write(file.path(), bytes)?;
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
        Ok(elapsed)
    }
}
