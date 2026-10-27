use clap::{Args, Parser, Subcommand, ValueEnum};
use polytime_machine_sigbpf::{
    CircuitImage, Options, Rule, SigBpfImage,
    rtl::{self, InputDomain, Mapping, SourceMode},
};
use std::{
    fs,
    path::{Path, PathBuf},
    process::ExitCode,
};

/// Signal relations over a raw eBPF image or an emitted scalar design.
#[derive(Debug, Parser)]
struct Arguments {
    /// Directory the design analysis writes its scripts under.
    #[arg(long, env = "TMPDIR", default_value = "/tmp")]
    scratch: PathBuf,

    #[command(subcommand)]
    relation: Relation,
}

/// The signal relation and the representation it is established over.
#[derive(Debug, Subcommand)]
enum Relation {
    /// The holding relation over a raw eBPF image.
    Hold(Image),
    /// The paired relation over a raw eBPF image.
    Paired(Image),
    /// Emit an SQ/CQ circuit for holding-related eBPF instruments.
    QueueHold(QueueImages),
    /// Emit an SQ/CQ circuit for paired-related eBPF instruments.
    QueuePaired(QueueImages),
    /// The holding relation over an emitted Verilog design.
    RtlHold(Design),
    /// The paired relation over an emitted Verilog design.
    RtlPaired(Design),
    /// Assertions in an original HDL module, through temporal induction.
    RtlAssertions(Assertions),
    /// Output equivalence of two HDL modules, through temporal induction.
    RtlModuleEquivalence(ModuleEquivalence),
    /// Full output equivalence before and after an HDL mapping.
    RtlMappedEquivalence(Assertions),
    /// Conditional preservation of matched state through an HDL mapping.
    RtlMappedPreservation(Assertions),
}

/// A raw eBPF image and the adapted scalar image it writes.
#[derive(Debug, Args)]
struct Image {
    /// The raw eBPF image.
    image: PathBuf,
    /// Where the adapted scalar image is written.
    output: Option<PathBuf>,
    #[arg(long)]
    verilog: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct QueueImages {
    /// Output Verilog module with a shared SQ/CQ interface.
    output: PathBuf,
    /// Raw eBPF instruments in completion-result lane order.
    #[arg(required = true)]
    images: Vec<PathBuf>,
}

/// An emitted Verilog design and the bound it is read under.
#[derive(Debug, Args)]
struct Design {
    /// The emitted Verilog design.
    design: PathBuf,
    /// The invocation bound in cycles.
    cycles: u32,
    /// The mapping the design is read through.
    #[arg(value_enum)]
    mapping: Mapping,
    /// The record the relation selects.
    #[arg(default_value_t = 0)]
    record: u32,
}

#[derive(Debug, Args)]
struct Assertions {
    design: PathBuf,
    top: String,
    cycles: u32,
    #[arg(value_enum)]
    mapping: Mapping,
    #[arg(long, value_enum, default_value_t = SourceMode::Formal)]
    source_mode: SourceMode,
    #[arg(long)]
    synchronous: bool,
    #[arg(long)]
    internal_cells: bool,
    #[arg(long)]
    undefined_initial: bool,
    #[arg(long, conflicts_with = "undefined_initial")]
    zero_initial: bool,
    #[arg(long, value_enum, default_value_t = InputDomain::Defined)]
    input_domain: InputDomain,
    #[arg(long)]
    ignore_assumptions: bool,
    #[arg(long, default_value_t = 0)]
    warmup: u32,
    #[arg(long, value_parser = initial_input, value_name = "STEP:PORT:VALUE")]
    initial_input: Vec<(u32, String, u64)>,
    #[arg(long, value_parser = signal_relation, value_name = "LEFT=RIGHT")]
    signal_relation: Vec<(String, String)>,
    #[arg(long, value_parser = signal_relation, value_name = "LEFT=RIGHT")]
    signal_constraint: Vec<(String, String)>,
    #[arg(long, requires = "signal_relation")]
    replace_assertions: bool,
}

#[derive(Debug, Args)]
struct ModuleEquivalence {
    design: PathBuf,
    reference: String,
    candidate: String,
    cycles: u32,
    #[arg(value_enum)]
    mapping: Mapping,
    #[arg(long, value_enum, default_value_t = SourceMode::Formal)]
    source_mode: SourceMode,
    #[arg(long)]
    shared_outputs: bool,
    #[arg(long)]
    state_ports: bool,
    #[arg(long)]
    synchronous: bool,
    #[arg(long)]
    internal_cells: bool,
    #[arg(long)]
    undefined_initial: bool,
    #[arg(long, conflicts_with = "undefined_initial")]
    zero_initial: bool,
    #[arg(long, value_enum, default_value_t = InputDomain::Defined)]
    input_domain: InputDomain,
    #[arg(long)]
    ignore_assumptions: bool,
    #[arg(long, default_value_t = 0)]
    warmup: u32,
    #[arg(long, value_parser = initial_input, value_name = "STEP:PORT:VALUE")]
    initial_input: Vec<(u32, String, u64)>,
}

fn initial_input(value: &str) -> Result<(u32, String, u64), String> {
    let fields: Vec<_> = value.split(':').collect();
    if fields.len() != 3 {
        return Err("expected STEP:PORT:VALUE".into());
    }
    Ok((
        fields[0]
            .parse()
            .map_err(|_| "initial transition integer")?,
        fields[1].to_owned(),
        fields[2].parse().map_err(|_| "initial input integer")?,
    ))
}

fn signal_relation(value: &str) -> Result<(String, String), String> {
    let (left, right) = value.split_once('=').ok_or("expected LEFT=RIGHT")?;
    if left.is_empty() || right.is_empty() {
        return Err("expected LEFT=RIGHT".into());
    }
    Ok((left.to_owned(), right.to_owned()))
}

fn main() -> ExitCode {
    let Arguments { scratch, relation } = Arguments::parse();
    let mapped = matches!(&relation, Relation::RtlMappedEquivalence(_));
    let preservation = matches!(&relation, Relation::RtlMappedPreservation(_));
    match relation {
        Relation::Hold(image) => scalar(Rule::hold(), image),
        Relation::Paired(image) => scalar(Rule::paired(), image),
        Relation::QueueHold(images) => queue(Rule::hold(), images),
        Relation::QueuePaired(images) => queue(Rule::paired(), images),
        Relation::RtlHold(design) => {
            design_relation(Rule::hold(), design, &scratch)
        }
        Relation::RtlPaired(design) => {
            design_relation(Rule::paired(), design, &scratch)
        }
        Relation::RtlAssertions(arguments)
        | Relation::RtlMappedEquivalence(arguments)
        | Relation::RtlMappedPreservation(arguments) => {
            let image = match fs::read(&arguments.design) {
                Ok(image) => image,
                Err(error) => {
                    eprintln!("{error}");
                    return ExitCode::from(64);
                }
            };
            let initial_inputs: Vec<_> = arguments
                .initial_input
                .iter()
                .map(|(step, port, value)| (*step, port.as_str(), *value))
                .collect();
            let relations: Vec<_> = arguments
                .signal_relation
                .iter()
                .map(|(left, right)| rtl::SignalRelation { left, right })
                .collect();
            let constraints: Vec<_> = arguments
                .signal_constraint
                .iter()
                .map(|(left, right)| rtl::SignalRelation { left, right })
                .collect();
            let environment = rtl::AssertionEnvironment {
                source_mode: arguments.source_mode,
                synchronous: arguments.synchronous,
                warmup: arguments.warmup,
                initial_inputs: &initial_inputs,
                internal_cells: arguments.internal_cells,
                undefined_initial: arguments.undefined_initial,
                zero_initial: arguments.zero_initial,
                input_domain: arguments.input_domain,
                ignore_assumptions: arguments.ignore_assumptions,
                relations: &relations,
                constraints: &constraints,
                replace_assertions: arguments.replace_assertions,
            };
            let analyze = if mapped {
                rtl::mapped_equivalence
            } else if preservation {
                rtl::mapped_preservation
            } else {
                rtl::assertions_in
            };
            design_outcome(
                analyze(
                    &scratch,
                    &image,
                    &arguments.top,
                    arguments.cycles,
                    arguments.mapping,
                    &environment,
                ),
                arguments.mapping,
                &format!(
                    "hdl_{} warmup={} synchronous={} internal_cells={} undefined_initial={} zero_initial={} input_domain={:?} ignore_assumptions={} initial_inputs={:?} source_mode={:?} signal_relations={:?} signal_constraints={:?} replace_assertions={}",
                    if mapped {
                        "mapped_equivalence"
                    } else if preservation {
                        "mapped_state_preservation"
                    } else {
                        "assertions"
                    },
                    environment.warmup,
                    environment.synchronous,
                    environment.internal_cells,
                    environment.undefined_initial,
                    environment.zero_initial,
                    environment.input_domain,
                    environment.ignore_assumptions,
                    initial_inputs,
                    environment.source_mode,
                    environment.relations,
                    environment.constraints,
                    environment.replace_assertions
                ),
            )
        }
        Relation::RtlModuleEquivalence(arguments) => {
            let image = match fs::read(&arguments.design) {
                Ok(image) => image,
                Err(error) => {
                    eprintln!("{error}");
                    return ExitCode::from(64);
                }
            };
            let initial_inputs: Vec<_> = arguments
                .initial_input
                .iter()
                .map(|(step, port, value)| (*step, port.as_str(), *value))
                .collect();
            let environment = rtl::AssertionEnvironment {
                source_mode: arguments.source_mode,
                synchronous: arguments.synchronous,
                warmup: arguments.warmup,
                initial_inputs: &initial_inputs,
                internal_cells: arguments.internal_cells,
                undefined_initial: arguments.undefined_initial,
                zero_initial: arguments.zero_initial,
                input_domain: arguments.input_domain,
                ignore_assumptions: arguments.ignore_assumptions,
                ..Default::default()
            };
            design_outcome(
                rtl::module_equivalence(
                    &scratch,
                    &image,
                    rtl::ModulePair {
                        reference: &arguments.reference,
                        candidate: &arguments.candidate,
                        shared_outputs: arguments.shared_outputs,
                        state_ports: arguments.state_ports,
                    },
                    arguments.cycles,
                    arguments.mapping,
                    &environment,
                ),
                arguments.mapping,
                &format!(
                    "hdl_module_equivalence reference={} candidate={} shared_outputs={} state_ports={} warmup={} synchronous={} internal_cells={} undefined_initial={} zero_initial={} input_domain={:?} ignore_assumptions={} initial_inputs={:?} source_mode={:?}",
                    arguments.reference,
                    arguments.candidate,
                    arguments.shared_outputs,
                    arguments.state_ports,
                    environment.warmup,
                    environment.synchronous,
                    environment.internal_cells,
                    environment.undefined_initial,
                    environment.zero_initial,
                    environment.input_domain,
                    environment.ignore_assumptions,
                    initial_inputs,
                    environment.source_mode
                ),
            )
        }
    }
}

fn queue(rule: Rule, arguments: QueueImages) -> ExitCode {
    let mut circuits = Vec::new();
    for path in &arguments.images {
        let bytes = match fs::read(path) {
            Ok(bytes) => bytes,
            Err(error) => {
                eprintln!("{}: {error}", path.display());
                return ExitCode::from(64);
            }
        };
        match SigBpfImage::new(bytes, vec![rule], Options::default())
            .and_then(|image| image.circuit(Options::default()))
        {
            Ok(circuit) => circuits.push(circuit),
            Err(outcome) => return report(outcome),
        }
    }
    let references: Vec<_> = circuits.iter().collect();
    let design = match CircuitImage::queue_verilog(&references) {
        Ok(design) => design,
        Err(outcome) => return report(outcome),
    };
    match fs::write(arguments.output, design) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::from(64)
        }
    }
}

fn scalar(rule: Rule, arguments: Image) -> ExitCode {
    let image = match fs::read(&arguments.image) {
        Ok(image) => image,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::from(64);
        }
    };
    let admitted = if arguments.output.is_some() {
        SigBpfImage::from_scalar_body(&image, vec![rule], Options::default())
    } else {
        SigBpfImage::new(image, vec![rule], Options::default())
    };
    let outcome = match admitted {
        Ok(image) => {
            if let Some(output) = &arguments.verilog {
                let design = match image.verilog(Options::default()) {
                    Ok(design) => design,
                    Err(outcome) => return report(outcome),
                };
                if let Err(error) = fs::write(output, design) {
                    eprintln!("{error}");
                    return ExitCode::from(64);
                }
            }
            if let Some(output) = &arguments.output {
                if let Err(error) = fs::write(output, image.bytes()) {
                    eprintln!("{error}");
                    return ExitCode::from(64);
                }
            }
            image.outcome()
        }
        Err(outcome) => outcome,
    };
    report(outcome)
}

fn report(outcome: polytime_machine_sigbpf::Outcome) -> ExitCode {
    println!(
        "status={} instruction={} rule={} nodes={} paths={} steps={} arguments={:?} output={}",
        outcome.status,
        outcome.instruction,
        outcome.rule,
        outcome.nodes,
        outcome.paths,
        outcome.steps,
        outcome.arguments,
        outcome.output
    );
    ExitCode::from(u8::try_from(outcome.status).unwrap_or(64))
}

fn design_relation(rule: Rule, arguments: Design, scratch: &Path) -> ExitCode {
    let image = match fs::read(&arguments.design) {
        Ok(image) => image,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::from(64);
        }
    };
    design_outcome(
        rtl::admit(
            scratch,
            &image,
            arguments.record,
            &[rule],
            arguments.cycles,
            arguments.mapping,
        ),
        arguments.mapping,
        "reset_scalar_invocation_and_inductive_preservation",
    )
}

fn design_outcome(
    outcome: std::io::Result<rtl::Outcome>,
    mapping: Mapping,
    scope: &str,
) -> ExitCode {
    match outcome {
        Ok(outcome) => {
            print!("{}", outcome.log);
            if let Some(counterexample) = outcome.counterexample {
                println!("counterexample={counterexample}");
            }
            println!(
                "status={} cycles={} scope={scope} mapping={}",
                outcome.status,
                outcome.cycles,
                mapping
                    .to_possible_value()
                    .map_or_else(String::new, |value| value
                        .get_name()
                        .to_owned())
            );
            ExitCode::from(u8::try_from(outcome.status).unwrap_or(64))
        }
        Err(error) => {
            eprintln!("{error}");
            ExitCode::from(64)
        }
    }
}
