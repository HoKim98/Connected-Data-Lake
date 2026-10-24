use clap::{Args, Parser, Subcommand, ValueEnum};
use polytime_machine_sigbpf::{
    Options, Rule, SigBpfImage, admit,
    rtl::{self, Mapping},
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
    /// The holding relation over an emitted Verilog design.
    RtlHold(Design),
    /// The paired relation over an emitted Verilog design.
    RtlPaired(Design),
}

/// A raw eBPF image and the adapted scalar image it writes.
#[derive(Debug, Args)]
struct Image {
    /// The raw eBPF image.
    image: PathBuf,
    /// Where the adapted scalar image is written.
    output: Option<PathBuf>,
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

fn main() -> ExitCode {
    let Arguments { scratch, relation } = Arguments::parse();
    match relation {
        Relation::Hold(image) => scalar(Rule::hold(), image),
        Relation::Paired(image) => scalar(Rule::paired(), image),
        Relation::RtlHold(design) => {
            design_relation(Rule::hold(), design, &scratch)
        }
        Relation::RtlPaired(design) => {
            design_relation(Rule::paired(), design, &scratch)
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
    let outcome = if let Some(output) = &arguments.output {
        match SigBpfImage::from_scalar_body(
            &image,
            vec![rule],
            Options::default(),
        ) {
            Ok(image) => {
                if let Err(error) = fs::write(output, image.bytes()) {
                    eprintln!("{error}");
                    return ExitCode::from(64);
                }
                image.outcome()
            }
            Err(outcome) => outcome,
        }
    } else {
        admit(&image, &[rule], Options::default())
    };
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
    match rtl::admit(
        scratch,
        &image,
        arguments.record,
        &[rule],
        arguments.cycles,
        arguments.mapping,
    ) {
        Ok(outcome) => {
            print!("{}", outcome.log);
            if let Some(counterexample) = outcome.counterexample {
                println!("counterexample={counterexample}");
            }
            println!(
                "status={} cycles={} scope=reset_scalar_invocation mapping={}",
                outcome.status,
                outcome.cycles,
                arguments
                    .mapping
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
