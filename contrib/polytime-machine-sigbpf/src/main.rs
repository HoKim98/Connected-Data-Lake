use clap::{Args, Parser, Subcommand};
use polytime_machine_sigbpf::{CircuitImage, Options, Rule, SigBpfImage};
use std::{
    fs,
    path::PathBuf,
    process::ExitCode,
};

/// Signal relations over a raw eBPF image.
#[derive(Debug, Parser)]
struct Arguments {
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

fn main() -> ExitCode {
    let Arguments { relation } = Arguments::parse();
    match relation {
        Relation::Hold(image) => scalar(Rule::hold(), image),
        Relation::Paired(image) => scalar(Rule::paired(), image),
        Relation::QueueHold(images) => queue(Rule::hold(), images),
        Relation::QueuePaired(images) => queue(Rule::paired(), images),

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
