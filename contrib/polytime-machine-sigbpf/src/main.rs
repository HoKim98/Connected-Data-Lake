use polytime_core::machine::{Bounding, Emitter, Finishing, Machine};
use polytime_machine_sigbpf::SigBpfMachine;
use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
    process::{Command, ExitCode},
};
use wasm_direct_core::clap::{self, Args, Parser, Subcommand};

/// Signal relations over a raw eBPF image.
#[derive(Debug, Parser)]
struct Arguments {
    /// Loader owning the Linux signal admission.
    #[arg(long, global = true, default_value = "sigbpf-load")]
    loader: PathBuf,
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
    let Arguments { relation, loader } = Arguments::parse();
    match relation {
        Relation::Hold(image) => scalar("hold", &loader, image),
        Relation::Paired(image) => scalar("paired", &loader, image),
        Relation::QueueHold(images) => queue("hold", &loader, images),
        Relation::QueuePaired(images) => queue("paired", &loader, images),
    }
}

fn queue(relation: &str, loader: &Path, arguments: QueueImages) -> ExitCode {
    let mut images = Vec::new();
    let mut members = Vec::new();
    for (index, path) in arguments.images.iter().enumerate() {
        let bytes = match fs::read(path) {
            Ok(bytes) => bytes,
            Err(error) => {
                eprintln!("{}: {error}", path.display());
                return ExitCode::from(64);
            }
        };
        let staged = match stage(&bytes, index) {
            Ok(staged) => staged,
            Err(error) => return failure(error),
        };
        if let Err(status) = admission(loader, relation, &staged.0) {
            return status;
        }
        members.push(bytes.len());
        images.extend_from_slice(&bytes);
    }
    let design = match render("verilog", &images, false, &members) {
        Ok(design) => design,
        Err(error) => return failure(error),
    };
    match fs::write(arguments.output, design) {
        Ok(()) => {
            println!("status=0");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("{error}");
            ExitCode::from(64)
        }
    }
}

fn scalar(relation: &str, loader: &Path, arguments: Image) -> ExitCode {
    let image = match fs::read(&arguments.image) {
        Ok(image) => image,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::from(64);
        }
    };
    let bytes = match render("bpf", &image, arguments.output.is_some(), &[]) {
        Ok(bytes) => bytes,
        Err(error) => return failure(error),
    };
    let staged = match stage(&bytes, 0) {
        Ok(staged) => staged,
        Err(error) => return failure(error),
    };
    if let Err(status) = admission(loader, relation, &staged.0) {
        return status;
    }
    if let Some(output) = &arguments.verilog {
        let design = match render("verilog", &bytes, false, &[]) {
            Ok(design) => design,
            Err(error) => return failure(error),
        };
        if let Err(error) = fs::write(output, design) {
            return failure(error);
        }
    }
    if let Some(output) = &arguments.output {
        if let Err(error) = fs::write(output, &bytes) {
            return failure(error);
        }
    }
    println!("status=0");
    ExitCode::SUCCESS
}

struct Staged(PathBuf);

impl Drop for Staged {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn stage(bytes: &[u8], member: usize) -> io::Result<Staged> {
    let path = std::env::temp_dir().join(format!(
        "sigbpf-{}-{member}-callback.bpf",
        std::process::id()
    ));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)?;
    let staged = Staged(path);
    file.write_all(bytes)?;
    Ok(staged)
}

fn admission(
    loader: &Path,
    relation: &str,
    image: &Path,
) -> Result<(), ExitCode> {
    let output = Command::new(loader)
        .arg(relation)
        .arg(image)
        .args(["--", "/bin/true"])
        .output()
        .map_err(failure)?;
    io::stdout().write_all(&output.stdout).map_err(failure)?;
    io::stderr().write_all(&output.stderr).map_err(failure)?;
    if output.status.success()
        && output
            .stdout
            .split(|byte| *byte == b'\n')
            .any(|line| line == b"admitted=1 attached=1")
    {
        Ok(())
    } else {
        println!("status=2");
        Err(ExitCode::from(2))
    }
}

fn render(
    format: &str,
    emits: &[u8],
    scalar: bool,
    members: &[usize],
) -> Result<Vec<u8>, String> {
    let mut arguments = vec![
        "sigbpf".to_owned(),
        "--sigbpf-format".to_owned(),
        format.to_owned(),
    ];
    if scalar {
        arguments.push("--sigbpf-scalar-units".to_owned());
    }
    if !members.is_empty() {
        arguments.extend([
            "--sigbpf-member-bytes".to_owned(),
            members
                .iter()
                .map(usize::to_string)
                .collect::<Vec<_>>()
                .join(","),
        ]);
    }
    let machine = SigBpfMachine::try_parse_from(arguments)
        .map_err(|error| error.to_string())?;
    let mut bytes = vec![
        0;
        machine.upper_bound(Bounding {
            program: &(),
            record: 0
        })
    ];
    let length = machine
        .finish(Finishing {
            emits,
            into: &mut bytes,
        })
        .map_err(|error| error.to_string())?;
    bytes.truncate(length);
    Ok(bytes)
}

fn failure(error: impl std::fmt::Display) -> ExitCode {
    eprintln!("{error}");
    ExitCode::from(64)
}
