//! Release entrypoint for the CXL experiment binaries.
use clap::{Parser, Subcommand, ValueEnum};
use std::{
    ffi::OsString,
    process::{Command, ExitCode},
};

#[derive(Parser)]
#[command(about = "Run CXL experiments; defaults to a local socketpair demo")]
struct Args {
    #[command(subcommand)]
    command: Option<Action>,
}
#[derive(Subcommand)]
enum Action {
    /// Run a native experiment tool, preserving its arguments.
    Run {
        #[arg(value_enum)]
        tool: Tool,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        arguments: Vec<OsString>,
    },
    /// Build the experiment tools in release mode.
    Build,
}
#[derive(Clone, ValueEnum)]
enum Tool {
    Rttbaseline,
    Rttshm,
    Foldwindow,
    Fnvfold,
    Crc32cfold,
    Membw,
    Mmapfold,
    Localbw,
    Regionpoke,
    Foldpipe,
    Primary,
    Auxiliary,
    Capability,
}
impl Tool {
    fn binary(&self) -> &'static str {
        match self {
            Self::Rttbaseline => "exp-rttbaseline",
            Self::Rttshm => "exp-rttshm",
            Self::Foldwindow => "exp-foldwindow",
            Self::Fnvfold => "exp-fnvfold",
            Self::Crc32cfold => "exp-crc32cfold",
            Self::Membw => "exp-membw",
            Self::Mmapfold => "exp-mmapfold",
            Self::Localbw => "exp-localbw",
            Self::Regionpoke => "regionpoke",
            Self::Foldpipe => "exp-foldpipe",
            Self::Primary => "epipe-primary-campaign",
            Self::Auxiliary => "exp-epipe-auxiliary",
            Self::Capability => "epipe-capability-campaign",
        }
    }
}
fn run() -> std::io::Result<ExitCode> {
    let action = Args::parse().command.unwrap_or(Action::Run {
        tool: Tool::Rttbaseline,
        arguments: Vec::new(),
    });
    let manifest = "examples/cxl-experiments/runner/Cargo.toml";
    match action {
        Action::Build => {
            wasm_direct_example_base::build(manifest, &["--bins"])?;
            Ok(ExitCode::SUCCESS)
        }
        Action::Run { tool, arguments } => {
            wasm_direct_example_base::build(
                manifest,
                &["--bin", tool.binary()],
            )?;
            let status = Command::new(
                wasm_direct_example_base::target()
                    .join("release")
                    .join(tool.binary()),
            )
            .args(arguments)
            .status()?;
            Ok(if status.success() {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            })
        }
    }
}
fn main() -> ExitCode {
    run().unwrap_or_else(|error| {
        eprintln!("{error}");
        ExitCode::FAILURE
    })
}
