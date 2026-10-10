//! Release entrypoint for the CXL experiment binaries.

use std::{
    ffi::OsString,
    io,
    path::PathBuf,
    process::{Command, ExitCode},
};

use clap::{Parser, Subcommand, ValueEnum};
use wasm_direct_example_cxl_experiments::consts::MANIFEST;

/// Command line of the CXL experiment entrypoint.
#[derive(Parser)]
#[command(about = "Run CXL experiments; defaults to a local socketpair demo")]
struct Args {
    #[command(subcommand)]
    command: Option<Action>,
    /// Cargo executable that builds the experiment tools.
    #[arg(long, env = "CARGO", default_value = "cargo")]
    cargo: PathBuf,
    /// Cargo target directory; a relative path names a repository child.
    #[arg(long, env = "CARGO_TARGET_DIR", default_value = "target")]
    target_dir: PathBuf,

    /// The log level and export of every event the entrypoint records.
    #[cfg(feature = "tracing")]
    #[command(flatten)]
    runtime: ::wasm_direct_core::RuntimeBuilder,
}

/// One entrypoint action.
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

/// Experiment tool the entrypoint builds and runs.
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
    /// Answers the binary target of the tool.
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

fn run() -> io::Result<ExitCode> {
    let Args {
        command,
        cargo,
        target_dir,
        #[cfg(feature = "tracing")]
        runtime,
    } = Args::parse();
    #[cfg(feature = "tracing")]
    ::wasm_direct_core::edma::EDMABuilder::observe(runtime.edma.openark);
    let target = wasm_direct_example_base::target(&target_dir);
    let action = command.unwrap_or(Action::Run {
        tool: Tool::Rttbaseline,
        arguments: Vec::new(),
    });
    match action {
        Action::Build => {
            wasm_direct_example_base::build(
                &cargo,
                &target,
                MANIFEST,
                &["--bins"],
            )?;
            Ok(ExitCode::SUCCESS)
        }
        Action::Run { tool, arguments } => {
            wasm_direct_example_base::build(
                &cargo,
                &target,
                MANIFEST,
                &["--bin", tool.binary()],
            )?;
            let status =
                Command::new(target.join("release").join(tool.binary()))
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
        ::wasm_direct_core::tracing::warn!("{error}");
        ExitCode::FAILURE
    })
}
