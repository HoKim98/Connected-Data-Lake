//! Runs one hello-world work through `wasm-direct`.

use std::{
    path::PathBuf,
    process::{Command, ExitCode},
};

use clap::{Parser, ValueEnum};

/// Work of the hello-world guest.
#[derive(Copy, Clone, Debug, ValueEnum)]
enum Work {
    /// Yields once and answers.
    BenchEmpty,
    /// Serves one echo request.
    Foo,
}

impl Work {
    /// Name the guest publishes the work under.
    const fn name(self) -> &'static str {
        match self {
            Self::BenchEmpty => "bench-empty",
            Self::Foo => "foo",
        }
    }
}

/// Code generator of the PolyASM toolchain.
#[derive(Copy, Clone, Debug, ValueEnum)]
enum Backend {
    /// Cranelift code generator.
    Cranelift,
    /// LLVM code generator.
    Llvm,
}

impl Backend {
    /// Rustc flag that selects the code generator.
    const fn flag(self) -> &'static str {
        match self {
            Self::Cranelift => "-Zcodegen-backend=cranelift",
            Self::Llvm => "-Zcodegen-backend=llvm",
        }
    }
}

/// Command-line arguments of the hello-world runner.
#[derive(Debug, Parser)]
struct Args {
    /// Guest module `wasm-direct` runs; the guest package builds when it is
    /// absent.
    #[arg(long, env = "EXAMPLE_HELLO_WORLD_MODULE")]
    module: Option<PathBuf>,

    /// Hello-world work to run.
    #[arg(
        long,
        value_enum,
        default_value = "foo",
        env = "EXAMPLE_HELLO_WORLD_WORK"
    )]
    work: Work,

    /// Target triple the guest package builds for.
    #[arg(
        long,
        env = "EXAMPLE_HELLO_WORLD_TARGET",
        default_value = "wasm32-unknown-unknown"
    )]
    target: String,

    /// Toolchain the guest package builds with.
    #[arg(long, env = "EXAMPLE_HELLO_WORLD_TOOLCHAIN")]
    toolchain: Option<String>,

    /// Code generator the toolchain lowers the guest package with; the
    /// toolchain's own choice serves when it is absent.
    #[arg(long, value_enum, env = "EXAMPLE_HELLO_WORLD_BACKEND")]
    backend: Option<Backend>,

    /// Cargo program that builds and runs `wasm-direct`.
    #[arg(long, env = "CARGO", default_value = "cargo")]
    cargo: PathBuf,

    /// Cargo target directory of `wasm-direct`, relative to the repository
    /// root.
    #[arg(long, env = "CARGO_TARGET_DIR", default_value = "target")]
    target_dir: PathBuf,

    /// Log level and export of every event the runner records.
    #[command(flatten)]
    runtime: ::wasm_direct_core::RuntimeBuilder,
}

/// Hands the selected work to `wasm-direct`, which builds the guest package
/// when `--module` is absent and runs the work once.
fn main() -> ExitCode {
    let args = Args::parse();

    // Print every event to the terminal
    ::wasm_direct_core::edma::EDMABuilder::observe(args.runtime.edma.openark);

    let repository = wasm_direct_example_base::repository();
    let mut command = Command::new(&args.cargo);
    command
        .current_dir(&repository)
        .args(["run", "--release", "--manifest-path"])
        .arg(repository.join("crates/wasm-direct/Cargo.toml"))
        .arg("--target-dir")
        .arg(repository.join(&args.target_dir))
        .args([
            "--no-default-features",
            "--features",
            "dylib-polytime,dylib-wasm-wasmtime,runtime-jit",
        ])
        .args(["--", "run", "--namespace", "env", "--name"])
        .arg(args.work.name());
    match &args.module {
        Some(module) => {
            command.arg(module);
        }
        None => {
            command
                .args(["--profile", "release", "--package"])
                .arg("wasm-direct-example-hello-world-guest")
                .args(["--target", &args.target]);
            if let Some(toolchain) = &args.toolchain {
                command.args(["--toolchain", toolchain]);
            }
            if let Some(backend) = args.backend {
                command.env(
                    format!(
                        "CARGO_TARGET_{}_RUSTFLAGS",
                        args.target.replace('-', "_").to_uppercase(),
                    ),
                    backend.flag(),
                );
            }
        }
    }
    match command.status() {
        Ok(status) if status.success() => ExitCode::SUCCESS,
        Ok(status) => {
            ::wasm_direct_core::tracing::error!(
                %status,
                "wasm-direct stopped on the work"
            );
            ExitCode::FAILURE
        }
        Err(error) => {
            ::wasm_direct_core::tracing::error!(
                %error,
                "the wasm-direct launch stopped"
            );
            ExitCode::FAILURE
        }
    }
}
