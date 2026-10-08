//! The tensor example: native kernel, network and attention measurements,
//! checkpoint import, the Qwen3 decoder layer and tokenizer commands, and the
//! PolyASM guest image on Polytime, a GPU machine and an RTL simulation.

#![feature(generic_const_exprs)]
#![expect(incomplete_features, reason = "cross-crate tensor const expressions")]

mod bench;
mod checkpoint;
mod consts;
mod gpu;
mod guest;
mod rtl;
mod tokenizer;
mod works;

use std::{
    fs::File,
    io::{BufWriter, Write},
    path::PathBuf,
};

use clap::{Parser, Subcommand};
use wasm_direct_core::{RuntimeBuilder, result::Result};

use crate::consts::DEFAULT_OUTPUT;

/// Command-line arguments of the tensor runner.
#[derive(Parser)]
#[command(about = "Tensor kernels, Qwen3 layers and the PolyASM guest")]
struct Args {
    /// File receiving the command's result.
    #[arg(long, global = true, default_value = DEFAULT_OUTPUT)]
    output: PathBuf,

    /// The core runtime the Polytime works run on.
    #[command(flatten)]
    runtime: RuntimeBuilder,

    /// Command to run; its absence runs `bench`.
    #[command(subcommand)]
    command: Option<Command>,
}

/// One command of the tensor runner.
#[derive(Subcommand)]
enum Command {
    /// Times the five kernels, the SwiGLU classifier and cached attention.
    Bench(bench::Bench),
    /// Classifies one input through a Safetensors, GGUF or ONNX SwiGLU
    /// checkpoint.
    Import(checkpoint::Import),
    /// Runs one pretrained Qwen3 decoder layer and writes its output floats.
    Layer(checkpoint::Layer),
    /// Writes the raw bytes of Qwen3 token ids.
    Decode(tokenizer::Decode),
    /// Writes the Qwen3 token ids of pieces or of ordinary text as
    /// little-endian u64.
    Encode(tokenizer::Encode),
    /// Compiles the guest library into a PolyASM image.
    Guest(guest::Guest),
    /// Runs the kernel works of the guest image on Polytime.
    Polytime(works::Kernels),
    /// Runs the projection work of the guest image on Polytime.
    Project(works::Project),
    /// Runs the elementary work of the guest image on Polytime.
    Elementary(works::Elementary),
    /// Lists every record of the guest image with its instructions.
    Inspect(works::Inspect),
    /// Emits the guest image as PTX through a GPU machine and launches it.
    Gpu(gpu::Gpu),
    /// Writes an Icarus Verilog bench and memory image for an emitted
    /// circuit.
    Rtl(rtl::Rtl),
}

/// Runs the selected command and writes its result.
fn main() -> Result<()> {
    // Print every event to standard error, apart from the results
    #[cfg(feature = "tracing")]
    ::tracing_subscriber::fmt()
        .with_writer(::std::io::stderr)
        .init();

    let Args {
        output: path,
        runtime,
        command,
    } = Args::parse();
    let mut output = BufWriter::new(File::create(path)?);
    match command.unwrap_or_default() {
        Command::Bench(command) => command.run(&mut output)?,
        Command::Import(command) => command.run(&mut output)?,
        Command::Layer(command) => command.run(&mut output)?,
        Command::Decode(command) => command.run(&mut output)?,
        Command::Encode(command) => command.run(&mut output)?,
        Command::Guest(command) => command.run(&mut output)?,
        Command::Polytime(command) => {
            runtime.try_block_on(command.run(&mut output))?
        }
        Command::Project(command) => {
            runtime.try_block_on(command.run(&mut output))?
        }
        Command::Elementary(command) => {
            runtime.try_block_on(command.run(&mut output))?
        }
        Command::Inspect(command) => command.run(&mut output)?,
        Command::Gpu(command) => command.run(&mut output)?,
        Command::Rtl(command) => command.run(&mut output)?,
    }
    output.flush()?;
    Ok(())
}

impl Default for Command {
    /// The native measurements, which run on the linked library alone.
    fn default() -> Self {
        Self::Bench(bench::Bench::default())
    }
}
