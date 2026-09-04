//! What every body of one module is spelled as, written to a file.
//!
//! # Why this stands as a binary and not a test
//!
//! `tests/steps.rs` and `tests/memory_runs.rs` ask exactly this question and
//! are the place the answer is recorded. Neither can be built today: this
//! crate's `[dev-dependencies]` reach `polytime-backend-interpret`, which does
//! not compile against the register typing that arrived above it, and cargo
//! builds every dev-dependency of a package before any of its test targets.
//! A binary reaches none of them, so this is the one window onto the numbers
//! while that window is shut.
//!
//! It answers through a file rather than a stream because this tree writes
//! nothing to a stream that `tracing` did not carry, and a census is not an
//! event.

use ::std::{fs, path::PathBuf, process::ExitCode};

use ::clap::Parser;
use ::polyasm_format::{
    decode_container, decode_sections, executable, ir::Program,
};
use ::polytime_frontend_llvm::{
    Frontend, LlvmFrontend, Result, options::LlvmFrontendOptions,
};
use ::wasm_direct_core::error::bail;

/// What one census is asked to do.
#[derive(Debug, Parser)]
#[command(name = "shape-census")]
struct Arguments {
    /// The textual LLVM module every body is counted out of.
    #[arg(value_name = "MODULE")]
    module: PathBuf,

    /// The name the lowering is entered at, once per run.
    #[arg(long, value_name = "NAME")]
    entry: String,

    /// Where the census is written.
    #[arg(long, short, value_name = "PATH")]
    output: PathBuf,
}

/// Lowers one entry and answers every body the image holds, step by step.
fn census(arguments: &Arguments) -> Result<String> {
    let source = match fs::read(&arguments.module) {
        Err(error) => bail!(
            NotFound,
            "{} does not read: {error}",
            arguments.module.display()
        ),
        Ok(bytes) => bytes,
    };
    let mut options = LlvmFrontendOptions::default();
    options.entry = arguments.entry.clone();
    options.opt_level = 0;
    let program = LlvmFrontend::new(options).translate(&source)?;
    let Some(encoded) = Program::encoded(&program) else {
        bail!(InvalidData, "the program carries no encoding");
    };
    let bytes = encoded.to_vec();
    let Ok(view) = decode_container(&bytes) else {
        bail!(InvalidData, "the container does not decode");
    };
    let Ok(sections) = decode_sections(view.payload()) else {
        bail!(InvalidData, "the section table does not decode");
    };
    let mut held = String::new();
    for section in sections {
        let Ok(image) = executable::decode(&section) else {
            continue;
        };
        for function in image.functions() {
            let mut counted = 0;
            let mut body = String::new();
            for instruction in function.instructions() {
                counted += 1;
                body.push_str(&format!("    {:?}", instruction.opcode()));
                for operand in instruction.operands() {
                    body.push_str(&format!(" {operand:02x}"));
                }
                body.push('\n');
            }
            held.push_str(&format!("{}\t{counted}\n", function.name()));
            held.push_str(&body);
        }
    }
    Ok(held)
}

/// Runs one census and says whether it stood.
fn main() -> ExitCode {
    let arguments = Arguments::parse();
    match census(&arguments).and_then(|held| {
        match fs::write(&arguments.output, held.as_bytes()) {
            Err(error) => bail!(
                PermissionDenied,
                "{} does not write: {error}",
                arguments.output.display()
            ),
            Ok(()) => Ok(()),
        }
    }) {
        Err(_refused) => ExitCode::FAILURE,
        Ok(()) => ExitCode::SUCCESS,
    }
}
