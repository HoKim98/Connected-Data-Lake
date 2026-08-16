#![cfg_attr(not(test), no_main)]
#![cfg_attr(not(test), no_std)]

extern crate alloc;

#[cfg(not(test))]
use alloc::{string::String, vec::Vec};

mod always;
mod args;
mod artifact;
mod cloud;
mod command;
mod diagnostic;
mod entry;
mod error;
mod example;
mod placement_text;
mod report;
mod runner;
mod source;

/// The canonical PolyASM bytecode extension.
pub const BYTECODE_EXTENSION: &str = "poly";

#[cfg(not(test))]
fn run(arguments: Vec<String>) -> command::Result<()> {
    let command = args::parse(arguments).map_err(command::Error::message)?;
    if let Some(output) = command::execute(command)?.text() {
        polyasm_runtime::linux::write_stdout(output.as_bytes())?;
    }
    Ok(())
}
