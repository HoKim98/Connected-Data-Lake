//! Shared example utilities on the command line.

use std::{
    io::{self, Write},
    path::PathBuf,
};

use clap::{Parser, Subcommand};

/// Command-line arguments of the shared example utilities.
#[derive(Parser)]
#[command(about = "Shared example utilities")]
struct Args {
    /// Utility to run; its absence prints the usage line.
    #[command(subcommand)]
    command: Option<Action>,
}

/// One shared example utility.
#[derive(Subcommand)]
enum Action {
    /// Render @ENV{NAME}@ placeholders using clap environment settings.
    Render {
        /// Template whose placeholders the utility renders.
        file: PathBuf,
    },
}

/// Runs the selected utility and writes its result to stdout.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    match args.command {
        None => writeln!(
            io::stdout(),
            "Shared example utilities. Use --help for commands."
        )?,
        Some(Action::Render { file }) => {
            let input = std::fs::read_to_string(&file)?;
            let mut remaining = input.as_str();
            let mut result = String::new();
            while let Some(start) = remaining.find("@ENV{") {
                result.push_str(&remaining[..start]);
                let rest = &remaining[start + 5..];
                let end = rest
                    .find("}@")
                    .ok_or("unterminated environment placeholder")?;
                let key = &rest[..end];
                if key.is_empty()
                    || !key.bytes().all(|b| {
                        b.is_ascii_uppercase()
                            || b.is_ascii_digit()
                            || b == b'_'
                    })
                {
                    return Err("invalid environment placeholder".into());
                }
                let value = wasm_direct_example_base::setting(key)?;
                // SQL placeholders stand inside string literals.
                if file.extension().is_some_and(|ext| ext == "sql") {
                    result.push_str(&value.replace('\'', "''"));
                } else {
                    result.push_str(&value);
                }
                remaining = &rest[end + 2..];
            }
            result.push_str(remaining);
            io::stdout().lock().write_all(result.as_bytes())?;
        }
    }
    Ok(())
}
