use std::{env, io::Write, process::ExitCode};

use polyasm_cli::{args, command};

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("polytime: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> command::Result<()> {
    let command = args::parse(env::args()).map_err(command::Error::message)?;
    if let Some(output) = command::execute(command)?.text() {
        std::io::stdout()
            .write_all(output.as_bytes())
            .map_err(|error| command::Error::message(error.to_string()))?;
    }
    Ok(())
}
