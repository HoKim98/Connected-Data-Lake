use std::{env, fs, io::Write, process::ExitCode, string::String};

use polyasm_cli::{args::Engine, runner, target};
use polyasm_compiler::BuiltinCost;

fn main() -> ExitCode {
    match execute() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("polyasm-target: {error}");
            ExitCode::FAILURE
        }
    }
}

fn execute() -> Result<(), String> {
    let mut arguments = env::args().skip(1);
    match arguments.next().as_deref() {
        Some("cargo-compile") => {
            let input = required(&mut arguments, "input")?;
            let mir = required(&mut arguments, "MIR")?;
            let output = required(&mut arguments, "output")?;
            let dep_info = required(&mut arguments, "dep-info")?;
            let release = match arguments.next().as_deref() {
                Some("debug") => false,
                Some("release") => true,
                _ => return Err(String::from("expected debug or release")),
            };
            if arguments.next().is_some() {
                return Err(String::from(
                    "cargo-compile received extra arguments",
                ));
            }
            cargo_compile(&input, &mir, &output, &dep_info, release)
        }
        Some("run") => {
            let input = required(&mut arguments, "input")?;
            run(&input, arguments.collect())
        }
        _ => Err(String::from(
            "expected cargo-compile <input> <mir> <output> <dep-info> <debug|release> or run <input>",
        )),
    }
}

fn cargo_compile(
    input: &str,
    mir: &str,
    output: &str,
    dep_info: &str,
    release: bool,
) -> Result<(), String> {
    let source =
        fs::read_to_string(input).map_err(|error| error.to_string())?;
    let mir = fs::read_to_string(mir).map_err(|error| error.to_string())?;
    let bytecode = target::compile_rust_with_mir(&source, &mir, release)
        .map_err(|error| error.to_string())?;
    fs::write(output, bytecode).map_err(|error| error.to_string())?;
    fs::metadata(dep_info).map_err(|error| error.to_string())?;
    println!(
        "{{\"$message_type\":\"artifact\",\"artifact\":{},\"emit\":\"dep-info\"}}",
        json_string(dep_info),
    );
    println!(
        "{{\"$message_type\":\"artifact\",\"artifact\":{},\"emit\":\"link\"}}",
        json_string(output),
    );
    Ok(())
}

fn json_string(value: &str) -> String {
    let mut output = String::from("\"");
    for character in value.chars() {
        match character {
            '\"' => output.push_str("\\\""),
            '\\' => output.push_str("\\\\"),
            '\n' => output.push_str("\\n"),
            '\r' => output.push_str("\\r"),
            '\t' => output.push_str("\\t"),
            character if character.is_control() => {
                use core::fmt::Write;
                write!(output, "\\u{:04x}", character as u32).unwrap();
            }
            character => output.push(character),
        }
    }
    output.push('\"');
    output
}

fn required(
    arguments: &mut impl Iterator<Item = String>,
    name: &str,
) -> Result<String, String> {
    arguments
        .next()
        .ok_or_else(|| format!("missing {name} argument"))
}

fn run(input: &str, arguments: Vec<String>) -> Result<(), String> {
    let bytecode = fs::read(input).map_err(|error| error.to_string())?;
    let module =
        polyasm::decode(&bytecode).map_err(|error| error.to_string())?;
    let output = runner::run(
        &module,
        &arguments,
        BuiltinCost::default(),
        Engine::Interpreter,
    )
    .map_err(|error| error.to_string())?;
    std::io::stdout()
        .write_all(output.as_bytes())
        .map_err(|error| error.to_string())
}
