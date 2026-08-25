//! CLI shell over the `#![no_std]` explorer library.
//!
//! `env::args` and `ExitCode` are the only reasons this target exists, so the
//! manifest gates it behind `std` and the library carries no such dependency.

use std::{env, process::ExitCode};

use epipe_state_model::{
    Limits, ModelConfig, ModelKind, verify_complete, verify_mutant,
};

struct Args {
    models: Vec<ModelKind>,
    include_mutants: bool,
    config: ModelConfig,
    limits: Limits,
}

fn main() -> ExitCode {
    match parse_args().and_then(run) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("epipe-state-model: {error}");
            ExitCode::from(2)
        }
    }
}

fn run(args: Args) -> Result<(), String> {
    for model in args.models {
        let report = verify_complete(model, args.config, args.limits)
            .map_err(|error| error.to_string())?;
        println!(
            "model={} variant=complete result=pass reachable_states={} terminal_paths={} maximum_depth={} reuse_generations={} max_states={} max_terminal_paths={} max_depth={}",
            report.model,
            report.reachable_states,
            report.terminal_paths,
            report.maximum_depth,
            args.config.reuse_generations,
            args.limits.max_states,
            args.limits.max_terminal_paths,
            args.limits.max_depth,
        );
        if args.include_mutants {
            let report = verify_mutant(model, args.config, args.limits)
                .map_err(|error| error.to_string())?;
            println!(
                "model={} variant=weakened-premise result=counterexample reason={:?} trace_length={} reuse_generations={} max_states={} max_depth={}",
                report.model,
                report.counterexample.reason,
                report.counterexample.trace.len(),
                args.config.reuse_generations,
                args.limits.max_states,
                args.limits.max_depth,
            );
            for (index, action) in
                report.counterexample.trace.iter().enumerate()
            {
                println!(
                    "model={} variant=weakened-premise trace_index={} action={}",
                    report.model, index, action,
                );
            }
        }
    }
    Ok(())
}

fn parse_args() -> Result<Args, String> {
    let mut models = Vec::new();
    let mut include_mutants = false;
    let mut reuse_generations = None;
    let mut max_states = None;
    let mut max_terminal_paths = None;
    let mut max_depth = None;
    let mut arguments = env::args().skip(1);
    while let Some(argument) = arguments.next() {
        match argument.as_str() {
            "--model" => {
                let value = next_value(&mut arguments, "--model")?;
                if value == "all" {
                    models = ModelKind::ALL.to_vec();
                } else {
                    models.push(parse_model(&value)?);
                }
            }
            "--mutants" => include_mutants = true,
            "--reuse-generations" => {
                reuse_generations = Some(parse_value(
                    &next_value(&mut arguments, "--reuse-generations")?,
                    "--reuse-generations",
                )?);
            }
            "--max-states" => {
                max_states = Some(parse_value(
                    &next_value(&mut arguments, "--max-states")?,
                    "--max-states",
                )?);
            }
            "--max-terminal-paths" => {
                max_terminal_paths = Some(parse_value(
                    &next_value(&mut arguments, "--max-terminal-paths")?,
                    "--max-terminal-paths",
                )?);
            }
            "--max-depth" => {
                max_depth = Some(parse_value(
                    &next_value(&mut arguments, "--max-depth")?,
                    "--max-depth",
                )?);
            }
            "--help" | "-h" => return Err(usage().into()),
            other => {
                return Err(format!("unknown argument {other:?}\n{}", usage()));
            }
        }
    }
    if models.is_empty() {
        return Err(format!("at least one --model is required\n{}", usage()));
    }
    models.sort_by_key(|model| model.name());
    models.dedup();
    Ok(Args {
        models,
        include_mutants,
        config: ModelConfig {
            reuse_generations: required(
                reuse_generations,
                "--reuse-generations",
            )?,
        },
        limits: Limits {
            max_states: required(max_states, "--max-states")?,
            max_terminal_paths: required(
                max_terminal_paths,
                "--max-terminal-paths",
            )?,
            max_depth: required(max_depth, "--max-depth")?,
        },
    })
}

fn next_value(
    arguments: &mut impl Iterator<Item = String>,
    option: &str,
) -> Result<String, String> {
    arguments
        .next()
        .ok_or_else(|| format!("{option} requires a value"))
}

fn parse_value<T>(value: &str, option: &str) -> Result<T, String>
where
    T: ::core::str::FromStr,
{
    value
        .parse()
        .map_err(|_| format!("invalid {option} value {value:?}"))
}

fn required<T>(value: Option<T>, option: &str) -> Result<T, String> {
    value.ok_or_else(|| format!("{option} is required"))
}

fn parse_model(value: &str) -> Result<ModelKind, String> {
    ModelKind::ALL
        .into_iter()
        .find(|model| model.name() == value)
        .ok_or_else(|| format!("unknown model {value:?}"))
}

fn usage() -> &'static str {
    "usage: epipe-state-model --model MODEL [--model MODEL ...] --reuse-generations N --max-states N --max-terminal-paths N --max-depth N [--mutants]\nMODEL: all | publication | generation-adoption | reuse-identity | reference-lifetime"
}
