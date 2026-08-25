use std::{
    fs,
    io::{BufRead, Write},
};

use super::{required_environment, required_path};

pub(super) fn run_dynstat_clock() -> Result<(), String> {
    let token = required_environment("POLYASM_EPIPE_DYNSTAT_TOKEN");
    validate_lower_sha256(&token, "dynstat token")?;
    let source_path = required_path("POLYASM_EPIPE_DYNSTAT_SOURCE");
    let disk = fs::read(&source_path)
        .map_err(|error| format!("read dynstat source: {error}"))?;
    let linked = ::dynstat::embedded_source_bytes();
    if disk != linked {
        return Err(String::from(
            "linked dynstat source differs from repository source",
        ));
    }
    let source_sha256 =
        required_environment("POLYASM_EPIPE_DYNSTAT_SOURCE_SHA256");
    validate_lower_sha256(&source_sha256, "dynstat source SHA-256")?;
    let start = format!("POLYASM_EPIPE_DYNSTAT_START v=1 token={token}\n");
    let stop = format!("POLYASM_EPIPE_DYNSTAT_STOP v=1 token={token}\n");
    let stdin = ::std::io::stdin();
    let mut stdin = stdin.lock();
    let mut line = String::new();
    stdin
        .read_line(&mut line)
        .map_err(|error| format!("read dynstat start command: {error}"))?;
    if line.as_bytes() != start.as_bytes() {
        return Err(String::from("dynstat start command is noncanonical"));
    }
    let timer = ::dynstat::TrialTimer::start()
        .map_err(|error| format!("start dynstat timer: {error}"))?;
    let resolution = ::dynstat::clock_resolution_ns()
        .map_err(|error| format!("read dynstat resolution: {error}"))?;
    println!(
        "POLYASM_EPIPE_DYNSTAT_READY v=1 token={token} schema={} \
         clock={} resolution_ns={resolution} source_sha256={source_sha256} \
         terminal=ready",
        ::dynstat::TRIAL_SCHEMA,
        ::dynstat::CLOCK_ID,
    );
    ::std::io::stdout()
        .lock()
        .flush()
        .map_err(|error| format!("flush dynstat readiness: {error}"))?;
    line.clear();
    stdin
        .read_line(&mut line)
        .map_err(|error| format!("read dynstat stop command: {error}"))?;
    if line.as_bytes() != stop.as_bytes() {
        return Err(String::from("dynstat stop command is noncanonical"));
    }
    let timing = timer
        .stop()
        .map_err(|error| format!("stop dynstat timer: {error}"))?;
    println!(
        "POLYASM_EPIPE_DYNSTAT_RESULT v=1 token={token} schema={} \
         clock={} start_ns={} stop_ns={} elapsed_ns={} \
         source_sha256={source_sha256} terminal=success",
        ::dynstat::TRIAL_SCHEMA,
        ::dynstat::CLOCK_ID,
        timing.start_ns,
        timing.stop_ns,
        timing.elapsed_ns,
    );
    Ok(())
}

fn validate_lower_sha256(value: &str, label: &str) -> Result<(), String> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(format!("{label} is not lowercase SHA-256"));
    }
    Ok(())
}
