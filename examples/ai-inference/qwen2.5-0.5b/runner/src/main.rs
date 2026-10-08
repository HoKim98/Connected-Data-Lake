//! Output bits of the Qwen2.5-0.5B guest against the official serve.
//!
//! `ask` sends one streamed `/v1/completions` request over prompt token ids
//! to one server (the official serve or the gateway serving the guest; the
//! two run one after another on the same card) and prints its answer: every
//! step's token id, the IEEE-754 bits of its log-probability and its arrival
//! time. `compare` reads two answers and prints where they part, bit for bit.
//!
//! The gateway serves the guest image of the LLVM lane, named after the
//! served model (`qwen2_5_0_5b_instruct.poly`):
//!
//! ```sh
//! CARGO_TARGET_POLYASM32_UNKNOWN_UNKNOWN_RUSTFLAGS=-Zcodegen-backend=llvm \
//! POLYASM_LLVM_EMITTER=<target>/release/polyasm-llvm-emit CARGO_PROFILE_RELEASE_PANIC=abort \
//! cargo +polyasm-stage1-current build --release --lib --features export \
//!     --target polyasm32-unknown-unknown -Zbuild-std=core,alloc
//! ```

use std::{
    io::{self, BufRead, BufReader, Write},
    net::TcpStream,
    path::PathBuf,
    time::Instant,
};

use clap::{Parser, Subcommand};
use serde_json::{Value, json};

/// Command-line arguments of the comparison tool.
#[derive(Parser)]
struct Args {
    /// Step to run.
    #[command(subcommand)]
    command: Command,
}

/// One step of the comparison.
#[derive(Subcommand)]
enum Command {
    /// One request to one server; the answer as JSON on standard output.
    Ask {
        /// `host:port` of the server.
        #[arg(long)]
        server: String,
        /// The model name the server answers.
        #[arg(long)]
        model: String,
        /// Prompt token ids, comma separated.
        #[arg(long, value_delimiter = ',')]
        prompt: Vec<u64>,
        /// Tokens the server generates.
        #[arg(long, default_value_t = 16)]
        max_tokens: u64,
    },
    /// Two answers of `ask`, compared step by step.
    Compare {
        /// Answer of the official serve.
        official: PathBuf,
        /// Answer of the gateway serving the guest.
        ours: PathBuf,
    },
}

/// Sends one streamed completion request to `address` and answers every
/// step's token id, log-probability bits and arrival time.
fn ask(
    address: &str,
    model: &str,
    prompt: &[u64],
    max_tokens: u64,
) -> Result<Value, String> {
    let body = json!({"model": model, "prompt": prompt, "max_tokens": max_tokens, "temperature": 0,
        "ignore_eos": true, "stream": true, "return_token_ids": true, "logprobs": 1}).to_string();
    let started = Instant::now();
    let mut stream = TcpStream::connect(address)
        .map_err(|error| format!("{address}: {error}"))?;
    write!(stream, "POST /v1/completions HTTP/1.1\r\nHost: {address}\r\nContent-Type: application/json\r\n\
        Content-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).map_err(|error| error.to_string())?;
    let (mut ids, mut bits, mut logprobs, mut arrivals) =
        (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    for line in BufReader::new(stream).lines() {
        let line = line.map_err(|error| error.to_string())?;
        let Some(payload) = line.strip_prefix("data:").map(str::trim) else {
            continue;
        };
        if payload == "[DONE]" {
            break;
        }
        let chunk: Value = serde_json::from_str(payload)
            .map_err(|error| format!("{address}: {error}: {payload}"))?;
        let now = started.elapsed().as_secs_f64() * 1e3;
        for choice in chunk["choices"].as_array().into_iter().flatten() {
            let step_logprobs = choice["logprobs"]["token_logprobs"]
                .as_array()
                .cloned()
                .unwrap_or_default();
            for (index, id) in choice["token_ids"]
                .as_array()
                .into_iter()
                .flatten()
                .enumerate()
            {
                let value = step_logprobs
                    .get(index)
                    .and_then(Value::as_f64)
                    .unwrap_or(f64::NAN);
                ids.push(id.as_u64().ok_or("token id")?);
                bits.push(format!("{:016x}", value.to_bits()));
                logprobs.push(value);
                arrivals.push(now);
            }
        }
    }
    Ok(
        json!({"server": address, "model": model, "prompt_tokens": prompt.len(), "ids": ids,
        "logprob_bits": bits, "logprobs": logprobs, "arrivals_ms": arrivals,
        "total_ms": started.elapsed().as_secs_f64() * 1e3}),
    )
}

/// Answers where two answers part, step by step and bit for bit.
fn compare(official: &Value, ours: &Value) -> Value {
    let list = |side: &Value, key: &str| {
        side[key].as_array().cloned().unwrap_or_default()
    };
    let (official_ids, ours_ids) = (list(official, "ids"), list(ours, "ids"));
    let (official_bits, ours_bits) =
        (list(official, "logprob_bits"), list(ours, "logprob_bits"));
    let steps = official_ids.len().min(ours_ids.len());
    let parted = (0..steps).find(|&step| {
        official_ids[step] != ours_ids[step]
            || official_bits[step] != ours_bits[step]
    });
    let equal_ids = (0..steps)
        .filter(|&step| official_ids[step] == ours_ids[step])
        .count();
    let equal_bits = (0..steps)
        .filter(|&step| official_bits[step] == ours_bits[step])
        .count();
    json!({
        "steps": steps,
        "identical": parted.is_none() && official_ids.len() == ours_ids.len(),
        "first_parted_step": parted,
        "equal_ids": equal_ids,
        "equal_logprob_bits": equal_bits,
        "official": {"ids": official_ids, "logprob_bits": official_bits, "total_ms": official["total_ms"]},
        "ours": {"ids": ours_ids, "logprob_bits": ours_bits, "total_ms": ours["total_ms"]},
    })
}

/// Reads one answer file.
fn read(path: &PathBuf) -> Result<Value, String> {
    serde_json::from_slice(
        &std::fs::read(path)
            .map_err(|error| format!("{}: {error}", path.display()))?,
    )
    .map_err(|error| format!("{}: {error}", path.display()))
}

/// Runs the selected step and writes its JSON answer to stdout.
fn main() -> Result<(), String> {
    let answer = match Args::parse().command {
        Command::Ask {
            server,
            model,
            prompt,
            max_tokens,
        } => ask(&server, &model, &prompt, max_tokens)?,
        Command::Compare { official, ours } => {
            compare(&read(&official)?, &read(&ours)?)
        }
    };
    writeln!(io::stdout(), "{answer}").map_err(|error| error.to_string())
}
