//! Paired, resident-model HTTP benchmark for official and self-generated FXB routes.
//!
//! The request contract and CSV names follow the Stage 1 105-trial evidence.  The
//! two services are started before this program runs.  The first five requests
//! per route absorb loading and cache work; all 210 responses remain auditable.

use serde_json::{Value, json};
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const WARMUPS: usize = 5;
const SAMPLES: usize = 100;
const HAC_LAGS: usize = 5;
const T_975_DF99: f64 = 1.984_216_951_508_683;
const FIELDS: &[&str] = &[
    "run_id", "trial", "pair", "phase", "discarded_warmup", "timestamp_unix_ms",
    "route", "order", "url", "request_sha256", "request_path", "curl_exit",
    "http_code", "elapsed_ms", "first_byte_ms", "response_sha256", "response_path",
    "semantic_sha256", "model", "prompt_tokens", "completion_tokens",
    "prompt_ids_sha256", "generated_ids_sha256", "finish_reason", "error",
];

struct Args {
    official_url: String,
    own_url: String,
    request_path: PathBuf,
    output_dir: PathBuf,
    timeout_s: u64,
    readiness_s: u64,
}

struct Trial {
    latency_ms: f64,
    semantic: Option<Value>,
    error: String,
}

fn main() {
    if let Err(error) = run() {
        eprintln!("stage2-bench: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let args = parse_args()?;
    if args.official_url == args.own_url {
        return Err(String::from("official and own routes require distinct URLs"));
    }
    let request = fs::read(&args.request_path)
        .map_err(|error| format!("request {}: {error}", args.request_path.display()))?;
    let request_json: Value = serde_json::from_slice(&request)
        .map_err(|error| format!("request JSON: {error}"))?;
    validate_request(&request_json)?;
    if args.output_dir.exists() {
        return Err(format!("choose a fresh output directory: {}", args.output_dir.display()));
    }
    fs::create_dir_all(args.output_dir.join("responses"))
        .map_err(|error| format!("create output directory: {error}"))?;
    let copied_request = args.output_dir.join("request.json");
    fs::write(&copied_request, &request).map_err(|error| format!("copy request: {error}"))?;
    let request_sha = digest_bytes(&request)?;
    let model = request_json["model"].as_str().unwrap_or_default();
    let run_id = format!("{}-{}", unix_ms(), std::process::id());
    let manifest = json!({
        "run_id": run_id,
        "model": model,
        "official_url": args.official_url,
        "own_url": args.own_url,
        "request_sha256": request_sha,
        "request_path": "request.json",
        "warmups_per_route": WARMUPS,
        "measured_pairs": SAMPLES,
        "schedule": "sequential_alternating_pairs",
        "timer": "curl time_total, full HTTP response; services ready before warmup",
        "analysis": "paired log performance ratio official_latency/own_latency; df=99 Student t 95% CI; Bartlett HAC lag 5 standard-error floor",
        "verdict_rule": "CI lower >= 1: own superiority; CI includes 1: equal within measurement error; CI upper < 1: own inferiority",
    });
    write_json(&args.output_dir.join("manifest.json"), &manifest)?;

    // Readiness is checked before the first warmup.  No server launch or model
    // compilation is included in the measured request interval.
    await_ready(&args.official_url, args.readiness_s)?;
    await_ready(&args.own_url, args.readiness_s)?;

    let csv_path = args.output_dir.join("experiment_rows.csv");
    let mut csv = OpenOptions::new().create_new(true).write(true).open(&csv_path)
        .map_err(|error| format!("create CSV: {error}"))?;
    csv_line(&mut csv, &FIELDS.iter().map(|field| (*field).to_owned()).collect::<Vec<_>>())?;

    let mut logs = Vec::with_capacity(SAMPLES);
    let mut official_ms = Vec::with_capacity(SAMPLES);
    let mut own_ms = Vec::with_capacity(SAMPLES);
    let mut invalid_pairs = Vec::<String>::new();
    for (phase, count) in [("warmup", WARMUPS), ("sample", SAMPLES)] {
        for pair in 1..=count {
            let first_own = pair % 2 == 0;
            let order = if first_own { ["own_fxb", "official"] }
                        else { ["official", "own_fxb"] };
            let mut results = Vec::with_capacity(2);
            for (position, route) in order.into_iter().enumerate() {
                let url = if route == "official" { &args.official_url } else { &args.own_url };
                let trial = if phase == "warmup" { pair } else { WARMUPS + pair };
                let response_path = args.output_dir.join("responses")
                    .join(format!("{route}-{trial:03}.json"));
                let timestamp = unix_ms();
                let result = capture(
                    &run_id, trial, pair, phase, route, position + 1, url,
                    &copied_request, &request_sha, &response_path,
                    model, args.timeout_s, &mut csv, timestamp,
                )?;
                results.push((route, result));
            }
            let official = &results.iter().find(|(route, _)| *route == "official")
                .ok_or("official route result missing")?.1;
            let own = &results.iter().find(|(route, _)| *route == "own_fxb")
                .ok_or("own route result missing")?.1;
            let valid = official.error.is_empty() && own.error.is_empty()
                && official.semantic.is_some()
                && official.semantic == own.semantic;
            if !valid {
                invalid_pairs.push(format!("{phase} pair {pair}: route error or semantic mismatch"));
            }
            if phase == "sample" && valid {
                official_ms.push(official.latency_ms);
                own_ms.push(own.latency_ms);
                logs.push((official.latency_ms / own.latency_ms).ln());
            }
        }
    }

    let csv_sha = digest_file(&csv_path)?;
    let report = if invalid_pairs.is_empty() && logs.len() == SAMPLES {
        statistical_report(&logs, &official_ms, &own_ms,
            &run_id, model, &request_sha, &csv_sha)
    } else {
        json!({
            "run_id": run_id,
            "model": model,
            "status": "invalid_responses",
            "recorded_trials": 2 * (WARMUPS + SAMPLES),
            "valid_measured_pairs": logs.len(),
            "invalid_pairs": invalid_pairs,
            "request_sha256": request_sha,
            "source_csv": csv_path,
            "source_csv_sha256": csv_sha,
        })
    };
    let report_path = args.output_dir.join("comparison.json");
    write_json(&report_path, &report)?;
    println!("{}", serde_json::to_string_pretty(&report).map_err(|error| error.to_string())?);
    if report["status"] != "complete" {
        return Err(format!("comparison requires 100 valid measured pairs; CSV: {}", csv_path.display()));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn capture(
    run_id: &str, trial: usize, pair: usize, phase: &str, route: &str, order: usize,
    url: &str, request_path: &Path, request_sha: &str, response_path: &Path,
    expected_model: &str, timeout_s: u64, csv: &mut File, timestamp_ms: u128,
) -> Result<Trial, String> {
    let write_out = "%{http_code},%{time_total},%{time_starttransfer}";
    let output = Command::new("curl")
        .args(["--noproxy", "*", "--silent", "--show-error", "--http1.1",
               "--max-time", &timeout_s.to_string(), "--connect-timeout", "5",
               "--request", "POST", "--header", "Content-Type: application/json",
               "--data-binary", &format!("@{}", request_path.display()),
               "--output", &response_path.display().to_string(),
               "--write-out", write_out, url])
        .output().map_err(|error| format!("launch curl: {error}"))?;
    let curl_exit = output.status.code().unwrap_or(-1);
    let metrics = String::from_utf8_lossy(&output.stdout);
    let fields = metrics.trim().split(',').collect::<Vec<_>>();
    let http_code = fields.first().copied().unwrap_or("0").parse::<u16>().unwrap_or(0);
    let elapsed_ms = fields.get(1).and_then(|value| value.parse::<f64>().ok())
        .map(|value| value * 1000.0).unwrap_or(0.0);
    let first_byte_ms = fields.get(2).and_then(|value| value.parse::<f64>().ok())
        .map(|value| value * 1000.0).unwrap_or(0.0);
    let response = fs::read(response_path).unwrap_or_default();
    let answer = serde_json::from_slice::<Value>(&response).ok();
    let semantic = answer.as_ref().and_then(semantic_projection);
    let prompt_tokens = answer.as_ref().and_then(|value| value["usage"]["prompt_tokens"].as_u64());
    let completion_tokens = answer.as_ref()
        .and_then(|value| value["usage"]["completion_tokens"].as_u64());
    let response_sha = digest_bytes(&response)?;
    let semantic_sha = semantic.as_ref().map(|value| digest_bytes(
        &serde_json::to_vec(value).unwrap_or_default())).transpose()?.unwrap_or_default();
    let prompt_ids_sha = answer.as_ref().and_then(|value| value["prompt_token_ids"].as_array())
        .map(|value| digest_bytes(&serde_json::to_vec(value).unwrap_or_default()))
        .transpose()?.unwrap_or_default();
    let generated_ids_sha = answer.as_ref().and_then(|value| value["choices"][0]["token_ids"].as_array())
        .map(|value| digest_bytes(&serde_json::to_vec(value).unwrap_or_default()))
        .transpose()?.unwrap_or_default();
    let model = answer.as_ref().and_then(|value| value["model"].as_str()).unwrap_or_default();
    let finish_reason = answer.as_ref()
        .and_then(|value| value["choices"][0]["finish_reason"].as_str()).unwrap_or_default();
    let error = if curl_exit != 0 || http_code != 200 {
        format!("curl_exit={curl_exit} http_code={http_code} {}",
            String::from_utf8_lossy(&output.stderr).trim())
    } else if elapsed_ms <= 0.0 || !elapsed_ms.is_finite() {
        String::from("invalid positive latency")
    } else if model != expected_model {
        String::from("response model differs from request model")
    } else if prompt_tokens.unwrap_or(0) == 0
        || completion_tokens.unwrap_or(0) == 0 || semantic.is_none() {
        String::from("valid prompt/completion token counts and token IDs required")
    } else {
        String::new()
    };
    let row = vec![
        run_id.into(), trial.to_string(), pair.to_string(), phase.into(),
        (phase == "warmup").to_string(), timestamp_ms.to_string(), route.into(),
        order.to_string(), url.into(), request_sha.into(), String::from("request.json"),
        curl_exit.to_string(), http_code.to_string(), elapsed_ms.to_string(),
        first_byte_ms.to_string(), response_sha,
        format!("responses/{route}-{trial:03}.json"), semantic_sha, model.into(),
        prompt_tokens.map(|value| value.to_string()).unwrap_or_default(),
        completion_tokens.map(|value| value.to_string()).unwrap_or_default(),
        prompt_ids_sha, generated_ids_sha, finish_reason.into(), error.clone(),
    ];
    csv_line(csv, &row)?;
    Ok(Trial { latency_ms: elapsed_ms, semantic, error })
}

fn semantic_projection(answer: &Value) -> Option<Value> {
    let choice = answer["choices"].as_array()?.first()?;
    let generated = choice["token_ids"].as_array()?;
    let prompt = answer["prompt_token_ids"].as_array()?;
    if generated.is_empty() || prompt.is_empty() { return None; }
    let usage = &answer["usage"];
    let model = answer["model"].as_str()?;
    let message = &choice["message"];
    let content = if message.is_object() { &message["content"] } else { &choice["text"] };
    Some(json!({
        "model": model,
        "role": message["role"],
        "content": content,
        "reasoning": message["reasoning"],
        "tool_calls": message["tool_calls"],
        "finish_reason": choice["finish_reason"],
        "token_ids": generated,
        "prompt_token_ids": prompt,
        "prompt_tokens": usage["prompt_tokens"],
        "completion_tokens": usage["completion_tokens"],
    }))
}

fn statistical_report(
    logs: &[f64], official_ms: &[f64], own_ms: &[f64],
    run_id: &str, model: &str, request_sha: &str, csv_sha: &str,
) -> Value {
    let count = logs.len() as f64;
    let mean = logs.iter().sum::<f64>() / count;
    let centered = logs.iter().map(|value| value - mean).collect::<Vec<_>>();
    let sum_sq = centered.iter().map(|value| value * value).sum::<f64>();
    let classical_var = sum_sq / ((count - 1.0) * count);
    let mut long_run_cov = sum_sq / count;
    for lag in 1..=HAC_LAGS {
        let covariance = (lag..logs.len())
            .map(|index| centered[index] * centered[index - lag]).sum::<f64>() / count;
        long_run_cov += 2.0 * (1.0 - lag as f64 / (HAC_LAGS + 1) as f64) * covariance;
    }
    let hac_var = long_run_cov.max(0.0) / count;
    let classical_se = classical_var.sqrt();
    let hac_se = hac_var.sqrt();
    let se = classical_se.max(hac_se);
    let lower = (mean - T_975_DF99 * se).exp();
    let upper = (mean + T_975_DF99 * se).exp();
    let ratio = mean.exp();
    let equivalent = lower < 1.0 && upper >= 1.0;
    let significantly_different = lower > 1.0 || upper < 1.0;
    let verdict = if lower >= 1.0 { "own_fxb_superior" }
        else if upper < 1.0 { "own_fxb_inferior" }
        else { "equal_within_measurement_error" };
    json!({
        "run_id": run_id,
        "model": model,
        "status": "complete",
        "warmups_per_route": WARMUPS,
        "measured_pairs": SAMPLES,
        "recorded_trials": 2 * (WARMUPS + SAMPLES),
        "all_paired_outputs_match": true,
        "metric": "whole_request_performance_official_latency_over_own_fxb_latency",
        "analysis": "paired log-ratio Student t, df=99, two-sided 95% CI; Bartlett HAC lag 5 standard-error floor",
        "verdict_rule": "CI lower >= 1: own superiority; CI includes 1: equal within measurement error; CI upper < 1: own inferiority",
        "degrees_of_freedom": 99,
        "t_critical_95": T_975_DF99,
        "t_statistic": if se > 0.0 { Some(mean / se) } else { None },
        "difference_significant_at_95_ci": significantly_different,
        "classical_standard_error_log_ratio": classical_se,
        "hac_standard_error_log_ratio": hac_se,
        "used_standard_error_log_ratio": se,
        "geometric_mean_ratio": ratio,
        "confidence_95_ratio": [lower, upper],
        "equivalent_at_95_ci": equivalent,
        "verdict": verdict,
        "official_mean_ms": official_ms.iter().sum::<f64>() / count,
        "own_fxb_mean_ms": own_ms.iter().sum::<f64>() / count,
        "request_sha256": request_sha,
        "source_csv": "experiment_rows.csv",
        "source_csv_sha256": csv_sha,
    })
}

fn await_ready(url: &str, wait_s: u64) -> Result<(), String> {
    let origin = url.split_once("://").ok_or("URL requires http:// or https://")?;
    if origin.0 != "http" && origin.0 != "https" { return Err(String::from("HTTP URL required")); }
    let host = origin.1.split('/').next().ok_or("URL host required")?;
    if host.is_empty() { return Err(String::from("URL host required")); }
    let models = format!("{}://{host}/v1/models", origin.0);
    let deadline = Instant::now() + Duration::from_secs(wait_s);
    loop {
        let output = Command::new("curl")
            .args(["--noproxy", "*", "--silent", "--show-error", "--max-time", "5",
                   "--output", "/dev/null", "--write-out", "%{http_code}", &models])
            .output().map_err(|error| format!("launch readiness curl: {error}"))?;
        if output.status.success() && output.stdout == b"200" { return Ok(()); }
        if Instant::now() >= deadline {
            return Err(format!("service readiness deadline at {models}"));
        }
        thread::sleep(Duration::from_millis(250));
    }
}

fn validate_request(request: &Value) -> Result<(), String> {
    if !request.is_object() || request["model"].as_str().unwrap_or_default().is_empty()
        || request["temperature"].as_f64() != Some(0.0)
        || request["return_token_ids"].as_bool() != Some(true)
        || request["max_tokens"].as_u64().unwrap_or(0) == 0
        || (request["messages"].as_array().is_none() && request["prompt"].is_null())
    {
        return Err(String::from(
            "request requires model, messages or prompt, max_tokens>0, temperature=0, return_token_ids=true",
        ));
    }
    Ok(())
}

fn parse_args() -> Result<Args, String> {
    let mut official_url = None;
    let mut own_url = None;
    let mut request_path = None;
    let mut output_dir = None;
    let mut timeout_s = 120;
    let mut readiness_s = 120;
    let mut arguments = env::args().skip(1);
    while let Some(flag) = arguments.next() {
        let value = arguments.next().ok_or_else(usage)?;
        match flag.as_str() {
            "--official-url" => official_url = Some(value),
            "--own-url" => own_url = Some(value),
            "--request" => request_path = Some(PathBuf::from(value)),
            "--output-dir" => output_dir = Some(PathBuf::from(value)),
            "--timeout-s" => timeout_s = value.parse().map_err(|_| usage())?,
            "--readiness-s" => readiness_s = value.parse().map_err(|_| usage())?,
            _ => return Err(usage()),
        }
    }
    if timeout_s == 0 || readiness_s == 0 {
        return Err(usage());
    }
    Ok(Args {
        official_url: official_url.ok_or_else(usage)?,
        own_url: own_url.ok_or_else(usage)?,
        request_path: request_path.ok_or_else(usage)?,
        output_dir: output_dir.ok_or_else(usage)?,
        timeout_s, readiness_s,
    })
}

fn usage() -> String {
    String::from("usage: bench --official-url URL --own-url URL --request REQUEST.json --output-dir NEW_DIR [--timeout-s 120] [--readiness-s 120]")
}

fn digest_bytes(bytes: &[u8]) -> Result<String, String> {
    let mut process = Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped())
        .spawn().map_err(|error| format!("launch sha256sum: {error}"))?;
    process.stdin.take().ok_or("sha256sum stdin missing")?.write_all(bytes)
        .map_err(|error| format!("write sha256sum: {error}"))?;
    let output = process.wait_with_output().map_err(|error| format!("sha256sum: {error}"))?;
    if !output.status.success() { return Err(String::from("sha256sum failed")); }
    let digest = String::from_utf8_lossy(&output.stdout).split_whitespace()
        .next().ok_or("sha256sum digest missing")?.to_owned();
    Ok(digest)
}

fn digest_file(path: &Path) -> Result<String, String> {
    let output = Command::new("sha256sum").arg(path).output()
        .map_err(|error| format!("hash {}: {error}", path.display()))?;
    if !output.status.success() { return Err(format!("hash {} failed", path.display())); }
    Ok(String::from_utf8_lossy(&output.stdout).split_whitespace()
        .next().ok_or("sha256sum digest missing")?.to_owned())
}

fn write_json(path: &Path, value: &Value) -> Result<(), String> {
    let mut bytes = serde_json::to_vec_pretty(value).map_err(|error| error.to_string())?;
    bytes.push(b'\n');
    fs::write(path, bytes).map_err(|error| format!("write {}: {error}", path.display()))
}

fn csv_line(file: &mut File, values: &[String]) -> Result<(), String> {
    for (index, value) in values.iter().enumerate() {
        if index > 0 { file.write_all(b",").map_err(io_error)?; }
        if value.contains([',', '"', '\n', '\r']) {
            file.write_all(b"\"").map_err(io_error)?;
            file.write_all(value.replace('"', "\"\"").as_bytes()).map_err(io_error)?;
            file.write_all(b"\"").map_err(io_error)?;
        } else {
            file.write_all(value.as_bytes()).map_err(io_error)?;
        }
    }
    file.write_all(b"\n").map_err(io_error)?;
    file.flush().map_err(io_error)
}

fn io_error(error: io::Error) -> String { format!("write CSV: {error}") }

fn unix_ms() -> u128 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis()
}
