use std::env;

use polyasm_runtime::ModuleId;
use wasm_direct_core::error::{Error, ErrorKind};

const DEFAULT_CAPABILITY: u64 = 23;
const DEFAULT_REGION_BYTES: u64 = 1024 * 1024;
const DEFAULT_TIMEOUT_MS: u64 = 10_000;

// Dynstat trial clock
mod clock;
use self::clock::run_dynstat_clock;

// Rejection diagnostics
mod diagnostic;
use self::diagnostic::{run_diagnostic, run_futex_control};

// Futex peer supervision
mod futex;
use self::futex::run_futex_supervisor;

// Unchanged ePipe guest
mod guest;

// Sandbox profile supervision
mod profile;
use self::profile::run_profile_supervisor;

// Execution-lane qualification
mod qualification;
use self::qualification::run_lane_qualifications;

pub fn run() {
    guest::run();
}

pub fn run_exact() {
    match env::var("POLYASM_EPIPE_EXACT_MODE").as_deref() {
        Ok("diagnostic") => run_diagnostic(),
        Ok("dynstat-clock") => match run_dynstat_clock() {
            Ok(()) => {}
            Err(error) => {
                eprintln!("POLYASM_EPIPE_DYNSTAT_ERROR v=1 error={error}");
                ::std::process::exit(2);
            }
        },
        Ok("futex-supervisor") => match run_futex_supervisor() {
            Ok(()) => {}
            Err(error) => {
                eprintln!("POLYASM_EPIPE_FUTEX_ERROR v=1 error={error}");
                ::std::process::exit(2);
            }
        },
        Ok("futex-control") => run_futex_control(),
        Ok("lane-qualification") => match run_lane_qualifications() {
            Ok(()) => {}
            Err(error) => {
                eprintln!(
                    "POLYASM_EPIPE_LANE_QUALIFICATION_ERROR v=1 error={error}"
                );
                ::std::process::exit(2);
            }
        },
        Ok("profile-supervisor") => match run_profile_supervisor() {
            Ok(()) => {}
            Err(error) => {
                eprintln!("POLYASM_EPIPE_PROFILE_ERROR v=1 error={error}");
                ::std::process::exit(2);
            }
        },
        Ok("consume") | Err(env::VarError::NotPresent) => run(),
        Ok(mode) => panic!(
            "POLYASM_EPIPE_EXACT_MODE must be consume, diagnostic, \
             dynstat-clock, futex-control, futex-supervisor, \
             lane-qualification, or profile-supervisor, got {mode:?}"
        ),
        Err(error) => panic!("POLYASM_EPIPE_EXACT_MODE is invalid: {error}"),
    }
}

fn environment_u64(name: &str, default: u64) -> u64 {
    optional_environment_u64(name).unwrap_or(default)
}

fn optional_environment_u64(name: &str) -> Option<u64> {
    match env::var(name) {
        Ok(value) => {
            let parsed = value
                .parse::<u64>()
                .unwrap_or_else(|error| panic!("{name} is not a u64: {error}"));
            assert_eq!(
                value,
                parsed.to_string(),
                "{name} must use canonical unsigned decimal syntax"
            );
            Some(parsed)
        }
        Err(env::VarError::NotPresent) => None,
        Err(error) => panic!("{name} is invalid: {error}"),
    }
}

fn required_environment(name: &str) -> String {
    match env::var(name) {
        Ok(value) if !value.is_empty() => value,
        Ok(_) => panic!("{name} must not be empty"),
        Err(error) => panic!("{name} is required: {error}"),
    }
}

fn required_path(name: &str) -> ::std::path::PathBuf {
    env::var_os(name).map(Into::into).unwrap_or_else(|| {
        panic!("{name} is required for the unchanged ePipe guest gate")
    })
}

const fn invalid_input() -> Error {
    Error::from_kind(ErrorKind::InvalidInput)
}

/// Binds this adapter process as the host every region cost is measured on.
///
/// A `RegionTelemetryIdentity` exists only for a named host, so without this
/// the ePipe guest's own regions cannot be observed by any collector and each
/// one keeps the reference-only internal-Wasm candidate.
fn host_identity() -> Result<ModuleId, Error> {
    let executable = env::current_exe().map_err(|_| invalid_input())?;
    let name = executable
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(invalid_input)?;
    let host = ModuleId::new(name).ok_or_else(invalid_input)?;
    (host != ModuleId::NONE)
        .then_some(host)
        .ok_or_else(invalid_input)
}
