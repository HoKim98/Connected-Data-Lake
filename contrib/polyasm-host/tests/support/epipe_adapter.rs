#[allow(clippy::chunks_exact_to_as_chunks, dead_code)]
#[path = "../../../demo-cxl-guest-runner/src/epipe_cxl.rs"]
mod epipe_cxl;

use std::{
    env,
    ffi::CString,
    fs,
    fs::{File, OpenOptions},
    io::{BufRead, Read, Write},
    mem::size_of,
    os::unix::process::CommandExt,
    os::{
        fd::{AsRawFd, FromRawFd, RawFd},
        unix::ffi::OsStrExt,
    },
    process::{Child, Command, ExitStatus, Stdio},
    sync::{Arc, Condvar, Mutex, mpsc},
    thread,
    time::{Duration, Instant},
};

use polyasm_host::{CorePortableHost, LinkedWorkCoreAbi, map_result};
use polyasm_runtime::{
    AutoPlacement, ExecutionScope, ModuleDigest, PolyasmWorkModule, WorkDemand,
    Workload,
    polyasm::polyasm_format::work,
    polyasm_compiler::{
        CandidateAvailabilityReason, ExecutionLane,
        environment::PlacementEnvironment, target::Target,
    },
};
use wasm_direct_core::{
    RuntimeBuilder,
    default::TryDefault,
    dylib::handle::GuestWorkHandleExt,
    epipe::{
        EPipeEntry, EPipeInterpreter, EPipeResourcePolicy, EPipeSize,
        SeqParser, builtins::NoopBuilder, clear_epipe_rejection,
        take_epipe_rejection,
    },
    error::{Error, ErrorKind},
};

use self::epipe_cxl::{
    EPipeTerminalRole, RegionsrcBuilder, clear_epipe_success_terminal,
    clear_region_capabilities, register_region_capability,
    take_epipe_success_terminal,
};

const DEFAULT_CAPABILITY: u64 = 23;
const DEFAULT_CHUNK_BYTES: u64 = 512;
const DEFAULT_EXPECTED_BYTES: u64 = 4096;
const DEFAULT_REGION_BYTES: u64 = 1024 * 1024;
const DEFAULT_RING_CAPACITY: u64 = 8;
const DEFAULT_TIMEOUT_MS: u64 = 10_000;
const LANDLOCK_ACCESS_FS_WRITE_FILE: u64 = 1 << 1;
const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;
const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;
const LANDLOCK_RULE_SHA256: &str =
    "9f876b70d54aeb94025599650f90ee799b1b40d007cd551210c6b6b04480200e";
const PROFILE_F_GETFD: i32 = 1;
const PROFILE_F_GETFL: i32 = 3;
const PROFILE_F_SETFD: i32 = 2;
const PROFILE_FD_CLOEXEC: i32 = 1;
const PROFILE_O_ACCMODE: i32 = 3;
const PROFILE_O_CLOEXEC: i32 = 0o2_000_000;
const PROFILE_O_PATH: i32 = 0o10_000_000;
const PROFILE_O_RDWR: i32 = 2;
const PROFILE_O_WRONLY: i32 = 1;
const PROFILE_PR_SET_NO_NEW_PRIVS: i32 = 38;
const PROFILE_SYS_LANDLOCK_ADD_RULE: isize = 445;
const PROFILE_SYS_LANDLOCK_CREATE_RULESET: isize = 444;
const PROFILE_SYS_LANDLOCK_RESTRICT_SELF: isize = 446;

unsafe extern "C" {
    fn fcntl(fd: i32, command: i32, ...) -> i32;
    fn geteuid() -> u32;
    fn kill(pid: i32, signal: i32) -> i32;
    fn open(path: *const i8, flags: i32, ...) -> i32;
    fn prctl(option: i32, ...) -> i32;
    fn syscall(number: isize, ...) -> isize;
    fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
}

unsafe fn profile_fcntl(fd: i32, command: i32, argument: i32) -> i32 {
    unsafe { fcntl(fd, command, argument) }
}

unsafe fn profile_geteuid() -> u32 {
    unsafe { geteuid() }
}

unsafe fn profile_open(path: *const i8, flags: i32) -> i32 {
    unsafe { open(path, flags) }
}

unsafe fn profile_prctl(
    option: i32,
    first: usize,
    second: usize,
    third: usize,
    fourth: usize,
) -> i32 {
    unsafe { prctl(option, first, second, third, fourth) }
}

unsafe fn profile_syscall(
    number: isize,
    first: isize,
    second: isize,
    third: isize,
    fourth: isize,
) -> isize {
    unsafe { syscall(number, first, second, third, fourth) }
}

const EPIPE_CONSUME_WORK_ID: u32 = work::compiler_id("epipe", "consume");

#[path = "epipe_adapter/clock.rs"]
mod clock;
#[path = "epipe_adapter/diagnostic.rs"]
mod diagnostic;
#[path = "epipe_adapter/futex.rs"]
mod futex;
#[path = "epipe_adapter/guest.rs"]
mod guest;
#[path = "epipe_adapter/profile.rs"]
mod profile;
#[path = "epipe_adapter/qualification.rs"]
mod qualification;

use self::clock::run_dynstat_clock;
use self::diagnostic::{run_diagnostic, run_futex_control};
use self::futex::run_futex_supervisor;
use self::profile::run_profile_supervisor;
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
                std::process::exit(2);
            }
        },
        Ok("futex-supervisor") => match run_futex_supervisor() {
            Ok(()) => {}
            Err(error) => {
                eprintln!("POLYASM_EPIPE_FUTEX_ERROR v=1 error={error}");
                std::process::exit(2);
            }
        },
        Ok("futex-control") => run_futex_control(),
        Ok("lane-qualification") => match run_lane_qualifications() {
            Ok(()) => {}
            Err(error) => {
                eprintln!(
                    "POLYASM_EPIPE_LANE_QUALIFICATION_ERROR v=1 error={error}"
                );
                std::process::exit(2);
            }
        },
        Ok("profile-supervisor") => match run_profile_supervisor() {
            Ok(()) => {}
            Err(error) => {
                eprintln!("POLYASM_EPIPE_PROFILE_ERROR v=1 error={error}");
                std::process::exit(2);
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

fn optional_environment_usize(name: &str) -> Option<usize> {
    optional_environment_u64(name).map(|value| {
        usize::try_from(value)
            .unwrap_or_else(|_| panic!("{name} exceeds host usize"))
    })
}

fn required_environment(name: &str) -> String {
    match env::var(name) {
        Ok(value) if !value.is_empty() => value,
        Ok(_) => panic!("{name} must not be empty"),
        Err(error) => panic!("{name} is required: {error}"),
    }
}

fn required_path(name: &str) -> std::path::PathBuf {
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
fn host_identity() -> Result<ModuleDigest, Error> {
    let executable = env::current_exe().map_err(|_| invalid_input())?;
    let bytes = fs::read(executable).map_err(|_| invalid_input())?;
    let host = ModuleDigest::from_bytes(&bytes);
    (host != ModuleDigest::ZERO)
        .then_some(host)
        .ok_or_else(invalid_input)
}

fn host_placement_environment(
    workload: Workload,
) -> Result<PlacementEnvironment, Error> {
    let mut placement = map_result(AutoPlacement::local(workload))?;
    placement.environment_mut().host_identity = Some(host_identity()?);
    Ok(placement.environment().clone())
}
