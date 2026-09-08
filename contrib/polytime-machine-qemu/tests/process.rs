#![cfg(target_os = "linux")]

use std::{
    ffi::CString,
    os::unix::ffi::OsStrExt,
    thread,
    time::{Duration, Instant},
};

use polytime_machine_qemu::{Command, Limits, Status};
use wasm_direct_core::error::ErrorKind;

fn command(executable: &str) -> Command {
    Command {
        executable: CString::new(executable).unwrap(),
        arguments: Vec::new(),
        environment: Vec::new(),
        input: Vec::new(),
        limits: Limits::default(),
    }
}

#[test]
fn arguments_environment_and_exit_status_survive_the_process_boundary() {
    let mut request = command("/bin/sh");
    request.arguments = [
        "-c",
        "printf '%s:%s' \"$VALUE\" \"$1\"; printf 'diagnostic' >&2; exit 37",
        "guest",
        "space ; $ untouched",
    ]
    .into_iter()
    .map(|value| CString::new(value).unwrap())
    .collect();
    request.environment = vec![CString::new("VALUE=literal ; value").unwrap()];
    let output = request.run().unwrap();
    assert_eq!(output.status, Status::Exited(37));
    assert_eq!(output.stdout, b"literal ; value:space ; $ untouched");
    assert_eq!(output.stderr, b"diagnostic");
}

#[test]
fn input_and_both_output_streams_cannot_deadlock_on_pipe_capacity() {
    let mut request = command("/bin/cat");
    request.input = vec![0x5a; 2 * 1024 * 1024];
    request.limits.output_bytes = request.input.len();
    let output = request.run().unwrap();
    assert!(output.status.success());
    assert_eq!(output.stdout, request.input);
    assert!(output.stderr.is_empty());
}

#[test]
fn missing_executable_is_distinct_from_guest_exit_127() {
    let error = command("/no/polytime-qemu-executable-here")
        .run()
        .unwrap_err();
    assert_eq!(error.kind(), &ErrorKind::NotFound);
    let mut request = command("/bin/sh");
    request.arguments = [c"-c", c"exit 127"].map(CString::from).into();
    assert_eq!(request.run().unwrap().status, Status::Exited(127));
}

#[test]
fn deadline_stops_the_child_and_retains_its_output() {
    let mut request = command("/bin/sh");
    request.arguments = [c"-c", c"printf begun; exec /bin/sleep 60"]
        .map(CString::from)
        .into();
    request.limits.timeout = Duration::from_millis(30);
    let started = Instant::now();
    let output = request.run().unwrap();
    assert_eq!(output.status, Status::TimedOut);
    assert_eq!(output.stdout, b"begun");
    assert!(started.elapsed() < Duration::from_secs(2));
}

#[test]
fn normal_completion_stops_remaining_process_group_members() {
    let directory = tempfile::tempdir().unwrap();
    let marker = directory.path().join("escaped-child");
    let marker = CString::new(marker.as_os_str().as_bytes()).unwrap();
    let mut request = command("/bin/sh");
    request.arguments = [
        CString::from(c"-c"),
        CString::from(c"(/bin/sleep 0.1; /usr/bin/touch \"$1\") & exit 0"),
        CString::from(c"guest"),
        marker.clone(),
    ]
    .into();
    assert!(request.run().unwrap().status.success());
    thread::sleep(Duration::from_millis(250));
    assert!(!std::path::Path::new(marker.to_str().unwrap()).exists());
}

#[test]
fn an_excessive_output_stops_execution_and_is_truncated() {
    let mut request = command("/usr/bin/head");
    request.arguments =
        [c"-c", c"1048576", c"/dev/zero"].map(CString::from).into();
    request.limits.output_bytes = 4096;
    let output = request.run().unwrap();
    assert_eq!(output.status, Status::OutputLimit);
    assert_eq!(output.stdout, vec![0; 4096]);
}

#[test]
fn a_signal_is_distinct_from_an_exit_code() {
    let mut request = command("/bin/sh");
    request.arguments = [c"-c", c"kill -TERM $$"].map(CString::from).into();
    assert_eq!(request.run().unwrap().status, Status::Signaled(15));
}

#[test]
fn relative_executable_and_malformed_environment_are_rejected() {
    assert_eq!(
        command("sh").run().unwrap_err().kind(),
        &ErrorKind::InvalidInput
    );
    let mut request = command("/bin/true");
    request.environment = vec![CString::from(c"=value")];
    assert_eq!(request.run().unwrap_err().kind(), &ErrorKind::InvalidInput);
}
