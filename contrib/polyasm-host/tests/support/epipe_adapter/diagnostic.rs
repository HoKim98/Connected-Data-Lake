use std::{
    fs::File,
    mem::size_of,
    os::fd::AsRawFd,
    sync::{Arc, Condvar, Mutex, mpsc},
    thread,
    time::Duration,
};

use wasm_direct_core::epipe::{
    EPipeEntry, EPipeInterpreter, EPipeResourcePolicy, EPipeSize, SeqParser,
    builtins::NoopBuilder, clear_epipe_rejection, take_epipe_rejection,
};

use demo_cxl_guest_runner::epipe_cxl::{
    RegionsrcBuilder, clear_region_capabilities, register_region_capability,
};

use super::{
    DEFAULT_CAPABILITY, DEFAULT_REGION_BYTES, DEFAULT_TIMEOUT_MS,
    environment_u64, optional_environment_u64, required_environment,
    required_path,
};

pub(super) fn run_diagnostic() {
    let case = required_environment("POLYASM_EPIPE_DIAGNOSTIC_CASE");
    let command = required_environment("POLYASM_EPIPE_DIAGNOSTIC_COMMAND");
    let expected_kind =
        required_environment("POLYASM_EPIPE_EXPECTED_ERROR_KIND");
    let expected_reason =
        required_environment("POLYASM_EPIPE_EXPECTED_REJECTION_REASON");
    let expected_stage =
        required_environment("POLYASM_EPIPE_EXPECTED_REJECTION_STAGE");
    let capability =
        environment_u64("POLYASM_EPIPE_CAPABILITY", DEFAULT_CAPABILITY);
    let region_bytes =
        environment_u64("POLYASM_EPIPE_REGION_BYTES", DEFAULT_REGION_BYTES);
    let max_wait_ms =
        environment_u64("POLYASM_EPIPE_TIMEOUT_MS", DEFAULT_TIMEOUT_MS);
    let region_path = required_path("POLYASM_EPIPE_REGION");
    let region = File::options()
        .read(true)
        .write(true)
        .open(region_path)
        .unwrap();

    clear_epipe_rejection();
    clear_region_capabilities();
    register_region_capability(
        capability,
        region.as_raw_fd(),
        0,
        region_bytes,
        max_wait_ms,
    )
    .unwrap();

    let mut interpreter = EPipeInterpreter::<EPipeSize>::try_empty().unwrap();
    interpreter.set_resource_policy(diagnostic_policy(&command));
    interpreter.register(RegionsrcBuilder::default());
    interpreter.register(NoopBuilder::default());
    let error = match interpreter.eval(&command) {
        Ok(_) => panic!("diagnostic case {case:?} was unexpectedly admitted"),
        Err(error) => error,
    };
    clear_region_capabilities();
    let rejection = take_epipe_rejection().unwrap_or_else(|| {
        panic!("diagnostic case {case:?} had no typed rejection")
    });
    let observed_kind = format!("{:?}", error.kind());
    assert_eq!(observed_kind, expected_kind, "diagnostic case {case:?}");
    assert_eq!(
        rejection.reason(),
        expected_reason,
        "diagnostic case {case:?}"
    );
    assert_eq!(
        rejection.stage(),
        expected_stage,
        "diagnostic case {case:?}"
    );
    assert!(take_epipe_rejection().is_none());
    eprintln!(
        "POLYASM_EPIPE_REJECTION v=1 case={case} kind={observed_kind} \
         reason={} stage={} producer_started=false payload_completed=false \
         terminal=rejected",
        rejection.reason(),
        rejection.stage(),
    );
    eprintln!("Error: Error {{ kind: {observed_kind} }}");
    ::std::process::exit(2);
}

fn diagnostic_policy(command: &str) -> EPipeResourcePolicy {
    let parsed_nodes = SeqParser::new()
        .parse(command)
        .map_or_else(|_| command.len().max(1), |plans| plans.len());
    let graph_nodes = parsed_nodes.max(1);
    let graph_edges = graph_nodes.checked_mul(2).unwrap();
    let queue_entries = graph_nodes
        .checked_add(1)
        .and_then(usize::checked_next_power_of_two)
        .unwrap();
    let queue_bytes = queue_entries
        .checked_mul(size_of::<EPipeEntry>())
        .and_then(|bytes| bytes.checked_mul(3))
        .unwrap();
    let mut policy = EPipeResourcePolicy::compatibility()
        .with_max_command_bytes(command.len())
        .with_max_parsed_nodes(parsed_nodes)
        .with_max_graph_nodes(graph_nodes)
        .with_max_graph_edges(graph_edges)
        .with_max_buffer_pools(graph_nodes)
        .with_max_queue_entries(queue_entries)
        .with_max_queue_allocation_bytes(queue_bytes);
    if let Some(value) =
        optional_environment_usize("POLYASM_EPIPE_MAX_COMMAND_BYTES")
    {
        policy = policy.with_max_command_bytes(value);
    }
    if let Some(value) =
        optional_environment_usize("POLYASM_EPIPE_MAX_PARSED_NODES")
    {
        policy = policy.with_max_parsed_nodes(value);
    }
    if let Some(value) =
        optional_environment_usize("POLYASM_EPIPE_MAX_QUEUE_ENTRIES")
    {
        policy = policy.with_max_queue_entries(value);
    }
    policy
}

pub(super) fn run_futex_control() {
    let state = Arc::new((Mutex::new(false), Condvar::new()));
    let waiter = Arc::clone(&state);
    let (ready_sender, ready_receiver) = mpsc::sync_channel(0);
    let thread = thread::spawn(move || {
        let (lock, condition) = &*waiter;
        let mut released = lock.lock().unwrap();
        ready_sender.send(()).unwrap();
        while !*released {
            released = condition.wait(released).unwrap();
        }
    });
    ready_receiver.recv().unwrap();
    thread::sleep(Duration::from_millis(10));
    let (lock, condition) = &*state;
    let mut released = lock.lock().unwrap();
    *released = true;
    condition.notify_one();
    drop(released);
    thread.join().unwrap();
    println!(
        "POLYASM_EPIPE_FUTEX_CONTROL v=1 wait_required=true terminal=success"
    );
}

fn optional_environment_usize(name: &str) -> Option<usize> {
    optional_environment_u64(name).map(|value| {
        usize::try_from(value)
            .unwrap_or_else(|_| panic!("{name} exceeds host usize"))
    })
}
