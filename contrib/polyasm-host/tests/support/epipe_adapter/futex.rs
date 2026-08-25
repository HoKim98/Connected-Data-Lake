use std::{
    env, fs,
    process::Command,
    time::{Duration, Instant},
};

use super::guest::GuestArguments;
use super::profile::{
    current_process_group, descendant_identities, enable_child_subreaper,
    process_group_identities, profile_cpu_set, reap_adopted_children,
    spawn_inherited_child, terminate_child, terminate_descendants,
    wait_child_until,
};
use super::required_path;

pub(super) fn run_futex_supervisor() -> Result<(), String> {
    enable_child_subreaper()?;
    let runner = required_path("POLYASM_EPIPE_RUNNER");
    let input = required_path("POLYASM_EPIPE_INPUT");
    let module = required_path("POLYASM_EPIPE_GUEST_MODULE");
    let region = required_path("POLYASM_EPIPE_REGION");
    for (label, path) in [
        ("runner", &runner),
        ("input", &input),
        ("module", &module),
        ("region", &region),
    ] {
        let metadata = fs::symlink_metadata(path)
            .map_err(|error| format!("inspect futex {label}: {error}"))?;
        if !metadata.file_type().is_file() || metadata.file_type().is_symlink()
        {
            return Err(format!("futex {label} is not a regular file"));
        }
    }
    let producer_cpus = profile_cpu_set("POLYASM_EPIPE_PRODUCER_CPUS")?;
    let consumer_cpus = profile_cpu_set("POLYASM_EPIPE_CONSUMER_CPUS")?;
    let arguments = GuestArguments::from_environment();
    let deadline = Instant::now()
        .checked_add(Duration::from_millis(arguments.timeout_ms))
        .ok_or_else(|| String::from("futex peer deadline overflow"))?;
    let group = current_process_group(::std::process::id())?;
    if group <= 0 {
        return Err(String::from("futex process group is not positive"));
    }
    let baseline_group = process_group_identities(group)?;
    let baseline_descendants = descendant_identities(::std::process::id())?;
    if !baseline_descendants.is_empty() {
        return Err(format!(
            "futex supervisor began with descendants: {baseline_descendants:?}"
        ));
    }
    let geometry = [
        "--path".to_owned(),
        region.display().to_string(),
        "--size".to_owned(),
        arguments.region_bytes.to_string(),
        "--chunk-size".to_owned(),
        arguments.chunk_bytes.to_string(),
        "--ring-capacity".to_owned(),
        arguments.ring_capacity.to_string(),
        "--pool-min-chunks".to_owned(),
        arguments.pool_min_chunks.to_string(),
        "--timeout-ms".to_owned(),
        arguments.timeout_ms.to_string(),
        "--fold".to_owned(),
        arguments.fold.to_owned(),
    ];
    let mut producer_command = Command::new(&runner);
    producer_command
        .arg("produce")
        .arg("--input")
        .arg(&input)
        .args(&geometry);
    let mut producer = spawn_inherited_child(
        &mut producer_command,
        producer_cpus,
        "futex producer",
    )?;
    let executable = env::current_exe()
        .map_err(|error| format!("locate futex adapter: {error}"))?;
    let mut consumer_command = Command::new(executable);
    consumer_command.env("POLYASM_EPIPE_EXACT_MODE", "consume");
    let mut consumer = match spawn_inherited_child(
        &mut consumer_command,
        consumer_cpus,
        "futex consumer",
    ) {
        Ok(consumer) => consumer,
        Err(error) => {
            terminate_child(&mut producer, "futex producer")?;
            terminate_descendants(
                ::std::process::id(),
                Duration::from_secs(1),
            )?;
            return Err(error);
        }
    };
    if current_process_group(producer.id())? != group
        || current_process_group(consumer.id())? != group
    {
        terminate_child(&mut consumer, "futex consumer")?;
        terminate_child(&mut producer, "futex producer")?;
        terminate_descendants(::std::process::id(), Duration::from_secs(1))?;
        return Err(String::from(
            "futex supervisor and both peers do not share one process group",
        ));
    }
    let consumer_status =
        match wait_child_until(&mut consumer, deadline, "futex consumer") {
            Ok(status) => status,
            Err(error) => {
                terminate_child(&mut producer, "futex producer")?;
                terminate_descendants(
                    ::std::process::id(),
                    Duration::from_secs(1),
                )?;
                return Err(error);
            }
        };
    if !consumer_status.success() {
        terminate_child(&mut producer, "futex producer")?;
        terminate_descendants(::std::process::id(), Duration::from_secs(1))?;
        return Err(format!("futex consumer failed: {consumer_status}"));
    }
    let producer_status =
        match wait_child_until(&mut producer, deadline, "futex producer") {
            Ok(status) => status,
            Err(error) => {
                terminate_descendants(
                    ::std::process::id(),
                    Duration::from_secs(1),
                )?;
                return Err(error);
            }
        };
    if !producer_status.success() {
        terminate_descendants(::std::process::id(), Duration::from_secs(1))?;
        return Err(format!("futex producer failed: {producer_status}"));
    }
    reap_adopted_children()?;
    let final_group = process_group_identities(group)?;
    let final_descendants = descendant_identities(::std::process::id())?;
    if final_group != baseline_group || !final_descendants.is_empty() {
        return Err(format!(
            "futex process tree leaked or reused identities: baseline={baseline_group:?} final={final_group:?} descendants={final_descendants:?}"
        ));
    }
    println!(
        "POLYASM_EPIPE_FUTEX_PAIR v=1 producer_pid={} consumer_pid={} \
         process_group={group} producer_status=0 consumer_status=0 \
         terminal=success",
        producer.id(),
        consumer.id(),
    );
    Ok(())
}
