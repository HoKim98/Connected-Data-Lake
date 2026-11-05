//! The RNGD class writer and the PE-cluster selection of a leased card.
//!
//! [`rngd_class`] writes the accelerator class polylogy schedules RNGD cards
//! by: the PCI identity, the management
//! device attributes, the own module with the kernel release it builds for,
//! the `rngd` runtime target, the peer-group limit of the own module and
//! the record attributes it publishes. polylogy decides and performs every
//! hardware change: a plan places the work, its deployment holds the cards
//! ([`super::backend`]), the lease ledger resets each function while the
//! own module is absent, loads the own module with automatic probing
//! paused, binds exactly the leased functions and waits for their
//! management devices, and the release unloads the module the lease loaded
//! and returns every function to its previous binding. [`select_mask`]
//! picks the lowest free PE clusters of one card.

use std::{
    fs,
    future::Future,
    io,
    path::{Path, PathBuf},
    thread,
};

use polylogy_control::{Config, Fault, Outcome};
use polylogy_graph::{
    AcceleratorClass, ExternalLock, LockProtocol, ModuleSpec, vertex::LinkState,
};

use crate::arch::furiosa::{Architecture, PCI_VENDOR_ID, rngd};
pub(crate) use crate::consts::runtime::claim::CLASS_NAME;
use crate::consts::runtime::claim::{
    MODULE_AUTHOR, MODULE_FILE, MODULE_PARAMETERS, READY_WAIT,
    RECORD_ATTRIBUTES,
};

fn fault_error(fault: &Fault) -> io::Error {
    io::Error::new(
        io::ErrorKind::from(*fault.kind()),
        fault.message().to_owned(),
    )
}

/// The hardware changes of a lease report, as `op×count` words.
pub(super) fn changes(outcomes: &[Outcome]) -> String {
    let mut counts = std::collections::BTreeMap::<String, usize>::new();
    for outcome in outcomes.iter().filter(|outcome| outcome.changed) {
        use polylogy_control::Action;
        let op = match outcome.action {
            Action::Bind { .. } => "bind",
            Action::Unbind { .. } => "unbind",
            Action::Override { .. } => "override",
            Action::Probe { .. } => "probe",
            Action::Autoprobe { .. } => "autoprobe",
            Action::Reset { .. } => "reset",
            Action::Remove { .. } => "remove",
            Action::Rescan => "rescan",
            Action::Enable { .. } => "enable",
            Action::DpcClear { .. } => "dpc-clear",
            Action::Acs { .. } => "acs",
            Action::Insmod { .. } => "insmod",
            Action::Modprobe { .. } => "modprobe",
            Action::Rmmod { .. } => "rmmod",
        }.to_owned();
        *counts.entry(op).or_default() += 1;
    }
    if counts.is_empty() {
        return String::from("no hardware change");
    }
    counts
        .into_iter()
        .map(|(op, count)| format!("{op}×{count}"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// The PCIe transfer rate of one generation, in GT/s.
fn generation_rate(generation: u8) -> f64 {
    match generation {
        0 | 1 => 2.5,
        2 => 5.0,
        3 => 8.0,
        higher => 8.0 * f64::from(1u32 << (higher - 3).min(16)),
    }
}

/// The legacy claim lock older runtimes take around their own claims.
fn legacy_lock() -> String {
    let directory = if Path::new("/run").is_dir() {
        "/run"
    } else {
        "/tmp"
    };
    format!("{directory}/polytime-rngd-claim.lock")
}

/// The RNGD accelerator class polylogy schedules by, with the own module
/// file when one is given.
pub(crate) fn rngd_class(module_file: Option<&Path>) -> AcceleratorClass {
    let (generation, width) = Architecture::Rngd.pcie_link();
    let speed = generation_rate(generation);
    AcceleratorClass {
        name: String::from(CLASS_NAME),
        vendor: PCI_VENDOR_ID,
        devices: vec![rngd::PCI_DEVICE_ID],
        cluster_width: rngd::CLUSTER_PES,
        occupancy: Some(String::from(rngd::OCCUPANCY)),
        management_class: Some(String::from(
            Architecture::Rngd.management_class(),
        )),
        management_function: Some(String::from(rngd::BUSNAME)),
        health_attribute: Some(String::from(
            Architecture::Rngd.health_attribute(),
        )),
        healthy: Some(String::from(rngd::HEALTHY)),
        module: Some(ModuleSpec {
            name: String::from(rngd::MODULE),
            file: module_file.map(|path| path.display().to_string()),
            own_parameter: Some(String::from(rngd::OWN_PARAMETER)),
            parameters: vec![String::from(MODULE_PARAMETERS)],
            // `locate_module` takes a module file of the running release alone.
            vermagic: module_file.and_then(|_| kernel_release().ok()),
        }),
        host_link: Some(LinkState {
            speed_gts: speed,
            width: u32::from(width),
            max_speed_gts: speed,
            max_width: u32::from(width),
        }),
        peer_dma: true,
        device_bytes: super::driver::DriverConfig::default().hbm_size,
        external_locks: vec![ExternalLock {
            path: legacy_lock(),
            protocol: LockProtocol::Flock,
        }],
        ready_wait_ms: u64::try_from(READY_WAIT.as_millis()).ok(),
        target: Some(String::from(super::backend::TARGET)),
        peer_group_limit: u32::try_from(super::driver::PEER_REMOTES + 1).ok(),
        record_attributes: RECORD_ATTRIBUTES
            .iter()
            .map(|attribute| String::from(*attribute))
            .collect(),
        ..AcceleratorClass::default()
    }
}

/// Runs one polylogy call on a thread of its own, over a runtime with the
/// default eDMA, with the node configuration.
pub(super) fn polylogy<T, F, Fut>(call: F) -> io::Result<T>
where
    T: Send + 'static,
    F: FnOnce(Config) -> Fut + Send + 'static,
    Fut: Future<Output = polylogy_control::Result<T>>,
{
    thread::Builder::new()
        .name(String::from("polylogy"))
        .spawn(move || {
            let mut answer = None;
            wasm_direct_core::try_block_on(async {
                answer = Some(match Config::load().await {
                    Ok(config) => call(config).await,
                    Err(fault) => Err(fault),
                });
                Ok(())
            })
            .map_err(|error| {
                io::Error::other(format!("polylogy runtime: {error}"))
            })?;
            answer
                .ok_or_else(|| {
                    io::Error::other("polylogy call answered nothing")
                })?
                .map_err(|fault| fault_error(&fault))
        })?
        .join()
        .map_err(|_| io::Error::other("polylogy call panicked"))?
}

/// The lowest free hardware clusters that satisfy the request, as a session
/// PE mask.
pub(crate) fn select_mask(held: u32, pes: u32, clusters: usize) -> Option<u8> {
    let width = rngd::CLUSTER_PES;
    let cluster_mask = (1u32 << width) - 1;
    let free = (0..pes / width)
        .map(|cluster| cluster_mask << (cluster * width))
        .filter(|mask| held & mask == 0)
        .collect::<Vec<_>>();
    let mask = (free.len() >= clusters).then(|| {
        free[..clusters]
            .iter()
            .fold(0, |mask, cluster| mask | cluster)
    })?;
    u8::try_from(mask).ok()
}

fn kernel_release() -> io::Result<String> {
    fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|text| text.trim().to_owned())
}

/// The own build output: beside the executable, then the running kernel's
/// module tree.
pub(crate) fn locate_module() -> io::Result<PathBuf> {
    let release = kernel_release()?;
    let vermagic = format!("vermagic={release} ");
    let accepts = |path: &Path| {
        fs::read(path).is_ok_and(|bytes| {
            let has = |needle: &[u8]| {
                bytes.windows(needle.len()).any(|window| window == needle)
            };
            has(MODULE_AUTHOR)
                && has(b"name=furiosa_rngd\0")
                && has(vermagic.as_bytes())
        })
    };
    let mut candidates = Vec::new();
    if let Some(directory) = std::env::current_exe()
        .ok()
        .as_deref()
        .and_then(Path::parent)
    {
        candidates.push(directory.join(MODULE_FILE));
    }
    let mut pending = vec![(Path::new("/lib/modules").join(&release), 0)];
    while let Some((directory, depth)) = pending.pop() {
        let Ok(entries) = fs::read_dir(&directory) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if entry.file_type().is_ok_and(|kind| kind.is_dir()) && depth < 6 {
                pending.push((path, depth + 1));
            } else if path.file_name().is_some_and(|name| name == MODULE_FILE) {
                candidates.push(path);
            }
        }
    }
    candidates.into_iter().find(|path| accepts(path)).ok_or_else(|| io::Error::new(io::ErrorKind::NotFound,
        format!("own {MODULE_FILE} for kernel {release} beside the executable or under /lib/modules/{release}")))
}
