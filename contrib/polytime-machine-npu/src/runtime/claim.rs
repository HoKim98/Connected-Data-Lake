//! Runtime claim of RNGD cards through a polylogy lease.
//!
//! polylogy decides and performs every hardware change. The graph of this
//! machine places the demand and ranks the cards in ring order; the lease
//! ledger grants them, resets each function while the own module is absent,
//! loads the own module with automatic probing paused, binds exactly the
//! leased functions and waits for their management devices. Dropping the
//! claim releases the lease, which unloads the module the lease loaded and
//! returns every function to its previous binding.
//!
//! This module reads sysfs alone: the management index of each leased
//! function and the occupancy of its processing elements, which select the
//! PE clusters a session drives.

use std::{
    fs,
    future::Future,
    io,
    path::{Path, PathBuf},
    sync::Arc,
    thread,
    time::{Duration, Instant},
};

use polylogy_control::{Config, Fault, Ledger, Outcome, Request, attr};
use polylogy_graph::{
    AcceleratorClass, Calibration, Demand, ExternalLock, Lease, LeaseMode, LockProtocol,
    ModuleSpec, Placement, Workload, vertex::LinkState,
};
use wasm_direct_core::{default::TryDefault, edma::EDMAKind};

use super::{driver::{DriverConfig, RngdSession}, edf::{EdfProgram, PublicPort}};
use crate::{arch::furiosa::{Architecture, PCI_VENDOR_ID, rngd}, pci::Address};

/// The resource name of the class.
pub const CLASS_NAME: &str = "furiosa.ai/rngd";
const MODULE_FILE: &str = "furiosa_rngd.ko";
const MODULE_AUTHOR: &[u8] = b"author=Connected Data Lake\0";
/// A resident EDF task holds its PE for as long as its bucket's work takes:
/// the long-context attention buckets run for minutes on the PE cores, so
/// the module's per-request deadline is one hour.
const MODULE_PARAMETERS: &str = "ipc_timeout_ms=3600000";
const READY_WAIT: Duration = Duration::from_secs(60);

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}

fn refusal(fault: &Fault) -> io::Error {
    io::Error::new(io::ErrorKind::from(*fault.kind()), fault.message().to_owned())
}

/// The hardware changes of a lease report, as `op×count` words.
fn changes(outcomes: &[Outcome]) -> String {
    let mut counts = std::collections::BTreeMap::<String, usize>::new();
    for outcome in outcomes.iter().filter(|outcome| outcome.changed) {
        let op = serde_json::to_value(&outcome.action).ok()
            .and_then(|value| value.get("op").and_then(|op| op.as_str()).map(str::to_owned))
            .unwrap_or_default();
        *counts.entry(op).or_default() += 1;
    }
    if counts.is_empty() { return String::from("no hardware change"); }
    counts.into_iter().map(|(op, count)| format!("{op}×{count}")).collect::<Vec<_>>().join(" ")
}

/// The placement an EDF program set asks for, read from its own header.
#[derive(Clone, Copy, Debug)]
pub struct ClaimRequest {
    pub chips: usize,
    pub clusters_per_chip: usize,
}

/// One leased PCI function, its driver index and PE selection.
#[derive(Debug)]
pub struct ClaimedFunction {
    pub address: Address,
    pub chip: u32,
    pub pe_mask: u8,
}

/// Cards this process holds through one polylogy lease; `Drop` releases it.
#[derive(Debug)]
pub struct DeviceClaim {
    devfs: PathBuf,
    lease: Lease,
    functions: Vec<ClaimedFunction>,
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
    let directory = if Path::new("/run").is_dir() { "/run" } else { "/tmp" };
    format!("{directory}/polytime-rngd-claim.lock")
}

/// The RNGD accelerator class polylogy schedules by, with the own module
/// file when one is given.
pub fn rngd_class(module_file: Option<&Path>) -> AcceleratorClass {
    let (generation, width) = Architecture::Rngd.pcie_link();
    let speed = generation_rate(generation);
    AcceleratorClass {
        name: String::from(CLASS_NAME),
        vendor: PCI_VENDOR_ID,
        devices: vec![rngd::PCI_DEVICE_ID],
        cluster_width: rngd::CLUSTER_PES,
        occupancy: Some(String::from(rngd::OCCUPANCY)),
        management_class: Some(String::from(Architecture::Rngd.management_class())),
        management_function: Some(String::from(rngd::BUSNAME)),
        health_attribute: Some(String::from(Architecture::Rngd.health_attribute())),
        healthy: Some(String::from(rngd::HEALTHY)),
        module: Some(ModuleSpec {
            name: String::from(rngd::MODULE),
            file: module_file.map(|path| path.display().to_string()),
            own_parameter: Some(String::from(rngd::OWN_PARAMETER)),
            parameters: vec![String::from(MODULE_PARAMETERS)],
        }),
        host_link: Some(LinkState {
            speed_gts: speed,
            width: u32::from(width),
            max_speed_gts: speed,
            max_width: u32::from(width),
        }),
        peer_dma: true,
        external_locks: vec![ExternalLock { path: legacy_lock(), protocol: LockProtocol::Flock }],
        ready_wait_ms: u64::try_from(READY_WAIT.as_millis()).ok(),
        ..AcceleratorClass::default()
    }
}

/// Runs one polylogy call on a thread of its own, over a runtime with the
/// blocking eDMA, with the node configuration.
fn polylogy<T, F, Fut>(call: F) -> io::Result<T>
where
    T: Send + 'static,
    F: FnOnce(Config) -> Fut + Send + 'static,
    Fut: Future<Output = polylogy_control::Result<T>>,
{
    thread::Builder::new().name(String::from("polylogy")).spawn(move || {
        let mut builder = wasm_direct_core::RuntimeBuilder::try_default()
            .map_err(|error| io::Error::other(format!("polylogy runtime: {error}")))?;
        builder.edma.edma_kind = EDMAKind::Blocking;
        let mut answer = None;
        builder.try_block_on(async {
            answer = Some(match Config::load().await {
                Ok(config) => call(config).await,
                Err(fault) => Err(fault),
            });
            Ok(())
        }).map_err(|error| io::Error::other(format!("polylogy runtime: {error}")))?;
        answer.ok_or_else(|| io::Error::other("polylogy call answered nothing"))?
            .map_err(|fault| refusal(&fault))
    })?.join().map_err(|_| io::Error::other("polylogy call panicked"))?
}

/// The placement of one demand over the graph of this machine, with the
/// availability polylogy observes and the calibration on file.
async fn place(config: &Config, ledger: &Ledger<'_>, class: &AcceleratorClass, demand: &Demand)
    -> polylogy_control::Result<Placement>
{
    let observation = polylogy_probe::observe().await?;
    let mut graph = polylogy_probe::fragment::build(&observation);
    let leases = ledger.leases().await?;
    polylogy_probe::status(&observation, std::slice::from_ref(class), &leases, true, &mut graph).await;
    let calibration = match attr::text_opt(&config.state_path("calibration.json")).await? {
        Some(text) => serde_json::from_str(&text)?,
        None => Calibration::default(),
    };
    polylogy_graph::place(&graph, class, demand, &calibration).map_err(|error| {
        // The refusal names how polylogy reads every card of the class.
        let cards = polylogy_graph::View::new(&graph).accelerators(class).into_iter()
            .map(|(vertex, _)| format!("{} {}", vertex.pci().map_or(vertex.id.as_str(), |pci| pci.bdf.as_str()),
                vertex.availability.as_ref().and_then(|availability| serde_json::to_string(availability).ok())
                    .unwrap_or_else(|| String::from("unobserved"))))
            .collect::<Vec<_>>();
        Fault::new(*error.kind(), format!("placement of {} {} cards: {error}; cards: [{}]", demand.request,
            class.name, cards.join("; ")))
    })
}

impl DeviceClaim {
    /// Lease `request.chips` cards with `clusters_per_chip` free PE clusters each.
    pub fn acquire(request: ClaimRequest) -> io::Result<Arc<Self>> {
        Self::acquire_for(request, Workload::default())
    }

    /// Lease `request.chips` cards placed by the graph of this machine for
    /// one step of `workload`, in the ring order of the placement.
    pub fn acquire_for(request: ClaimRequest, workload: Workload) -> io::Result<Arc<Self>> {
        if request.chips == 0 || request.clusters_per_chip == 0 {
            return Err(invalid(format!("RNGD claim geometry {request:?}")));
        }
        let chips = u32::try_from(request.chips).map_err(|_| invalid("RNGD card count"))?;
        let class = rngd_class(locate_module().ok().as_deref());
        let holder = std::env::current_exe().ok().and_then(|path| path.file_name()
            .map(|name| name.to_string_lossy().into_owned())).unwrap_or_else(|| String::from("polytime"));
        let pid = std::process::id();
        let demand = Demand {
            class: class.name.clone(),
            request: chips,
            limit: Some(chips),
            mode: LeaseMode::Host,
            workload,
            ..Demand::default()
        };
        let call_class = class.clone();
        let (devfs, lease) = polylogy(move |config| async move {
            let ledger = Ledger::new(&config);
            ledger.install_class(&call_class).await?;
            let placement = place(&config, &ledger, &call_class, &demand).await?;
            let request = Request {
                demand,
                holder: format!("{holder} {pid}"),
                pid: Some(pid),
                placement: Some(placement),
                ..Request::default()
            };
            let report = ledger.acquire(&request).await?;
            eprintln!("polylogy lease {}: {}", report.lease.id, changes(&report.outcomes));
            Ok((config.devfs.clone(), report.lease))
        })?;
        let mut claim = Self { devfs: PathBuf::from(devfs).join("rngd"), lease, functions: Vec::new() };
        if let Err(error) = claim.select(request) {
            return Err(match claim.release() {
                Ok(()) => error,
                Err(release) => io::Error::new(error.kind(), format!("{error}; release: {release}")),
            });
        }
        if let Some(placement) = &claim.lease.placement {
            eprintln!("polylogy lease {} of {}: {} in ring order, modelled step {:.3} ms, bottleneck {}",
                claim.lease.id, placement.class, claim.lease.bdfs().join(" "), placement.score.seconds * 1e3,
                placement.score.bottleneck.as_deref().unwrap_or("none"));
        }
        Ok(Arc::new(claim))
    }

    /// The management index and PE selection of every leased function, in
    /// the ring order of the lease.
    fn select(&mut self, request: ClaimRequest) -> io::Result<()> {
        let sysfs = Path::new("/sys");
        for bdf in self.lease.bdfs() {
            let address = bdf.parse::<Address>().map_err(|_| invalid(format!("leased function {bdf}")))?;
            let deadline = Instant::now() + READY_WAIT;
            let (chip, pe_mask) = loop {
                if let Some((chip, held, pes)) = served(sysfs, &address)? {
                    let mask = select_mask(held, pes, request.clusters_per_chip).ok_or_else(|| io::Error::new(
                        io::ErrorKind::ResourceBusy, format!("{address}: {} free PE clusters of {} PEs held {held:#x}",
                            request.clusters_per_chip, pes)))?;
                    if self.devfs.join(format!("npu{chip}mgmt")).exists() { break (chip, mask); }
                }
                if Instant::now() >= deadline {
                    return Err(io::Error::new(io::ErrorKind::TimedOut,
                        format!("{address}: management device of the own module")));
                }
                thread::sleep(Duration::from_millis(50));
            };
            self.functions.push(ClaimedFunction { address, chip, pe_mask });
        }
        if self.functions.len() != request.chips {
            return Err(io::Error::new(io::ErrorKind::ResourceBusy,
                format!("lease {} grants {} RNGD cards for {} requested", self.lease.id, self.functions.len(),
                    request.chips)));
        }
        Ok(())
    }

    pub fn functions(&self) -> &[ClaimedFunction] { &self.functions }

    /// The polylogy lease behind the claim.
    pub fn lease(&self) -> &Lease { &self.lease }

    /// One session per leased function in ring order, each retaining this
    /// claim until it closes.
    pub fn open_sessions(self: &Arc<Self>, template: &DriverConfig) -> io::Result<Vec<RngdSession>> {
        self.functions.iter().map(|function| {
            let mut config = template.clone();
            config.devfs = self.devfs.clone();
            config.chip = function.chip;
            config.pe_mask = function.pe_mask;
            let mut session = RngdSession::open(config)?;
            session.retain_claim(Arc::clone(self));
            Ok(session)
        }).collect()
    }

    fn release(&self) -> io::Result<()> {
        let lease = self.lease.id.clone();
        polylogy(move |config| async move {
            let report = Ledger::new(&config).release(&lease).await?;
            eprintln!("polylogy release {}: {}", report.lease.id, changes(&report.outcomes));
            Ok(())
        })
    }
}

impl Drop for DeviceClaim {
    fn drop(&mut self) {
        if let Err(error) = self.release() {
            eprintln!("polylogy lease {} release: {error}", self.lease.id);
        }
    }
}

/// Bytes of one element of an EDF port type, from the bit width its name
/// ends with (`Bfloat16`, `Float32`, `RawUint64`).
fn element_bytes(element_type: &str) -> u64 {
    let digits = element_type.trim_start_matches(|c: char| !c.is_ascii_digit());
    digits.parse::<u64>().map_or(1, |bits| bits.div_ceil(8).max(1))
}

/// The traffic one call of every stage moves: input ports from the host to
/// the cards and output ports back.
pub fn program_workload(programs: &[EdfProgram]) -> Workload {
    let bytes = |ports: &[PublicPort]| ports.iter()
        .map(|port| port.dimensions.iter().product::<u64>().saturating_mul(element_bytes(&port.element_type)))
        .fold(0u64, u64::saturating_add);
    Workload {
        host_to_device_bytes: programs.iter().map(|program| bytes(&program.inputs)).fold(0, u64::saturating_add),
        device_to_host_bytes: programs.iter().map(|program| bytes(&program.outputs)).fold(0, u64::saturating_add),
        ..Workload::default()
    }
}

/// Management index, held PE mask and PE count of a function the own module
/// serves with a healthy management device.
fn served(sysfs: &Path, address: &Address) -> io::Result<Option<(u32, u32, u32)>> {
    let class = sysfs.join("class").join(Architecture::Rngd.management_class());
    let Ok(entries) = fs::read_dir(&class) else { return Ok(None) };
    let text = |path: PathBuf| fs::read_to_string(&path).map(|text| text.trim().to_owned());
    for entry in entries {
        let path = entry?.path();
        let Some(index) = path.file_name().and_then(|name| name.to_str())
            .and_then(|name| name.strip_prefix("rngd!npu")?.strip_suffix("mgmt")?.parse::<u32>().ok())
        else { continue };
        if text(path.join(rngd::BUSNAME)).ok().and_then(|bus| bus.parse::<Address>().ok()).as_ref() != Some(address) {
            continue;
        }
        if text(path.join(Architecture::Rngd.health_attribute()))? != rngd::HEALTHY { return Ok(None); }
        let occupancy = text(path.join(rngd::OCCUPANCY))?;
        let pes = u32::try_from(occupancy.lines().count()).map_err(|_| invalid("PE count"))?;
        let held = occupancy.lines().enumerate().filter(|(_, line)| line.trim() != "0")
            .fold(0u32, |mask, (pe, _)| mask | (1u32 << pe.min(31)));
        return Ok(Some((index, held, pes)));
    }
    Ok(None)
}

/// The lowest free hardware clusters that satisfy the request, as a session
/// PE mask.
fn select_mask(held: u32, pes: u32, clusters: usize) -> Option<u8> {
    let width = rngd::CLUSTER_PES;
    let cluster_mask = (1u32 << width) - 1;
    let free = (0..pes / width).map(|cluster| cluster_mask << (cluster * width))
        .filter(|mask| held & mask == 0).collect::<Vec<_>>();
    let mask = (free.len() >= clusters).then(|| free[..clusters].iter().fold(0, |mask, cluster| mask | cluster))?;
    u8::try_from(mask).ok()
}

fn kernel_release() -> io::Result<String> {
    fs::read_to_string("/proc/sys/kernel/osrelease").map(|text| text.trim().to_owned())
}

/// The own build output: beside the executable, then the running kernel's module tree.
pub fn locate_module() -> io::Result<PathBuf> {
    let release = kernel_release()?;
    let vermagic = format!("vermagic={release} ");
    let accepts = |path: &Path| fs::read(path).is_ok_and(|bytes| {
        let has = |needle: &[u8]| bytes.windows(needle.len()).any(|window| window == needle);
        has(MODULE_AUTHOR) && has(b"name=furiosa_rngd\0") && has(vermagic.as_bytes())
    });
    let mut candidates = Vec::new();
    if let Some(directory) = std::env::current_exe().ok().as_deref().and_then(Path::parent) {
        candidates.push(directory.join(MODULE_FILE));
    }
    let mut pending = vec![(Path::new("/lib/modules").join(&release), 0)];
    while let Some((directory, depth)) = pending.pop() {
        let Ok(entries) = fs::read_dir(&directory) else { continue };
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
