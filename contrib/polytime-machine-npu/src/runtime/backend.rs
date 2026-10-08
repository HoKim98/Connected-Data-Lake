//! The RNGD backend: the runtime side of the plan groups whose class names
//! the `rngd` target, and the deployment every RNGD consumer takes its cards
//! through.
//!
//! [`deploy`] plans a demand over the namespace of this node's
//! configuration with the classes this runtime writes
//! ([`super::claim::rngd_class`]) and holds the plan's groups.
//! [`RngdBackend::open`] opens one session per device of a held group in
//! ring order: the chip is the management index the own module gives the
//! leased function, the PE mask the lowest free clusters the group's shape
//! takes, and every session keeps the held group alive, so the cards return
//! once the last session closes.

use std::{
    any::Any,
    fs, io,
    path::{Path, PathBuf},
    sync::{Arc, OnceLock},
    thread,
    time::{Duration, Instant},
};

use polylogy::Namespace;
pub use polylogy::{Deployment, Endpoint, Held};
use polylogy_control::Fault;
pub use polylogy_graph::{
    AcceleratorClass, Cost, Costs, Form, Group, Lease, Objective, Plan,
    PlanDemand, Row, Shape, Table, TableCosts, Task, Workload,
};
use wasm_direct_core::error::ErrorKind;

use super::{
    claim::{self, polylogy, select_mask},
    driver::{DriverConfig, RngdSession},
};
use crate::consts::runtime::backend::READY_WAIT;
pub use crate::consts::runtime::backend::TARGET;
use crate::{
    arch::furiosa::{Architecture, rngd},
    pci::Address,
    stage::{DeviceStage, PublicPort},
};

static PLACEMENT_EXCLUSIONS: OnceLock<Vec<String>> = OnceLock::new();

/// Restricts every deployment of this process to its caller's device pool.
pub fn set_placement_exclusions(vertices: Vec<String>) -> io::Result<()> {
    PLACEMENT_EXCLUSIONS.set(vertices).map_err(|_| {
        io::Error::other("the process already holds its placement policy")
    })
}

/// What a session keeps alive: the held group whose drop returns its cards.
pub type Hold = Arc<dyn Any + Send + Sync>;

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}

/// The classes this runtime drives, for the namespace a plan reads.
pub fn classes() -> Vec<AcceleratorClass> {
    vec![claim::rngd_class(claim::locate_module().ok().as_deref())]
}

/// Plans a demand over the namespace with the classes a runtime drives and
/// holds the plan's groups for this process. `here` keeps the plan on this
/// machine, where the calling process opens the groups itself.
pub fn deploy<C: Costs + Send + 'static>(
    classes: Vec<AcceleratorClass>,
    mut demand: PlanDemand,
    costs: C,
    here: bool,
) -> io::Result<Deployment> {
    let holder = std::env::current_exe()
        .ok()
        .and_then(|path| {
            path.file_name()
                .map(|name| name.to_string_lossy().into_owned())
        })
        .unwrap_or_else(|| String::from("polytime"));
    let pid = std::process::id();
    let deployment = polylogy(move |_| async move {
        let namespace = Namespace::with_classes(&classes).await?;
        if let Some(excluded) = PLACEMENT_EXCLUSIONS.get() {
            demand.exclude.extend(excluded.iter().cloned());
        }
        if here {
            demand.on = Some(namespace.here().to_owned());
        }
        let plan = namespace.plan(&demand, &costs).await?;
        if plan.groups.is_empty() {
            return Err(Fault::new(
                ErrorKind::ResourceBusy,
                format!(
                    "the plan places no group: {}",
                    if plan.skipped.is_empty() {
                        String::from("every task runs on the host lane")
                    } else {
                        plan.skipped.join("; ")
                    }
                ),
            ));
        }
        namespace
            .deploy(&plan, format!("{holder} {pid}"), Some(pid))
            .await
    })?;
    let plan = deployment.plan();
    ::wasm_direct_core::tracing::info!(
        "polylogy plan: {} groups, modelled step {:.3} ms, bottleneck {}",
        plan.groups.len(),
        plan.step_seconds * 1e3,
        plan.bottleneck.as_deref().unwrap_or("none")
    );
    for held in deployment.held() {
        let group = &held.group;
        ::wasm_direct_core::tracing::info!(
            "polylogy group {} of {} k {} units {} on {} in {:?}: lease {} {} in ring order, ring step \
            {:.3} ms, {}",
            group.id,
            group.shape.class,
            group.shape.k,
            group.shape.units,
            group.machine,
            group.form,
            held.claim.lease().id,
            held.claim.lease().bdfs().join(" "),
            group.score.seconds * 1e3,
            claim::changes(held.claim.outcomes())
        );
    }
    Ok(deployment)
}

/// One group of `k` cards with `units` free PE clusters each on this
/// machine, for a work that names its own shape, with the sessions open
/// over it ([`RngdBackend::open_within`]).
pub fn sessions(
    k: u32,
    units: u32,
    footprint: u64,
    template: &DriverConfig,
    within: u8,
) -> io::Result<(Vec<RngdSession>, Group, Lease)> {
    sessions_for(k, units, footprint, template, within, PlanDemand::default())
}

/// Sessions whose placement follows the demand: scope, excluded vertices,
/// labels and host locality reach Polylogy before it selects a group.
pub(crate) fn sessions_for(
    k: u32,
    units: u32,
    footprint: u64,
    template: &DriverConfig,
    within: u8,
    mut demand: PlanDemand,
) -> io::Result<(Vec<RngdSession>, Group, Lease)> {
    demand.tasks = vec![Task {
        id: 0,
        calls: 1.0,
        constants: vec![(0, footprint)],
        ..Task::default()
    }];
    demand.forms = vec![Form::Physical];
    demand.expected_steps = demand.expected_steps.max(1.0);
    let table = Table {
        rows: vec![Row {
            task: None,
            class: String::from(TARGET),
            k,
            units,
            cost: Cost::default(),
        }],
        host: Vec::new(),
    };
    let deployment = deploy(
        classes(),
        demand,
        Shaped {
            table,
            classes: classes(),
        },
        true,
    )?;
    let held =
        deployment.into_held().into_iter().next().ok_or_else(|| {
            io::Error::other("the deployment holds zero groups")
        })?;
    let (group, lease) = (held.group.clone(), held.claim.lease().clone());
    let hold: Hold = Arc::new(held);
    let sessions = RngdBackend::new()?.open_within(
        &lease,
        &group.shape,
        hold,
        template,
        within,
    )?;
    Ok((sessions, group, lease))
}

/// A table of shapes for one work, owned so it crosses into the polylogy
/// thread.
struct Shaped {
    table: Table,
    classes: Vec<AcceleratorClass>,
}

impl Costs for Shaped {
    fn shapes(&self, class: &AcceleratorClass) -> Vec<(u32, u32)> {
        TableCosts {
            table: &self.table,
            classes: &self.classes,
        }
        .shapes(class)
    }

    fn cost(&self, task: u32, shape: &Shape) -> Option<Cost> {
        TableCosts {
            table: &self.table,
            classes: &self.classes,
        }
        .cost(task, shape)
    }

    fn host(&self, task: u32, machine: &str) -> Option<f64> {
        TableCosts {
            table: &self.table,
            classes: &self.classes,
        }
        .host(task, machine)
    }
}

/// The RNGD runtime over this node's device and sysfs roots.
pub struct RngdBackend {
    devfs: PathBuf,
    sysfs: PathBuf,
}

impl RngdBackend {
    /// The backend over the roots of the node configuration.
    pub fn new() -> io::Result<Self> {
        let (devfs, sysfs) = polylogy(|config| async move {
            Ok((config.devfs.clone(), config.sysfs.clone()))
        })?;
        Ok(Self {
            devfs: PathBuf::from(devfs).join("rngd"),
            sysfs: PathBuf::from(sysfs),
        })
    }

    /// The directory of the own module's character devices.
    pub fn devfs(&self) -> &Path {
        &self.devfs
    }

    /// The target a held lease describes, from the class's record attributes
    /// under each leased card's management device.
    pub fn target(&self, lease: &Lease) -> io::Result<crate::target::Target> {
        let names = claim::rngd_class(None).record_attributes;
        super::target::of_lease(lease, &self.sysfs, &names)
    }

    /// One session per device of a held lease in ring order, each over the
    /// lowest `shape.units` free PE clusters of its card and keeping `hold`.
    pub fn open(
        &self,
        lease: &Lease,
        shape: &Shape,
        hold: Hold,
        template: &DriverConfig,
    ) -> io::Result<Vec<RngdSession>> {
        self.open_within(lease, shape, hold, template, u8::MAX)
    }

    /// [`Self::open`] narrowed to the PEs of `within`, counted from the first
    /// PE of each card's selected clusters.
    pub(crate) fn open_within(
        &self,
        lease: &Lease,
        shape: &Shape,
        hold: Hold,
        template: &DriverConfig,
        within: u8,
    ) -> io::Result<Vec<RngdSession>> {
        let units = usize::try_from(shape.units)
            .map_err(|_| invalid("RNGD cluster count"))?;
        if units == 0 {
            return Err(invalid(format!("RNGD group shape {shape:?}")));
        }
        let mut selected = Vec::new();
        for bdf in lease.bdfs() {
            let address = bdf
                .parse::<Address>()
                .map_err(|_| invalid(format!("leased function {bdf}")))?;
            let deadline = Instant::now() + READY_WAIT;
            let (chip, mask) = loop {
                if let Some((chip, held, pes)) = served(&self.sysfs, &address)?
                {
                    let clusters = select_mask(held, pes, units).ok_or_else(|| io::Error::new(
                        io::ErrorKind::ResourceBusy, format!("{address}: {units} free PE clusters of {pes} PEs held \
                            {held:#x}")))?;
                    let mask = within
                        .checked_shl(clusters.trailing_zeros())
                        .unwrap_or(0)
                        & clusters;
                    if mask == 0 {
                        return Err(invalid(format!(
                            "PE mask {within:#04x} lies outside the clusters {clusters:#04x}"
                        )));
                    }
                    if self.devfs.join(format!("npu{chip}mgmt")).exists() {
                        break (chip, mask);
                    }
                }
                if Instant::now() >= deadline {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!(
                            "{address}: management device of the own module"
                        ),
                    ));
                }
                thread::sleep(Duration::from_millis(50));
            };
            selected.push((chip, mask));
        }
        if selected.len() < usize::try_from(shape.k).unwrap_or(usize::MAX) {
            return Err(io::Error::new(
                io::ErrorKind::ResourceBusy,
                format!(
                    "lease {} grants {} RNGD cards for a \
                group of {}",
                    lease.id,
                    selected.len(),
                    shape.k
                ),
            ));
        }
        selected
            .into_iter()
            .map(|(chip, mask)| {
                let mut config = template.clone();
                config.devfs = self.devfs.clone();
                config.chip = chip;
                config.pe_mask = mask;
                let dir = super::target::chip_dir(&self.sysfs, chip);
                // The card's own memory, as its device record publishes it.
                if let Some(bytes) = fs::read_to_string(dir.join("hbm_bytes"))
                    .ok()
                    .and_then(|text| crate::target::number(&text).ok())
                {
                    let reserved =
                        config.hbm_base.saturating_sub(super::driver::HBM_BASE);
                    config.device_bytes = bytes;
                    config.hbm_size = bytes.saturating_sub(reserved) & !4095;
                }
                config.record = Some(dir);
                let mut session = RngdSession::open(config)?;
                session.retain_lease(Arc::clone(&hold));
                Ok(session)
            })
            .collect()
    }
}

/// Management index, held PE mask and PE count of a function the own module
/// serves with a healthy management device.
fn served(
    sysfs: &Path,
    address: &Address,
) -> io::Result<Option<(u32, u32, u32)>> {
    let class = sysfs
        .join("class")
        .join(Architecture::Rngd.management_class());
    let Ok(entries) = fs::read_dir(&class) else {
        return Ok(None);
    };
    let text = |path: PathBuf| {
        fs::read_to_string(&path).map(|text| text.trim().to_owned())
    };
    for entry in entries {
        let path = entry?.path();
        let Some(index) = path
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| {
                name.strip_prefix("rngd!npu")?
                    .strip_suffix("mgmt")?
                    .parse::<u32>()
                    .ok()
            })
        else {
            continue;
        };
        if text(path.join(rngd::BUSNAME))
            .ok()
            .and_then(|bus| bus.parse::<Address>().ok())
            .as_ref()
            != Some(address)
        {
            continue;
        }
        if text(path.join(Architecture::Rngd.health_attribute()))?
            != rngd::HEALTHY
        {
            return Ok(None);
        }
        let occupancy = text(path.join(rngd::OCCUPANCY))?;
        let pes = u32::try_from(occupancy.lines().count())
            .map_err(|_| invalid("PE count"))?;
        let held = occupancy
            .lines()
            .enumerate()
            .filter(|(_, line)| line.trim() != "0")
            .fold(0u32, |mask, (pe, _)| mask | (1u32 << pe.min(31)));
        return Ok(Some((index, held, pes)));
    }
    Ok(None)
}

/// Bytes of one element of a stage port type, from the bit width its name
/// ends with (`Bfloat16`, `Float32`, `RawUint64`).
fn element_bytes(element_type: &str) -> u64 {
    let digits = element_type.trim_start_matches(|c: char| !c.is_ascii_digit());
    digits
        .parse::<u64>()
        .map_or(1, |bits| bits.div_ceil(8).max(1))
}

/// The traffic one call of every stage moves: input ports from the host to
/// the cards and output ports back.
pub fn program_workload(programs: &[DeviceStage]) -> Workload {
    let bytes = |ports: &[PublicPort]| {
        ports
            .iter()
            .map(|port| {
                port.dimensions
                    .iter()
                    .product::<u64>()
                    .saturating_mul(element_bytes(&port.element_type))
            })
            .fold(0u64, u64::saturating_add)
    };
    Workload {
        host_to_device_bytes: programs
            .iter()
            .map(|program| bytes(&program.inputs))
            .fold(0, u64::saturating_add),
        device_to_host_bytes: programs
            .iter()
            .map(|program| bytes(&program.outputs))
            .fold(0, u64::saturating_add),
        ..Workload::default()
    }
}
