//! The plan: the tasks of one step placed as segments on device groups and
//! the host lane, by the costs the compiler and the runtime answer.
//!
//! Every free device of a class that names a runtime `target` joins a pool
//! per machine, class and shape. The shapes come from the [`Costs`]; `k`
//! stays within the free devices and the class's `peer_group_limit`, and
//! each device keeps the free processing-element clusters the shape takes.
//! A pool holds disjoint ring-ordered groups, best ring first ([`rank`]),
//! each in the cheapest form its graph facts allow.
//!
//! A dynamic program over the task order cuts the step into segments, the
//! s-th segment on the s-th group of one pool. A segment costs its tasks'
//! device seconds, or host seconds where the host lane runs a task faster
//! or the costs answer the host lane alone, plus the bytes it reads from
//! outside its group over the route between groups (peer, host bounce or
//! network) or from host memory, plus its form's set-up spread over the
//! expected steps and the form's latency per call. Its constants fit the
//! group's device memory, or stream from the nearest host tier when the
//! demand lets them.
//! Latency sums the segments; throughput takes the slowest one (a
//! pipeline). Equal costs take fewer groups, then the smaller largest
//! segment. The cost is O(T²·S) per pool for T tasks and S groups.

use alloc::{collections::BTreeMap, format, string::String, vec, vec::Vec};

use serde::{Deserialize, Serialize};

use crate::{
    class::AcceleratorClass,
    consts::plan::TIE,
    graph::View,
    lease::{Demand, Form, PlacedDevice},
    model::{
        Calibration, Candidate, Link, Ring, Workload, from_f64, placed_device,
        rank, ring, to_f64,
    },
    vertex::{Body, Vertex},
};

/// One task of a step: a region of the work with what it keeps, reads and
/// writes.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
pub struct Task {
    pub id: u32,
    /// Position in one step; tasks run in this order.
    #[serde(default)]
    pub order: u32,
    /// Calls one step makes.
    #[serde(default = "one")]
    pub calls: f64,
    /// Bytes the task keeps on its group: `(identity, bytes)`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub constants: Vec<(u64, u64)>,
    /// Buffers one call reads: `(identity, bytes)`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reads: Vec<(u64, u64)>,
    /// Buffers one call writes: `(identity, bytes)`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub writes: Vec<(u64, u64)>,
    /// Device bytes one call needs beside its constants.
    #[serde(default)]
    pub scratch: u64,
}

const fn one() -> f64 {
    1.0
}

/// A group shape: `k` devices of a class, `units` processing-element
/// clusters on each.
#[derive(
    Clone,
    Debug,
    Default,
    Deserialize,
    Eq,
    Ord,
    PartialEq,
    PartialOrd,
    Serialize,
)]
pub struct Shape {
    pub class: String,
    pub k: u32,
    pub units: u32,
}

/// What one call of a task takes on one shape.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
pub struct Cost {
    /// Device seconds of one call.
    pub seconds: f64,
    /// What one call moves inside the group (ring collectives).
    #[serde(default)]
    pub workload: Workload,
    /// Bytes each device holds for the task; zero splits the constants over
    /// the `k` devices.
    #[serde(default)]
    pub per_device_bytes: u64,
}

/// The costs a plan reads: the compiler's cost model, measured rates, or a
/// table of either.
pub trait Costs {
    /// The `(k, units)` shapes the costs answer for one class.
    fn shapes(&self, class: &AcceleratorClass) -> Vec<(u32, u32)>;
    /// One call of a task on a shape; `None` leaves the task to the other
    /// shapes and the host lane.
    fn cost(&self, task: u32, shape: &Shape) -> Option<Cost>;
    /// Seconds one call takes on the host lane of a machine, once a
    /// measurement or a model names them.
    fn host(&self, task: u32, machine: &str) -> Option<f64>;
}

/// What a plan minimizes.
#[derive(
    Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize,
)]
#[serde(rename_all = "snake_case")]
pub enum Objective {
    /// The sum of the segments: one step runs them in turn.
    #[default]
    Latency,
    /// The slowest segment: steps overlap as a pipeline.
    Throughput,
}

/// What a work asks the plan for.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
pub struct PlanDemand {
    pub tasks: Vec<Task>,
    /// Only devices below a vertex this selector names.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on: Option<String>,
    /// The forms the work runs in; empty takes every form.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub forms: Vec<Form>,
    #[serde(default)]
    pub objective: Objective,
    /// Steps the deployment expects to serve; form set-up spreads over them.
    #[serde(default = "one")]
    pub expected_steps: f64,
    /// The machine the host lane runs on (the gateway's), by vertex id or
    /// selector; absent takes the first gateway machine.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// Machine vertex ids that run a gateway, where the physical form runs;
    /// empty takes every machine.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gateways: Vec<String>,
    /// The NUMA node host memory sits on; absent takes each device's own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_numa: Option<u32>,
    /// Whether peer traffic uses ATS-translated addresses.
    #[serde(default, skip_serializing_if = "core::ops::Not::not")]
    pub translated: bool,
    /// Constants beyond device memory stream from the nearest host tier.
    #[serde(default, skip_serializing_if = "core::ops::Not::not")]
    pub stream: bool,
    /// Vertex ids the plan leaves out.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude: Vec<String>,
    /// Labels every device or its machine carries.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
}

/// Where a task's constants live.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Tier {
    /// Resident on the group's devices.
    #[default]
    Device,
    /// In the guest memory the host lane reads in place.
    Guest,
    /// Streamed from host DRAM of one NUMA node each call.
    HostNuma(u32),
    /// Streamed from a CXL memory node each call.
    Cxl(u32),
    /// Read from a storage root each call.
    Storage(String),
}

/// One group of devices the plan deploys.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
pub struct Group {
    pub id: u32,
    pub shape: Shape,
    /// The runtime backend the class names.
    pub target: String,
    pub machine: String,
    pub form: Form,
    /// The devices in ring order.
    pub devices: Vec<PlacedDevice>,
    /// The ring's modelled step.
    pub score: Candidate,
    /// Seconds one step spends on the group's segment.
    pub seconds: f64,
}

/// Where one task runs.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
pub struct Assignment {
    pub task: u32,
    /// The group; `None` runs the task on the host lane.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<u32>,
    pub constants: Tier,
    /// Seconds one step spends on the task.
    pub seconds: f64,
}

/// How bytes cross between two places of a plan.
#[derive(
    Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize,
)]
#[serde(rename_all = "snake_case")]
pub enum PathKind {
    /// Device to device over PCIe.
    Peer,
    /// Through host memory.
    #[default]
    Host,
    /// Across machines.
    Network,
}

/// Bytes one step moves into a group.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
pub struct Transfer {
    pub bytes_per_step: u64,
    /// The group the bytes come from; `None` is host memory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<u32>,
    /// The group the bytes reach; `None` is host memory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<u32>,
    pub path: PathKind,
    pub seconds: f64,
}

/// A layout the plan weighed and left.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
pub struct Alternative {
    pub class: String,
    pub machine: String,
    pub k: u32,
    pub units: u32,
    pub groups: u32,
    pub step_seconds: f64,
}

/// The answer to a plan demand.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
pub struct Plan {
    pub groups: Vec<Group>,
    pub assignments: Vec<Assignment>,
    pub transfers: Vec<Transfer>,
    pub objective: Objective,
    /// The modelled step: the sum of the segments (latency) or the slowest
    /// one (throughput).
    pub step_seconds: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bottleneck: Option<String>,
    /// The other layouts, fastest first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub alternatives: Vec<Alternative>,
    /// Pools the plan skipped, each with its reason.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skipped: Vec<String>,
}

impl Plan {
    /// The group a task runs on.
    pub fn task_group(&self, task: u32) -> Option<u32> {
        self.assignments
            .iter()
            .find(|assignment| assignment.task == task)
            .and_then(|assignment| assignment.group)
    }
}

/// Costs read from a table: rows a measurement or a cost model wrote.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
pub struct Table {
    pub rows: Vec<Row>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub host: Vec<HostRow>,
}

/// One call of a task on one shape of a class.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
pub struct Row {
    /// The task; absent answers every task.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task: Option<u32>,
    /// The class name or its target.
    pub class: String,
    pub k: u32,
    pub units: u32,
    #[serde(flatten)]
    pub cost: Cost,
}

/// One call of a task on the host lane.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
pub struct HostRow {
    /// The task; absent answers every task.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task: Option<u32>,
    /// The machine vertex id; absent answers every machine.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine: Option<String>,
    pub seconds: f64,
}

impl Row {
    fn names(&self, class: &AcceleratorClass) -> bool {
        self.class == class.name
            || class.target.as_deref() == Some(self.class.as_str())
    }
}

/// The classes a table row may name a shape's class by.
pub struct TableCosts<'t> {
    pub table: &'t Table,
    pub classes: &'t [AcceleratorClass],
}

impl Costs for TableCosts<'_> {
    fn shapes(&self, class: &AcceleratorClass) -> Vec<(u32, u32)> {
        let mut shapes: Vec<(u32, u32)> = self
            .table
            .rows
            .iter()
            .filter(|row| row.names(class))
            .map(|row| (row.k, row.units))
            .collect();
        shapes.sort_unstable();
        shapes.dedup();
        shapes
    }

    fn cost(&self, task: u32, shape: &Shape) -> Option<Cost> {
        let class = self
            .classes
            .iter()
            .find(|class| class.name == shape.class)?;
        let fits = |row: &&Row| {
            row.names(class) && row.k == shape.k && row.units == shape.units
        };
        let rows = self.table.rows.iter().filter(fits);
        let mut general = None;
        for row in rows {
            match row.task {
                Some(id) if id == task => return Some(row.cost.clone()),
                None => general = Some(row.cost.clone()),
                Some(_) => {}
            }
        }
        general
    }

    fn host(&self, task: u32, machine: &str) -> Option<f64> {
        let rows = self.table.host.iter().filter(|row| {
            row.task.is_none_or(|id| id == task)
                && row.machine.as_deref().is_none_or(|named| named == machine)
        });
        rows.max_by_key(|row| (row.task.is_some(), row.machine.is_some()))
            .map(|row| row.seconds)
    }
}

/// One group of a pool with what the plan charges for it.
struct Pooled<'g> {
    candidate: Candidate,
    devices: Vec<&'g str>,
    /// The collectives of one call over the group's ring.
    ring: Ring,
    form: Form,
    /// Form set-up seconds and per-call seconds.
    launch: f64,
    per_call: f64,
    /// Host memory to the group and back.
    down: Link,
    up: Link,
}

/// One machine, class and shape with its disjoint groups.
struct Layout<'g, 'c> {
    class: &'c AcceleratorClass,
    machine: &'g str,
    shape: Shape,
    pool: Vec<Pooled<'g>>,
    costs: Vec<Option<Cost>>,
    /// Bytes per device the class offers; zero takes every footprint.
    capacity: u64,
}

/// What one segment adds up while it grows.
#[derive(Clone, Copy, Default)]
struct Segment {
    seconds: f64,
    calls: f64,
    resident: u64,
    scratch: u64,
}

/// One cell of the dynamic program.
#[derive(Clone, Copy)]
struct Cell {
    value: f64,
    peak: u64,
    start: usize,
}

/// Whether `value` runs faster than `known` beyond the tie tolerance.
fn faster(value: f64, known: f64) -> bool {
    let scale = value.abs().max(known.abs()).max(1e-30);
    (known - value) > TIE * scale
}

/// Whether a cell beats the known one of the same group count: faster, or
/// as fast with the smaller largest segment.
fn better(value: f64, peak: u64, than: Option<&Cell>) -> bool {
    than.is_none_or(|cell| {
        faster(value, cell.value)
            || (!faster(cell.value, value) && peak < cell.peak)
    })
}

/// The plan of one demand over a view of the namespace.
pub fn plan(
    view: &View<'_>,
    calibration: &Calibration,
    classes: &[AcceleratorClass],
    demand: &PlanDemand,
    costs: &dyn Costs,
) -> Plan {
    let mut tasks: Vec<&Task> = demand.tasks.iter().collect();
    tasks.sort_by_key(|task| (task.order, task.id));
    let host_machine = host_machine(view, demand);
    let host_seconds: Vec<Option<f64>> = tasks
        .iter()
        .map(|task| costs.host(task.id, host_machine.unwrap_or("")))
        .collect();
    let producers = producers(&tasks);

    let mut skipped = Vec::new();
    let mut layouts = Vec::new();
    for class in classes.iter().filter(|class| class.target.is_some()) {
        let mut machines: BTreeMap<&str, Vec<&Vertex>> = BTreeMap::new();
        for (vertex, free) in view.accelerators(class) {
            if free && selected(view, vertex, demand) {
                let machine = view
                    .machine_of(&vertex.id)
                    .map_or("", |machine| machine.id.as_str());
                machines.entry(machine).or_default().push(vertex);
            }
        }
        for (machine, devices) in machines {
            for (k, units) in costs.shapes(class) {
                let shape = Shape {
                    class: class.name.clone(),
                    k,
                    units,
                };
                match layout(
                    view,
                    calibration,
                    class,
                    demand,
                    costs,
                    &tasks,
                    machine,
                    &devices,
                    shape,
                    host_machine,
                ) {
                    Ok(layout) => layouts.push(layout),
                    Err(reason) => skipped.push(reason),
                }
            }
        }
    }

    let programs: Vec<Program<'_, '_, '_>> = layouts
        .iter()
        .map(|layout| {
            Program::new(
                view,
                calibration,
                layout,
                demand,
                &tasks,
                &host_seconds,
                &producers,
            )
        })
        .collect();
    let mut weighed: Vec<(f64, usize, Vec<usize>)> = Vec::new();
    for (index, (layout, program)) in layouts.iter().zip(&programs).enumerate()
    {
        match program.solve() {
            Some((value, cuts)) => weighed.push((value, index, cuts)),
            None => skipped.push(format!(
                "{} on {} k {} units {}: no segmentation fits the device memory",
                layout.shape.class, layout.machine, layout.shape.k, layout.shape.units
            )),
        }
    }
    weighed.sort_by(|a, b| {
        a.0.total_cmp(&b.0)
            .then(a.2.len().cmp(&b.2.len()))
            .then(a.1.cmp(&b.1))
    });
    let all_host = host_seconds.iter().all(Option::is_some).then(|| {
        let times = tasks
            .iter()
            .zip(&host_seconds)
            .map(|(task, seconds)| seconds.unwrap_or(0.0) * task.calls);
        match demand.objective {
            Objective::Latency => times.sum::<f64>(),
            Objective::Throughput => times.fold(0.0, f64::max),
        }
    });

    let best = weighed
        .first()
        .filter(|(value, _, _)| all_host.is_none_or(|host| *value <= host));
    let mut alternatives: Vec<Alternative> = weighed
        .iter()
        .skip(usize::from(best.is_some()))
        .map(|(value, index, cuts)| {
            let layout = &layouts[*index];
            Alternative {
                class: layout.shape.class.clone(),
                machine: String::from(layout.machine),
                k: layout.shape.k,
                units: layout.shape.units,
                groups: u32::try_from(cuts.len()).unwrap_or(u32::MAX),
                step_seconds: *value,
            }
        })
        .collect();
    let Some((_, index, cuts)) = best else {
        return Plan {
            assignments: tasks
                .iter()
                .zip(&host_seconds)
                .map(|(task, seconds)| Assignment {
                    task: task.id,
                    group: None,
                    constants: Tier::Guest,
                    seconds: seconds.unwrap_or(0.0) * task.calls,
                })
                .collect(),
            objective: demand.objective,
            step_seconds: all_host.unwrap_or(0.0),
            alternatives,
            skipped,
            ..Plan::default()
        };
    };
    if let Some(host) = all_host {
        alternatives.push(Alternative {
            class: String::from("host"),
            machine: String::from(host_machine.unwrap_or("")),
            k: 0,
            units: 0,
            groups: 0,
            step_seconds: host,
        });
        alternatives.sort_by(|a, b| a.step_seconds.total_cmp(&b.step_seconds));
    }
    let mut plan = programs[*index].replay(view, cuts);
    plan.alternatives = alternatives;
    plan.skipped = skipped;
    plan
}

/// The machine the host lane runs on.
fn host_machine<'g>(view: &View<'g>, demand: &PlanDemand) -> Option<&'g str> {
    let named = demand
        .host
        .as_deref()
        .or_else(|| demand.gateways.first().map(String::as_str))?;
    let vertex = view.select(named).into_iter().next()?;
    view.machine_of(&vertex.id)
        .map(|machine| machine.id.as_str())
}

/// For each task, the task that last wrote each buffer it reads.
fn producers(tasks: &[&Task]) -> Vec<Vec<Option<usize>>> {
    let mut last: BTreeMap<u64, usize> = BTreeMap::new();
    tasks
        .iter()
        .enumerate()
        .map(|(at, task)| {
            let read = task
                .reads
                .iter()
                .map(|(identity, _)| last.get(identity).copied())
                .collect();
            for (identity, _) in &task.writes {
                last.insert(*identity, at);
            }
            read
        })
        .collect()
}

/// Whether a device passes the demand's selectors.
fn selected(view: &View<'_>, vertex: &Vertex, demand: &PlanDemand) -> bool {
    if demand.exclude.contains(&vertex.id) {
        return false;
    }
    if let Some(selector) = &demand.on
        && !view.below(&vertex.id, selector)
    {
        return false;
    }
    demand.labels.iter().all(|(key, value)| {
        view.label_value(&vertex.id, key) == Some(value.as_str())
    })
}

/// Processing-element clusters a device leaves free, where it reports its
/// engines.
fn free_units(vertex: &Vertex, class: &AcceleratorClass) -> Option<u32> {
    let Body::PciFunction(function) = &vertex.body else {
        return None;
    };
    let pes = function.pes?;
    let width = class.cluster_width;
    (width > 0)
        .then(|| pes.saturating_sub(function.pes_busy.unwrap_or(0)) / width)
}

/// The pool of one machine, class and shape.
#[expect(
    clippy::too_many_arguments,
    reason = "the pool reads every input of the plan"
)]
fn layout<'g, 'c>(
    view: &View<'g>,
    calibration: &Calibration,
    class: &'c AcceleratorClass,
    demand: &PlanDemand,
    costs: &dyn Costs,
    tasks: &[&Task],
    machine: &'g str,
    devices: &[&'g Vertex],
    shape: Shape,
    host_machine: Option<&'g str>,
) -> Result<Layout<'g, 'c>, String> {
    let name = format!(
        "{} on {machine} k {} units {}",
        shape.class, shape.k, shape.units
    );
    if shape.k == 0 || shape.units == 0 {
        return Err(format!("{name}: empty shape"));
    }
    if class.peer_group_limit.is_some_and(|limit| shape.k > limit) {
        return Err(format!(
            "{name}: the class groups {} devices at most",
            class.peer_group_limit.unwrap_or(0)
        ));
    }
    let mut eligible: Vec<&'g str> = devices
        .iter()
        .filter(|vertex| {
            free_units(vertex, class).is_none_or(|free| free >= shape.units)
        })
        .map(|vertex| vertex.id.as_str())
        .collect();
    let k = usize::try_from(shape.k).unwrap_or(usize::MAX);
    if eligible.len() < k {
        return Err(format!(
            "{name}: {} devices with {} free clusters",
            eligible.len(),
            shape.units
        ));
    }
    let task_costs: Vec<Option<Cost>> = tasks
        .iter()
        .map(|task| costs.cost(task.id, &shape))
        .collect();
    if task_costs.iter().all(Option::is_none) {
        return Err(format!("{name}: the costs run no task on the shape"));
    }
    let mut workload = Workload::default();
    for (task, cost) in tasks.iter().zip(&task_costs) {
        let Some(cost) = cost else { continue };
        let scaled = |bytes: u64| scale(bytes, task.calls);
        workload.allreduce_bytes = workload
            .allreduce_bytes
            .saturating_add(scaled(cost.workload.allreduce_bytes));
        workload.allgather_bytes = workload
            .allgather_bytes
            .saturating_add(scaled(cost.workload.allgather_bytes));
        workload.host_to_device_bytes = workload
            .host_to_device_bytes
            .saturating_add(scaled(cost.workload.host_to_device_bytes));
        workload.device_to_host_bytes = workload
            .device_to_host_bytes
            .saturating_add(scaled(cost.workload.device_to_host_bytes));
    }
    let ranking = Demand {
        class: class.name.clone(),
        host_numa: demand.host_numa,
        translated: demand.translated,
        workload,
        ..Demand::default()
    };
    let calls: f64 = tasks.iter().map(|task| task.calls).sum();
    let mut pool = Vec::new();
    while eligible.len() >= k && pool.len() < tasks.len().max(1) {
        let Some(best) = rank(view, &eligible, k, &ranking, calibration)
            .into_iter()
            .next()
        else {
            break;
        };
        let ordered: Vec<&'g str> = best
            .devices
            .iter()
            .filter_map(|id| {
                eligible.iter().copied().find(|member| member == id)
            })
            .collect();
        eligible.retain(|id| !ordered.contains(id));
        let Some((form, launch, per_call)) =
            form(view, calibration, class, demand, machine, &ordered, calls)
        else {
            continue;
        };
        let head = ordered.first().copied().unwrap_or("");
        let (down, up) = host_links(
            view,
            calibration,
            head,
            machine,
            host_machine,
            demand.host_numa,
        );
        let ring = ring(view, &ordered, calibration, demand.translated);
        pool.push(Pooled {
            candidate: best,
            devices: ordered,
            ring,
            form,
            launch,
            per_call,
            down,
            up,
        });
    }
    if pool.is_empty() {
        return Err(format!(
            "{name}: no group runs in a form the class, the demand and the graph allow"
        ));
    }
    Ok(Layout {
        class,
        machine,
        shape,
        pool,
        costs: task_costs,
        capacity: class.device_bytes,
    })
}

/// `bytes × calls`, saturating.
fn scale(bytes: u64, calls: f64) -> u64 {
    from_f64(to_f64(bytes) * calls.max(0.0))
}

/// The links between host memory of the host lane's machine and a group.
fn host_links(
    view: &View<'_>,
    calibration: &Calibration,
    head: &str,
    machine: &str,
    host_machine: Option<&str>,
    host_numa: Option<u32>,
) -> (Link, Link) {
    match host_machine.filter(|host| *host != machine) {
        Some(host) => {
            let down = view
                .route(host, head, false)
                .map(|route| view.link(&route, calibration));
            let up = view
                .route(head, host, false)
                .map(|route| view.link(&route, calibration));
            (down.unwrap_or_default(), up.unwrap_or_default())
        }
        None => view
            .host_links(head, host_numa, calibration)
            .unwrap_or_default(),
    }
}

/// The cheapest form a group runs in by the graph's facts, with its set-up
/// and per-call seconds.
fn form(
    view: &View<'_>,
    calibration: &Calibration,
    class: &AcceleratorClass,
    demand: &PlanDemand,
    machine: &str,
    devices: &[&str],
    calls: f64,
) -> Option<(Form, f64, f64)> {
    let vertices: Vec<&Vertex> =
        devices.iter().filter_map(|id| view.vertex(id)).collect();
    let functions = vertices
        .iter()
        .all(|vertex| matches!(vertex.body, Body::PciFunction(_)));
    let kube_writable = vertices.iter().all(|vertex| match &vertex.body {
        Body::KubeDevice(device) => view
            .vertex(&device.cluster)
            .is_some_and(|cluster| matches!(&cluster.body, Body::Cluster(cluster) if cluster.writable)),
        _ => false,
    });
    let kernel = view.vertex(machine).and_then(|vertex| match &vertex.body {
        Body::Machine(machine) => Some(machine.kernel.as_str()),
        _ => None,
    });
    let module_runs = class
        .module
        .as_ref()
        .and_then(|module| module.vermagic.as_deref())
        .is_none_or(|release| kernel == Some(release));
    let gateway = demand.gateways.is_empty()
        || demand.gateways.iter().any(|named| named == machine);
    let alone = vertices.iter().all(|vertex| {
        let Some(group) = vertex.pci().and_then(|pci| pci.iommu_group) else {
            return false;
        };
        let members = view
            .graph
            .vertices
            .iter()
            .filter(|other| {
                matches!(other.body, Body::PciFunction(_))
                    && other.pci().and_then(|pci| pci.iommu_group)
                        == Some(group)
                    && view
                        .machine_of(&other.id)
                        .is_some_and(|other| other.id == machine)
            })
            .count();
        members == 1
    });
    let latency = |key: String| {
        calibration
            .classes
            .get(&key)
            .and_then(|class| class.latency_us)
            .unwrap_or(0.0)
            * 1e-6
    };
    Form::ALL
        .into_iter()
        .filter(|form| {
            class.runs_in(*form)
                && (demand.forms.is_empty() || demand.forms.contains(form))
        })
        .filter(|form| match form {
            Form::Physical => functions && gateway && module_runs,
            Form::Virtual => functions && alone,
            Form::Container => {
                kube_writable || demand.forms.contains(&Form::Container)
            }
        })
        .map(|form| {
            let launch = latency(format!("launch_{}", form.key()));
            let per_call = latency(format!("form_{}", form.key()));
            (form, launch, per_call)
        })
        .min_by(|a, b| {
            let steps = demand.expected_steps.max(1.0);
            (a.1 / steps + a.2 * calls).total_cmp(&(b.1 / steps + b.2 * calls))
        })
}

/// The path and link from one group of a pool to the next: peer copies
/// over the route between the ring heads where the class moves data card to
/// card, a host bounce elsewhere, the network between machines.
fn between(
    view: &View<'_>,
    calibration: &Calibration,
    layout: &Layout<'_, '_>,
    from: usize,
    to: usize,
) -> (PathKind, Link) {
    let a = layout.pool[from].devices.first().copied().unwrap_or("");
    let b = layout.pool[to].devices.first().copied().unwrap_or("");
    match view.route(a, b, false) {
        Some(route) if route.class == crate::model::NETWORK => {
            (PathKind::Network, view.link(&route, calibration))
        }
        Some(route) if layout.class.peer_dma => {
            (PathKind::Peer, view.link(&route, calibration))
        }
        _ => {
            let up = &layout.pool[from].up;
            let down = &layout.pool[to].down;
            let gbps = match (up.gbps, down.gbps) {
                (Some(a), Some(b)) => Some(1.0 / (1.0 / a + 1.0 / b)),
                (a, b) => a.or(b),
            };
            (
                PathKind::Host,
                Link {
                    gbps,
                    latency_seconds: up.latency_seconds + down.latency_seconds,
                    class: String::from("host"),
                    bottleneck: up
                        .bottleneck
                        .clone()
                        .or_else(|| down.bottleneck.clone()),
                },
            )
        }
    }
}

/// What one task adds to a segment: device or host seconds, resident bytes
/// per device, and where it runs and keeps its constants.
struct Step {
    seconds: f64,
    resident: u64,
    host: bool,
    streamed: bool,
}

/// One layout with everything its segments read.
struct Program<'a, 'g, 'c> {
    layout: &'a Layout<'g, 'c>,
    demand: &'a PlanDemand,
    tasks: &'a [&'a Task],
    host_seconds: &'a [Option<f64>],
    producers: &'a [Vec<Option<usize>>],
    /// From each group to the next: `links[s]` reaches group `s`.
    links: Vec<Option<(PathKind, Link)>>,
}

impl<'a, 'g, 'c> Program<'a, 'g, 'c> {
    fn new(
        view: &View<'g>,
        calibration: &Calibration,
        layout: &'a Layout<'g, 'c>,
        demand: &'a PlanDemand,
        tasks: &'a [&'a Task],
        host_seconds: &'a [Option<f64>],
        producers: &'a [Vec<Option<usize>>],
    ) -> Self {
        let links = (0..layout.pool.len())
            .map(|s| {
                s.checked_sub(1)
                    .map(|from| between(view, calibration, layout, from, s))
            })
            .collect();
        Self {
            layout,
            demand,
            tasks,
            host_seconds,
            producers,
            links,
        }
    }

    /// Task `t` joining the segment on group `s` that starts at `start`.
    fn step(
        &self,
        s: usize,
        t: usize,
        start: usize,
        segment: &Segment,
    ) -> Step {
        let layout = self.layout;
        let task = self.tasks[t];
        let group = &layout.pool[s];
        let bytes = |pairs: &[(u64, u64)]| {
            pairs.iter().map(|(_, bytes)| to_f64(*bytes)).sum::<f64>()
        };
        let host_io = (group.up.seconds(bytes(&task.reads))
            + group.down.seconds(bytes(&task.writes)))
            * task.calls;
        let host =
            self.host_seconds[t].map(|seconds| seconds * task.calls + host_io);
        let previous = self.links[s].as_ref().map(|(_, link)| link);
        let mut inbound = 0.0_f64;
        for ((_, read), producer) in task.reads.iter().zip(&self.producers[t]) {
            let bytes = to_f64(*read);
            inbound += match producer {
                Some(at) if *at >= start => 0.0,
                Some(_) => previous.unwrap_or(&group.down).seconds(bytes),
                None => group.down.seconds(bytes),
            };
        }
        let device = layout.costs[t].as_ref().map(|cost| {
            let collectives = group.ring.seconds(&cost.workload);
            let constants: u64 = task
                .constants
                .iter()
                .map(|(_, bytes)| *bytes)
                .fold(0, u64::saturating_add);
            let per_device = if cost.per_device_bytes > 0 {
                cost.per_device_bytes
            } else {
                constants.div_ceil(u64::from(layout.shape.k.max(1)))
            };
            (
                (cost.seconds + collectives + inbound) * task.calls,
                per_device,
                constants,
            )
        });
        let on_host = |seconds| Step {
            seconds,
            resident: 0,
            host: true,
            streamed: false,
        };
        match (device, host) {
            (Some((seconds, resident, constants)), host)
                if host.is_none_or(|host| seconds <= host) =>
            {
                let scratch = segment.scratch.max(task.scratch);
                let fits = layout.capacity == 0
                    || segment
                        .resident
                        .saturating_add(resident)
                        .saturating_add(scratch)
                        <= layout.capacity;
                if fits {
                    return Step {
                        seconds,
                        resident,
                        host: false,
                        streamed: false,
                    };
                }
                if !self.demand.stream {
                    return host.map_or(
                        Step {
                            seconds: f64::INFINITY,
                            resident,
                            host: false,
                            streamed: false,
                        },
                        on_host,
                    );
                }
                let streamed = seconds
                    + group.down.seconds(to_f64(constants)) * task.calls;
                match host {
                    Some(host) if host < streamed => on_host(host),
                    _ => Step {
                        seconds: streamed,
                        resident: 0,
                        host: false,
                        streamed: true,
                    },
                }
            }
            (_, Some(seconds)) => on_host(seconds),
            (_, None) => on_host(host_io),
        }
    }

    /// One more task on a segment.
    fn grow(&self, segment: &mut Segment, step: &Step, t: usize) {
        segment.seconds += step.seconds;
        segment.calls += self.tasks[t].calls;
        if !step.host {
            segment.resident = segment.resident.saturating_add(step.resident);
            segment.scratch = segment.scratch.max(self.tasks[t].scratch);
        }
    }

    /// A segment's own seconds with its form's share.
    fn own(&self, s: usize, segment: &Segment) -> f64 {
        let group = &self.layout.pool[s];
        segment.seconds
            + group.launch / self.demand.expected_steps.max(1.0)
            + group.per_call * segment.calls
    }

    /// The best objective value and the segment ends.
    fn solve(&self) -> Option<(f64, Vec<usize>)> {
        let count = self.tasks.len();
        if count == 0 {
            return Some((0.0, Vec::new()));
        }
        let groups = self.layout.pool.len();
        let mut cells: Vec<Vec<Option<Cell>>> =
            vec![vec![None; count + 1]; groups + 1];
        cells[0][0] = Some(Cell {
            value: 0.0,
            peak: 0,
            start: 0,
        });
        for s in 0..groups {
            for start in 0..count {
                let Some(base) = cells[s][start] else {
                    continue;
                };
                let mut segment = Segment::default();
                for t in start..count {
                    let step = self.step(s, t, start, &segment);
                    if !step.seconds.is_finite() {
                        // The device memory is full: longer segments overflow
                        // too.
                        break;
                    }
                    self.grow(&mut segment, &step, t);
                    let own = self.own(s, &segment);
                    let value = match self.demand.objective {
                        Objective::Latency => base.value + own,
                        Objective::Throughput => base.value.max(own),
                    };
                    let peak = base.peak.max(segment.resident);
                    if better(value, peak, cells[s + 1][t + 1].as_ref()) {
                        cells[s + 1][t + 1] = Some(Cell { value, peak, start });
                    }
                }
            }
        }
        // Fewer groups first: a plan with more groups replaces a known one
        // only when it runs strictly faster.
        let mut best: Option<(usize, Cell)> = None;
        for (s, row) in cells.iter().enumerate().skip(1) {
            if let Some(cell) = row[count]
                && best
                    .as_ref()
                    .is_none_or(|(_, known)| faster(cell.value, known.value))
            {
                best = Some((s, cell));
            }
        }
        let (mut s, cell) = best?;
        let mut ends = Vec::with_capacity(s);
        let mut end = count;
        while s > 0 {
            let at = cells[s][end]?;
            ends.push(end);
            end = at.start;
            s -= 1;
        }
        ends.reverse();
        Some((cell.value, ends))
    }

    /// The plan of the chosen segment ends.
    fn replay(&self, view: &View<'_>, ends: &[usize]) -> Plan {
        let layout = self.layout;
        let mut plan = Plan {
            objective: self.demand.objective,
            ..Plan::default()
        };
        let mut start = 0;
        let mut slowest: Option<(f64, usize)> = None;
        for (s, &end) in ends.iter().enumerate() {
            let pooled = &layout.pool[s];
            let id = u32::try_from(s).unwrap_or(u32::MAX);
            let mut segment = Segment::default();
            let (mut from_group, mut from_host) = (0_u64, 0_u64);
            for t in start..end {
                let task = self.tasks[t];
                let step = self.step(s, t, start, &segment);
                self.grow(&mut segment, &step, t);
                if !step.host {
                    for ((_, bytes), producer) in
                        task.reads.iter().zip(&self.producers[t])
                    {
                        match producer {
                            Some(at) if *at >= start => {}
                            Some(_) => {
                                from_group = from_group
                                    .saturating_add(scale(*bytes, task.calls))
                            }
                            None => {
                                from_host = from_host
                                    .saturating_add(scale(*bytes, task.calls))
                            }
                        }
                    }
                }
                let tier = if step.host {
                    Tier::Guest
                } else if step.streamed {
                    Tier::HostNuma(head_numa(view, pooled).unwrap_or_default())
                } else {
                    Tier::Device
                };
                plan.assignments.push(Assignment {
                    task: task.id,
                    group: (!step.host).then_some(id),
                    constants: tier,
                    seconds: step.seconds,
                });
            }
            let seconds = self.own(s, &segment);
            if slowest.is_none_or(|(known, _)| seconds > known) {
                slowest = Some((seconds, s));
            }
            if from_group > 0
                && let Some((path, link)) = &self.links[s]
            {
                plan.transfers.push(Transfer {
                    bytes_per_step: from_group,
                    from: u32::try_from(s - 1).ok(),
                    to: Some(id),
                    path: *path,
                    seconds: link.seconds(to_f64(from_group)),
                });
            }
            if from_host > 0 {
                plan.transfers.push(Transfer {
                    bytes_per_step: from_host,
                    from: None,
                    to: Some(id),
                    path: PathKind::Host,
                    seconds: pooled.down.seconds(to_f64(from_host)),
                });
            }
            plan.groups.push(Group {
                id,
                shape: layout.shape.clone(),
                target: layout.class.target.clone().unwrap_or_default(),
                machine: String::from(layout.machine),
                form: pooled.form,
                devices: pooled
                    .devices
                    .iter()
                    .enumerate()
                    .map(|(ordinal, device)| {
                        placed_device(view, layout.machine, device, ordinal)
                    })
                    .collect(),
                score: pooled.candidate.clone(),
                seconds,
            });
            start = end;
        }
        plan.step_seconds = match self.demand.objective {
            Objective::Latency => {
                plan.groups.iter().map(|group| group.seconds).sum()
            }
            Objective::Throughput => {
                slowest.map_or(0.0, |(seconds, _)| seconds)
            }
        };
        plan.bottleneck = slowest.map(|(_, s)| {
            let group = &plan.groups[s];
            group.score.bottleneck.clone().map_or_else(
                || format!("group {}", group.id),
                |edge| format!("group {} at {edge}", group.id),
            )
        });
        plan
    }
}

/// The NUMA node of a group's ring head.
fn head_numa(view: &View<'_>, pooled: &Pooled<'_>) -> Option<u32> {
    let numa = view.numa_of(pooled.devices.first()?)?;
    match &numa.body {
        Body::Numa(numa) => Some(numa.node),
        _ => None,
    }
}
