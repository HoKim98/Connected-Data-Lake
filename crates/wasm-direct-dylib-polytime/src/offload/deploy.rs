//! Plan-driven deployment of the compiled stages.
//!
//! The tasks of one warm-up step go to `Namespace::plan`: a task is one
//! warm-up call that names file-backed constants first, in call order,
//! with those constants. The compiled stages fix the shape the costs
//! answer: the chips and PE clusters per chip every stage shares, on the
//! classes whose target compiled them. `Namespace::deploy` holds the plan's
//! groups, and each held group opens through the backend its class names
//! ([`super::backend`]). One group serves through its own executor;
//! several serve through [`Groups`], each constant at home on the group of
//! the task that names it.

use alloc::{boxed::Box, format, string::String, vec, vec::Vec};
use std::collections::BTreeMap;

use polytime_machine_npu::compiler::compile::PreparedOffloads;
use polytime_machine_npu::runtime::backend::{
    self, AcceleratorClass, Cost, Costs, Form, Objective, PlanDemand, Shape,
    Task, Workload,
};
use polytime_machine_npu::stage::StageSet;

use super::{ResidentExecution, backend::registry, groups::Groups};

/// The costs of the compiled stages: one shape on the classes whose target
/// compiled them, with the stages' port traffic as the ring workload.
struct Compiled {
    target: &'static str,
    k: u32,
    units: u32,
    workload: Workload,
}

impl Costs for Compiled {
    fn shapes(&self, class: &AcceleratorClass) -> Vec<(u32, u32)> {
        if class.target.as_deref() == Some(self.target) {
            vec![(self.k, self.units)]
        } else {
            Vec::new()
        }
    }

    fn cost(&self, task: u32, shape: &Shape) -> Option<Cost> {
        (shape.k == self.k && shape.units == self.units).then(|| Cost {
            // The cost model of the lowering prices the stages; until it
            // does, the plan ranks the groups by their routes alone.
            seconds: 0.0,
            workload: if task == 0 {
                self.workload.clone()
            } else {
                Workload::default()
            },
            per_device_bytes: 0,
        })
    }

    fn host(&self, _task: u32, _machine: &str) -> Option<f64> {
        None
    }
}

/// The tasks of the warm-up step: `constants` lists `(identity, bytes,
/// call)` in warm-up order, and each call that names new constants is one
/// task.
fn tasks(constants: &[(u64, u64, u64)]) -> Vec<Task> {
    let mut tasks: Vec<Task> = Vec::new();
    let mut last = None;
    for &(identity, bytes, call) in constants {
        if last != Some(call) {
            let id = u32::try_from(tasks.len()).unwrap_or(u32::MAX);
            tasks.push(Task {
                id,
                order: id,
                calls: 1.0,
                ..Task::default()
            });
            last = Some(call);
        }
        if let Some(task) = tasks.last_mut() {
            task.constants.push((identity, bytes));
        }
    }
    if tasks.is_empty() {
        tasks.push(Task {
            id: 0,
            calls: 1.0,
            ..Task::default()
        });
    }
    tasks
}

/// Plan, deploy and open the compiled stages; the resident execution that
/// serves them.
pub(super) fn deploy(
    prepared: &PreparedOffloads,
    constants: &[(u64, u64, u64)],
) -> Result<Box<dyn ResidentExecution>, String> {
    let set = StageSet::open(&prepared.output)?;
    let members = prepared
        .stages
        .iter()
        .map(|stage| stage.name.clone())
        .collect::<Vec<_>>();
    let programs = members
        .iter()
        .map(|name| set.stage(name))
        .collect::<Result<Vec<_>, _>>()?;
    let program = programs
        .iter()
        .min_by_key(|program| {
            program
                .tasks
                .iter()
                .map(|task| task.actual_bytes)
                .sum::<u64>()
        })
        .ok_or("NPU deployment requires a device stage")?
        .clone();
    let backends = registry();
    // Device stages run on the classes of the RNGD target.
    let costs = Compiled {
        target: backend::TARGET,
        k: u32::try_from(program.chip_count).map_err(|_| "stage chip count")?,
        units: u32::try_from(program.clusters_per_chip)
            .map_err(|_| "stage cluster count")?,
        workload: backend::program_workload(&programs),
    };
    let tasks = tasks(constants);
    let homes_of = tasks
        .iter()
        .map(|task| {
            (
                task.id,
                task.constants
                    .iter()
                    .map(|&(identity, _)| identity)
                    .collect::<Vec<_>>(),
            )
        })
        .collect::<BTreeMap<_, _>>();
    let demand = PlanDemand {
        tasks,
        forms: vec![Form::Physical],
        objective: Objective::Latency,
        expected_steps: 1.0,
        ..PlanDemand::default()
    };
    let classes = backends
        .iter()
        .flat_map(|backend| backend.classes())
        .collect::<Vec<_>>();
    let deployment = backend::deploy(classes, demand, costs, true)
        .map_err(|error| format!("deployment: {error}"))?;
    let plan = deployment.plan().clone();
    let held = deployment.into_held();
    let groups = held.len();
    let opened = std::thread::scope(|scope| {
        let opening = held
            .into_iter()
            .map(|held| {
                let backends = &backends;
                let members = &members;
                scope.spawn(move || {
                    let backend = backends
                        .iter()
                        .find(|backend| backend.target() == held.group.target)
                        .ok_or_else(|| {
                            format!(
                                "no backend drives target {}",
                                held.group.target
                            )
                        })?;
                    backend.open(held, prepared, members)
                })
            })
            .collect::<Vec<_>>();
        opening
            .into_iter()
            .map(|open| {
                open.join().map_err(|_| {
                    String::from("group open thread completed with a panic")
                })?
            })
            .collect::<Result<Vec<_>, String>>()
    })?;
    if groups == 1 {
        return opened
            .into_iter()
            .next()
            .ok_or_else(|| String::from("the deployment opened zero groups"));
    }
    let mut homes = BTreeMap::new();
    let mut shares = vec![0u64; groups];
    for assignment in &plan.assignments {
        let Some(group) = assignment
            .group
            .and_then(|group| usize::try_from(group).ok())
        else {
            continue;
        };
        for &identity in homes_of.get(&assignment.task).into_iter().flatten() {
            homes.entry(identity).or_insert(group);
        }
    }
    let mut ranges = BTreeMap::new();
    for &(identity, bytes, _) in constants {
        if let Some(&group) = homes.get(&identity) {
            shares[group] += bytes;
            ranges.insert(identity, (identity.saturating_add(bytes), group));
        }
    }
    ::wasm_direct_core::tracing::info!(
        "Polytime NPU deployment places {} constants over {groups} plan \
         groups: {shares:?} bytes",
        constants.len()
    );
    Ok(Box::new(Groups::new(opened, ranges)))
}
