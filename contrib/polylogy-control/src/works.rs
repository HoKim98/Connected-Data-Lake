//! The `polylogy/control` work: one JSON call on standard input, one JSON
//! answer on standard output.

use alloc::{boxed::Box, format, string::String, vec::Vec};

use polylogy_graph::AcceleratorClass;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use wasm_direct_core::{builtins, error::ErrorKind, export};

use crate::{
    action::Action,
    attr,
    cgroup::{self, Group},
    config::Config,
    consts::works::CHUNK,
    fault::{Fault, Result, bail},
    kmod,
    launch::{self, Launch},
    ledger::{Ledger, Request},
    lock, pci, process, vfio,
    vm::{self, Passthrough, VmFiles, VmSpec},
};

/// One control call.
#[derive(Clone, Debug, Deserialize)]
#[serde(tag = "op", rename_all = "kebab-case", rename_all_fields = "camelCase")]
enum Call {
    /// The effective configuration.
    Config,
    /// Tool names resolved to absolute paths.
    Tools { names: Vec<String> },
    /// Identity, binding, place, capabilities, ACS and DPC of functions.
    Inspect { functions: Vec<String> },
    /// Applies actions in order and stops at the first failure.
    Act { actions: Vec<Action> },
    /// Every function of a class and how it stands.
    Survey { class: ClassRef },
    /// Every class on file.
    Classes,
    /// Every lease on file.
    Leases,
    /// Grants a lease.
    Acquire(Box<Request>),
    /// Extends a lease.
    Renew { lease: String, ttl_ms: Option<u64> },
    /// Returns a lease's functions.
    Release { lease: String },
    /// Reclaims expired leases whose holder is gone.
    Reclaim,
    /// Starts the VM of a VFIO lease.
    Vm { lease: String, spec: VmSpec },
    /// Stops the VM of a lease.
    VmStop { lease: String },
    /// The qemu command line of a VM over the given functions.
    VmPlan {
        id: String,
        functions: Vec<String>,
        spec: VmSpec,
    },
    /// Starts a launch in its own cgroup.
    Launch(Launch),
    /// Kills and removes a cgroup.
    Stop { group: Group },
    /// The process ids of a cgroup.
    Procs { group: Group },
    /// Runs a tool to its end.
    Run { tool: String, args: Vec<String> },
    /// Who holds the mkdir-protocol locks and flock files named.
    Locks {
        mkdir: Vec<String>,
        flock: Vec<String>,
    },
}

/// A class by its name on file, or the class object itself.
#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
enum ClassRef {
    Name(String),
    Inline(Box<AcceleratorClass>),
}

#[derive(Serialize)]
struct Inspection {
    function: pci::Function,
    chain: Vec<String>,
    switch: Option<String>,
    port_type: Option<pci::PortType>,
    link: Option<(u16, u16)>,
    capabilities: Vec<pci::Capability>,
    acs: Option<Value>,
    dpc: Option<Value>,
    group_members: Vec<String>,
    group_open: Option<bool>,
    reset_method: Option<String>,
}

async fn read_stdin() -> Result<Vec<u8>> {
    let mut input = Vec::new();
    while builtins::pipe::read(0, &mut input, CHUNK, false).await? > 0 {}
    Ok(input)
}

async fn write_stdout(answer: &Value) -> Result<()> {
    let mut bytes = ::serde_json::to_vec(answer)?;
    bytes.push(b'\n');
    let mut rest = bytes.as_slice();
    while !rest.is_empty() {
        let written =
            builtins::pipe::write(rest, 1, attr::count(rest.len()), false)
                .await?;
        let Some(next) = usize::try_from(written)
            .ok()
            .filter(|written| *written > 0)
            .and_then(|written| rest.get(written..))
        else {
            bail!(WriteZero, "standard output took zero bytes")
        };
        rest = next;
    }
    Ok(())
}

async fn inspect(config: &Config, function: &str) -> Result<Inspection> {
    let identity = pci::function(config, function).await?;
    let space = pci::config_space(config, function).await?;
    let acs = pci::find(&space, pci::EXT_ACS, true).map(|at| {
        json!({
            "offset": at,
            "capability": pci::word(&space, at + 4),
            "control": pci::word(&space, at + 6),
        })
    });
    let dpc = pci::find(&space, pci::EXT_DPC, true).map(|at| {
        json!({
            "offset": at,
            "capability": pci::word(&space, at + 4),
            "control": pci::word(&space, at + 6),
            "status": pci::word(&space, at + 8),
        })
    });
    let (group_members, group_open) = match &identity.iommu_group {
        Some(group) => (
            vfio::members(config, group).await?,
            if identity.binding.driver.as_deref() == Some(vfio::DRIVER) {
                Some(vfio::group_open(config, group).await?)
            } else {
                None
            },
        ),
        None => (Vec::new(), None),
    };
    Ok(Inspection {
        chain: pci::chain(config, function).await?,
        switch: pci::switch_of(config, function).await?,
        port_type: pci::port_type(&space),
        link: pci::link(&space),
        capabilities: pci::capabilities(&space),
        acs,
        dpc,
        group_members,
        group_open,
        reset_method: attr::text_opt(&format!(
            "{}/reset_method",
            config.device(function)
        ))
        .await?,
        function: identity,
    })
}

async fn call(config: &Config, call: Call) -> Result<Value> {
    let ledger = Ledger::new(config);
    Ok(match call {
        Call::Config => ::serde_json::to_value(config)?,
        Call::Tools { names } => {
            let mut tools = ::serde_json::Map::new();
            for name in names {
                let found = match process::resolve(config, &name).await {
                    Ok(path) => Value::String(path),
                    Err(fault) => Value::String(format!("{fault}")),
                };
                tools.insert(name, found);
            }
            Value::Object(tools)
        }
        Call::Inspect { functions } => {
            let mut found = Vec::new();
            for function in functions {
                found.push(inspect(config, &function).await?);
            }
            ::serde_json::to_value(found)?
        }
        Call::Act { actions } => {
            let mut outcomes = Vec::new();
            for action in actions {
                match action.apply(config).await {
                    Ok(outcome) => {
                        outcomes.push(::serde_json::to_value(outcome)?)
                    }
                    Err(fault) => {
                        outcomes.push(json!({ "action": action, "error": format!("{fault}") }));
                        break;
                    }
                }
            }
            Value::Array(outcomes)
        }
        Call::Survey { class } => {
            let class = match class {
                ClassRef::Name(name) => ledger.class(&name).await?,
                ClassRef::Inline(class) => *class,
            };
            ::serde_json::to_value(ledger.survey(&class).await?)?
        }
        Call::Classes => ::serde_json::to_value(ledger.classes().await?)?,
        Call::Leases => ::serde_json::to_value(ledger.leases().await?)?,
        Call::Acquire(request) => {
            ::serde_json::to_value(ledger.acquire(&request).await?)?
        }
        Call::Renew { lease, ttl_ms } => {
            ::serde_json::to_value(ledger.renew(&lease, ttl_ms).await?)?
        }
        Call::Release { lease } => {
            ::serde_json::to_value(ledger.release(&lease).await?)?
        }
        Call::Reclaim => ::serde_json::to_value(ledger.reclaim().await?)?,
        Call::Vm { lease, spec } => {
            let (lease, running) = ledger.start_vm(&lease, &spec).await?;
            json!({ "lease": lease, "vm": running })
        }
        Call::VmStop { lease } => {
            ::serde_json::to_value(ledger.stop_vm(&lease).await?)?
        }
        Call::VmPlan {
            id,
            functions,
            mut spec,
        } => {
            vm::resolve_machine(config, &mut spec).await?;
            let mut passthrough = Vec::with_capacity(functions.len());
            for function in functions {
                let identity = pci::function(config, &function).await?;
                passthrough.push(Passthrough {
                    switch: pci::switch_of(config, &function).await?,
                    numa: identity.numa,
                    prefetch64_bytes: pci::prefetch64_bytes(config, &function)
                        .await?,
                    function,
                });
            }
            let numa = spec.numa.or_else(|| vm::shared_numa(&passthrough));
            let vcpus = match (spec.vcpus, numa) {
                (0, Some(node)) => {
                    vm::cpu_count(&vm::node_cpus(config, node).await?)
                }
                (0, None) => 1,
                (count, _) => count,
            };
            let files = VmFiles::of(config, &id);
            let memory = vm::memory(config, numa, &spec).await?;
            json!({
                "functions": passthrough,
                "numa": numa,
                "memory": memory,
                "vcpus": vcpus,
                "group": vm::group_of(config, &id),
                "argv": vm::arguments(&id, &spec, &passthrough, memory, vcpus, &files),
            })
        }
        Call::Launch(spec) => {
            ::serde_json::to_value(launch::start(config, &spec).await?)?
        }
        Call::Stop { group } => {
            let count = cgroup::procs(config, &group)
                .await
                .map_or(0, |procs| procs.len());
            launch::stop(config, &group).await?;
            json!({ "group": group, "killed": count })
        }
        Call::Procs { group } => {
            ::serde_json::to_value(cgroup::procs(config, &group).await?)?
        }
        Call::Run { tool, args } => {
            let args: Vec<&str> = args.iter().map(String::as_str).collect();
            ::serde_json::to_value(process::run(config, &tool, &args).await?)?
        }
        Call::Locks { mkdir, flock } => {
            let mut mkdir_holders = ::serde_json::Map::new();
            for path in mkdir {
                let holder =
                    lock::mkdir_holder(&path, lock::OWNER_FILE).await?;
                mkdir_holders.insert(path, ::serde_json::to_value(holder)?);
            }
            let mut flock_free = ::serde_json::Map::new();
            for path in flock {
                let free = match lock::try_flock(&path).await {
                    Ok(held) => {
                        held.release().await?;
                        true
                    }
                    Err(fault) if *fault.kind() == ErrorKind::ResourceBusy => {
                        false
                    }
                    Err(fault) => return Err(fault),
                };
                flock_free.insert(path, Value::Bool(free));
            }
            json!({
                "mkdir": mkdir_holders,
                "flockFree": flock_free,
                "autoprobe": kmod::autoprobe(config).await?,
            })
        }
    })
}

/// `polylogy/control`: one call in, its answer or its failure out.
#[export(namespace = "polylogy", name = "control")]
pub async fn control() -> wasm_direct_core::result::Result<()> {
    let answer = async {
        let config = Config::load().await?;
        let input = read_stdin().await?;
        let call: Call = ::serde_json::from_slice(&input)?;
        self::call(&config, call).await
    }
    .await;
    let answer = match answer {
        Ok(value) => json!({ "ok": value }),
        Err(fault) => json!({ "error": {
            "kind": format!("{:?}", fault.kind()),
            "message": fault.message(),
        }}),
    };
    write_stdout(&answer).await.map_err(Fault::into)
}
