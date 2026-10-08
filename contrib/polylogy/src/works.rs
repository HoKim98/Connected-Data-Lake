//! The works (`#[export]`, namespace `polylogy`) and the route
//! (`#[offload]`) of the polylogy module.
//!
//! Each work reads one optional JSON request from standard input and prints
//! `{"ok": …}` or `{"error": {kind, message}}` on standard output; `agent`
//! and `control-plane` report each heartbeat or changed pass as a tracing
//! event.

use alloc::{format, string::String};
use core::time::Duration;

use polylogy_control::{Action, process};
use polylogy_graph::{Demand, Format};
use polylogy_kube::{api::Ctx, clock::Instant, control};
use serde::Deserialize;
use serde_json::json;
use wasm_direct_core::{builtins, export, result::Result};
use wasm_direct_http::{HttpHandle, HttpResponse, LazyHttpHandle, offload};

use crate::consts::works::CLOCK_TICKS;
use crate::{
    Fault, Namespace,
    agent::{Agent, sync::api_fault},
    io,
    node::{
        CalibrateRequest, GraphQuery, LeaseRequest, PlaceRequest, VmRequest,
        WorkRequest,
    },
    settings::Settings,
};

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct LeaseRef {
    lease: String,
    ttl_ms: Option<u64>,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct ActRequest {
    actions: alloc::vec::Vec<Action>,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct StopRequest {
    name: String,
}

/// `discover`: the topology fragment of this machine and its summary;
/// `{"classes": [...]}` names classes in place of those on file with their
/// names.
#[export(namespace = "polylogy", name = "discover")]
pub async fn discover() -> Result<()> {
    let result = async {
        let graph = io::input().await?.node().await?.discover().await?;
        Ok(json!({ "summary": graph.summary(), "graph": graph }))
    }
    .await;
    io::print(result).await
}

/// `status`: the availability of every function of this machine;
/// `{"openProbe": true}` reads VFIO groups by opening their devices.
#[export(namespace = "polylogy", name = "status")]
pub async fn status() -> Result<()> {
    let result = async {
        let input = io::input().await?;
        let query: GraphQuery = input.parse()?;
        let local = input.node().await?.status(query.open_probe).await?;
        Ok(json!({ "status": local.status, "summary": local.graph.summary() }))
    }
    .await;
    io::print(result).await
}

/// `network`: the SNMP crawl from this machine and its graph fragment.
#[export(namespace = "polylogy", name = "network")]
pub async fn network() -> Result<()> {
    let result = async {
        let (crawl, graph) = io::input().await?.node().await?.network().await?;
        Ok(json!({ "crawl": crawl, "summary": graph.summary(), "graph": graph }))
    }
    .await;
    io::print(result).await
}

/// `graph`: this machine's graph merged with every peer's.
#[export(namespace = "polylogy", name = "graph")]
pub async fn graph() -> Result<()> {
    let result = async {
        let input = io::input().await?;
        let query: GraphQuery = input.parse()?;
        input.node().await?.cluster(&query).await
    }
    .await;
    io::print(result).await
}

/// `place`: the placement of one demand.
#[export(namespace = "polylogy", name = "place")]
pub async fn place() -> Result<()> {
    let result = async {
        let input = io::input().await?;
        let request: PlaceRequest = input.parse()?;
        input.node().await?.place(&request).await
    }
    .await;
    io::print(result).await
}

/// `lease`: a lease on the placed cards.
#[export(namespace = "polylogy", name = "lease")]
pub async fn lease() -> Result<()> {
    let result = async {
        let input = io::input().await?;
        let request: LeaseRequest = input.parse()?;
        input.node().await?.lease(&request).await
    }
    .await;
    io::print(result).await
}

/// `leases`: every lease on file.
#[export(namespace = "polylogy", name = "leases")]
pub async fn leases() -> Result<()> {
    let result =
        async { io::input().await?.node().await?.leases().await }.await;
    io::print(result).await
}

/// `renew`: `{lease, ttlMs?}` extended from now.
#[export(namespace = "polylogy", name = "renew")]
pub async fn renew() -> Result<()> {
    let result = async {
        let input = io::input().await?;
        let request: LeaseRef = input.parse()?;
        input
            .node()
            .await?
            .renew(&request.lease, request.ttl_ms)
            .await
    }
    .await;
    io::print(result).await
}

/// `release`: `{lease}` back to the previous bindings.
#[export(namespace = "polylogy", name = "release")]
pub async fn release() -> Result<()> {
    let result = async {
        let input = io::input().await?;
        let request: LeaseRef = input.parse()?;
        input.node().await?.release(&request.lease).await
    }
    .await;
    io::print(result).await
}

/// `act`: `{actions}` applied in order.
#[export(namespace = "polylogy", name = "act")]
pub async fn act() -> Result<()> {
    let result = async {
        let input = io::input().await?;
        let request: ActRequest = input.parse()?;
        input.node().await?.act(&request.actions).await
    }
    .await;
    io::print(result).await
}

/// `vm`: `{lease, spec?, stop?}` starts or stops the VM of a VFIO lease.
#[export(namespace = "polylogy", name = "vm")]
pub async fn vm() -> Result<()> {
    let result = async {
        let input = io::input().await?;
        let request: VmRequest = input.parse()?;
        input.node().await?.vm(&request).await
    }
    .await;
    io::print(result).await
}

/// `calibrate`: samples, edges and measuring tools folded into
/// `<state>/calibration.json`.
#[export(namespace = "polylogy", name = "calibrate")]
pub async fn calibrate() -> Result<()> {
    let result = async {
        let input = io::input().await?;
        let request: CalibrateRequest = input.parse()?;
        input.node().await?.calibrate(&request).await
    }
    .await;
    io::print(result).await
}

/// `launch`: one launch here or on the machine a peer serves.
#[export(namespace = "polylogy", name = "launch")]
pub async fn launch() -> Result<()> {
    let result = async {
        let input = io::input().await?;
        let request: WorkRequest = input.parse()?;
        input.node().await?.launch(&request).await
    }
    .await;
    io::print(result).await
}

/// `works`: every launch on file.
#[export(namespace = "polylogy", name = "works")]
pub async fn works() -> Result<()> {
    let result = async { io::input().await?.node().await?.works().await }.await;
    io::print(result).await
}

/// `stop`: `{name}` stops one launch.
#[export(namespace = "polylogy", name = "stop")]
pub async fn stop() -> Result<()> {
    let result = async {
        let input = io::input().await?;
        let request: StopRequest = input.parse()?;
        input.node().await?.stop(&request.name).await
    }
    .await;
    io::print(result).await
}

/// `agent`: the node agent (the kubelet role); the request's fields
/// (`nodeName`, `api`, `heartbeatSecs`, `rescanEvery`, `pollMs`,
/// `modulesDir`, `beats`) replace those of the configuration's `agent`.
#[export(namespace = "polylogy", name = "agent")]
pub async fn agent() -> Result<()> {
    let result = async {
        let input = io::input().await?;
        let mut node = input.node().await?;
        if let serde_json::Value::Object(fields) = input.value().clone() {
            let mut agent = serde_json::to_value(&node.settings.own.agent)?;
            if let serde_json::Value::Object(current) = &mut agent {
                current.extend(fields);
            }
            node.settings.own.agent = serde_json::from_value(agent)?;
        }
        let agent = Agent::new(node).await?;
        ::wasm_direct_core::tracing::info!(
            "{}",
            json!({ "agent": agent.name() })
        );
        agent.run().await
    }
    .await;
    io::print(result).await
}

/// One control-plane pass; answers the store sequence before and after and
/// what the controllers left undone.
async fn pass(
    settings: &Settings,
) -> crate::Result<(u64, u64, alloc::vec::Vec<String>)> {
    let now = Instant::now().await?;
    let ctx = Ctx {
        settings: &settings.kube,
        now,
    };
    let mut store = polylogy_kube::api::open(ctx, true)
        .await
        .map_err(api_fault)?;
    let before = store.seq;
    let problems = control::reconcile(&mut store, ctx)
        .await
        .into_iter()
        .map(|problem| String::from(api_fault(problem).message()))
        .collect();
    let after = store.seq;
    store.commit().await?;
    Ok((before, after, problems))
}

/// `control-plane`: reconcile passes every `kube.reconcileMs`, for the
/// transitions time drives (heartbeats, grace periods, schedules); the
/// request `{"passes": N}` ends it after N passes.
#[export(namespace = "polylogy", name = "control-plane")]
pub async fn control_plane() -> Result<()> {
    #[derive(Default, Deserialize)]
    #[serde(default)]
    struct Passes {
        passes: u64,
    }
    let result = async {
        let input = io::input().await?;
        let limit: Passes = input.parse()?;
        let settings = input.settings().await?;
        let period = Duration::from_millis(settings.kube.kube.reconcile_ms.max(10));
        ::wasm_direct_core::tracing::info!("{}", json!({ "store": settings.kube.store_dir(), "periodMs": settings.kube.kube.reconcile_ms }));
        let mut count = 0u64;
        loop {
            match pass(&settings).await {
                Ok((before, after, problems)) if after != before || !problems.is_empty() => {
                    ::wasm_direct_core::tracing::info!("{}", json!({ "pass": count, "seq": [before, after], "problems": problems }));
                }
                Ok(_) => {}
                Err(failure) => {
                    ::wasm_direct_core::tracing::warn!("{}", json!({ "pass": count, "error": io::error(&failure) }));
                }
            }
            count = count.saturating_add(1);
            if limit.passes > 0 && count >= limit.passes {
                return Ok::<_, Fault>(json!({ "passes": count }));
            }
            builtins::time::sleep(period).await?;
        }
    }
    .await;
    io::print(result).await
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct ClaimWork {
    demand: Demand,
    /// Milliseconds the work holds the claim before it returns the devices.
    hold_ms: u64,
    /// Returns the devices by dropping the claim in place of awaiting
    /// `release`.
    drop: bool,
}

fn since(start: i64, now: i64) -> u64 {
    u64::try_from(now.saturating_sub(start)).unwrap_or(0)
}

/// Milliseconds of CPU time this process has used, user and system time of
/// every thread, from `<procfs>/self/stat` at its clock-tick resolution.
async fn cpu_ms(procfs: &str) -> Option<u64> {
    let stat = polylogy_control::attr::text(&format!("{procfs}/self/stat"))
        .await
        .ok()?;
    // Fields 14 and 15 (utime, stime), counted from field 3 after the name.
    let mut fields = stat.rsplit_once(')')?.1.split_whitespace().skip(11);
    let user: u64 = fields.next()?.parse().ok()?;
    let system: u64 = fields.next()?.parse().ok()?;
    Some((user + system) * 1000 / CLOCK_TICKS)
}

/// `claim`: `{demand, holdMs, drop}` opens the namespace, claims the
/// demand, holds it, and returns the devices by `release` or by dropping
/// the claim; one line per step, the timings and the CPU time of the
/// return.
#[export(namespace = "polylogy", name = "claim")]
pub async fn claim() -> Result<()> {
    let result = async {
        let input = io::input().await?;
        let request: ClaimWork = input.parse()?;
        let start = process::now_ms().await?;
        let namespace = Namespace::over(input.node().await?).await?;
        let opened = process::now_ms().await?;
        let claim = namespace.claim(request.demand).await?;
        let claimed = process::now_ms().await?;
        let lease = claim.lease().id.clone();
        ::wasm_direct_core::tracing::info!("{}", json!({ "claimed": lease, "machine": claim.lease().machine, "devices": claim.devices(), "outcomes": claim.outcomes().len() }));
        if request.hold_ms > 0 {
            builtins::time::sleep(Duration::from_millis(request.hold_ms)).await?;
        }
        let procfs = namespace.node().settings.control.procfs.clone();
        let cpu_held = cpu_ms(&procfs).await;
        let held = process::now_ms().await?;
        let report = if request.drop {
            drop(claim);
            None
        } else {
            Some(claim.release().await?)
        };
        let returned = process::now_ms().await?;
        let cpu_returned = cpu_ms(&procfs).await;
        let on_file = namespace.node().ledger().lease(&lease).await.is_ok();
        Ok::<_, Fault>(json!({
            "lease": lease,
            "by": if request.drop { "drop" } else { "release" },
            "leaseOnFile": on_file,
            "releaseOutcomes": report.map(|report| report.outcomes.len()),
            "ms": {
                "open": since(start, opened),
                "claim": since(opened, claimed),
                "return": since(held, returned),
            },
            "cpuMs": {
                "return": cpu_held.zip(cpu_returned).map(|(held, returned)| returned.saturating_sub(held)),
            },
        }))
    }
    .await;
    io::print(result).await
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct PathWork {
    from: String,
    to: String,
}

/// `path`: `{from, to}` the way between the vertices two selectors name in
/// the namespace, each hop with its line.
#[export(namespace = "polylogy", name = "path")]
pub async fn path() -> Result<()> {
    let result = async {
        let input = io::input().await?;
        let request: PathWork = input.parse()?;
        let namespace = Namespace::over(input.node().await?).await?;
        let path = namespace.path(&request.from, &request.to)?;
        Ok::<_, Fault>(json!({ "solid": path.solid(), "dotted": path.dotted(), "text": path.text(), "path": path }))
    }
    .await;
    io::print(result).await
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct RenderWork {
    format: Format,
    /// Prints the rendering alone in place of the JSON answer.
    raw: bool,
}

/// `render`: `{format, raw}` the namespace as Graphviz text (`dot`), JSON
/// or the domain trees (`text`); `raw` prints the rendering alone.
#[export(namespace = "polylogy", name = "render")]
pub async fn render() -> Result<()> {
    let result = async {
        let input = io::input().await?;
        let request: RenderWork = input.parse()?;
        let namespace = Namespace::over(input.node().await?).await?;
        Ok::<_, Fault>((request.raw, namespace.render(request.format)))
    }
    .await;
    match result {
        Ok((true, text)) => {
            io::write_stdout(text.as_bytes()).await.map_err(Into::into)
        }
        Ok((false, text)) => io::print(Ok(json!({ "text": text }))).await,
        Err(failure) => io::print::<()>(Err(failure)).await,
    }
}

/// The gateway route: the node API and the Kubernetes API.
#[offload(
    route = r"^/(polylogy/v1|api|apis|version|healthz|livez|readyz|openapi)(/.*)?$",
    protocol = "L7/http"
)]
pub async fn handle(handle: HttpHandle) -> Result<HttpResponse> {
    crate::api::serve(handle).await
}
