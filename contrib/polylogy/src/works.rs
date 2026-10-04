//! The works (`#[export]`, namespace `polylogy`) and the route
//! (`#[offload]`) of the polylogy module.
//!
//! Each work reads one optional JSON request from standard input and prints
//! `{"ok": …}` or `{"error": {kind, message}}` on standard output; `agent`
//! and `control-plane` print one line per heartbeat or per changed pass.

use alloc::string::String;
use core::time::Duration;

use polylogy_control::Action;
use polylogy_kube::{api::Ctx, clock::Instant, control};
use serde::Deserialize;
use serde_json::json;
use wasm_direct_core::{builtins, export, print, result::Result};
use wasm_direct_http::{HttpHandle, HttpResponse, LazyHttpHandle, offload};

use crate::{
    Fault,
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
/// `{"classes": [...]}` names classes besides those on file.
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
        print::println!("{}", json!({ "agent": agent.name() }));
        agent.run().await
    }
    .await;
    io::print(result).await
}

/// One control-plane pass; answers the store sequence before and after and
/// what the controllers could not do.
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
        print::println!("{}", json!({ "store": settings.kube.store_dir(), "periodMs": settings.kube.kube.reconcile_ms }));
        let mut count = 0u64;
        loop {
            match pass(&settings).await {
                Ok((before, after, problems)) if after != before || !problems.is_empty() => {
                    print::println!("{}", json!({ "pass": count, "seq": [before, after], "problems": problems }));
                }
                Ok(_) => {}
                Err(failure) => print::println!("{}", json!({ "pass": count, "error": io::error(&failure) })),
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

/// The gateway route: the node API and the Kubernetes API.
#[offload(
    route = r"^/(polylogy/v1|api|apis|version|healthz|livez|readyz|openapi)(/.*)?$",
    protocol = "L7/http"
)]
pub async fn handle(handle: HttpHandle) -> Result<HttpResponse> {
    crate::api::serve(handle).await
}
