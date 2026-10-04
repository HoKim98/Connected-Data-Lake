//! The route and works of a cdylib build (`--features works`).
//!
//! - `#[offload]` `handle`: the Kubernetes API under `/api`, `/apis`,
//!   `/version`, `/healthz`, `/livez`, `/readyz` and `/openapi`, served by
//!   the wasm-direct gateway.
//! - `polylogy-kube/reconcile`: one control-plane pass over the store.
//! - `polylogy-kube/control-plane`: control-plane passes every
//!   `kube.reconcileMs` milliseconds, for the transitions time drives.
//! - `polylogy-kube/summary`: the object count of every resource and the
//!   phase of every pod, node, claim and DeviceLease.

use alloc::{collections::BTreeMap, string::String};
use core::time::Duration;

use wasm_direct_core::{builtins, export, print, result::Result};
use wasm_direct_http::{HttpHandle, HttpResponse, LazyHttpHandle, offload};

use crate::{
    api::{self, Ctx},
    clock::Instant,
    control, json,
    settings::Settings,
};

#[offload(
    route = r"^/(api|apis|version|healthz|livez|readyz|openapi)(/.*)?$",
    protocol = "L7/http"
)]
pub async fn handle(handle: HttpHandle) -> Result<HttpResponse> {
    let settings = Settings::load().await?;
    crate::serve::serve(handle, &settings).await
}

/// One reconcile pass; answers the store sequence before and after.
async fn pass(settings: &Settings) -> Result<(u64, u64)> {
    let now = Instant::now().await?;
    let ctx = Ctx { settings, now };
    let mut store = api::open(ctx, true).await.map_err(|_| wasm_direct_core::error::error!(Other))?;
    let before = store.seq;
    for problem in control::reconcile(&mut store, ctx).await {
        print::println!("polylogy-kube: {} {}: {}", problem.code, problem.reason, problem.message);
    }
    let after = store.seq;
    store.commit().await?;
    Ok((before, after))
}

#[export(namespace = "polylogy-kube", name = "reconcile")]
pub async fn reconcile() -> Result<()> {
    let settings = Settings::load().await?;
    let (before, after) = pass(&settings).await?;
    print::println!(
        "polylogy-kube reconcile: store {} sequence {before} -> {after}",
        settings.store_dir()
    );
    Ok(())
}

#[export(namespace = "polylogy-kube", name = "control-plane")]
pub async fn control_plane() -> Result<()> {
    let settings = Settings::load().await?;
    let period = Duration::from_millis(settings.kube.reconcile_ms.max(10));
    print::println!(
        "polylogy-kube control-plane: store {} every {} ms",
        settings.store_dir(),
        settings.kube.reconcile_ms
    );
    loop {
        match pass(&settings).await {
            Ok((before, after)) if after != before => {
                print::println!("polylogy-kube control-plane: sequence {before} -> {after}");
            }
            Ok(_) => {}
            Err(error) => print::println!("polylogy-kube control-plane: pass answers {error}"),
        }
        builtins::time::sleep(period).await?;
    }
}

#[export(namespace = "polylogy-kube", name = "summary")]
pub async fn summary() -> Result<()> {
    let settings = Settings::load().await?;
    let now = Instant::now().await?;
    let ctx = Ctx { settings: &settings, now };
    let store = api::open(ctx, false).await.map_err(|_| wasm_direct_core::error::error!(Other))?;
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for key in store.keys() {
        let storage = key.split('/').next().unwrap_or_default();
        *counts.entry(String::from(storage)).or_insert(0) += 1;
    }
    print::println!("store {} sequence {}", settings.store_dir(), store.seq);
    for (storage, count) in &counts {
        print::println!("  {storage}: {count}");
    }
    for (_, node) in store.range("nodes", None) {
        let ready = json::condition(node, "Ready").map_or("", |c| json::text(c, &["status"]));
        print::println!("node {} ready={ready}", json::name(node));
    }
    for (_, pod) in store.range("pods", None) {
        print::println!(
            "pod {}/{} phase={} node={} grants={}",
            json::namespace(pod),
            json::name(pod),
            json::text(pod, &["status", "phase"]),
            json::text(pod, &["spec", "nodeName"]),
            json::annotation(pod, "polylogy.io/grants").unwrap_or_default(),
        );
    }
    for (_, claim) in store.range("persistentvolumeclaims", None) {
        print::println!(
            "claim {}/{} phase={} volume={}",
            json::namespace(claim),
            json::name(claim),
            json::text(claim, &["status", "phase"]),
            json::text(claim, &["spec", "volumeName"]),
        );
    }
    for (_, lease) in store.range("deviceleases.polylogy.io", None) {
        print::println!(
            "devicelease {}/{} node={} count={} phase={}",
            json::namespace(lease),
            json::name(lease),
            json::text(lease, &["spec", "nodeName"]),
            json::int_at(lease, &["spec", "count"]).unwrap_or(0),
            json::text(lease, &["status", "phase"]),
        );
    }
    store.release().await
}
