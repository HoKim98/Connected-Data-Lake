//! The route and works of a cdylib build (`--features works`).
//!
//! - `#[offload]` `handle`: the Kubernetes API under `/api`, `/apis`,
//!   `/version`, `/healthz`, `/livez`, `/readyz` and `/openapi`, served by the
//!   wasm-direct gateway.
//! - `polylogy-kube/reconcile`: one control-plane pass over the store.
//! - `polylogy-kube/control-plane`: control-plane passes every
//!   `kube.reconcileMs` milliseconds, for the transitions time drives.
//! - `polylogy-kube/summary`: the object count of every resource and the phase
//!   of every pod, node, claim and DeviceLease.
//!
//! `reconcile` and `summary` take one optional JSON request on standard input,
//! whose `config` field names the configuration file in place of
//! `/etc/polylogy/config.json`.

use alloc::{collections::BTreeMap, format, string::String};
use core::{fmt::Write, time::Duration};

use serde_json::Value;
use wasm_direct_core::{builtins, export, result::Result};
use wasm_direct_http::{HttpHandle, HttpResponse, LazyHttpHandle, offload};

use crate::{
    api::{self, Ctx},
    clock::Instant,
    control, io, json,
    settings::{CONFIG_PATH, Settings},
};

#[offload(
    route = r"^/(api|apis|version|healthz|livez|readyz|openapi)(/.*)?$",
    protocol = "L7/http"
)]
pub async fn handle(handle: HttpHandle) -> Result<HttpResponse> {
    let settings = Settings::load().await?;
    crate::serve::serve(handle, &settings).await
}

/// The settings of the configuration file the request on standard input
/// names; blank input is an empty object.
async fn requested() -> Result<Settings> {
    let bytes = io::read_stdin().await?;
    let value = if bytes.iter().all(u8::is_ascii_whitespace) {
        Value::Object(::serde_json::Map::new())
    } else {
        ::serde_json::from_slice(&bytes)?
    };
    Settings::load_from(
        value
            .get("config")
            .and_then(Value::as_str)
            .unwrap_or(CONFIG_PATH),
    )
    .await
}

/// One reconcile pass; answers the store sequence before and after.
async fn pass(settings: &Settings) -> Result<(u64, u64)> {
    let now = Instant::now().await?;
    let ctx = Ctx { settings, now };
    let mut store = api::open(ctx, true)
        .await
        .map_err(|_| wasm_direct_core::error::error!(Other))?;
    let before = store.seq;
    for problem in control::reconcile(&mut store, ctx).await {
        ::wasm_direct_core::tracing::warn!(
            "polylogy-kube: {} {}: {}",
            problem.code,
            problem.reason,
            problem.message
        );
    }
    let after = store.seq;
    store.commit().await?;
    Ok((before, after))
}

#[export(namespace = "polylogy-kube", name = "reconcile")]
pub async fn reconcile() -> Result<()> {
    let settings = requested().await?;
    let (before, after) = pass(&settings).await?;
    let line = format!(
        "polylogy-kube reconcile: store {} sequence {before} -> {after}\n",
        settings.store_dir()
    );
    io::write_stdout(line.as_bytes()).await
}

#[export(namespace = "polylogy-kube", name = "control-plane")]
pub async fn control_plane() -> Result<()> {
    let settings = Settings::load().await?;
    let period = Duration::from_millis(settings.kube.reconcile_ms.max(10));
    ::wasm_direct_core::tracing::info!(
        "polylogy-kube control-plane: store {} every {} ms",
        settings.store_dir(),
        settings.kube.reconcile_ms
    );
    loop {
        match pass(&settings).await {
            Ok((before, after)) if after != before => {
                ::wasm_direct_core::tracing::info!(
                    "polylogy-kube control-plane: sequence {before} -> {after}"
                );
            }
            Ok(_) => {}
            Err(error) => {
                ::wasm_direct_core::tracing::warn!(
                    "polylogy-kube control-plane: pass answers {error}"
                );
            }
        }
        builtins::time::sleep(period).await?;
    }
}

#[export(namespace = "polylogy-kube", name = "summary")]
pub async fn summary() -> Result<()> {
    let settings = requested().await?;
    let now = Instant::now().await?;
    let ctx = Ctx {
        settings: &settings,
        now,
    };
    let store = api::open(ctx, false)
        .await
        .map_err(|_| wasm_direct_core::error::error!(Other))?;
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for key in store.keys() {
        let storage = key.split('/').next().unwrap_or_default();
        *counts.entry(String::from(storage)).or_insert(0) += 1;
    }
    let mut text =
        format!("store {} sequence {}\n", settings.store_dir(), store.seq);
    for (storage, count) in &counts {
        if let Err(error) = writeln!(text, "  {storage}: {count}") {
            ::wasm_direct_core::tracing::warn!(
                "failed to format a report line: {error}"
            );
        }
    }
    for (_, node) in store.range("nodes", None) {
        let ready = json::condition(node, "Ready")
            .map_or("", |c| json::text(c, &["status"]));
        if let Err(error) =
            writeln!(text, "node {} ready={ready}", json::name(node))
        {
            ::wasm_direct_core::tracing::warn!(
                "failed to format a report line: {error}"
            );
        }
    }
    for (_, pod) in store.range("pods", None) {
        if let Err(error) = writeln!(
            text,
            "pod {}/{} phase={} node={} grants={}",
            json::namespace(pod),
            json::name(pod),
            json::text(pod, &["status", "phase"]),
            json::text(pod, &["spec", "nodeName"]),
            json::annotation(pod, "polylogy.io/grants").unwrap_or_default(),
        ) {
            ::wasm_direct_core::tracing::warn!(
                "failed to format a report line: {error}"
            );
        }
    }
    for (_, claim) in store.range("persistentvolumeclaims", None) {
        if let Err(error) = writeln!(
            text,
            "claim {}/{} phase={} volume={}",
            json::namespace(claim),
            json::name(claim),
            json::text(claim, &["status", "phase"]),
            json::text(claim, &["spec", "volumeName"]),
        ) {
            ::wasm_direct_core::tracing::warn!(
                "failed to format a report line: {error}"
            );
        }
    }
    for (_, lease) in store.range("deviceleases.polylogy.io", None) {
        if let Err(error) = writeln!(
            text,
            "devicelease {}/{} node={} count={} phase={}",
            json::namespace(lease),
            json::name(lease),
            json::text(lease, &["spec", "nodeName"]),
            json::int_at(lease, &["spec", "count"]).unwrap_or(0),
            json::text(lease, &["status", "phase"]),
        ) {
            ::wasm_direct_core::tracing::warn!(
                "failed to format a report line: {error}"
            );
        }
    }
    let written = io::write_stdout(text.as_bytes()).await;
    store.release().await?;
    written
}
