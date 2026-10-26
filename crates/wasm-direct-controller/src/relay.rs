//! Persisted controller identity and outbound gateway reports over core eDMA.
mod consts;
mod progress;
mod stop;
mod stream;
#[cfg(feature = "relay")]
pub(crate) mod tunnel;
pub(crate) use progress::Progress;
use stop::Stop;
pub(crate) use stream::Connection;

use crate::Settings;
use alloc::{format, string::String, vec::Vec};
use core::{fmt, time::Duration};
use serde::{Deserialize, Serialize};
use wasm_direct_console::{
    User,
    control::{self, ControllerInfo, Registration, Reply, Report},
    storage,
};
use wasm_direct_core::{
    builtins,
    error::{ErrorKind, bail},
    result::Result,
};
use wasm_direct_tls::Request;

pub(crate) fn trace(message: impl fmt::Display) {
    wasm_direct_core::tracing::debug!("{message}");
}

/// A one-hour relay lease may arrive from a clock slightly ahead of this host.
/// The relay still enforces its original expiration; this bounds accepted skew.
pub(crate) fn validate_session_expiration(
    expires: i64,
    now: i64,
) -> Result<()> {
    if !matches!(expires.checked_sub(now), Some(1..=consts::LEASE_SECONDS)) {
        bail!(PermissionDenied, "session lifetime is invalid");
    }
    Ok(())
}

pub(crate) async fn exchange(
    settings: &Settings,
    request: Request<'_>,
    progress: Option<&Progress>,
) -> Result<wasm_direct_tls::Response> {
    exchange_stopping(settings, request, progress, None).await
}

async fn exchange_stopping(
    settings: &Settings,
    request: Request<'_>,
    _progress: Option<&Progress>,
    cancelled: Option<&crate::shutdown::Signal>,
) -> Result<wasm_direct_tls::Response> {
    let stop = Stop::with_cancel(
        settings,
        Duration::from_secs(consts::REQUEST_SECONDS),
        cancelled,
    )
    .await?;
    trace(format_args!("relay start: {} bytes", request.body.len()));
    let started = crate::tool::now_ms().await;
    let credentials = wasm_direct_tls::Credentials {
        ca_pem: &[],
        client_cert_pem: &[],
        client_key_pem: &[],
    };
    let response = request.halting_bounded_with_credentials(
        &credentials,
        &stop,
        consts::RESPONSE_BYTES,
    );
    let response = response.await.and_then(|response| {
        response.ok_or_else(|| ErrorKind::TimedOut.into())
    });
    stop.finish().await;
    let elapsed = crate::tool::now_ms().await.saturating_sub(started);
    match &response {
        Ok(response) => trace(format_args!(
            "relay HTTP {} after {} ms",
            response.status, elapsed
        )),
        Err(error) => {
            trace(format_args!("relay error after {} ms: {error}", elapsed))
        }
    }
    response
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Identity {
    pub id: String,
    pub secret: String,
}

impl Identity {
    pub async fn load(settings: &Settings) -> Result<Self> {
        if let (Some(identity), _) =
            storage::read(settings.filesystem, "controller/identity.json")
                .await?
        {
            return Ok(identity);
        }
        let mut random = [0u8; 64];
        builtins::clock::fill_random(&mut random).await?;
        let identity = Self {
            id: wasm_direct_fs::hex(&random[..32]),
            secret: wasm_direct_fs::hex(&random[32..]),
        };
        storage::write(
            settings.filesystem,
            "controller/identity.json",
            &identity,
            None,
        )
        .await?;
        Ok(identity)
    }

    pub async fn info(&self) -> ControllerInfo {
        // 교시: "모든 리소스는 고유한 UUID 를 가지도록 하라. 고유 UUID 를
        // 지원하는 경우 그 값을 그대로 사용하고"
        let machine = crate::platform::machine_id().await;
        let machine = wasm_direct_console::identity::native(&machine)
            .unwrap_or_else(|| {
                wasm_direct_console::identity::hardware("machine", &[&machine])
            });
        ControllerInfo {
            id: self.id.clone(),
            machine,
            name: crate::platform::hostname()
                .await
                .unwrap_or_else(|| "local".into()),
            platform: crate::platform::OS.into(),
            arch: crate::platform::ARCH.into(),
        }
    }
}

pub async fn register(
    settings: &Settings,
    identity: &Identity,
    token: &str,
) -> Result<()> {
    let registration = Registration {
        info: identity.info().await,
        credential_hash: control::digest(identity.secret.as_bytes()),
    };
    let authorization = format!("Bearer {token}");
    let url = format!("{}/api/controllers", settings.config.console_origin);
    let body = serde_json::to_vec(&registration)?;
    let reply = exchange(
        settings,
        Request {
            method: "POST",
            url: &url,
            headers: &[
                ("Authorization", &authorization),
                ("Content-Type", "application/json"),
            ],
            body: &body,
        },
        None,
    )
    .await?;
    if reply.status != 200 {
        trace(format_args!(
            "controller registration returned {}",
            reply.status
        ));
        return Err(match reply.status {
            400 | 422 => ErrorKind::InvalidInput,
            401 | 403 => ErrorKind::PermissionDenied,
            404 => ErrorKind::NotFound,
            409 | 429 => ErrorKind::WouldBlock,
            408 | 504 => ErrorKind::TimedOut,
            _ => ErrorKind::ConnectionAborted,
        }
        .into());
    }
    Ok(())
}

#[derive(Serialize)]
#[serde(untagged)]
enum WireResult<'a> {
    Snapshot(control::SnapshotResult),
    Value(&'a serde_json::Value),
}
#[derive(Serialize)]
struct WireOutcome<'a> {
    id: &'a str,
    state: control::CommandState,
    result: WireResult<'a>,
    error: &'a Option<String>,
}
#[derive(Serialize)]
struct WireReport<'a> {
    info: &'a ControllerInfo,
    snapshot: &'a Option<control::Snapshot>,
    outcomes: Vec<WireOutcome<'a>>,
    telemetry: &'a wasm_direct_console::telemetry::Sample,
}

fn encode_report(
    report: &Report,
    telemetry: &wasm_direct_console::telemetry::Sample,
) -> Result<Vec<u8>> {
    let outcomes = report
        .outcomes
        .iter()
        .map(|outcome| {
            let revision = report
                .snapshot
                .as_ref()
                .map(|snapshot| snapshot.revision)
                .or_else(|| {
                    outcome
                        .result
                        .get("revision")
                        .and_then(serde_json::Value::as_u64)
                });
            let result = if outcome.state == control::CommandState::Succeeded
                && outcome
                    .result
                    .get("resources")
                    .is_some_and(serde_json::Value::is_object)
                && outcome
                    .result
                    .get("graph")
                    .is_some_and(serde_json::Value::is_object)
                && let Some(revision) = revision
            {
                WireResult::Snapshot(control::SnapshotResult {
                    snapshot_revision: revision,
                })
            } else {
                WireResult::Value(&outcome.result)
            };
            WireOutcome {
                id: &outcome.id,
                state: outcome.state,
                result,
                error: &outcome.error,
            }
        })
        .collect();
    Ok(serde_json::to_vec(&WireReport {
        telemetry,
        info: &report.info,
        snapshot: &report.snapshot,
        outcomes,
    })?)
}

pub(crate) async fn report(
    settings: &Settings,
    identity: &Identity,
    user: &User,
    report: &Report,
    progress: &Progress,
    telemetry: &wasm_direct_console::telemetry::Sample,
) -> Result<Reply> {
    let _ = settings;
    progress.stage("encode").await?;
    progress
        .report(
            identity.clone(),
            user.clone(),
            encode_report(report, telemetry)?,
        )
        .await
}

pub(crate) async fn events(
    settings: &Settings,
    identity: &Identity,
    user: &User,
    sequence: u64,
    cancelled: &crate::shutdown::Signal,
    connection: &mut Connection,
) -> Result<u64> {
    let body = serde_json::to_vec(&serde_json::json!({"sequence":sequence}))?;
    let response = connection
        .call(
            settings,
            identity,
            user,
            control::transport::EVENTS,
            &body,
            Some(cancelled),
            None,
        )
        .await?;
    match response.kind {
        200 => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Cursor {
                sequence: u64,
            }
            Ok(serde_json::from_slice::<Cursor>(&response.bytes)?.sequence)
        }
        401 | 403 => Err(ErrorKind::PermissionDenied.into()),
        404 => Err(ErrorKind::NotFound.into()),
        _ => Err(ErrorKind::ConnectionAborted.into()),
    }
}
