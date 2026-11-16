//! Persisted controller identity and outbound gateway reports over core eDMA.
mod consts;
pub(crate) use consts::CONTROLLER_AUTHORIZATION;
// 교시: "각 서브시스템은 반드시 cfg feature 로 gated 되어야 한다."
#[cfg(feature = "relay")]
mod progress;
mod stop;
#[cfg(feature = "relay")]
mod stream;
#[cfg(feature = "relay")]
pub(crate) mod tunnel;
#[cfg(feature = "relay")]
pub(crate) use progress::Progress;
use stop::Stop;
#[cfg(feature = "relay")]
pub(crate) use stream::Connection;

use crate::Settings;
use alloc::{format, string::String, vec::Vec};
use core::{fmt, time::Duration};
use serde::{Deserialize, Serialize};
#[cfg(feature = "relay")]
use wasm_direct_console::{
    User,
    control::{self, Registration, Reply, Report},
};
use wasm_direct_console::{control::ControllerInfo, storage};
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
pub(crate) fn check_session_expiration(expires: i64, now: i64) -> Result<()> {
    if !matches!(expires.checked_sub(now), Some(1..=consts::LEASE_SECONDS)) {
        bail!(PermissionDenied, "session lifetime is invalid");
    }
    Ok(())
}

pub(crate) async fn exchange(
    settings: &Settings,
    request: Request<'_>,
) -> Result<wasm_direct_tls::Response> {
    exchange_stopping(settings, request, None).await
}

pub(crate) async fn exchange_stopping(
    settings: &Settings,
    request: Request<'_>,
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

// 교시: "느긋할 땐 자원을 절약하고 바쁠 땐 DPDK 가 되는"
// The caller's kept connection carries consecutive requests to one relay
// origin, so a request costs its exchange alone and the handshake runs once
// per connection; a kept connection the relay closed opens again once.
pub(crate) async fn exchange_kept(
    settings: &Settings,
    kept: &mut Option<wasm_direct_tls::Connection>,
    request: Request<'_>,
) -> Result<wasm_direct_tls::Response> {
    let stop = Stop::with_cancel(
        settings,
        Duration::from_secs(consts::REQUEST_SECONDS),
        None,
    )
    .await?;
    trace(format_args!(
        "relay kept start: {} bytes",
        request.body.len()
    ));
    let started = crate::tool::now_ms().await;
    let credentials = wasm_direct_tls::Credentials {
        ca_pem: &[],
        client_cert_pem: &[],
        client_key_pem: &[],
    };
    let mut reused = kept.is_some();
    let response = loop {
        let mut connection = match kept.take() {
            Some(connection) => connection,
            None => match wasm_direct_tls::Connection::open_halting(
                request.url,
                &credentials,
                &stop,
            )
            .await
            {
                Ok(Some(connection)) => connection,
                Ok(None) => break Err(ErrorKind::TimedOut.into()),
                Err(error) => break Err(error),
            },
        };
        let answer = connection
            .exchange_halting(
                Request {
                    method: request.method,
                    url: request.url,
                    headers: request.headers,
                    body: request.body,
                },
                &stop,
                consts::RESPONSE_BYTES,
            )
            .await;
        match answer {
            Ok(Some(response)) => {
                *kept = Some(connection);
                break Ok(response);
            }
            Ok(None) => {
                let _ = connection.close().await;
                break Err(ErrorKind::TimedOut.into());
            }
            Err(error) => {
                let _ = connection.close().await;
                if !core::mem::replace(&mut reused, false) {
                    break Err(error);
                }
            }
        }
    };
    stop.finish().await;
    let elapsed = crate::tool::now_ms().await.saturating_sub(started);
    match &response {
        Ok(response) => trace(format_args!(
            "relay kept HTTP {} after {} ms",
            response.status, elapsed
        )),
        Err(error) => trace(format_args!(
            "relay kept error after {} ms: {error}",
            elapsed
        )),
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
        settings
            .preferences
            .as_ref()
            .ok_or(ErrorKind::NotConnected)?
            .read(|state| {
                state
                    .identity
                    .clone()
                    .ok_or_else(|| ErrorKind::NotFound.into())
            })
            .await
    }

    pub async fn info(&self) -> ControllerInfo {
        // 교시: "모든 리소스는 고유한 UUID 를 가지도록 하라. 고유 UUID 를
        // 지원하는 경우 그 값을 그대로 사용하고"
        let machine = cfg_select! {
            any(target_os = "linux", target_os = "macos") => {
                crate::platform::machine_uuid().await
            }
            _ => crate::platform::machine_id().await,
        };
        ControllerInfo {
            id: self.id.clone(),
            machine: wasm_direct_console::identity::native(&machine)
                .unwrap_or_else(|| self.id.clone()),
            name: crate::platform::hostname()
                .await
                .unwrap_or_else(|| "local".into()),
            platform: crate::platform::OS.into(),
            arch: crate::platform::ARCH.into(),
        }
    }
}

#[cfg(feature = "relay")]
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
#[cfg(feature = "relay")]
enum WireResult<'a> {
    Snapshot(control::SnapshotResult),
    Value(&'a serde_json::Value),
}
#[derive(Serialize)]
#[cfg(feature = "relay")]
struct WireOutcome<'a> {
    id: &'a str,
    state: control::CommandState,
    result: WireResult<'a>,
    error: &'a Option<String>,
}
#[derive(Serialize)]
#[cfg(feature = "relay")]
struct WireReport<'a> {
    info: &'a ControllerInfo,
    snapshot: &'a Option<control::Snapshot>,
    outcomes: Vec<WireOutcome<'a>>,
    telemetry: &'a wasm_direct_console::telemetry::Sample,
}

#[cfg(feature = "relay")]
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

#[cfg(feature = "relay")]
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

#[cfg(feature = "relay")]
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
