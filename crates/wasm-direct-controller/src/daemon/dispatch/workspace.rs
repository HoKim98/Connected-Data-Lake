//! Workspace reads retain the live ledger and execute in the selected DLL.

mod consts;

use super::{Call, Host, Request, call};
use alloc::string::String;
#[cfg(feature = "relay")]
use alloc::{boxed::Box, format, vec::Vec};
use serde_json::{Value, json};
use wasm_direct_console::{
    Document, User,
    control::{Controller, Snapshot},
};
use wasm_direct_core::{
    builtins, error::ErrorKind, future::spawn_local, pipe::TypedTx,
    result::Result,
};

struct Read {
    user: User,
    local: Document,
    controller: String,
    complete: TypedTx<Result<Value>>,
}

// 교시: "해당 작업담당자 task 를 전용으로 만들어 작업을 비동기
// 제출+대기하는 식으로 작업 큐를 구성해 처리해야 한다."
// The resident ledger returns owned values. This generation retains its
// workspace task through completion, including its eDMA network operations.
pub(super) async fn read(
    host: &mut dyn Host,
    request: Request,
    user: User,
) -> Result<Value> {
    let mut live = call(host, Call::Login(user.clone())).await?;
    let local = serde_json::from_value(live["document"].take())?;
    let commands = builtins::pipe::pipe2::<Read>(consts::REQUESTS).await?;
    let replies = builtins::pipe::pipe2(consts::REPLIES).await?;
    let work = spawn_local(async move {
        let result = async {
            let read = commands.rx.next().await?;
            let result = collect(&read).await;
            let sent = read.complete.send(result).await;
            let closed = read.complete.close().await;
            sent.and(closed)
        }
        .await;
        result.and(commands.rx.close().await)
    });
    let sent = commands
        .tx
        .send(Read {
            user,
            local,
            controller: request.controller,
            complete: replies.tx,
        })
        .await;
    let answer = match sent {
        Ok(()) => replies.rx.next().await,
        Err(error) => Err(error),
    };
    let read = replies.rx.close().await;
    let write = commands.tx.close().await;
    let completed = work.await;
    let answer = answer??;
    read?;
    write?;
    completed?;
    Ok(answer)
}

// 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수 없다."
// The workspace is assembled from the current ledger, native identity and
// currently registered peers; it creates no workspace files or cached copy.
async fn collect(read: &Read) -> Result<Value> {
    let package = crate::platform::package::Package::current()?
        .ok_or(ErrorKind::NotFound)?;
    let state =
        crate::configuration::state(&package.state.join(crate::consts::CONFIG))
            .await?;
    let identity = state.identity.ok_or(ErrorKind::NotFound)?;
    if identity.id != read.controller {
        return Err(ErrorKind::InvalidData.into());
    }
    let info = identity.info().await;
    let now = builtins::clock::wall_clock_now().await?.as_second();
    let mut document = Document {
        owner: read.user.sub.clone(),
        profile: read.local.profile.clone(),
        ..Document::default()
    };
    #[cfg(feature = "relay")]
    if let Some(account) = state.accounts.get(&read.user.sub)
        && !account.relay.is_empty()
    {
        let keys: Vec<String> = serde_json::from_value(
            fetch(consts::RELAY, &account.relay).await?,
        )?;
        for key in keys.into_iter().filter(|key| key != &info.machine) {
            let address = format!("{}/{key}", consts::RELAY);
            let remote = fetch(
                &format!("{address}{}", consts::IDENTITY),
                &account.relay,
            )
            .await?;
            let local: Document = serde_json::from_value(
                fetch(&format!("{address}{}", consts::LOCAL), &account.relay)
                    .await?,
            )?;
            if local.owner != read.user.sub {
                return Err(ErrorKind::PermissionDenied.into());
            }
            let remote = Controller {
                info: serde_json::from_value(remote)?,
                last_seen: now,
                snapshot: Snapshot::from_document(&local, now),
                ..Controller::default()
            };
            document.controllers.insert(remote.info.id.clone(), remote);
        }
    }
    document.controllers.insert(
        info.id.clone(),
        Controller {
            info,
            last_seen: now,
            snapshot: Snapshot::from_document(&read.local, now),
            ..Controller::default()
        },
    );
    Ok(
        json!({"user":read.user,"profile":read.local.profile,"document":document}),
    )
}

#[cfg(feature = "relay")]
struct Deadline(u64);

#[cfg(feature = "relay")]
impl wasm_direct_tls::Halt for Deadline {
    fn halted(&self) -> bool {
        crate::telemetry::now().is_none_or(|now| now >= self.0)
    }

    fn halting(&self) -> wasm_direct_core::future::DynFuture<'_, ()> {
        Box::pin(async move {
            while !self.halted() {
                if crate::time::sleep(core::time::Duration::from_millis(
                    consts::HALT_MILLISECONDS,
                ))
                .await
                .is_err()
                {
                    return;
                }
            }
        })
    }
}

// 교시: "모든 I/O 와 프로세스 작업은 오직 eDMA 를 통해서만 가능하고,
// 예외는 없다."
#[cfg(feature = "relay")]
async fn fetch(address: &str, token: &str) -> Result<Value> {
    let authorization = format!("Bearer {token}");
    let deadline = Deadline(
        crate::telemetry::now().ok_or(ErrorKind::InvalidData)?
            + core::time::Duration::from_secs(consts::REQUEST_SECONDS)
                .as_nanos() as u64,
    );
    let response = wasm_direct_tls::Request {
        method: super::consts::GET,
        url: address,
        headers: &[("Authorization", &authorization)],
        body: &[],
    }
    .halting_bounded_with_credentials(
        &wasm_direct_tls::Credentials {
            ca_pem: &[],
            client_cert_pem: &[],
            client_key_pem: &[],
        },
        &deadline,
        consts::RESPONSE_BYTES,
    )
    .await?
    .ok_or(ErrorKind::TimedOut)?;
    if response.status != 200 {
        return Err(ErrorKind::InvalidData.into());
    }
    Ok(serde_json::from_slice(&response.body)?)
}
