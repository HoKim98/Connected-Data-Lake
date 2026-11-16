//! Local workspace reads use the resident's asynchronous collection owner.

use super::{Call, Host, Request};
use alloc::vec::Vec;
use serde_json::Value;
use wasm_direct_console::User;
use wasm_direct_core::{error::ErrorKind, result::Result};

// 교시: "0.1초 반응도 안 지키고? 병렬 독립 에이전트도 안 하고?"
// The resident's sorted JSON object starts with its document. Read that
// complete value without allocating its resource and topology trees.
#[cfg(feature = "filesystem")]
pub(super) async fn local(host: &mut dyn Host, user: User) -> Result<Vec<u8>> {
    let bytes = host.call(serde_json::to_vec(&Call::Login(user))?).await?;
    let document = bytes
        .strip_prefix(super::consts::LEDGER_DOCUMENT)
        .ok_or(ErrorKind::InvalidData)?;
    let mut values = serde_json::Deserializer::from_slice(document)
        .into_iter::<serde::de::IgnoredAny>();
    values.next().ok_or(ErrorKind::InvalidData)??;
    Ok(document[..values.byte_offset()].to_vec())
}

// 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
// wasm-direct-core task spawn + pipe2 로"
// The resident replies from its live ledger and memory-only peer collection.
// Its existing task owns outbound collection through implementation changes.
pub(super) async fn read(
    host: &mut dyn Host,
    request: Request,
    user: User,
) -> Result<Value> {
    Ok(serde_json::from_slice(
        &response(host, request, user).await?,
    )?)
}

// 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수 없다."
// The local account binding supplies the same opaque relay namespace to
// the resident collector while its local reply remains immediately usable.
fn credential(
    state: &crate::configuration::Resident,
    user: &User,
    token: String,
) -> String {
    cfg_select! {
        feature = "relay" => state
            .accounts
            .get(&user.sub)
            .filter(|account| !account.relay.is_empty())
            .map_or(token, |account| account.relay.clone()),
        _ => {
            let _ = (state, user);
            token
        }
    }
}

// 교시: "항상 내가 console.mobilex.kr 에서 내 Windows PC 의 모든 제어가 즉각
// 가능하게 한다."
// A local console request without a browser session reaches remote
// controllers through the same account binding the collector uses.
pub(super) async fn local_credential(
    user: &User,
    token: String,
) -> Result<String> {
    let package = crate::platform::package::Package::current()?
        .ok_or(ErrorKind::NotFound)?;
    let state =
        crate::configuration::state(&package.state.join(crate::consts::CONFIG))
            .await?;
    Ok(credential(&state, user, token))
}

// 교시: "0.1초 반응도 안 지키고? 병렬 독립 에이전트도 안 하고?"
// The selected implementation forwards the resident's complete workspace.
pub(super) async fn response(
    host: &mut dyn Host,
    request: Request,
    user: User,
) -> Result<Vec<u8>> {
    let package = crate::platform::package::Package::current()?
        .ok_or(ErrorKind::NotFound)?;
    let state =
        crate::configuration::state(&package.state.join(crate::consts::CONFIG))
            .await?;
    if state.identity.as_ref().map(|identity| &identity.id)
        != Some(&request.controller)
    {
        return Err(ErrorKind::InvalidData.into());
    }
    let token = credential(&state, &user, request.token);
    host.call(serde_json::to_vec(&Call::Execute {
        user,
        path: super::consts::WORKSPACE.into(),
        method: super::consts::GET.into(),
        token,
        body: request.body,
    })?)
    .await
}
