//! Local workspace reads use the resident's asynchronous collection owner.

use super::{Call, Host, Request, call};
use serde_json::Value;
use wasm_direct_console::User;
use wasm_direct_core::{error::ErrorKind, result::Result};

// 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
// wasm-direct-core task spawn + pipe2 로"
// The resident replies from its live ledger and memory-only peer collection.
// Its existing task owns outbound collection through implementation changes.
pub(super) async fn read(
    host: &mut dyn Host,
    request: Request,
    user: User,
) -> Result<Value> {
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
    // 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수 없다."
    // The local account binding supplies the same opaque relay namespace to
    // the resident collector while its local reply remains immediately usable.
    #[cfg(feature = "relay")]
    let token = state
        .accounts
        .get(&user.sub)
        .filter(|account| !account.relay.is_empty())
        .map_or(request.token, |account| account.relay.clone());
    #[cfg(not(feature = "relay"))]
    let token = request.token;
    call(
        host,
        Call::Execute {
            user,
            path: super::consts::WORKSPACE.into(),
            method: super::consts::GET.into(),
            token,
            body: request.body,
        },
    )
    .await
}
