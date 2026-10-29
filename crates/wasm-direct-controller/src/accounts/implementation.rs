//! Account operations cross generations as values; the account queue stays
//! live.

use super::{Owner, Preferences};
use crate::{configuration, process::Processes};
use alloc::{boxed::Box, collections::BTreeMap, string::String, vec::Vec};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use wasm_direct_console::{User, auth, oidc};
use wasm_direct_core::result::Result;

#[derive(Deserialize, Serialize)]
pub(super) enum Operation {
    Authenticate(String),
    Request {
        local: bool,
        user: User,
        path: String,
        method: String,
        body: Vec<u8>,
    },
}

#[derive(Deserialize, Serialize)]
struct Request {
    controller: String,
    origin: String,
    keys: BTreeMap<String, (i64, Vec<auth::Key>)>,
    sessions: BTreeMap<String, (i64, User)>,
    federation: oidc::Accounts,
    operation: Operation,
}

#[derive(Deserialize, Serialize)]
struct Reply {
    keys: BTreeMap<String, (i64, Vec<auth::Key>)>,
    sessions: BTreeMap<String, (i64, User)>,
    federation: Option<oidc::Accounts>,
    value: Value,
}

struct Memory {
    state: configuration::Resident,
    changed: bool,
}

impl Preferences for Memory {
    async fn read<T: Send + Unpin + 'static>(
        &self,
        function: impl FnOnce(&configuration::Resident) -> Result<T>
        + Send
        + 'static,
    ) -> Result<T> {
        function(&self.state)
    }

    async fn change<T: Send + Unpin + 'static>(
        &mut self,
        function: impl FnOnce(&mut configuration::Resident) -> Result<T>
        + Send
        + 'static,
    ) -> Result<T> {
        let result = function(&mut self.state)?;
        self.changed = true;
        Ok(result)
    }
}

async fn execute<P: Preferences>(
    owner: &mut Owner<P>,
    operation: Operation,
) -> Result<Value> {
    match operation {
        Operation::Authenticate(token) => {
            Ok(serde_json::to_value(owner.authenticate(&token).await?)?)
        }
        Operation::Request {
            local,
            user,
            path,
            method,
            body,
        } => owner.request(local, user, &path, &method, &body).await,
    }
}

// 교시: "자동 업데이트 기능 구현 후에는 자동 업데이트 기능으로
// 컨트롤러를 무중단 배포하라."
// The account task serializes admission and applies only federation changes;
// device identity, mounts, relay bindings and all connections keep their
// owners.
pub(super) async fn invoke(
    owner: &mut Owner,
    processes: &Processes,
    operation: Operation,
) -> Result<Value> {
    let Some(generation) = processes.generation().await? else {
        return execute(owner, operation).await;
    };
    let request = Request {
        controller: owner.controller.clone(),
        origin: owner.origin.clone(),
        keys: owner.keys.clone(),
        sessions: owner.sessions.clone(),
        federation: owner
            .preferences
            .read(|state| Ok(state.federation.clone()))
            .await?,
        operation,
    };
    let reply = generation.accounts(serde_json::to_vec(&request)?).await?;
    let reply: Reply = serde_json::from_slice(&reply)?;
    if let Some(federation) = reply.federation {
        owner
            .preferences
            .change(move |state| {
                state.federation = federation;
                Ok(())
            })
            .await?;
    }
    owner.keys = reply.keys;
    owner.sessions = reply.sessions;
    Ok(reply.value)
}

// 교시: "모든 I/O 와 프로세스 작업은 오직 eDMA 를 통해서만 가능하고,
// 예외는 없다."
// The DLL creates its own model. Network work uses the shared resident core;
// no previously allocated controller model is reinterpreted by this code.
#[unsafe(no_mangle)]
pub fn wasm_direct_controller_accounts(
    request: Vec<u8>,
) -> crate::engine::Answer<'static> {
    Box::pin(async move {
        let request: Request = serde_json::from_slice(&request)?;
        let mut owner = Owner {
            preferences: Memory {
                state: configuration::Resident {
                    federation: request.federation,
                    ..Default::default()
                },
                changed: false,
            },
            controller: request.controller,
            origin: request.origin,
            keys: request.keys,
            sessions: request.sessions,
        };
        let value = execute(&mut owner, request.operation).await?;
        let reply = Reply {
            keys: owner.keys,
            sessions: owner.sessions,
            federation: owner
                .preferences
                .changed
                .then_some(owner.preferences.state.federation),
            value,
        };
        Ok(serde_json::to_vec(&reply)?)
    })
}
