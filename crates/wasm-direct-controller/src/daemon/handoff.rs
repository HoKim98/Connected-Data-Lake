//! Browser operations execute through the resident request owner.
mod consts;

use super::State;
use alloc::{rc::Rc, string::String, vec::Vec};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use wasm_direct_console::control;
use wasm_direct_core::result::Result;

pub(super) use consts::PATH;

pub(super) fn info() -> Value {
    serde_json::json!({
        "path": consts::PATH,
        "interval": consts::RESUME_MILLISECONDS,
    })
}

#[derive(Deserialize, Serialize)]
pub(super) struct Request {
    id: String,
    path: String,
    method: String,
    body: Option<Value>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(tag = "state", rename_all = "kebab-case")]
pub(super) enum Reply {
    Complete { status: u16, value: Value },
    Resume,
}

impl Request {
    pub(super) fn key(&self, owner: &str) -> Result<String> {
        Ok(control::digest(&serde_json::to_vec(&(owner, self))?))
    }

    pub(super) fn retained(&self) -> bool {
        if self.method == "GET" {
            return false;
        }
        if self.path == consts::REMOTE
            && let Some(operation) = self
                .body
                .as_ref()
                .and_then(|body| body.get("operation"))
                .and_then(|value| {
                    serde_json::from_value::<control::Operation>(value.clone())
                        .ok()
                })
        {
            return operation.route().0 != "GET";
        }
        true
    }
}

pub(super) async fn execute(
    state: &Rc<State>,
    token: &str,
    request: Request,
    local: bool,
) -> Reply {
    let result = async {
        let body = match &request.body {
            Some(body) => serde_json::to_vec(body)?,
            None => Vec::new(),
        };
        let result = state
            .dispatch(&request.path, &request.method, token, &body, local)
            .await;
        let (status, value) = super::response(
            result,
            &request.method,
            &request.path,
            &state.settings,
        )
        .await;
        let reply = Reply::Complete { status, value };
        if status == 200
            && (request.method.as_str(), request.path.as_str())
                == control::Operation::Shutdown.route()
        {
            state.settings.shutdown.request().await?;
        }
        Ok::<_, wasm_direct_core::error::Error>(reply)
    }
    .await;
    match result {
        Ok(reply) => reply,
        Err(error) => {
            let (status, value) = super::response(
                Err(error),
                &request.method,
                &request.path,
                &state.settings,
            )
            .await;
            Reply::Complete { status, value }
        }
    }
}
