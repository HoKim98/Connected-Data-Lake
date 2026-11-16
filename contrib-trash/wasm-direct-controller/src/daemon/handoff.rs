//! Browser operations execute through the resident request owner.
mod consts;

use super::State;
use alloc::{
    rc::Rc,
    string::{String, ToString},
    vec::Vec,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use wasm_direct_console::control;
use wasm_direct_core::result::Result;

pub(super) use consts::{PATH, RESUME_MILLISECONDS};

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

#[derive(Clone)]
pub(super) enum Reply {
    Complete { status: u16, value: Vec<u8> },
    Resume,
}

// 교시: "모든 기능이 정상 작동하고, 모두 즉각 반응하고"
// The implementation already owns a complete JSON value. Retain those
// bytes through the request queue and append only the browser envelope.
impl Reply {
    pub(super) fn len(&self) -> usize {
        match self {
            Self::Complete { status, value } => {
                consts::COMPLETE.len()
                    + status.to_string().len()
                    + consts::VALUE.len()
                    + value.len()
                    + consts::END.len()
            }
            Self::Resume => consts::RESUME.len(),
        }
    }

    pub(super) fn into_bytes(self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(self.len());
        match self {
            Self::Complete { status, value } => {
                bytes.extend_from_slice(consts::COMPLETE);
                bytes.extend_from_slice(status.to_string().as_bytes());
                bytes.extend_from_slice(consts::VALUE);
                bytes.extend_from_slice(&value);
                bytes.extend_from_slice(consts::END);
            }
            Self::Resume => bytes.extend_from_slice(consts::RESUME),
        }
        bytes
    }
}

impl Request {
    pub(super) fn key(&self, owner: &str) -> Result<String> {
        Ok(control::digest(&serde_json::to_vec(&(owner, self))?))
    }
}

pub(super) async fn execute(
    state: &Rc<State>,
    token: &str,
    request: Request,
    local: bool,
) -> Result<Reply> {
    let result = async {
        // 교시: "작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해
        // 처리해야 한다."
        // The operation owns its lifecycle response and completion. The
        // resident stop resumes it toward the successor.
        let body = match &request.body {
            Some(body) => serde_json::to_vec(body)?,
            None => Vec::new(),
        };
        let Some(result) = super::requests::admitted(
            state,
            state.dispatch_bytes(
                &request.path,
                &request.method,
                token,
                &body,
                local,
            ),
        )
        .await?
        else {
            return Ok(Reply::Resume);
        };
        let (status, value) = super::response_bytes(
            result,
            &request.method,
            &request.path,
            &state.settings,
        )
        .await?;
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
        Ok(reply) => Ok(reply),
        Err(error) => {
            let (status, value) = super::response_bytes(
                Err(error),
                &request.method,
                &request.path,
                &state.settings,
            )
            .await?;
            Ok(Reply::Complete { status, value })
        }
    }
}
