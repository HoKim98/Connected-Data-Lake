//! Completed browser operations survive the resident process replacement.
mod consts;

use super::State;
use alloc::{format, rc::Rc, string::String, vec::Vec};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use wasm_direct_console::{control, model::tenant, storage};
use wasm_direct_core::result::Result;

pub(super) use consts::PATH;

// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다."
pub(super) fn info() -> Value {
    serde_json::json!({
        "path": consts::PATH,
        "interval": consts::RESUME_MILLISECONDS,
    })
}

// 교시: "항상 내가 console.mobilex.kr 에서 내 Windows PC 의 모든 제어가
// 즉각 가능하게 한다."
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
        Ok(format!(
            "{}/{}/{}.json",
            consts::DIRECTORY,
            tenant(owner),
            control::digest(&serde_json::to_vec(self)?)
        ))
    }

    fn retained(&self) -> bool {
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

// 교시: "모든 데이터는 wasm-direct-fs 체계로 관리되어야 한다."
// The request owner joins this write before it releases the resident process.
// A lost HTTP reply can then resume without repeating the completed mutation.
pub(super) async fn execute(
    state: &Rc<State>,
    key: &str,
    token: &str,
    request: Request,
) -> Reply {
    let result = async {
        let retained = request.retained();
        if retained {
            let (old, _) =
                storage::read::<Reply>(state.settings.filesystem, key).await?;
            if let Some(old) = old {
                return Ok(old);
            }
        }
        let body = match &request.body {
            Some(body) => serde_json::to_vec(body)?,
            None => Vec::new(),
        };
        let result = state
            .dispatch(&request.path, &request.method, token, &body)
            .await;
        let (status, value) = super::response(
            result,
            &request.method,
            &request.path,
            &state.settings,
        )
        .await;
        let reply = Reply::Complete { status, value };
        if retained {
            storage::write(state.settings.filesystem, key, &reply, None)
                .await?;
            state.settings.filesystem.flush().await?;
        }
        // 교시: "파일 마운트, VPN 등 일체는 컨트롤러 종료 시 자동으로
        // 제거되도록 하라."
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
