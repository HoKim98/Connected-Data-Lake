//! Session-owned HTTP and WebSocket byte streams for the console relay.

extern crate alloc;

pub mod consts;
pub mod http;
#[cfg(feature = "server")]
pub mod server;
pub mod session;

use alloc::string::String;
use serde::{Deserialize, Serialize};
use wasm_direct_console::control::ControllerInfo;

#[derive(Clone, Serialize, Deserialize)]
pub struct Binding {
    pub subject: String,
    pub ticket: String,
}

#[derive(Serialize, Deserialize)]
pub struct Registration {
    pub info: ControllerInfo,
    pub subject: String,
    pub ticket: String,
    pub token: String,
    // 교시: "VINE Keycloak 은 우리 측 써드파티 계정 관리 시스템의
    // 일종일 뿐인 것이 된다."
    #[cfg(feature = "accounts")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider: Option<wasm_direct_console::oidc::Provider>,
}

#[derive(Serialize, Deserialize)]
pub struct Registered {
    pub ticket: String,
}
