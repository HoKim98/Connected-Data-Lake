//! Session-owned HTTP and WebSocket byte streams for the console relay.
// 교시: "릴레이 서버는 https://console.mobilex.kr/relay/session 단일 WS endpoint 를 가진다."

extern crate alloc;

pub mod consts;
pub mod http;
#[cfg(feature = "server")]
pub mod server;
pub mod session;

use alloc::string::String;
use serde::{Deserialize, Serialize};
use wasm_direct_console::control::ControllerInfo;

// 교시: "이 정보는 로컬 컨트롤러에 있다."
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
}

#[derive(Serialize, Deserialize)]
pub struct Registered {
    pub ticket: String,
}
