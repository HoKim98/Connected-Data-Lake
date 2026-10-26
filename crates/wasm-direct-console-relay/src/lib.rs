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
}

#[derive(Serialize, Deserialize)]
pub struct Registered {
    pub ticket: String,
}
