//! Authority and queue parameters for a filesystem session.
use alloc::string::String;
use serde::{Deserialize, Serialize};
use wasm_direct_core::{error::bail, result::Result};
use wasm_direct_fs_websocket::Parameters;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Start {
    pub session: String,
    pub secret: String,
    pub relay: String,
    pub location: String,
    pub queues: u16,
    pub depth: u16,
    pub bytes: u32,
    pub expires: i64,
}

impl Start {
    pub fn validate(&self) -> Result<()> {
        if !crate::control::valid_id(&self.session)
            || !crate::control::valid_id(&self.secret)
            || self.location.is_empty()
            || self.location.len() > 1024
            || self.location.contains('\0')
            || !(1..=64).contains(&self.queues)
        {
            bail!(InvalidInput, "invalid filesystem session");
        }
        self.parameters(1).validate()
    }

    pub fn parameters(&self, id: u16) -> Parameters {
        Parameters {
            id,
            depth: self.depth,
            bytes: self.bytes,
        }
    }
}
