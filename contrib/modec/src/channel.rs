use alloc::{collections::BTreeMap, string::String, vec::Vec};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use wasm_direct_core::{error::bail, result::Result};

use crate::Request;

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Identity {
    pub transport: String,
    pub account: String,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Capabilities {
    pub text: bool,
    pub voice: bool,
    pub files: bool,
    pub maximum_bytes: u64,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct File {
    pub name: String,
    pub media_type: String,
    pub bytes: u64,
    pub object: String,
}

/// The sender's message, separate from context added for the response engine.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Content {
    pub text: String,
    pub files: Vec<File>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Incoming {
    pub id: String,
    pub request: Request,
    pub files: Vec<File>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Outgoing {
    pub request_id: String,
    pub recipient: String,
    pub conversation: String,
    pub text: String,
    pub files: Vec<File>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub transport: String,
    pub account: String,
    pub message_id: String,
    pub conversation: String,
    pub details: BTreeMap<String, Value>,
}

impl Receipt {
    pub fn validate(&self, identity: &Identity) -> Result<()> {
        // Validate
        if self.message_id.is_empty()
            || self.transport != identity.transport
            || self.account != identity.account
        {
            bail!(InvalidData, "receipt does not identify this channel");
        }
        Ok(())
    }
}

/// A provider owns its protocol state; all waits use the eDMA rings.
#[allow(async_fn_in_trait)]
pub trait Channel {
    fn identity(&self) -> &Identity;

    /// Read the capabilities of the connected provider.
    async fn capabilities(&self) -> Result<Capabilities>;

    /// Receive one message with the identity verified by the provider.
    async fn receive(&self) -> Result<Incoming>;

    /// Return the provider's receipt after it accepts the message.
    async fn send(&self, message: &Outgoing) -> Result<Receipt>;

    /// Acknowledge only after the request and attachments are durable.
    async fn acknowledge(&self, incoming: &Incoming) -> Result<()>;
}
