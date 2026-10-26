use alloc::{format, string::String, vec::Vec};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use wasm_direct_core::{error::bail, result::Result};

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub transport: String,
    pub account: String,
    pub sender: String,
    pub conversation: String,
    pub message_id: String,
    pub text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result_schema: Option<Value>,
    #[serde(default, skip_serializing_if = "core::ops::Not::not")]
    pub read_only: bool,
}

impl Request {
    pub fn validate(&self) -> Result<()> {
        // Validate
        if self.transport.is_empty()
            || self.sender.is_empty()
            || self.message_id.is_empty()
        {
            bail!(InvalidInput, "request identity is incomplete");
        }
        Ok(())
    }

    pub fn caller_key(&self) -> String {
        // Encode
        let bytes = serde_json::to_vec(&(
            &self.transport,
            &self.account,
            &self.sender,
            &self.conversation,
        ))
        .expect("string tuple serialization");

        // Digest
        digest(&bytes)
    }

    pub fn id(&self) -> String {
        // Encode
        let bytes = format!("{}:{}", self.caller_key(), self.message_id);

        // Digest
        digest(bytes.as_bytes())
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum Outcome {
    Completed {
        text: String,
        evidence: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        data: Option<Value>,
    },
    Silent,
    Tool {
        name: String,
        arguments: Value,
    },
    Unable {
        reason: String,
    },
}

pub(crate) fn digest(bytes: &[u8]) -> String {
    wasm_direct_fs::hex(&Sha256::digest(bytes))
}
