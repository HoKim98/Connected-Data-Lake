//! The work this guest publishes: `placement/online` reads one
//! [`crate::online::Settings`] JSON request from standard input and writes
//! its observations to the file the request names, or to standard output.

use alloc::vec::Vec;

use ::wasm_direct_core::{export, result::Result};
use ::wasm_direct_example_placement_cost_guest::{
    files,
    stdio::{read_input, write_output},
};

use crate::online;

/// `placement/online`: every stream under every policy.
#[export(namespace = "placement", name = "online")]
pub async fn online() -> Result<()> {
    let settings: online::Settings =
        ::serde_json::from_slice(&read_input().await?)?;
    let mut answer = Vec::new();
    online::run(
        &settings,
        &mut files::observations(settings.output.as_deref(), &mut answer)?,
    )?;
    write_output(&answer).await
}
