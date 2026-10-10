//! The work this guest publishes: `placement/join-update` reads one
//! [`Request`] as JSON from standard input and writes one [`Cycle`] JSON line
//! per measured cycle to standard output.
//!
//! [`Cycle`]: crate::measure::Cycle

use wasm_direct_core::{export, result::Result};

use crate::{
    measure::{self, Request},
    stdio::{read_input, write_line},
};

/// `placement/join-update`: every cycle of one request.
#[export(namespace = "placement", name = "join-update")]
pub async fn join_update() -> Result<()> {
    let request: Request = ::serde_json::from_slice(&read_input().await?)?;
    for cycle in measure::run(&request).await? {
        write_line(&::serde_json::to_vec(&cycle)?).await?;
    }
    Ok(())
}
