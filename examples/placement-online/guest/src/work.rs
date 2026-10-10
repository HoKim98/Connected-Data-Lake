//! The work this guest publishes: `placement/online` reads one
//! [`Request`] as JSON from standard input and writes one
//! [`Observation`] JSON line per query to standard output.
//!
//! [`Observation`]: crate::online::Observation

use wasm_direct_core::{export, result::Result};
use wasm_direct_example_placement_cost_guest::stdio::{read_input, write_line};

use crate::online::{self, Request};

/// `placement/online`: every query of every stream of one request.
#[export(namespace = "placement", name = "online")]
pub async fn online() -> Result<()> {
    let request: Request = ::serde_json::from_slice(&read_input().await?)?;
    for observation in online::run(&request)? {
        write_line(&::serde_json::to_vec(&observation)?).await?;
    }
    Ok(())
}
