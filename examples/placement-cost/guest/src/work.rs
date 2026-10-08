//! The works this guest publishes under the `placement` namespace.
//!
//! Each work reads one JSON request from standard input. `placement/join`
//! runs the in-memory engine on every lane, PolyASM included, and answers one
//! JSON line per cycle on standard output. The measurement works link `std`:
//! `join-update`, `durable-join-update` and `disk-join-update` measure the
//! three strategies over the memory, durable and disk media
//! ([`crate::measure`]), and `spill-join` measures the disk-partitioned join
//! ([`crate::spill`]); each one writes its observations to the file its
//! request names, or to standard output.

use alloc::vec::Vec;

use ::serde::{Deserialize, Serialize};
use ::wasm_direct_core::{export, primitive::U64Primitive, result::Result};

use crate::{
    engine::Summary,
    stdio::{read_input, write_output},
    workload::{self, Dimensions, Mutations},
};

/// The request of `placement/join`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct JoinRequest {
    /// The generated relations.
    pub dimensions: Dimensions,
    /// How each cycle changes them.
    pub mutations: Mutations,
    /// Mutation cycles after the bootstrap.
    pub cycles: u64,
    /// Joined rows per batch.
    pub batch: usize,
}

/// One answer line of `placement/join`.
#[derive(
    Copy, Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize,
)]
pub struct CycleAnswer {
    /// The cycle; zero names the bootstrap.
    pub cycle: u64,
    /// Joined rows.
    pub rows: u64,
    /// Distinct keys among them.
    pub groups: u64,
    /// The sum of every joined value.
    pub sum: i128,
}

/// `placement/join`: the generated relations through every mutation cycle,
/// one [`CycleAnswer`] line per cycle.
#[export(namespace = "placement", name = "join")]
pub async fn join() -> Result<()> {
    let request: JoinRequest = ::serde_json::from_slice(&read_input().await?)?;
    let mut store = workload::generate(&request.dimensions)?;
    let extent = request.dimensions.extent();
    let mut output = Vec::new();
    for cycle in 0..=request.cycles {
        if cycle > 0 {
            let delta = workload::mutation(
                &request.mutations,
                &store.header,
                &extent,
                cycle,
            )?;
            store.apply(&delta)?;
        }
        let mut summary = Summary::default();
        store.join(request.batch, |rows| summary.consume(rows))?;
        let answer = CycleAnswer {
            cycle,
            rows: summary.rows,
            groups: summary.groups.len().to_u64(),
            sum: summary.sum,
        };
        output.extend_from_slice(&::serde_json::to_vec(&answer)?);
        output.push(b'\n');
    }
    write_output(&output).await
}

/// `placement/join-update`: the three strategies over the memory medium.
#[cfg(feature = "std")]
#[export(namespace = "placement", name = "join-update")]
pub async fn join_update() -> Result<()> {
    measured(crate::medium::Kind::Memory).await
}

/// `placement/durable-join-update`: the three strategies over the durable
/// medium.
#[cfg(feature = "std")]
#[export(namespace = "placement", name = "durable-join-update")]
pub async fn durable_join_update() -> Result<()> {
    measured(crate::medium::Kind::Durable).await
}

/// `placement/disk-join-update`: the three strategies over the disk medium.
#[cfg(feature = "std")]
#[export(namespace = "placement", name = "disk-join-update")]
pub async fn disk_join_update() -> Result<()> {
    measured(crate::medium::Kind::Disk).await
}

/// `placement/spill-join`: the disk-partitioned join under a byte budget.
#[cfg(feature = "std")]
#[export(namespace = "placement", name = "spill-join")]
pub async fn spill_join() -> Result<()> {
    let settings: crate::spill::Settings =
        ::serde_json::from_slice(&read_input().await?)?;
    let mut answer = Vec::new();
    crate::spill::measure(
        &settings,
        &mut crate::files::observations(
            settings.output.as_deref(),
            &mut answer,
        )?,
    )?;
    write_output(&answer).await
}

/// Runs one measurement over `medium` with the settings on standard input.
#[cfg(feature = "std")]
async fn measured(medium: crate::medium::Kind) -> Result<()> {
    let settings: crate::measure::Settings =
        ::serde_json::from_slice(&read_input().await?)?;
    let mut answer = Vec::new();
    crate::measure::run(
        medium,
        &settings,
        &mut crate::files::observations(
            settings.output.as_deref(),
            &mut answer,
        )?,
    )?;
    write_output(&answer).await
}
