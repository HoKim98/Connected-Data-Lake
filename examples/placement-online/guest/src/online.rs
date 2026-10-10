//! Every stream of one request, replayed query by query and measured in
//! framed bytes: the delta a copy kept current receives, the snapshot a
//! fresh copy receives, and the joined rows an answer at the data returns.

use alloc::vec::Vec;

use serde::{Deserialize, Serialize};
use wasm_direct_core::result::Result;
pub use wasm_direct_example_placement_cost_guest::workload::Dimensions;
use wasm_direct_example_placement_cost_guest::{
    engine::{State, Summary},
    link, snapshot,
};

use crate::{consts::online::INITIAL_MINIMUM, scenario::Scenario};

/// One replay, as a runner hands it over standard input.
#[derive(
    Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize,
)]
pub struct Request {
    /// The generated relations every stream starts from.
    pub dimensions: Dimensions,
    /// The streams, in replay order.
    pub scenarios: Vec<Scenario>,
    /// The queries of every stream.
    pub queries: u64,
}

/// One query of one stream.
#[derive(
    Copy,
    Clone,
    Debug,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Serialize,
    Deserialize,
)]
pub struct Observation {
    /// The stream.
    pub scenario: Scenario,
    /// The query within the stream.
    pub query: u64,
    /// The sequence the query commits.
    pub sequence: u64,
    /// The minimum the query reads.
    pub minimum: i64,
    /// The framed bytes of the delta the query commits.
    pub delta_bytes: u64,
    /// The framed bytes of the committed snapshot.
    pub snapshot_bytes: u64,
    /// The framed bytes of the joined rows.
    pub result_bytes: u64,
    /// What the consumer folds the joined rows into.
    pub summary: Summary,
}

/// Answers the framed length of `payload`.
fn framed(payload: &[u8]) -> u64 {
    u64::try_from(link::frame(payload).len()).unwrap_or(u64::MAX)
}

/// Replays every stream of `request` and answers one observation per query.
pub fn run(request: &Request) -> Result<Vec<Observation>> {
    let mut observations = Vec::new();
    for &scenario in &request.scenarios {
        let mut state: State = request.dimensions.generate(INITIAL_MINIMUM)?;
        for query in 0..request.queries {
            let delta = scenario.delta(&request.dimensions, query)?;
            state.apply(&delta)?;
            let rows = state.join(delta.minimum);
            observations.push(Observation {
                scenario,
                query,
                sequence: state.sequence,
                minimum: delta.minimum,
                delta_bytes: framed(&snapshot::encode(&delta)),
                snapshot_bytes: framed(&snapshot::encode(&state.snapshot())),
                result_bytes: framed(&snapshot::encode_rows(&rows)),
                summary: Summary::of(&rows),
            });
        }
    }
    Ok(observations)
}
