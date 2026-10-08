//! The summary of observation lines: per medium, stream and policy, the
//! seconds, the encoded bytes the placements moved beside the offline
//! minimum, and the wire bytes.
//!
//! The offline minimum knows every query of a session in advance. A dynamic
//! program walks the queries over the replica states: empty, or the
//! sequence the replica holds. Each query either runs at the data, which
//! costs its result bytes and keeps the state, or refreshes the replica to
//! the committed sequence, which costs the snapshot bytes from the empty state
//! or from a cursor the source journal has folded past, and otherwise the
//! smaller of the snapshot and the deltas after the cursor. The minimum over
//! the final states is the fewest encoded bytes any placement of the session
//! moves.

use std::{
    collections::BTreeMap,
    fs::File,
    io::{self, BufRead, BufReader, Write},
    path::PathBuf,
};

use clap::Args;
use polylogy_graph::placement::Site;
use serde::Serialize;
use wasm_direct_core::{
    primitive::{Primitive, U64Primitive},
    result::Result,
};
use wasm_direct_example_placement_cost_guest::{files, medium::Kind};
use wasm_direct_example_placement_online_guest::{
    online::{Observation, Policy},
    scenario::Scenario,
};

use crate::consts::NANOSECONDS;

/// The options of `analyze`.
#[derive(Clone, Debug, Args)]
pub(crate) struct Analyze {
    /// Observation file; its absence reads standard input.
    #[arg(long)]
    input: Option<PathBuf>,

    /// Summary file; its absence writes to the report.
    #[arg(long)]
    output: Option<PathBuf>,
}

/// The totals of one session.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
struct Session {
    queries: u64,
    nanoseconds: u64,
    moved_bytes: u64,
    offline_bytes: u64,
    wire_bytes: u64,
    replica_queries: u64,
    full_transfers: u64,
}

/// One summary line: one medium, stream and policy over its repetitions.
#[derive(Copy, Clone, Debug, Default, PartialEq, Serialize)]
struct Report {
    /// The medium both ends keep.
    medium: Kind,
    /// The query stream.
    scenario: Scenario,
    /// The policy.
    policy: Policy,
    /// Sessions folded into this line.
    repetitions: u64,
    /// Queries of one session.
    queries: u64,
    /// Mean seconds of one session.
    mean_seconds: f64,
    /// Sample standard deviation of the session seconds.
    sd_seconds: f64,
    /// Mean encoded bytes the placements moved.
    moved_bytes: f64,
    /// Mean offline minimum of the encoded bytes.
    offline_bytes: f64,
    /// Moved bytes over the offline minimum.
    ratio: f64,
    /// Mean bytes both directions carried, length prefixes included.
    wire_bytes: f64,
    /// Mean queries that ran at the replica.
    replica_queries: f64,
    /// Mean full snapshot transfers.
    full_transfers: f64,
}

impl Analyze {
    /// Reads every observation line and writes one summary line per medium,
    /// stream and policy.
    pub(crate) fn run(&self, report: &mut dyn Write) -> Result<()> {
        let input: Box<dyn BufRead> = match &self.input {
            Some(path) => Box::new(BufReader::new(File::open(path)?)),
            None => Box::new(BufReader::new(io::stdin())),
        };
        let mut runs =
            BTreeMap::<(Kind, Scenario, Policy, u64), Vec<Observation>>::new();
        for line in input.lines() {
            let line = line?;
            if line.trim().is_empty() {
                continue;
            }
            let observation: Observation = ::serde_json::from_str(&line)?;
            runs.entry((
                observation.medium,
                observation.scenario,
                observation.policy,
                observation.repetition,
            ))
            .or_default()
            .push(observation);
        }
        let mut groups =
            BTreeMap::<(Kind, Scenario, Policy), Vec<Session>>::new();
        for ((medium, scenario, policy, _), mut queries) in runs {
            queries.sort_by_key(|observation| observation.query);
            groups
                .entry((medium, scenario, policy))
                .or_default()
                .push(session(&queries));
        }
        let mut sink = files::observations(self.output.as_deref(), report)?;
        for ((medium, scenario, policy), sessions) in groups {
            let summary = summary(medium, scenario, policy, &sessions);
            ::serde_json::to_writer(&mut sink, &summary)?;
            sink.write_all(b"\n")?;
        }
        sink.flush()?;
        Ok(())
    }
}

/// Answers the totals of one session, its queries in order.
fn session(queries: &[Observation]) -> Session {
    let mut session = Session {
        offline_bytes: offline(queries),
        ..Session::default()
    };
    for observation in queries {
        let wire = [observation.mutation_traffic, observation.query_traffic]
            .into_iter()
            .map(|traffic| traffic.sent.saturating_add(traffic.received))
            .fold(0_u64, u64::saturating_add);
        session.queries = session.queries.saturating_add(1);
        session.nanoseconds =
            session.nanoseconds.saturating_add(observation.total_ns);
        session.moved_bytes =
            session.moved_bytes.saturating_add(observation.moved_bytes);
        session.wire_bytes = session.wire_bytes.saturating_add(wire);
        if observation.site == Site::Replica {
            session.replica_queries = session.replica_queries.saturating_add(1);
        }
        if observation.full {
            session.full_transfers = session.full_transfers.saturating_add(1);
        }
    }
    session
}

/// Answers the fewest encoded bytes any placement of the session moves.
fn offline(queries: &[Observation]) -> u64 {
    let mut through = BTreeMap::<u64, u64>::new();
    let mut total = 0_u64;
    for observation in queries {
        total = total.saturating_add(observation.delta_bytes);
        through.insert(observation.sequence, total);
    }
    let mut states = BTreeMap::<Option<u64>, u64>::from([(None, 0)]);
    for observation in queries {
        let mut next = BTreeMap::<Option<u64>, u64>::new();
        let mut keep = |state: Option<u64>, cost: u64| {
            next.entry(state)
                .and_modify(|held| *held = (*held).min(cost))
                .or_insert(cost);
        };
        for (&state, &cost) in &states {
            keep(state, cost.saturating_add(observation.result_bytes));
            let refresh = match state {
                Some(cursor) if cursor >= observation.oldest => {
                    let after = through.get(&cursor).copied().unwrap_or(0);
                    let deltas = through
                        .get(&observation.sequence)
                        .copied()
                        .unwrap_or(after)
                        .saturating_sub(after);
                    deltas.min(observation.snapshot_bytes)
                }
                _ => observation.snapshot_bytes,
            };
            keep(Some(observation.sequence), cost.saturating_add(refresh));
        }
        states = next;
    }
    states.into_values().min().unwrap_or(0)
}

/// Answers the summary line of the sessions of one medium, stream and
/// policy.
fn summary(
    medium: Kind,
    scenario: Scenario,
    policy: Policy,
    sessions: &[Session],
) -> Report {
    let count = sessions.len().to_f64_rounded().max(1.0);
    let mean = |field: fn(&Session) -> u64| {
        sessions
            .iter()
            .map(|session| field(session).to_f64_rounded())
            .sum::<f64>()
            / count
    };
    let seconds =
        |session: &Session| session.nanoseconds.to_f64_rounded() / NANOSECONDS;
    let mean_seconds = sessions.iter().map(seconds).sum::<f64>() / count;
    let sd_seconds = if sessions.len() > 1 {
        (sessions
            .iter()
            .map(|session| (seconds(session) - mean_seconds).powi(2))
            .sum::<f64>()
            / (count - 1.0))
            .sqrt()
    } else {
        0.0
    };
    let moved_bytes = mean(|session| session.moved_bytes);
    let offline_bytes = mean(|session| session.offline_bytes);
    Report {
        medium,
        scenario,
        policy,
        repetitions: sessions.len().to_u64(),
        queries: sessions.first().map_or(0, |session| session.queries),
        mean_seconds,
        sd_seconds,
        moved_bytes,
        offline_bytes,
        ratio: moved_bytes / offline_bytes,
        wire_bytes: mean(|session| session.wire_bytes),
        replica_queries: mean(|session| session.replica_queries),
        full_transfers: mean(|session| session.full_transfers),
    }
}
