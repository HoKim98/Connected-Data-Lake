//! Every policy replayed over the observed bytes of one stream.
//!
//! A query answers at the data and moves its result bytes (`remote`), or
//! answers at a copy after the bytes that bring the copy to the committed
//! sequence (`replica`): the deltas after the copy's cursor while the source
//! journal keeps them (the last `retain` sequences), the snapshot otherwise.
//! `pull` refreshes a fresh copy with the snapshot every query, `offload`
//! answers every query at the data, and `sync` refreshes its copy every
//! query. `myopic` and `credit` ask the `Rent` placement of a
//! `polytime::Runtime` composed with it, the predicted result bytes being
//! those of the last query of the same minimum, zero for a new minimum. The
//! offline minimum knows every query in advance: a dynamic program over the
//! cursor of the copy, each refresh paying the smaller of the snapshot and
//! the retained deltas.

use std::collections::BTreeMap;

use clap::ValueEnum;
use polylogy_graph::placement::{Horizon, Rent, Site};
use polytime::Runtime;
use serde::Serialize;
use wasm_direct_example_placement_online_guest::{
    online::Observation, scenario::Scenario,
};

use crate::consts::{HIGH_WORD, QUERY, SUMMARY};

/// One placement policy.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, ValueEnum)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Policy {
    /// A fresh copy receives the snapshot before every query.
    Pull,
    /// Every query answers at the data.
    Offload,
    /// One copy receives what brings it current before every query.
    Sync,
    /// `Rent` weighing the query at hand alone.
    Myopic,
    /// `Rent` weighing the rent of every remote answer since the last
    /// refresh.
    Credit,
}

/// Answers the scenario `name` spells.
pub(crate) fn scenario(name: &str) -> Result<Scenario, String> {
    Scenario::ALL
        .into_iter()
        .find(|scenario| scenario.name() == name)
        .ok_or_else(|| {
            format!("{name}: one of sparse, dense, alternating, burst, churn")
        })
}

/// One query under one policy.
#[derive(Clone, Debug, Serialize)]
pub(crate) struct Step {
    /// The line kind.
    kind: &'static str,
    /// The stream.
    scenario: Scenario,
    /// The policy.
    policy: Policy,
    /// The query within the stream.
    query: u64,
    /// The minimum the query reads.
    minimum: i64,
    /// Where the query answers.
    site: Site,
    /// Whether the copy received the whole snapshot.
    full: bool,
    /// The sequence the copy held before the query; `None` for an empty
    /// copy.
    cursor: Option<u64>,
    /// The result bytes the policy predicts.
    predicted_remote: u64,
    /// The bytes that bring the copy current.
    refresh_bytes: u64,
    /// The rent the policy weighs before the query.
    saved: u64,
    /// The bytes the placement moves.
    moved_bytes: u64,
    /// The joined rows.
    result_rows: u64,
    /// The sum of their values.
    result_sum: i128,
}

/// One stream under one policy.
#[derive(Clone, Debug, Serialize)]
pub(crate) struct Total {
    /// The line kind.
    kind: &'static str,
    /// The stream.
    scenario: Scenario,
    /// The policy.
    policy: Policy,
    /// The queries of the stream.
    queries: u64,
    /// The bytes every placement of the policy moves.
    moved_bytes: u64,
    /// The bytes the offline minimum moves.
    offline_bytes: u64,
    /// `moved_bytes / offline_bytes`.
    ratio: f64,
    /// The queries that answer at a copy.
    replica_queries: u64,
    /// The refreshes that receive the whole snapshot.
    full_transfers: u64,
}

/// Answers `value` as a float.
fn float(value: u64) -> f64 {
    let [high, low] = [value >> u32::BITS, value & u64::from(u32::MAX)]
        .map(|half| u32::try_from(half).map_or(f64::MAX, f64::from));
    high * HIGH_WORD + low
}

/// Answers the bytes that bring a copy at `cursor` current for query
/// `query`, and whether they are the snapshot.
fn refresh(
    stream: &[Observation],
    cursor: Option<usize>,
    query: usize,
    retain: u64,
) -> (u64, bool) {
    let snapshot = stream
        .get(query)
        .map_or(0, |observation| observation.snapshot_bytes);
    match cursor {
        Some(cursor)
            if u64::try_from(query.saturating_sub(cursor))
                .is_ok_and(|behind| behind <= retain) =>
        {
            let deltas = stream
                .get(cursor + 1..=query)
                .unwrap_or_default()
                .iter()
                .map(|observation| observation.delta_bytes)
                .sum();
            (deltas, false)
        }
        _ => (snapshot, true),
    }
}

/// Replays `policy` over `stream` and answers every step and the total
/// beside the offline minimum `offline`.
pub(crate) fn replay(
    stream: &[Observation],
    policy: Policy,
    retain: u64,
    offline: u64,
) -> (Vec<Step>, Total) {
    let horizon = match policy {
        Policy::Myopic => Horizon::Myopic,
        _ => Horizon::Credit,
    };
    let runtime = Runtime {
        frontend: (),
        plugin: (),
        backend: (),
        placement: Rent::new(horizon),
    };
    let rent = &runtime.placement;
    let mut last = BTreeMap::new();
    let mut cursor = None;
    let mut steps = Vec::with_capacity(stream.len());
    for (query, observation) in stream.iter().enumerate() {
        let (refresh_bytes, full) = match policy {
            Policy::Pull => (observation.snapshot_bytes, true),
            _ => refresh(stream, cursor, query, retain),
        };
        let predicted_remote =
            last.get(&observation.minimum).copied().unwrap_or_default();
        let (site, saved) = match policy {
            Policy::Pull | Policy::Sync => (Site::Replica, 0),
            Policy::Offload => (Site::Remote, 0),
            Policy::Myopic | Policy::Credit => {
                let saved = rent.saved();
                let site = rent.choose(
                    predicted_remote,
                    refresh_bytes,
                    cursor.is_some(),
                );
                rent.observe(
                    site,
                    observation.result_bytes,
                    observation.delta_bytes,
                );
                (site, saved)
            }
        };
        steps.push(Step {
            kind: QUERY,
            scenario: observation.scenario,
            policy,
            query: observation.query,
            minimum: observation.minimum,
            site,
            full: site == Site::Replica && full,
            cursor: cursor
                .and_then(|cursor: usize| stream.get(cursor))
                .map(|held| held.sequence),
            predicted_remote,
            refresh_bytes,
            saved,
            moved_bytes: match site {
                Site::Remote => observation.result_bytes,
                Site::Replica => refresh_bytes,
            },
            result_rows: observation.summary.rows,
            result_sum: observation.summary.sum,
        });
        if site == Site::Replica {
            cursor = Some(query);
        }
        last.insert(observation.minimum, observation.result_bytes);
    }
    let moved_bytes = steps.iter().map(|step| step.moved_bytes).sum();
    let count = |kept: fn(&Step) -> bool| {
        u64::try_from(steps.iter().filter(|step| kept(step)).count())
            .unwrap_or(u64::MAX)
    };
    let total = Total {
        kind: SUMMARY,
        scenario: stream
            .first()
            .map(|observation| observation.scenario)
            .unwrap_or_default(),
        policy,
        queries: u64::try_from(steps.len()).unwrap_or(u64::MAX),
        moved_bytes,
        offline_bytes: offline,
        ratio: if offline == 0 {
            1.0
        } else {
            float(moved_bytes) / float(offline)
        },
        replica_queries: count(|step| step.site == Site::Replica),
        full_transfers: count(|step| step.full),
    };
    (steps, total)
}

/// Answers the fewest bytes any placement of `stream` moves, every query
/// known in advance.
pub(crate) fn offline(stream: &[Observation], retain: u64) -> u64 {
    let keep = |costs: &mut BTreeMap<Option<usize>, u64>,
                cursor: Option<usize>,
                cost: u64| {
        costs
            .entry(cursor)
            .and_modify(|best| *best = (*best).min(cost))
            .or_insert(cost);
    };
    let mut costs = BTreeMap::from([(None, 0_u64)]);
    for (query, observation) in stream.iter().enumerate() {
        let mut next = BTreeMap::new();
        for (&cursor, &cost) in &costs {
            keep(
                &mut next,
                cursor,
                cost.saturating_add(observation.result_bytes),
            );
            let (bytes, full) = refresh(stream, cursor, query, retain);
            let bytes = match full {
                true => bytes,
                false => bytes.min(observation.snapshot_bytes),
            };
            keep(&mut next, Some(query), cost.saturating_add(bytes));
        }
        costs = next;
    }
    costs.into_values().min().unwrap_or_default()
}
