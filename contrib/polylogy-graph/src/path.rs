//! Network paths: the way between two vertices across the relations that
//! carry traffic, each hop with the line it stands on.
//!
//! The search prefers observed links: a path takes the fewest dotted hops,
//! then the fewest hops. A cluster, an IOMMU group and a module stand at a
//! path's ends alone, so two nodes of one cluster meet over their network
//! hops alone.

use alloc::{
    collections::{BTreeMap, BinaryHeap},
    format,
    string::String,
    vec::Vec,
};
use core::cmp::Reverse;

use serde::{Deserialize, Serialize};

use crate::{
    consts::path::DOTTED_COST,
    edge::{EdgeBody, EdgeKind, Line},
    graph::{View, cross},
    vertex::{Kind, Realm},
};

/// One search state: the vertex, whether a forwarding entry led there and
/// the port the walk entered its switch by (`graph::cross`).
type State<'g> = (&'g str, bool, Option<&'g str>);

/// One hop of a path.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PathHop {
    pub from: String,
    pub to: String,
    pub kind: EdgeKind,
    pub line: Line,
    /// The realm of `to`.
    pub realm: Realm,
    /// Whether the hop runs along the edge's own direction.
    pub forward: bool,
    /// The round trip a route hop measured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_us: Option<u64>,
}

/// The way between two vertices.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Path {
    pub from: String,
    pub to: String,
    pub hops: Vec<PathHop>,
}

impl Path {
    /// Whether every hop stands on an observed link between owned vertices.
    pub fn solid(&self) -> bool {
        self.hops
            .iter()
            .all(|hop| hop.line.is_solid() && hop.realm.is_owned())
    }

    /// The hops on unconfirmed links.
    pub fn dotted(&self) -> usize {
        self.hops.iter().filter(|hop| !hop.line.is_solid()).count()
    }

    /// One line per hop: `a -[kind]-> b`, `a .[kind].> b` for a dotted hop,
    /// `(foreign)` after a vertex outside polylogy's control.
    pub fn text(&self) -> String {
        let mut out = String::new();
        for hop in &self.hops {
            let (open, close) = if hop.line.is_solid() {
                ("-[", "]->")
            } else {
                (".[", "].>")
            };
            let rtt = hop
                .rtt_us
                .map(|rtt| format!(" {rtt} us"))
                .unwrap_or_default();
            let realm = if hop.realm.is_owned() {
                ""
            } else {
                " (foreign)"
            };
            out.push_str(&format!(
                "{} {open}{}{rtt}{close} {}{realm}\n",
                hop.from,
                hop.kind.name(),
                hop.to
            ));
        }
        out
    }
}

/// Kinds a path enters only as one of its ends.
const fn end_only(kind: Kind) -> bool {
    matches!(kind, Kind::Cluster | Kind::IommuGroup | Kind::Module)
}

impl<'g> View<'g> {
    /// The vertex a path end names: its id, or else the first vertex the
    /// selector names.
    fn end(&self, selector: &str) -> Option<&'g str> {
        self.vertex(selector)
            .or_else(|| self.select(selector).into_iter().next())
            .map(|vertex| vertex.id.as_str())
    }

    /// The way from `a` to `b` (ids or selectors) over the relations that
    /// carry traffic: the fewest dotted hops, then the fewest hops. A path
    /// crosses a switch from the port that learned one end to another port
    /// (`graph::cross`): a switch port that learned two MACs holds
    /// both behind it, so the way between them runs past that switch.
    pub fn path(&self, a: &str, b: &str) -> Option<Path> {
        let from = self.end(a)?;
        let to = self.end(b)?;
        let start: State<'g> = (from, false, None);
        let mut best: BTreeMap<State<'g>, u64> = BTreeMap::from([(start, 0)]);
        let mut via: BTreeMap<State<'g>, (usize, bool, State<'g>)> =
            BTreeMap::new();
        let mut queue = BinaryHeap::from([Reverse((0_u64, start))]);
        let mut goal = (from == to).then_some(start);
        while let Some(Reverse((cost, state))) = queue.pop() {
            let (at, learned_in, forbidden) = state;
            if at == to {
                goal = Some(state);
                break;
            }
            if best.get(&state).is_some_and(|known| *known < cost) {
                continue;
            }
            if at != from
                && self
                    .vertex(at)
                    .is_some_and(|vertex| end_only(vertex.kind()))
            {
                continue;
            }
            let steps = self
                .outgoing_positions(at)
                .map(|position| (position, true))
                .chain(
                    self.incoming_positions(at)
                        .map(|position| (position, false)),
                );
            for (position, forward) in steps {
                let edge = &self.graph.edges[position];
                if !edge.body.kind().carries() {
                    continue;
                }
                let next = if forward {
                    edge.to.as_str()
                } else {
                    edge.from.as_str()
                };
                let Some((learned, forbid)) =
                    cross(learned_in, forbidden, next, edge.body.kind())
                else {
                    continue;
                };
                if self.vertex(next).is_none() {
                    continue;
                }
                let step = if edge.line.is_solid() { 1 } else { DOTTED_COST };
                let reached = cost.saturating_add(step);
                let next = (next, learned, forbid);
                if best.get(&next).is_none_or(|known| reached < *known) {
                    best.insert(next, reached);
                    via.insert(next, (position, forward, state));
                    queue.push(Reverse((reached, next)));
                }
            }
        }
        let mut state = goal?;
        let mut hops = Vec::new();
        while state != start {
            let &(position, forward, previous) = via.get(&state)?;
            let edge = &self.graph.edges[position];
            let at = state.0;
            hops.push(PathHop {
                from: String::from(previous.0),
                to: String::from(at),
                kind: edge.body.kind(),
                line: edge.line,
                realm: self
                    .vertex(at)
                    .map_or(Realm::Foreign, |vertex| vertex.realm),
                forward,
                rtt_us: match edge.body {
                    EdgeBody::Route { rtt_us, .. } => rtt_us,
                    _ => None,
                },
            });
            state = previous;
        }
        hops.reverse();
        Some(Path {
            from: String::from(from),
            to: String::from(to),
            hops,
        })
    }
}
