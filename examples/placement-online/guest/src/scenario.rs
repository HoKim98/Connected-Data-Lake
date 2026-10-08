//! The query streams the online placement replays.
//!
//! Query `q` of a stream first commits one delta and then reads the join
//! under `left.value >= minimum`. The delta rewrites left rows from row
//! `q * changed` on: row `id` keys on `id % keys`, NULL where `id + q` is a
//! multiple of 31, with value `(id + q) % 1000`. [`Scenario`] names how the
//! minimum moves and how many rows each delta rewrites; the generated left
//! values span `0..1000`, so a minimum of 900 selects one row in ten.

use alloc::vec::Vec;
use core::{fmt, str::FromStr};

use ::serde::{Deserialize, Serialize};
use ::wasm_direct_core::{
    error::{Error, bail},
    result::Result,
};
use ::wasm_direct_example_placement_cost_guest::{
    engine::{Change, Delta, Header, Row, Side},
    workload::Dimensions,
};

use crate::consts::scenario::{
    BURST_EMPTY, BURST_PHASE, BURST_PHASES, BURST_SELECTIVE, CHURN_DIVISOR,
    EMPTY_MINIMUM, NULL_KEY_EVERY, OPEN_MINIMUM, SELECTIVE_MINIMUM,
    VALUE_MODULUS,
};

/// How the predicate moves and how much each delta rewrites.
#[derive(
    Copy,
    Clone,
    Debug,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
)]
#[serde(rename_all = "kebab-case")]
pub enum Scenario {
    /// Every query reads the selective minimum; each delta rewrites one row.
    #[default]
    Sparse,
    /// Every query reads every row; each delta rewrites one row.
    Dense,
    /// Even queries read the selective minimum and odd ones every row.
    Alternating,
    /// Phases of six queries cycle through selective, open, empty and open.
    Burst,
    /// Every query reads the selective minimum; each delta rewrites a
    /// quarter of the left rows.
    Churn,
}

impl Scenario {
    /// Every scenario, in the default order.
    pub const ALL: [Self; 5] = [
        Self::Sparse,
        Self::Dense,
        Self::Alternating,
        Self::Burst,
        Self::Churn,
    ];

    /// Answers the name this scenario is spelled as.
    #[inline]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Sparse => "sparse",
            Self::Dense => "dense",
            Self::Alternating => "alternating",
            Self::Burst => "burst",
            Self::Churn => "churn",
        }
    }

    /// Answers the minimum query `query` reads.
    #[inline]
    pub const fn minimum(self, query: u64) -> i64 {
        match self {
            Self::Sparse | Self::Churn => SELECTIVE_MINIMUM,
            Self::Dense => OPEN_MINIMUM,
            Self::Alternating => {
                if query.is_multiple_of(2) {
                    SELECTIVE_MINIMUM
                } else {
                    OPEN_MINIMUM
                }
            }
            Self::Burst => match (query / BURST_PHASE) % BURST_PHASES {
                BURST_SELECTIVE => SELECTIVE_MINIMUM,
                BURST_EMPTY => EMPTY_MINIMUM,
                _ => OPEN_MINIMUM,
            },
        }
    }

    /// Answers the left rows one delta rewrites over `left` left rows.
    #[inline]
    pub const fn changed(self, left: u64) -> u64 {
        match self {
            Self::Churn => {
                let quarter = left / CHURN_DIVISOR;
                if quarter == 0 { 1 } else { quarter }
            }
            _ => 1,
        }
    }

    /// Answers the delta committed before query `query`, after `header`,
    /// over relations of `dimensions`.
    pub fn delta(
        self,
        header: &Header,
        dimensions: &Dimensions,
        query: u64,
    ) -> Result<Delta> {
        let Dimensions { left, keys, .. } = *dimensions;
        if left == 0 || keys == 0 {
            bail!(InvalidInput, "a stream rewrites rows over keys")
        }
        let changed = self.changed(left);
        let first = query.saturating_mul(changed);
        let changes = (0..changed)
            .map(|offset| {
                let id = first.saturating_add(offset) % left;
                let mixed = id.saturating_add(query);
                Change::Upsert {
                    side: Side::Left,
                    row: Row {
                        id,
                        key: (!mixed.is_multiple_of(NULL_KEY_EVERY))
                            .then_some(id % keys),
                        value: (mixed % VALUE_MODULUS).cast_signed(),
                    },
                }
            })
            .collect::<Vec<_>>();
        Ok(Delta {
            header: header.next(self.minimum(query)),
            changes,
        })
    }
}

impl fmt::Display for Scenario {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl FromStr for Scenario {
    type Err = Error;

    fn from_str(name: &str) -> Result<Self> {
        match Self::ALL
            .into_iter()
            .find(|scenario| scenario.name() == name)
        {
            Some(scenario) => Ok(scenario),
            None => bail!(
                InvalidInput,
                "scenario {name:?}: sparse, dense, alternating, burst, churn"
            ),
        }
    }
}
