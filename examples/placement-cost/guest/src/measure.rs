//! The measured cycles.
//!
//! Cycle zero stands at the bootstrap state, and every later cycle first
//! commits one delta at the data. Each cycle then moves the data three ways
//! and answers the query each way:
//!
//! - `snapshot`: the whole committed state travels to a fresh copy, which
//!   installs it and runs the join;
//! - `delta`: a copy kept current receives the delta (the snapshot on cycle
//!   zero), applies it and runs the join;
//! - `answer`: the join runs at the data and its rows travel back.
//!
//! A copy encodes its joined rows once and decodes them before the consumer
//! folds them, the encoding the answer travels in, so all three ways pay the
//! result encoding alike.

use alloc::string::String;

use serde::{Deserialize, Serialize};

use crate::{
    engine::Summary,
    medium::Medium,
    workload::{Dimensions, Mutations},
};

/// One measurement, as a runner hands it over standard input.
#[derive(
    Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize,
)]
pub struct Request {
    /// The generated relations, and the key range of every mutation.
    pub dimensions: Dimensions,
    /// The mutation cycles.
    pub mutations: Mutations,
    /// Left rows one spread cycle rewrites.
    pub changed: u64,
    /// The cycles after the bootstrap.
    pub cycles: u64,
    /// The medium every movement travels over.
    pub medium: Medium,
    /// The wasm-direct-fs root of the stored bootstrap snapshot and of the
    /// store medium.
    pub root: String,
    /// The directory under the root the store medium writes into and
    /// removes after the last cycle.
    pub directory: String,
    /// The stored snapshot under the root the relations start from, in
    /// place of the generated relations.
    pub snapshot: Option<String>,
}

/// One way of moving the data, timed in nanoseconds.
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
pub struct Movement {
    /// The framed bytes the medium carries.
    pub bytes: u64,
    /// Encoding the payload.
    pub encode_ns: u64,
    /// Framing the payload and carrying it over the medium.
    pub carry_ns: u64,
    /// Decoding the payload and installing or folding it at the receiver.
    pub install_ns: u64,
    /// Running the join and consuming its rows.
    pub query_ns: u64,
    /// What the consumer folds the joined rows into.
    pub summary: Summary,
}

impl Movement {
    /// Answers the time of every step together.
    pub const fn total_ns(&self) -> u64 {
        self.encode_ns
            .saturating_add(self.carry_ns)
            .saturating_add(self.install_ns)
            .saturating_add(self.query_ns)
    }
}

/// One measured cycle.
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
pub struct Cycle {
    /// The cycle; zero is the bootstrap.
    pub cycle: u64,
    /// The committed sequence the query reads.
    pub sequence: u64,
    /// The minimum the query reads.
    pub minimum: i64,
    /// Left rows at the data.
    pub left_rows: u64,
    /// Right rows at the data.
    pub right_rows: u64,
    /// The whole state to a fresh copy.
    pub snapshot: Movement,
    /// The delta to a copy kept current.
    pub delta: Movement,
    /// The joined rows back from the data.
    pub answer: Movement,
}

#[cfg(feature = "works")]
pub use self::run::run;

/// The measured cycles over the host clock.
#[cfg(feature = "works")]
mod run {
    use alloc::{format, vec::Vec};

    use wasm_direct_core::{builtins, primitive::U64Primitive, result::Result};

    use crate::{
        consts::measure::{ANSWER, DELTA, SNAPSHOT},
        engine::{Joined, State, Summary},
        files, link,
        medium::Medium,
        snapshot,
        workload::Dimensions,
    };

    use super::{Cycle, Movement, Request};

    /// Laps of the host clock.
    struct Clock {
        /// The instant of the last lap, in nanoseconds.
        last: i128,
    }

    impl Clock {
        /// Starts the clock at the host instant of the call.
        async fn start() -> Result<Self> {
            Ok(Self { last: now().await? })
        }

        /// Answers the nanoseconds since the last lap and starts the next.
        async fn lap(&mut self) -> Result<u64> {
            let instant = now().await?;
            let elapsed = instant.saturating_sub(self.last);
            self.last = instant;
            Ok(u64::try_from(elapsed).unwrap_or_default())
        }
    }

    /// Answers the host clock in nanoseconds.
    async fn now() -> Result<i128> {
        Ok(builtins::clock::wall_clock_now().await?.as_nanosecond())
    }

    /// Answers the summary a consumer folds `rows` into, after the rows
    /// pass once through their encoding.
    fn consume(rows: &[Joined]) -> Result<Summary> {
        Ok(Summary::of(&snapshot::decode_rows(
            &snapshot::encode_rows(rows),
        )?))
    }

    /// Times one movement to a copy: encoding the payload `encode` answers,
    /// carrying it framed as the stored file `name`, installing it into
    /// `copy` (in place of every row when `fresh`, as the next delta
    /// otherwise) and running the join there under `minimum`.
    async fn to_copy(
        carry: impl AsyncFn(&str, &[u8]) -> Result<Vec<u8>>,
        name: &str,
        encode: impl FnOnce() -> Vec<u8>,
        copy: &mut State,
        fresh: bool,
        minimum: i64,
    ) -> Result<Movement> {
        let mut clock = Clock::start().await?;
        let payload = encode();
        let encode_ns = clock.lap().await?;
        let carried = carry(name, &payload).await?;
        let carry_ns = clock.lap().await?;
        let received = link::unframe(&carried)?;
        if fresh {
            *copy = snapshot::install(received)?;
        } else {
            copy.apply(&snapshot::decode(received)?)?;
        }
        let install_ns = clock.lap().await?;
        let summary = consume(&copy.join(minimum))?;
        let query_ns = clock.lap().await?;
        Ok(Movement {
            bytes: link::framed_len(payload.len()).to_u64(),
            encode_ns,
            carry_ns,
            install_ns,
            query_ns,
            summary,
        })
    }

    /// Times the answer from the data: the join runs at `source` under
    /// `minimum` and its rows travel back framed as the stored file of the
    /// answer.
    async fn from_data(
        carry: impl AsyncFn(&str, &[u8]) -> Result<Vec<u8>>,
        source: &State,
        minimum: i64,
    ) -> Result<Movement> {
        let mut clock = Clock::start().await?;
        let rows = source.join(minimum);
        let query_ns = clock.lap().await?;
        let payload = snapshot::encode_rows(&rows);
        let encode_ns = clock.lap().await?;
        let carried = carry(ANSWER, &payload).await?;
        let carry_ns = clock.lap().await?;
        let summary =
            Summary::of(&snapshot::decode_rows(link::unframe(&carried)?)?);
        let install_ns = clock.lap().await?;
        Ok(Movement {
            bytes: link::framed_len(payload.len()).to_u64(),
            encode_ns,
            carry_ns,
            install_ns,
            query_ns,
            summary,
        })
    }

    /// Runs every cycle of `request` and answers its measurements; the
    /// store medium removes the directory of its carried files at the end.
    pub async fn run(request: &Request) -> Result<Vec<Cycle>> {
        let files = files::open(&request.root);
        let mut source = match &request.snapshot {
            Some(name) => snapshot::install(&files.read(name).await?)?,
            None => {
                request.dimensions.generate(request.mutations.minimum(0))?
            }
        };
        let start = Dimensions {
            left: source.left.len().to_u64(),
            right: source.right.len().to_u64(),
            keys: request.dimensions.keys,
        };
        let mut current = State::default();
        let mut cycles = Vec::new();
        for cycle in 0..=request.cycles {
            let delta = match cycle {
                0 => None,
                _ => {
                    let delta = request.mutations.delta(
                        cycle,
                        &start,
                        request.changed,
                    )?;
                    source.apply(&delta)?;
                    Some(delta)
                }
            };
            let minimum = source.minimum;
            // The memory medium answers the frame itself: framing is the
            // one copy the receiver takes out of the sender's memory.
            let carry = async |name: &str, payload: &[u8]| {
                let framed = link::frame(payload);
                match request.medium {
                    Medium::Memory => Ok(framed),
                    Medium::Store => {
                        let name =
                            format!("{}/{cycle}-{name}", request.directory);
                        files::carry(files, &name, &framed).await
                    }
                }
            };

            let whole = to_copy(
                &carry,
                SNAPSHOT,
                || snapshot::encode_state(&source),
                &mut State::default(),
                true,
                minimum,
            )
            .await?;
            let kept = to_copy(
                &carry,
                DELTA,
                || match &delta {
                    Some(delta) => snapshot::encode(delta),
                    None => snapshot::encode_state(&source),
                },
                &mut current,
                delta.is_none(),
                minimum,
            )
            .await?;
            let answer = from_data(&carry, &source, minimum).await?;

            cycles.push(Cycle {
                cycle,
                sequence: source.sequence,
                minimum,
                left_rows: source.left.len().to_u64(),
                right_rows: source.right.len().to_u64(),
                snapshot: whole,
                delta: kept,
                answer,
            });
        }
        if request.medium == Medium::Store {
            files.delete(&request.directory).await?;
        }
        Ok(cycles)
    }
}
