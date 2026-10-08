//! One medium served over TCP, and the client that pushes deltas to it,
//! synchronizes replicas from it and runs the join next to it.
//!
//! Each connection carries one request, and [`serve`] answers requests one
//! at a time, so every response reads one committed state. A request opens
//! with its operation byte:
//!
//! - snapshot: the committed snapshot as `begin(length)`, `chunk`s and
//!   `end(sequence)`, then `done(sequence)`;
//! - commit `delta`: `data(sequence, commit ns, segments, bytes, base)`;
//! - sync `cursor`: one `data(delta)` per delta after the cursor, or the
//!   snapshot once the cursor is older than the journal, then `done(sequence)`;
//! - query `batch`, `budget`: one `data(rows)` per batch, then `done(rows)`;
//! - stop: `done`, and the service answers its medium.
//!
//! A failing request answers one `failure(message)` frame and the service
//! goes on.

use alloc::{
    format,
    string::{String, ToString},
    vec::Vec,
};
use core::{fmt, mem};
use std::{
    io::{Read, Write},
    net::TcpListener,
    thread,
    time::Instant,
};

use ::serde::{Deserialize, Serialize};
use ::wasm_direct_core::{
    error::{bail, error},
    primitive::U64Primitive,
    result::Result,
};

use crate::{
    consts::link::{
        BATCH_LIMIT, CHUNK_BYTES, FRAME_LIMIT, LOOPBACK, OP_COMMIT, OP_QUERY,
        OP_SNAPSHOT, OP_STOP, OP_SYNC, TAG_BEGIN, TAG_CHUNK, TAG_DATA,
        TAG_DONE, TAG_END, TAG_FAILURE,
    },
    engine::{self, Delta},
    link::{Link, Traffic, word_at},
    measure::nanoseconds,
    medium::{Emit, Medium, Retained},
};

/// Serves `medium` on `listener` until a stop request, and answers it.
pub fn serve<M: Medium>(listener: TcpListener, mut medium: M) -> Result<M> {
    ::wasm_direct_core::tracing::debug!(
        "placement source serves on {:?}",
        listener.local_addr(),
    );
    for stream in listener.incoming() {
        let mut link = Link::over(stream?)?;
        match handle(&mut medium, &mut link) {
            Ok(true) => return Ok(medium),
            Ok(false) => {}
            Err(error) => {
                ::wasm_direct_core::tracing::warn!(
                    "placement source request: {error}",
                );
                let message = error.to_string();
                if let Err(error) =
                    link.respond(TAG_FAILURE, message.as_bytes())
                {
                    ::wasm_direct_core::tracing::warn!(
                        "placement source failure frame: {error}",
                    );
                }
            }
        }
    }
    Ok(medium)
}

/// Serves `medium` on a loopback port, runs `body` with a client of it, then
/// stops the source and answers what `body` answers; `label` names the
/// source in the report of a panicked server thread.
pub fn on_loopback<M: Medium + Send + 'static, T>(
    medium: M,
    label: impl fmt::Display,
    body: impl FnOnce(&mut Client) -> Result<T>,
) -> Result<T> {
    let listener = TcpListener::bind(LOOPBACK)?;
    let mut client = Client::new(address(&listener)?);
    let server = thread::spawn(move || serve(listener, medium));
    let answer = body(&mut client);
    let stopped = client.stop();
    let served = server
        .join()
        .map_err(|_| error!(Other, "the {label} source panicked"))?;
    let answer = answer?;
    stopped?;
    drop(served?);
    Ok(answer)
}

/// Answers one request; answers `true` once the request stops the service.
fn handle<M: Medium>(medium: &mut M, link: &mut Link) -> Result<bool> {
    let request = link.receive(FRAME_LIMIT)?;
    let Some((&operation, body)) = request.split_first() else {
        bail!(InvalidData, "an empty request")
    };
    if operation == OP_STOP {
        link.respond(TAG_DONE, &[])?;
        return Ok(true);
    }
    medium.healthy()?;
    match operation {
        OP_SNAPSHOT => {
            send_snapshot(medium, link)?;
        }
        OP_COMMIT => {
            let start = Instant::now();
            medium.commit(&engine::decode(body)?)?;
            let commit_ns = nanoseconds(start);
            let retained = medium.retained();
            let mut ack = Vec::new();
            for word in [
                medium.header().sequence,
                commit_ns,
                retained.segments,
                retained.bytes,
                retained.base,
            ] {
                ack.extend_from_slice(&word.to_le_bytes());
            }
            link.respond(TAG_DATA, &ack)?;
            return Ok(false);
        }
        OP_SYNC => {
            let cursor = word_at(body, 0)?;
            let sequence = medium.header().sequence;
            if cursor > sequence {
                bail!(InvalidInput, "cursor {cursor} past {sequence}")
            }
            if cursor < medium.oldest_cursor() {
                send_snapshot(medium, link)?;
            } else {
                medium.visit(cursor, &mut |delta| {
                    link.respond(TAG_DATA, &engine::encode(delta))
                })?;
            }
        }
        OP_QUERY => {
            let batch = usize::try_from(word_at(body, 0)?).unwrap_or(0);
            let budget = usize::try_from(word_at(body, 8)?).unwrap_or(0);
            if batch == 0 || batch > BATCH_LIMIT {
                bail!(InvalidInput, "a batch of {batch} rows")
            }
            let mut frame = Vec::new();
            let answered = medium.query(batch, budget, &mut |rows| {
                frame.clear();
                frame.push(TAG_DATA);
                engine::encode_rows_into(rows, &mut frame);
                link.send(&frame)
            })?;
            link.respond(TAG_DONE, &answered.rows.to_le_bytes())?;
            return Ok(false);
        }
        _ => bail!(InvalidData, "request {operation}"),
    }
    link.respond(TAG_DONE, &medium.header().sequence.to_le_bytes())?;
    Ok(false)
}

/// Streams the committed snapshot of `medium`.
fn send_snapshot<M: Medium>(medium: &M, link: &mut Link) -> Result<()> {
    let (length, mut reader) = medium.snapshot()?;
    link.respond(TAG_BEGIN, &length.to_le_bytes())?;
    let mut chunk = Vec::with_capacity(CHUNK_BYTES.saturating_add(1));
    let mut sent = 0_u64;
    loop {
        chunk.clear();
        chunk.push(TAG_CHUNK);
        let read = reader
            .by_ref()
            .take(CHUNK_BYTES.to_u64())
            .read_to_end(&mut chunk)?;
        if read == 0 {
            break;
        }
        link.send(&chunk)?;
        sent = sent.saturating_add(read.to_u64());
    }
    if sent != length {
        bail!(InvalidData, "{sent} of {length} snapshot bytes")
    }
    link.respond(TAG_END, &medium.header().sequence.to_le_bytes())
}

/// What one commit acknowledgement carries.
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
pub struct Ack {
    /// The committed sequence.
    pub sequence: u64,
    /// Nanoseconds the source spent committing.
    pub commit_ns: u64,
    /// The journal the source retains.
    pub retained: Retained,
}

/// The client of one source.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Client {
    address: String,
    traffic: Traffic,
}

impl Client {
    /// Answers the client of the source at `address`.
    #[inline]
    pub fn new(address: impl Into<String>) -> Self {
        Self {
            address: address.into(),
            traffic: Traffic::default(),
        }
    }

    /// Answers the bytes this client carried since the last
    /// [`Client::take_traffic`].
    #[inline]
    pub const fn traffic(&self) -> Traffic {
        self.traffic
    }

    /// Answers the bytes this client carried and restarts the count.
    #[inline]
    pub fn take_traffic(&mut self) -> Traffic {
        mem::take(&mut self.traffic)
    }

    /// Sends one request on a new connection and reads its response.
    fn exchange<T>(
        &mut self,
        request: &[u8],
        respond: impl FnOnce(&mut Link) -> Result<T>,
    ) -> Result<T> {
        let mut link = Link::connect(self.address.as_str())?;
        let answer = link.send(request).and_then(|()| respond(&mut link));
        self.traffic.add(link.traffic());
        answer
    }

    /// Commits `delta` at the source.
    pub fn push(&mut self, delta: &Delta) -> Result<Ack> {
        let mut request = Vec::from([OP_COMMIT]);
        request.extend_from_slice(&engine::encode(delta));
        self.exchange(&request, |link| {
            let response = link.response(FRAME_LIMIT)?;
            let payload = response.payload();
            if response.tag() != TAG_DATA {
                bail!(InvalidData, "a commit answered by {}", response.tag())
            }
            let ack = Ack {
                sequence: word_at(payload, 0)?,
                commit_ns: word_at(payload, 8)?,
                retained: Retained {
                    segments: word_at(payload, 16)?,
                    bytes: word_at(payload, 24)?,
                    base: word_at(payload, 32)?,
                },
            };
            if ack.sequence != delta.header.sequence {
                bail!(
                    InvalidData,
                    "commit {} acknowledged as {}",
                    delta.header.sequence,
                    ack.sequence,
                )
            }
            Ok(ack)
        })
    }

    /// Brings `replica` to the committed state of the source: the full
    /// snapshot when `full` holds, else the deltas after its cursor or the
    /// snapshot once the cursor is older than the source journal.
    pub fn synchronize<M: Medium>(
        &mut self,
        replica: &mut M,
        full: bool,
    ) -> Result<()> {
        let mut request = Vec::new();
        if full {
            request.push(OP_SNAPSHOT);
        } else {
            request.push(OP_SYNC);
            request.extend_from_slice(&replica.header().sequence.to_le_bytes());
        }
        self.exchange(&request, |link| {
            let mut installed = false;
            loop {
                let response = link.response(FRAME_LIMIT)?;
                let payload = response.payload();
                match response.tag() {
                    TAG_DONE => {
                        let sequence = word_at(payload, 0)?;
                        if sequence != replica.header().sequence
                            || (full && !installed)
                        {
                            bail!(
                                InvalidData,
                                "the replica at {} after a sync to {sequence}",
                                replica.header().sequence,
                            )
                        }
                        return Ok(());
                    }
                    TAG_BEGIN if !installed => {
                        receive_snapshot(link, replica, word_at(payload, 0)?)?;
                        installed = true;
                    }
                    TAG_DATA if !full && !installed => {
                        replica.commit(&engine::decode(payload)?)?;
                    }
                    tag => bail!(InvalidData, "a sync response tagged {tag}"),
                }
            }
        })
    }

    /// Runs the join at the source under `budget` operator bytes and hands
    /// its batches of at most `batch` rows to `emit`; answers the rows.
    pub fn query(
        &mut self,
        batch: usize,
        budget: usize,
        emit: Emit<'_>,
    ) -> Result<u64> {
        let mut request = Vec::from([OP_QUERY]);
        request.extend_from_slice(&batch.to_u64().to_le_bytes());
        request.extend_from_slice(&budget.to_u64().to_le_bytes());
        self.exchange(&request, |link| {
            let mut count = 0_u64;
            loop {
                let response = link.response(FRAME_LIMIT)?;
                match response.tag() {
                    TAG_DONE => {
                        let rows = word_at(response.payload(), 0)?;
                        if rows != count {
                            bail!(InvalidData, "{count} of {rows} rows")
                        }
                        return Ok(count);
                    }
                    TAG_DATA => {
                        let rows = engine::decode_rows(response.payload())?;
                        if rows.len() > batch {
                            bail!(
                                InvalidData,
                                "{} rows over a batch",
                                rows.len()
                            )
                        }
                        count = count.saturating_add(rows.len().to_u64());
                        emit(&rows)?;
                    }
                    tag => bail!(InvalidData, "a query response tagged {tag}"),
                }
            }
        })
    }

    /// Stops the source.
    pub fn stop(&mut self) -> Result<()> {
        self.exchange(&[OP_STOP], |link| {
            let response = link.response(FRAME_LIMIT)?;
            if response.tag() != TAG_DONE {
                bail!(InvalidData, "a stop answered by {}", response.tag())
            }
            Ok(())
        })
    }
}

/// Lands one streamed snapshot of `length` bytes in `replica` and installs
/// it.
fn receive_snapshot<M: Medium>(
    link: &mut Link,
    replica: &mut M,
    length: u64,
) -> Result<()> {
    let mut landing = replica.land(length)?;
    let mut received = 0_u64;
    loop {
        let response = link.response(FRAME_LIMIT)?;
        let payload = response.payload();
        match response.tag() {
            TAG_CHUNK => {
                received = received.saturating_add(payload.len().to_u64());
                if received > length {
                    bail!(InvalidData, "a snapshot past {length} bytes")
                }
                landing.write_all(payload)?;
            }
            TAG_END => {
                if received != length {
                    bail!(UnexpectedEof, "{received} of {length} bytes")
                }
                return replica.install(landing, word_at(payload, 0)?);
            }
            tag => bail!(InvalidData, "a snapshot frame tagged {tag}"),
        }
    }
}

/// Answers the address text of `listener`.
pub fn address(listener: &TcpListener) -> Result<String> {
    Ok(format!("{}", listener.local_addr()?))
}
