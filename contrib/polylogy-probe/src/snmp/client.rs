//! SNMPv2c requests over a connected UDP socket of the core.
//!
//! One request keeps a single pinned `recv` alive while its timer fires and
//! the datagram goes out again, so a late answer to an earlier transmission
//! completes the same receive. The receive buffer lives in the session, so a
//! receive the session abandons writes into memory the session still owns.

use alloc::{string::String, vec::Vec};
use core::{net::SocketAddr, pin::pin, time::Duration};

use serde::{Deserialize, Serialize};
use wasm_direct_core::{
    builtins,
    error::bail,
    fd::{IntoRawFd, RawFd},
    futures::future::{Either, select},
    result::Result,
};

pub use crate::consts::snmp::client::{
    GET, GET_BULK, GET_NEXT, REPORT, RESPONSE,
};
use crate::{
    consts::snmp::client::{DATAGRAM, TOO_BIG},
    sysfs,
};

use super::ber::{self, Oid, Value};

/// Request timing and size.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Options {
    /// Time one transmission waits for an answer.
    pub timeout_ms: u32,
    /// Transmissions after the first one.
    pub retries: u32,
    /// GetBulk max-repetitions.
    pub max_repetitions: u32,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            timeout_ms: 500,
            retries: 2,
            max_repetitions: 32,
        }
    }
}

/// One decoded response PDU.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Response {
    pub pdu: u8,
    pub request_id: i64,
    pub error_status: i64,
    pub error_index: i64,
    pub bindings: Vec<(Oid, Value)>,
}

/// Counters of one session.
#[derive(
    Copy, Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize,
)]
pub struct Stats {
    pub requests: u64,
    pub retransmits: u64,
    pub bytes_out: u64,
    pub bytes_in: u64,
}

/// Encodes one SNMPv2c message.
pub fn encode(
    community: &str,
    pdu: u8,
    request_id: i64,
    a: i64,
    b: i64,
    oids: &[Oid],
) -> Vec<u8> {
    let mut bindings = Vec::new();
    for name in oids {
        let mut binding = ber::oid(name);
        binding.extend_from_slice(&ber::tlv(ber::NULL, &[]));
        ber::put(&mut bindings, ber::SEQUENCE, &binding);
    }
    let mut body = ber::integer(request_id);
    body.extend_from_slice(&ber::integer(a));
    body.extend_from_slice(&ber::integer(b));
    ber::put(&mut body, ber::SEQUENCE, &bindings);
    let mut message = ber::integer(1);
    ber::put(&mut message, ber::OCTET_STRING, community.as_bytes());
    ber::put(&mut message, pdu, &body);
    ber::tlv(ber::SEQUENCE, &message)
}

/// Decodes one SNMPv2c message.
pub fn decode(bytes: &[u8]) -> Result<Response> {
    let (message, _) = ber::expect(bytes, ber::SEQUENCE)?;
    let (_version, message) = ber::expect(message, ber::INTEGER)?;
    let (_community, message) = ber::expect(message, ber::OCTET_STRING)?;
    let (pdu, body, _) = ber::take(message)?;
    let (request_id, body) = ber::expect(body, ber::INTEGER)?;
    let (error_status, body) = ber::expect(body, ber::INTEGER)?;
    let (error_index, body) = ber::expect(body, ber::INTEGER)?;
    let (mut list, _) = ber::expect(body, ber::SEQUENCE)?;
    let mut bindings = Vec::new();
    while !list.is_empty() {
        let (binding, rest) = ber::expect(list, ber::SEQUENCE)?;
        let (name, binding) = ber::expect(binding, ber::OBJECT_IDENTIFIER)?;
        let (tag, value, _) = ber::take(binding)?;
        bindings.push((ber::decode_oid(name), ber::decode_value(tag, value)));
        list = rest;
    }
    Ok(Response {
        pdu,
        request_id: ber::signed(request_id),
        error_status: ber::signed(error_status),
        error_index: ber::signed(error_index),
        bindings,
    })
}

/// One agent behind a connected UDP socket.
pub struct Session {
    fd: RawFd,
    pub agent: SocketAddr,
    pub community: String,
    pub options: Options,
    pub stats: Stats,
    next_id: i64,
    buf: Vec<u8>,
}

impl Session {
    /// Connects a UDP socket to the agent.
    pub async fn open(
        agent: SocketAddr,
        community: &str,
        options: Options,
    ) -> Result<Self> {
        let fd = builtins::socket::connect_udp(agent).await?.into_raw_fd();
        let mut seed = [0u8; 4];
        if let Err(error) = builtins::clock::fill_random(&mut seed).await {
            ::wasm_direct_core::tracing::warn!(
                "failed to draw a random seed: {error}"
            );
        }
        Ok(Self {
            fd,
            agent,
            community: community.into(),
            options,
            stats: Stats::default(),
            next_id: i64::from(u32::from_le_bytes(seed) >> 1),
            buf: Vec::with_capacity(DATAGRAM),
        })
    }

    /// Closes the socket.
    pub async fn close(self) -> Result<()> {
        builtins::pipe::close(self.fd).await
    }

    async fn transmit(&mut self, message: &[u8]) -> Result<()> {
        let count = sysfs::len_u64(message.len());
        let sent =
            builtins::socket::send(message, self.fd, count, false).await?;
        self.stats.bytes_out += sent;
        Ok(())
    }

    /// Sends one PDU and answers the response carrying its request id.
    pub async fn request(
        &mut self,
        pdu: u8,
        a: i64,
        b: i64,
        oids: &[Oid],
    ) -> Result<Response> {
        let id = self.next_id;
        self.next_id = (self.next_id + 1) & 0x7fff_ffff;
        let message = encode(&self.community, pdu, id, a, b, oids);
        self.stats.requests += 1;
        self.transmit(&message).await?;
        let timeout = Duration::from_millis(self.options.timeout_ms.into());
        let mut left = self.options.retries;
        loop {
            self.buf.clear();
            let received = {
                let fd = self.fd;
                let limit = sysfs::len_u64(DATAGRAM);
                let mut recv = pin!(builtins::socket::recv(
                    fd,
                    &mut self.buf,
                    limit,
                    true
                ));
                loop {
                    let sleep = pin!(builtins::time::sleep(timeout));
                    match select(recv.as_mut(), sleep).await {
                        Either::Left((received, _)) => break Some(received),
                        Either::Right((_, _)) if left > 0 => {
                            left -= 1;
                            self.stats.retransmits += 1;
                            let count = sysfs::len_u64(message.len());
                            let sent = builtins::socket::send(
                                &message[..],
                                fd,
                                count,
                                false,
                            )
                            .await?;
                            self.stats.bytes_out += sent;
                        }
                        Either::Right((_, _)) => break None,
                    }
                }
            };
            let Some(received) = received else {
                bail!(TimedOut, "SNMP agent {} answers nothing", self.agent);
            };
            self.stats.bytes_in += received?;
            let Ok(response) = decode(&self.buf) else {
                continue;
            };
            if response.request_id == id
                && matches!(response.pdu, RESPONSE | REPORT)
            {
                return Ok(response);
            }
        }
    }

    /// GetRequest.
    pub async fn get(&mut self, oids: &[Oid]) -> Result<Vec<(Oid, Value)>> {
        let response = self.request(GET, 0, 0, oids).await?;
        if response.error_status != 0 {
            bail!(
                Other,
                "SNMP get answers error-status {}",
                response.error_status
            );
        }
        Ok(response.bindings)
    }

    /// GetNextRequest.
    pub async fn get_next(
        &mut self,
        oids: &[Oid],
    ) -> Result<Vec<(Oid, Value)>> {
        let response = self.request(GET_NEXT, 0, 0, oids).await?;
        if response.error_status != 0 {
            bail!(
                Other,
                "SNMP get-next answers error-status {}",
                response.error_status
            );
        }
        Ok(response.bindings)
    }

    /// GetBulkRequest.
    pub async fn get_bulk(
        &mut self,
        non_repeaters: u32,
        max_repetitions: u32,
        oids: &[Oid],
    ) -> Result<Response> {
        self.request(
            GET_BULK,
            non_repeaters.into(),
            max_repetitions.into(),
            oids,
        )
        .await
    }

    /// Walks one subtree with GetBulk, halving the repetitions on `tooBig`.
    pub async fn walk(&mut self, root: &Oid) -> Result<Vec<(Oid, Value)>> {
        let mut out = Vec::new();
        let mut cursor = root.clone();
        let mut repetitions = self.options.max_repetitions.max(1);
        loop {
            let response = self
                .get_bulk(0, repetitions, core::slice::from_ref(&cursor))
                .await?;
            if response.error_status == TOO_BIG && repetitions > 1 {
                repetitions /= 2;
                continue;
            }
            if response.error_status != 0 {
                bail!(
                    Other,
                    "SNMP walk of {root} answers error-status {}",
                    response.error_status
                );
            }
            let mut advanced = false;
            for (name, value) in response.bindings {
                if !name.starts_with(root) || value.is_exception() {
                    return Ok(out);
                }
                if name <= cursor {
                    return Ok(out);
                }
                cursor = name.clone();
                out.push((name, value));
                advanced = true;
            }
            if !advanced {
                return Ok(out);
            }
        }
    }
}
