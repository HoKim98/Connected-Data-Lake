use alloc::{
    collections::BTreeMap,
    string::{String, ToString},
    vec::Vec,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use core::mem;
use serde::{Deserialize, Serialize};
use serde_json::json;
use wasm_direct_core::{builtins, error::ErrorKind, result::Result};
use wasm_direct_shard::{Application, Operation};

use super::{
    consts, encoding,
    model::{
        Answer, BatchMutation, BatchValues, BorrowedText, Config, Create, Link,
        Mutation,
    },
};

// 교시: "kv 와 relay 에 shard 와 raft 코드가 존재할 수 없다."
// This application owns link values and their absolute expiry only.
#[derive(Clone)]
pub struct Store {
    links: Links,
    bytes: usize,
    capacity: usize,
    memory_bytes: usize,
    // 교시: "초당 백만건 이상의 Mixed 처리가 가능하도록 실시간성을 보장해라."
    // The execution workspace reuses decoding only when every byte matches
    // the snapshot freshly obtained from the authoritative shared object.
    encoded: Vec<u8>,
    decoded: BTreeMap<Vec<u8>, (Links, usize)>,
    decoded_bytes: usize,
}

#[derive(Clone, Default, Deserialize, Serialize)]
struct Links {
    links: BTreeMap<String, Link>,
    // 교시: "초당 백만건 이상의 Mixed 처리가 가능하도록 실시간성을 보장해라."
    // Generic namespace values use their own partition; original link
    // snapshots retain their destinations, collision rules and expiry.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    values: BTreeMap<String, (String, u64)>,
}

impl Store {
    pub fn new(config: &Config) -> Self {
        Self {
            links: Links::default(),
            bytes: 0,
            capacity: config.capacity,
            memory_bytes: config.memory_bytes,
            encoded: Vec::new(),
            decoded: BTreeMap::new(),
            decoded_bytes: 0,
        }
    }

    fn expire(&mut self, now: u64) {
        self.links.links.retain(|key, link| {
            if link.expires_at > now {
                true
            } else {
                self.bytes -= Self::size(key, link);
                false
            }
        });
    }

    fn size(key: &str, link: &Link) -> usize {
        key.len() + serde_json::to_vec(link).unwrap().len()
    }

    fn state_size(links: &Links) -> usize {
        links
            .links
            .iter()
            .map(|(key, link)| Self::size(key, link))
            .sum::<usize>()
            + links
                .values
                .iter()
                .map(|(key, (value, _))| {
                    key.len() + value.len() + size_of::<u64>()
                })
                .sum::<usize>()
    }

    // 교시: "초당 백만건 이상의 Mixed 처리가 가능하도록 실시간성을 보장해라."
    fn values(
        &self,
        mutation: &BatchMutation<BorrowedText<'_>>,
    ) -> Result<Vec<u8>> {
        let values: Vec<_> = mutation
            .batch
            .gets
            .iter()
            .map(|key| {
                self.links
                    .values
                    .get(key.0.as_ref())
                    .filter(|(_, expiry)| *expiry > mutation.now)
            })
            .collect();
        // 교시: "초당 백만건 이상의 Mixed 처리가 가능하도록 실시간성을
        // 보장해라." Shared publication compresses the complete outcome once.
        Ok(serde_json::to_vec(&Answer::new(
            consts::HTTP_OK,
            BatchValues {
                written: mutation.batch.puts.len(),
                values,
            },
        ))?)
    }

    // 교시: "key 는 당연하겠지만 짧을수록 좋고, 충돌나지 않음과 ...
    // 휘발성 등이 보장되어야 한다."
    // A collision is answered before the caller chooses a fresh key.
    pub async fn key() -> Result<String> {
        let mut bytes = [0_u8; consts::KEY_BYTES];
        builtins::clock::fill_random(&mut bytes).await?;
        Ok(URL_SAFE_NO_PAD.encode(bytes))
    }

    // 교시: "익명링크: 다른 URL 로 리디렉션."
    // Resolve the caller's key reference once; the stored URL is complete.
    pub fn link(config: &Config, create: &Create, key: &str, now: u64) -> Link {
        let ttl = create
            .ttl_seconds
            .unwrap_or(config.maximum_ttl_seconds)
            .min(config.maximum_ttl_seconds);
        Link {
            destination: create.destination.replace(consts::KEY_REFERENCE, key),
            kind: create.kind.clone(),
            payload: create.payload.clone(),
            expires_at: now.saturating_add(ttl),
        }
    }
}

// 교시: "샤딩과 RAFT의 경우, 각각 wasm-direct-shard, wasm-direct-raft
// crate 로 library 를 만들어 의존성으로 사용한다."
impl Application for Store {
    async fn read(&self, operation: Operation) -> Result<Vec<u8>> {
        if operation.namespace == consts::VALUES_NAMESPACE {
            let payload = encoding::decode(&operation.payload)?;
            let mutation = serde_json::from_slice(&payload)?;
            return self.values(&mutation);
        }
        let now: u64 = serde_json::from_slice(&operation.payload)?;
        // 교시: "휘발성 등이 보장되어야 한다."
        // Reads enforce the original absolute expiry. Committed mutations
        // retire elapsed values before applying capacity and collision rules.
        let key = core::str::from_utf8(&operation.key)?;
        let answer = if key.is_empty() {
            Answer::new(
                consts::HTTP_OK,
                json!({(consts::FIELD_GUEST): consts::GUEST}),
            )
        } else {
            match self
                .links
                .links
                .get(key)
                .filter(|link| link.expires_at > now)
            {
                Some(link) => {
                    Answer::new(consts::HTTP_OK, serde_json::to_value(link)?)
                }
                None => Answer::new(
                    consts::HTTP_NOT_FOUND,
                    json!({(consts::FIELD_ERROR): consts::LINK_EXPIRED}),
                ),
            }
        };
        Ok(serde_json::to_vec(&answer)?)
    }

    async fn apply(&mut self, operation: Operation) -> Result<Vec<u8>> {
        // A mutation invalidates the decoded snapshot identity before changing
        // any value. An error restores the original committed bytes normally.
        self.encoded.clear();
        // 교시: "초당 백만건 이상의 Mixed 처리가 가능하도록 실시간성을
        // 보장해라." A committed batch applies each submitted write,
        // then reads the resulting state. The library persists state
        // and response together.
        if operation.namespace == consts::VALUES_NAMESPACE {
            // 교시: "초당 백만건 이상의 Mixed 처리가 가능하도록
            // 실시간성을 보장해라."
            // Keep the decoded command alive through writes and reads so
            // existing keys and values require no temporary string copies.
            let payload = encoding::decode(&operation.payload)?;
            let mutation: BatchMutation<BorrowedText<'_>> =
                serde_json::from_slice(&payload)?;
            // 교시: "초당 백만건 이상의 Mixed 처리가 가능하도록 실시간성을
            // 보장해라." Reuse each existing value's allocation
            // while applying every submitted byte and expiry.
            // Capacity follows the same live data.
            self.links.values.retain(|key, (value, expiry)| {
                if *expiry > mutation.now {
                    true
                } else {
                    self.bytes -= key.len() + value.len() + size_of::<u64>();
                    false
                }
            });
            for (key, value, expiry) in &mutation.batch.puts {
                let key = key.0.as_ref();
                let value = value.0.as_ref();
                if let Some((previous, deadline)) =
                    self.links.values.get_mut(key)
                {
                    self.bytes -= previous.len();
                    self.bytes += value.len();
                    previous.clear();
                    previous.push_str(value);
                    *deadline = *expiry;
                } else {
                    self.bytes += key.len() + value.len() + size_of::<u64>();
                    self.links
                        .values
                        .insert(key.to_string(), (value.to_string(), *expiry));
                }
            }
            if self.links.values.len() > self.capacity
                || self.bytes > self.memory_bytes
            {
                return Err(ErrorKind::OutOfMemory.into());
            }
            return self.values(&mutation);
        }
        let key = String::from_utf8(operation.key)
            .map_err(|_| ErrorKind::InvalidInput)?;
        let Mutation { now, link } =
            serde_json::from_slice(&operation.payload)?;
        self.expire(now);
        let answer = if let Some(existing) = self.links.links.get(&key) {
            if existing == &link {
                Answer::new(consts::HTTP_OK, serde_json::to_value(existing)?)
            } else {
                Answer::new(
                    consts::HTTP_CONFLICT,
                    json!({(consts::FIELD_ERROR): consts::LINK_CONFLICT}),
                )
            }
        } else if link.expires_at <= now {
            Answer::new(consts::HTTP_OK, serde_json::to_value(link)?)
        } else if self.links.links.len() >= self.capacity
            || self.bytes + Self::size(&key, &link) > self.memory_bytes
        {
            Answer::new(
                consts::HTTP_CAPACITY,
                json!({(consts::FIELD_ERROR): consts::LINK_CAPACITY}),
            )
        } else {
            let body = serde_json::to_value(&link)?;
            self.bytes += Self::size(&key, &link);
            self.links.links.insert(key, link);
            Answer::new(consts::HTTP_OK, body)
        };
        Ok(serde_json::to_vec(&answer)?)
    }

    async fn snapshot(&mut self) -> Result<Vec<u8>> {
        // 교시: "초당 백만건 이상의 Mixed 처리가 가능하도록 실시간성을
        // 보장해라." The complete state remains an opaque durable
        // library value. Lossless encoding avoids copying its expanded
        // JSON at every layer.
        let bytes = encoding::encode(serde_json::to_vec(&self.links)?)?;
        self.encoded = bytes.clone();
        Ok(bytes)
    }

    async fn restore(&mut self, snapshot: Vec<u8>) -> Result<()> {
        // 교시: "초당 백만건 이상의 Mixed 처리가 가능하도록 실시간성을
        // 보장해라." The exact committed snapshot selects its decoded
        // state. Responses, quorum rounds, writes and persistence
        // always execute for the request.
        if !self.encoded.is_empty() && self.encoded == snapshot {
            return Ok(());
        }
        let (links, bytes) = match self.decoded.remove(&snapshot) {
            Some((links, bytes)) => {
                self.decoded_bytes -= snapshot.len() + bytes;
                (links, bytes)
            }
            None => {
                let links: Links =
                    serde_json::from_slice(&encoding::decode(&snapshot)?)?;
                let bytes = Self::state_size(&links);
                (links, bytes)
            }
        };
        if !self.encoded.is_empty() {
            let encoded = mem::take(&mut self.encoded);
            let length = encoded.len();
            self.decoded_bytes += length + self.bytes;
            if let Some((_, previous)) = self
                .decoded
                .insert(encoded, (mem::take(&mut self.links), self.bytes))
            {
                self.decoded_bytes -= length + previous;
            }
        }
        while self.decoded_bytes > self.memory_bytes {
            if let Some((encoded, (_, bytes))) = self.decoded.pop_first() {
                self.decoded_bytes -= encoded.len() + bytes;
            }
        }
        self.encoded = snapshot;
        self.bytes = bytes;
        self.links = links;
        Ok(())
    }
}
