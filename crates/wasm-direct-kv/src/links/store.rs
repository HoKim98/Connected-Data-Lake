use alloc::{collections::BTreeMap, string::String, vec::Vec};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use serde_json::json;
use wasm_direct_core::{builtins, error::ErrorKind, result::Result};
use wasm_direct_raft::{Application, Operation};

use super::{
    consts,
    model::{Answer, Config, Create, Link, Mutation},
};

// 교시: "kv 와 relay 에 shard 와 raft 코드가 존재할 수 없다."
// This application owns link values and their absolute expiry only.
pub struct Store {
    links: Links,
    bytes: usize,
    capacity: usize,
    memory_bytes: usize,
}

#[derive(Default, Deserialize, Serialize)]
struct Links {
    links: BTreeMap<String, Link>,
}

impl Store {
    pub fn new(config: &Config) -> Self {
        Self {
            links: Links::default(),
            bytes: 0,
            capacity: config.capacity,
            memory_bytes: config.memory_bytes,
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
        Ok(serde_json::to_vec(&self.links)?)
    }

    async fn restore(&mut self, snapshot: Vec<u8>) -> Result<()> {
        let links: Links = serde_json::from_slice(&snapshot)?;
        self.bytes = links.links.iter().map(|(k, v)| Self::size(k, v)).sum();
        self.links = links;
        Ok(())
    }
}
