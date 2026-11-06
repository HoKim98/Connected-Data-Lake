//! Generic registration values submitted through the guest library API.

use alloc::{collections::BTreeMap, string::String, vec::Vec};
use core::net::SocketAddr;
use serde::{Deserialize, Serialize};
use wasm_direct_core::{error::ErrorKind, result::Result};
use wasm_direct_shard::{Application, Client, Operation};

use crate::consts;

pub type Generation = [u8; consts::GENERATION_BYTES];

// 교시: "V 는 컨트롤러 뿐만 아니라, 다른 백엔드 서비스일 수 있다."
// The transport address and registration generation are ordinary domain data.
#[derive(Clone, Deserialize, Serialize)]
pub struct Record {
    pub generation: Generation,
    pub endpoint: SocketAddr,
}

#[derive(Deserialize, Serialize)]
enum Mutation {
    Register { key: String, record: Record },
    Remove { key: String, generation: Generation },
}

// 교시: "kv 와 relay 에 shard 와 raft 코드가 존재할 수 없다."
// The application stores records only. Socket descriptors stay with the
// session work that opened them and never enter a submitted value.
#[derive(Clone, Default, Deserialize, Serialize)]
pub struct Registry {
    entries: BTreeMap<String, BTreeMap<String, Record>>,
    listings: BTreeMap<String, BTreeMap<String, Vec<Record>>>,
    // 교시: "각 인스턴스는 독자적인 상태 관리를 하지 못 하고"
    // This parsed representation is reused only after the shared owner has
    // read the same complete application bytes again.
    #[serde(skip)]
    retained: Vec<u8>,
}

impl Application for Registry {
    async fn read(&self, operation: Operation) -> Result<Vec<u8>> {
        let token = core::str::from_utf8(&operation.namespace)?;
        let key = core::str::from_utf8(&operation.key)?;
        if key.is_empty() {
            let entries = self.listings.get(token).cloned().unwrap_or_default();
            Ok(serde_json::to_vec(&entries)?)
        } else {
            Ok(serde_json::to_vec(
                &self.entries.get(token).and_then(|keys| keys.get(key)),
            )?)
        }
    }

    async fn apply(&mut self, operation: Operation) -> Result<Vec<u8>> {
        let token = String::from_utf8(operation.namespace)
            .map_err(|_| ErrorKind::InvalidInput)?;
        let mutation: Mutation = serde_json::from_slice(&operation.payload)?;
        self.retained.clear();
        if operation.key.is_empty() {
            match mutation {
                Mutation::Register { key, record } => {
                    let entries = self
                        .listings
                        .entry(token)
                        .or_default()
                        .entry(key)
                        .or_default();
                    if !entries
                        .iter()
                        .any(|entry| entry.generation == record.generation)
                    {
                        entries.push(record);
                    }
                }
                Mutation::Remove { key, generation } => {
                    if let Some(keys) = self.listings.get_mut(&token) {
                        if let Some(entries) = keys.get_mut(&key) {
                            entries
                                .retain(|entry| entry.generation != generation);
                            if entries.is_empty() {
                                keys.remove(&key);
                            }
                        }
                        if keys.is_empty() {
                            self.listings.remove(&token);
                        }
                    }
                }
            }
            return Ok(Vec::new());
        }
        let tokens = &mut self.entries;
        match mutation {
            Mutation::Register { key, record } => {
                tokens.entry(token).or_default().insert(key, record);
            }
            Mutation::Remove { key, generation } => {
                if let Some(keys) = tokens.get_mut(&token) {
                    if keys
                        .get(&key)
                        .is_some_and(|record| record.generation == generation)
                    {
                        keys.remove(&key);
                    }
                    if keys.is_empty() {
                        tokens.remove(&token);
                    }
                }
            }
        }
        Ok(Vec::new())
    }

    async fn snapshot(&mut self) -> Result<Vec<u8>> {
        let snapshot = serde_json::to_vec(self)?;
        self.retained = snapshot.clone();
        Ok(snapshot)
    }

    async fn restore(&mut self, snapshot: Vec<u8>) -> Result<()> {
        if self.retained != snapshot {
            let mut current: Self = serde_json::from_slice(&snapshot)?;
            current.retained = snapshot;
            *self = current;
        }
        Ok(())
    }
}

// 교시: "token+key 값에 따라 고가용성(샤딩)과 견고성(RAFT)을 보장한다."
// Registration and the namespace listing use ordinary library requests.
// Generation matching keeps a retiring session from removing its replacement.
pub async fn register(
    client: Client,
    token: &str,
    key: &str,
    record: Record,
) -> Result<()> {
    submit(
        client,
        token,
        key,
        Mutation::Register {
            key: key.into(),
            record,
        },
    )
    .await
}

pub async fn remove(
    client: Client,
    token: &str,
    key: &str,
    generation: Generation,
) -> Result<()> {
    submit(
        client,
        token,
        key,
        Mutation::Remove {
            key: key.into(),
            generation,
        },
    )
    .await
}

async fn submit(
    client: Client,
    token: &str,
    key: &str,
    mutation: Mutation,
) -> Result<()> {
    let payload = serde_json::to_vec(&mutation)?;
    client
        .commit(Operation {
            namespace: token.as_bytes().to_vec(),
            key: key.as_bytes().to_vec(),
            payload: payload.clone(),
        })
        .await?;
    client
        .commit(Operation {
            namespace: token.as_bytes().to_vec(),
            key: Vec::new(),
            payload,
        })
        .await?;
    Ok(())
}

pub async fn get(
    client: Client,
    token: &str,
    key: &str,
) -> Result<Option<Record>> {
    let bytes = client
        .read(Operation {
            namespace: token.as_bytes().to_vec(),
            key: key.as_bytes().to_vec(),
            payload: Vec::new(),
        })
        .await?;
    Ok(serde_json::from_slice(&bytes)?)
}

pub async fn list(
    client: Client,
    token: &str,
) -> Result<BTreeMap<String, Vec<Record>>> {
    let bytes = client
        .read(Operation {
            namespace: token.as_bytes().to_vec(),
            key: Vec::new(),
            payload: Vec::new(),
        })
        .await?;
    Ok(serde_json::from_slice(&bytes)?)
}
