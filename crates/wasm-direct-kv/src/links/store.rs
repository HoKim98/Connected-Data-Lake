use alloc::{collections::BTreeMap, format, string::String};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use wasm_direct_core::{builtins, result::Result};

use super::{
    consts,
    model::{Config, Create, Link},
};

// 교시: "key 는 당연하겠지만 짧을수록 좋고, 충돌나지 않음과 ... 휘발성
// 등이 보장되어야 한다."
#[derive(Clone, Default, Deserialize, Serialize)]
pub struct Store {
    pub links: BTreeMap<String, Link>,
    pub bytes: usize,
}

impl Store {
    pub fn expire(&mut self, now: u64) {
        let expired: alloc::vec::Vec<_> = self
            .links
            .iter()
            .filter(|(_, link)| link.expires_at <= now)
            .map(|(key, _)| key.clone())
            .collect();
        for key in expired {
            if let Some(link) = self.links.remove(&key) {
                self.bytes -= Self::size(&key, &link);
            }
        }
    }

    pub fn get(&self, key: &str, now: u64) -> Option<&Link> {
        self.links.get(key).filter(|link| link.expires_at > now)
    }

    pub fn put(&mut self, key: String, link: Link) {
        if !self.links.contains_key(&key) {
            self.bytes += Self::size(&key, &link);
            self.links.insert(key, link);
        }
    }

    pub fn size(key: &str, link: &Link) -> usize {
        key.len() + serde_json::to_vec(link).unwrap().len()
    }

    pub async fn key(config: &Config) -> Result<String> {
        let mut bytes = [0_u8; consts::KEY_BYTES];
        builtins::clock::fill_random(&mut bytes).await?;
        Ok(format!(
            "{}{}",
            char::from(consts::PREFIXES[config.shard]),
            URL_SAFE_NO_PAD.encode(bytes),
        ))
    }

    pub fn link(config: &Config, create: Create, now: u64) -> Link {
        // 교시: "TTL 은 발급자가 옵션값으로 매번 지정하는 소프트리밋과 배포
        // 시의 환경변수로 강제하는 하드리밋으로 구분한다."
        let ttl = create
            .ttl_seconds
            .unwrap_or(config.maximum_ttl_seconds)
            .min(config.maximum_ttl_seconds);
        Link {
            kind: create.kind,
            payload: create.payload,
            expires_at: now.saturating_add(ttl),
        }
    }
}
