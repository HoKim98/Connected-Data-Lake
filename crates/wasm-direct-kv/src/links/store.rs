use alloc::{collections::BTreeMap, string::String};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use wasm_direct_core::{
    builtins,
    error::ErrorKind,
    fd::AsRawFd,
    fs::{self, File, FileOptions},
    path::PathBuf,
    result::Result,
};

use super::{
    consts,
    model::{Config, Create, Link},
};

// 교시: "key 는 당연하겠지만 짧을수록 좋고, 충돌나지 않음과 ... 휘발성
// 등이 보장되어야 한다."
#[derive(Default, Deserialize, Serialize)]
pub struct Store {
    pub links: BTreeMap<String, Link>,
    #[serde(skip)]
    pub bytes: usize,
}

impl Store {
    // 교시: "기존 유효 링크와 TTL을 보존하고"
    pub async fn open(now: u64) -> Result<Self> {
        let path = PathBuf::try_from(consts::LINKS_FILE)?;
        let mut store: Self = match fs::read(&path).await {
            Ok(bytes) => serde_json::from_slice(&bytes)?,
            Err(error) if *error.kind() == ErrorKind::NotFound => {
                Self::default()
            }
            Err(error) => return Err(error),
        };
        store.links.retain(|_, link| link.expires_at > now);
        store.bytes = store
            .links
            .iter()
            .map(|(key, link)| Self::size(key, link))
            .sum();
        Ok(store)
    }

    pub async fn save(&self) -> Result<()> {
        let path = PathBuf::try_from(consts::LINKS_PENDING)?;
        let destination = PathBuf::try_from(consts::LINKS_FILE)?;
        let bytes = serde_json::to_vec(self)?;
        let file = File::open(
            &path,
            FileOptions::default().create().truncate().write_only(),
        )
        .await?;
        let written = async {
            let mut offset = 0;
            while offset < bytes.len() {
                let count = file
                    .write_to(offset as i64, &bytes[offset..])
                    .await? as usize;
                if count == 0 {
                    return Err(ErrorKind::WriteZero.into());
                }
                offset += count;
            }
            builtins::fs::fsync(file.as_raw_fd()).await
        }
        .await;
        let closed = file.close().await;
        written?;
        closed?;
        builtins::fs::rename(&path, &destination).await
    }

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

    pub async fn key(&self) -> Result<String> {
        let mut bytes = [0_u8; consts::KEY_BYTES];
        loop {
            builtins::clock::fill_random(&mut bytes).await?;
            let key = URL_SAFE_NO_PAD.encode(bytes);
            if !self.links.contains_key(&key) {
                return Ok(key);
            }
        }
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
