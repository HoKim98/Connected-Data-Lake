//! One atomically published YAML document for all users of this OS session.
mod consts;
mod owner;
pub(crate) use owner::Owner;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};
use wasm_direct_console::{Document, User};
use wasm_direct_core::{
    error::{ErrorKind, bail},
    result::Result,
};
use wasm_direct_fs::Filesystem;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct Ledger {
    pub active: Option<User>,
    pub documents: BTreeMap<String, Document>,
    pub cloud_links: BTreeMap<String, User>,
    // 교시: "사용자가 콘솔에 로그인하면, 컨트롤러는 해당 계정에 등록된다. 이
    // 정보는 로컬 컨트롤러에 있다."
    #[cfg(feature = "relay")]
    pub relay_bindings: BTreeMap<String, String>,
    #[serde(skip)]
    key: Option<String>,
    #[serde(skip)]
    cloud_generations: BTreeMap<String, u64>,
}

impl Ledger {
    pub fn activate(&mut self, user: &User) -> bool {
        if self.active.as_ref().is_some_and(|active| {
            active.sub == user.sub
                && active.username == user.username
                && active.name == user.name
                && active.email == user.email
        }) {
            return false;
        }
        self.active = Some(user.clone());
        true
    }

    pub fn connect(&mut self, user: &User) -> Result<()> {
        let generation = self
            .cloud_generation(&user.sub)
            .checked_add(1)
            .ok_or(ErrorKind::InvalidData)?;
        self.cloud_generations.insert(user.sub.clone(), generation);
        self.cloud_links.insert(user.sub.clone(), user.clone());
        Ok(())
    }

    pub fn cloud_generation(&self, owner: &str) -> u64 {
        self.cloud_generations.get(owner).copied().unwrap_or(0)
    }

    /// A rejected report belongs to the binding that submitted it. A later
    /// successful login must survive an earlier report's delayed response.
    pub fn disconnect(&mut self, owner: &str, generation: u64) -> bool {
        self.cloud_generation(owner) == generation
            && self.cloud_links.remove(owner).is_some()
    }

    // 교시: "마이그레이션은 모두 일회성으로 실시하고, 코드를 남기지 않는다."
    pub async fn load(fs: Filesystem) -> Result<Self> {
        match fs.read_keyed(consts::DOCUMENT).await {
            Ok((bytes, key)) => {
                // JSON is the YAML 1.2 flow form. Decode this document as
                // YAML so flattened Polylogy bodies receive numeric scalars.
                let mut ledger: Self = serde_yaml::from_slice(&bytes)
                    .map_err(|_| ErrorKind::InvalidData)?;
                ledger.key = Some(key);
                Ok(ledger)
            }
            Err(error) if *error.kind() == ErrorKind::NotFound => {
                Ok(Self::default())
            }
            Err(error) => Err(error),
        }
    }

    pub async fn save(&mut self, fs: Filesystem) -> Result<()> {
        let row = fs
            .write_if(
                consts::DOCUMENT,
                &serde_json::to_vec(self)?,
                self.key.as_deref(),
            )
            .await?;
        if row.is_null() {
            bail!(
                AlreadyExists,
                "stored data changed; retry with its current key"
            );
        }
        // The write answers its own committed object. A later read can both
        // reload the whole document and adopt another writer's newer key.
        let key = row["object"].as_str().ok_or(ErrorKind::InvalidData)?;
        fs.flush().await?;
        self.key = Some(key.into());
        Ok(())
    }

    pub fn document(&mut self, user: &User) -> &mut Document {
        self.documents
            .entry(user.sub.clone())
            .or_insert_with(|| Document {
                owner: user.sub.clone(),
                ..Document::default()
            })
    }

    pub fn active(&self) -> Result<&User> {
        self.active
            .as_ref()
            .ok_or_else(|| ErrorKind::PermissionDenied.into())
    }
}

/// Canonical paths keep symlinks and Windows reparse points within configured
/// shares.
pub async fn shared_path(
    roots: &[PathBuf],
    root: usize,
    relative: &str,
) -> Result<wasm_direct_core::path::PathBuf> {
    if relative.is_empty()
        || relative.contains(':')
        || relative.contains('\\')
        || relative
            .split('/')
            .any(|part| part == ".." || part == "." || part.is_empty())
        || Path::new(relative).is_absolute()
    {
        bail!(
            PermissionDenied,
            "file path must stay within a configured share"
        );
    }
    let root = crate::platform::native_path(
        roots.get(root).ok_or(ErrorKind::PermissionDenied)?,
    )?;
    Ok(crate::platform::path::within(&root, relative, false)
        .await?
        .target)
}
