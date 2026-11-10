//! Live resource graphs and compact account settings owned by one resident.
mod consts;
mod owner;
use crate::configuration::{self, Account};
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

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct Ledger {
    pub active: Option<User>,
    pub documents: BTreeMap<String, Document>,
    pub cloud_links: BTreeMap<String, User>,
    #[cfg(feature = "relay")]
    pub relay_bindings: BTreeMap<String, String>,
    #[serde(skip)]
    cloud_generations: BTreeMap<String, u64>,
}

impl Ledger {
    // 교시: "각 서브시스템은 반드시 cfg feature 로 gated 되어야 한다."
    pub(crate) fn relay_registered(&self, subject: &str) -> bool {
        cfg_select! {
            feature = "relay" => {
                self.relay_bindings.contains_key(subject)
            }
            _ => {
                let _ = subject;
                false
            }
        }
    }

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

    pub async fn load(preferences: &configuration::Owner) -> Result<Self> {
        let state = preferences.read(|state| Ok(state.clone())).await?;
        // 교시: "이 정보는 로컬 컨트롤러에 있다." Keep the linked account's
        // existing identity when rebuilding the in-memory workspace.
        let identity = |sub: String| {
            #[cfg(feature = "accounts")]
            if let Some(link) = state
                .federation
                .links
                .iter()
                .find(|link| link.user.sub == sub)
            {
                return link.user.clone();
            }
            User {
                sub,
                ..User::default()
            }
        };
        let mut ledger = Self::default();
        for (subject, account) in state.accounts {
            let user = identity(subject.clone());
            if account.cloud {
                ledger.cloud_links.insert(subject.clone(), user.clone());
            }
            #[cfg(feature = "relay")]
            if !account.relay.is_empty() {
                ledger.relay_bindings.insert(subject.clone(), account.relay);
            }
            let document = ledger.document(&user);
            if let Some(profile) = account.profile {
                document.profile = profile;
            }
        }
        ledger.active = state.active.map(identity);
        Ok(ledger)
    }

    pub async fn save(&self, preferences: &configuration::Owner) -> Result<()> {
        let mut accounts = BTreeMap::<String, Account>::new();
        for (subject, document) in &self.documents {
            let account = accounts.entry(subject.clone()).or_default();
            if !document.profile.display_name.is_empty()
                || !document.profile.group_by.is_empty()
            {
                account.profile = Some(document.profile.clone());
            }
        }
        for subject in self.cloud_links.keys() {
            accounts.entry(subject.clone()).or_default().cloud = true;
        }
        #[cfg(feature = "relay")]
        for (subject, ticket) in &self.relay_bindings {
            accounts.entry(subject.clone()).or_default().relay = ticket.clone();
        }
        let active = self.active.as_ref().map(|user| user.sub.clone());
        if let Some(subject) = &active {
            accounts.entry(subject.clone()).or_default();
        }
        preferences
            .change(move |state| {
                // 교시: "각 에이전트가 절대 충돌할 일이 없도록 구현할 수
                // 있다."
                #[cfg(not(feature = "relay"))]
                for (subject, account) in &mut accounts {
                    if let Some(saved) = state.accounts.get(subject) {
                        account.relay = saved.relay.clone();
                    }
                }
                state.accounts = accounts;
                state.active = active;
                Ok(())
            })
            .await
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
