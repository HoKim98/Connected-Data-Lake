use alloc::{collections::BTreeMap, format, string::String};

use serde::{Deserialize, Serialize};
use wasm_direct_core::{
    error::{ErrorKind, bail},
    result::Result,
};
use wasm_direct_fs::Filesystem;

use crate::{
    channel::Identity,
    config::{
        ALL, Config, Contact, Directory, Pattern, SafeTool, Stage, Target,
    },
    storage,
};

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub revision: u64,
    pub config: Option<Config>,
}

#[derive(Copy, Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StageName {
    Judgment,
    Response,
    Execution,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum Edit {
    Audio {
        binding: crate::audio::Binding,
    },
    Stage {
        name: StageName,
        model: String,
        endpoint: String,
        deadline_ms: u64,
        instructions: String,
    },
    Contact {
        identity: Option<Identity>,
        value: Contact,
    },
    RemoveContact {
        identity: Identity,
    },
    Directory {
        previous: Option<String>,
        name: String,
        value: Directory,
    },
    RemoveDirectory {
        name: String,
    },
    Tool {
        previous: Option<String>,
        name: String,
        value: SafeTool,
    },
    RemoveTool {
        name: String,
    },
    Pattern {
        previous: Option<String>,
        stage: StageName,
        value: Pattern,
    },
    RemovePattern {
        id: String,
    },
}

impl Settings {
    // 교시: "콘솔에서는 사용자가 직접 설정을 손봐야 할 불친절한 일이 없어야
    // 한다."
    pub async fn console(fs: Filesystem, subject: &str) -> Result<Self> {
        let saved = Self::read(fs, subject).await?;
        if saved
            .config
            .as_ref()
            .is_some_and(|config| config.contact("console", subject).is_some())
        {
            return Ok(saved);
        }
        Self::publish(fs, subject, |next| {
            let config = next.config.as_mut().ok_or(ErrorKind::NotFound)?;
            let owner = config
                .phonebook
                .iter_mut()
                .find(|contact| {
                    contact
                        .permissions
                        .iter()
                        .any(|permission| permission == ALL)
                })
                .ok_or(ErrorKind::NotFound)?;
            let identities =
                owner.identity.entry("console".into()).or_default();
            if !identities.iter().any(|identity| identity == subject) {
                identities.push(subject.into());
            }
            Ok(())
        })
        .await
    }

    /// Preview the original configuration without resolving device paths or
    /// publishing settings. Execution separately compiles the full policy.
    pub fn preview(contents: &[u8]) -> Result<Config> {
        // Parse
        if contents.len() > 4 * 1024 * 1024 {
            bail!(InvalidInput, "설정 파일은 4 MiB 이하여야 합니다.");
        }
        let config = match Config::parse_yaml(contents) {
            Ok(value) => value,
            Err(_) => bail!(
                InvalidInput,
                "설정 파일의 단계·규칙·권한 항목을 확인해 주세요."
            ),
        };

        // Validate
        config.validate_structure()?;
        if serde_json::to_vec(&config)?.len() > 4 * 1024 * 1024 {
            bail!(InvalidInput, "응답 설정의 크기가 너무 큽니다.");
        }
        Ok(config)
    }

    fn path(subject: &str) -> Result<String> {
        Ok(format!("{}/config.json", storage::owner_root(subject)?))
    }

    fn contact_index(config: &Config, identity: &Identity) -> Result<usize> {
        // Resolve the bound account, independently of the display order.
        config
            .phonebook
            .iter()
            .position(|contact| {
                contact
                    .identity
                    .get(&identity.transport)
                    .is_some_and(|values| values.contains(&identity.account))
            })
            .ok_or(ErrorKind::NotFound.into())
    }

    fn stage(config: &mut Config, name: StageName) -> &mut Stage {
        match name {
            StageName::Judgment => &mut config.routing.judgment,
            StageName::Response => &mut config.routing.response,
            StageName::Execution => &mut config.routing.execution,
        }
    }

    fn pattern_index(config: &Config, id: &str) -> Result<(StageName, usize)> {
        for (name, stage) in [
            (StageName::Judgment, &config.routing.judgment),
            (StageName::Response, &config.routing.response),
            (StageName::Execution, &config.routing.execution),
        ] {
            if let Some(index) =
                stage.patterns.iter().position(|row| row.id == id)
            {
                return Ok((name, index));
            }
        }
        Err(ErrorKind::NotFound.into())
    }

    fn replace<T: Clone>(
        entries: &mut BTreeMap<String, T>,
        previous: Option<&str>,
        name: &str,
        value: &T,
    ) -> Result<()> {
        // Resolve the selected name before replacing its value.
        if let Some(previous) = previous {
            if !entries.contains_key(previous) {
                return Err(ErrorKind::NotFound.into());
            }
        }
        if previous != Some(name) && entries.contains_key(name) {
            bail!(AlreadyExists, "같은 이름의 설정이 있습니다.");
        }
        if let Some(previous) = previous {
            entries.remove(previous);
        }
        entries.insert(name.into(), value.clone());
        Ok(())
    }

    fn rename_tool(config: &mut Config, previous: &str, name: &str) {
        // Keep explicit tool references bound to the renamed entry.
        for stage in [
            &mut config.routing.judgment,
            &mut config.routing.response,
            &mut config.routing.execution,
        ] {
            for pattern in &mut stage.patterns {
                if let Target::SafeTool { name: target } = &mut pattern.target
                    && target == previous
                {
                    *target = name.into();
                }
            }
        }
        if let Some(target) = config
            .routing
            .execution
            .parameters
            .get_mut("contact_target")
            && target.get("protocol").and_then(serde_json::Value::as_str)
                == Some("safe_tool")
            && target.get("name").and_then(serde_json::Value::as_str)
                == Some(previous)
        {
            target["name"] = name.into();
        }
    }

    pub async fn read(fs: Filesystem, subject: &str) -> Result<Self> {
        // Read
        let path = Self::path(subject)?;
        for _ in 0..32 {
            match storage::read(fs, &path).await {
                Ok((value, _)) => return Ok(value.unwrap_or_default()),
                Err(error) if storage::retry(&error) => continue,
                Err(error) => return Err(error),
            }
        }
        bail!(
            WouldBlock,
            "응답 설정을 읽지 못했습니다. 다시 시도해 주세요."
        )
    }

    /// Capture the exact stored generation used by an explicit learning cycle.
    pub(crate) async fn snapshot(
        fs: Filesystem,
        subject: &str,
    ) -> Result<(Self, Option<String>)> {
        let path = Self::path(subject)?;
        let (value, key) = storage::read(fs, &path).await?;
        Ok((value.unwrap_or_default(), key))
    }

    /// Publish only against that captured generation. Do not merge or retry a
    /// cycle against edits made after its actual validation began.
    pub(crate) async fn save_checked(
        &self,
        fs: Filesystem,
        subject: &str,
        key: Option<&str>,
    ) -> Result<Self> {
        let mut next = self.clone();
        next.revision = next
            .revision
            .checked_add(1)
            .filter(|revision| *revision < 9_007_199_254_740_991)
            .ok_or(ErrorKind::InvalidData)?;
        let config = next.config.as_ref().ok_or(ErrorKind::InvalidInput)?;
        config.validate_structure()?;
        if serde_json::to_vec(config)?.len() > 4 * 1024 * 1024 {
            bail!(InvalidInput, "응답 설정의 크기가 너무 큽니다.");
        }
        storage::write(fs, &Self::path(subject)?, &next, key).await?;
        Ok(next)
    }

    async fn publish(
        fs: Filesystem,
        subject: &str,
        update: impl Fn(&mut Self) -> Result<()>,
    ) -> Result<Self> {
        let path = Self::path(subject)?;

        // Publish
        for _ in 0..32 {
            let (previous, key) = match storage::read::<Self>(fs, &path).await {
                Ok(value) => value,
                Err(error) if storage::retry(&error) => continue,
                Err(error) => return Err(error),
            };
            let mut next = previous.unwrap_or_default();
            let revision = next
                .revision
                .checked_add(1)
                .filter(|revision| *revision < 9_007_199_254_740_991)
                .ok_or(ErrorKind::InvalidData)?;
            update(&mut next)?;
            let config = next.config.as_ref().ok_or(ErrorKind::InvalidInput)?;
            config.validate_structure()?;
            if serde_json::to_vec(config)?.len() > 4 * 1024 * 1024 {
                bail!(InvalidInput, "응답 설정의 크기가 너무 큽니다.");
            }
            next.revision = revision;
            match storage::write(fs, &path, &next, key.as_deref()).await {
                Ok(()) => return Ok(next),
                Err(error) if storage::retry(&error) => continue,
                Err(error) => return Err(error),
            }
        }
        bail!(
            WouldBlock,
            "응답 설정을 저장하지 못했습니다. 다시 시도해 주세요."
        )
    }

    pub async fn save(&self, fs: Filesystem, subject: &str) -> Result<Self> {
        // Publish exactly the configuration submitted by the user.
        Self::publish(fs, subject, |next| {
            next.config = self.config.clone();
            Ok(())
        })
        .await
    }

    pub async fn edit(
        fs: Filesystem,
        subject: &str,
        edit: &Edit,
    ) -> Result<Self> {
        Self::publish(fs, subject, |next| {
            let config = next.config.as_mut().ok_or(ErrorKind::NotFound)?;
            match edit {
                Edit::Audio { binding } => {
                    binding.validate().map_err(|cause| {
                        wasm_direct_core::error::error!(InvalidInput, "{cause}")
                    })?;
                    config.routing.response.parameters.insert(
                        "audio_input".into(),
                        serde_json::to_value(binding)?,
                    );
                    return Ok(());
                }
                Edit::Stage {
                    name,
                    model,
                    endpoint,
                    deadline_ms,
                    instructions,
                } => {
                    let stage = Self::stage(config, *name);
                    stage.model = model.clone();
                    stage.endpoint = endpoint.clone();
                    stage.deadline_ms = *deadline_ms;
                    stage.instructions = instructions.clone();
                }
                Edit::Contact { identity, value } => match identity {
                    Some(identity) => {
                        let index = Self::contact_index(config, identity)?;
                        config.phonebook[index] = value.clone();
                    }
                    None => config.phonebook.push(value.clone()),
                },
                Edit::RemoveContact { identity } => {
                    let index = Self::contact_index(config, identity)?;
                    config.phonebook.remove(index);
                }
                Edit::Directory {
                    previous,
                    name,
                    value,
                } => {
                    Self::replace(
                        &mut config.directories,
                        previous.as_deref(),
                        name,
                        value,
                    )?;
                }
                Edit::RemoveDirectory { name } => {
                    config
                        .directories
                        .remove(name)
                        .ok_or(ErrorKind::NotFound)?;
                }
                Edit::Tool {
                    previous,
                    name,
                    value,
                } => {
                    Self::replace(
                        &mut config.safe_tools,
                        previous.as_deref(),
                        name,
                        value,
                    )?;
                    if let Some(previous) = previous {
                        Self::rename_tool(config, previous, name);
                    }
                }
                Edit::RemoveTool { name } => {
                    config
                        .safe_tools
                        .remove(name)
                        .ok_or(ErrorKind::NotFound)?;
                }
                Edit::Pattern {
                    previous,
                    stage,
                    value,
                } => {
                    if let Some(previous) = previous {
                        let (source, index) =
                            Self::pattern_index(config, previous)?;
                        if source == *stage {
                            Self::stage(config, source).patterns[index] =
                                value.clone();
                        } else {
                            Self::stage(config, source).patterns.remove(index);
                            Self::stage(config, *stage)
                                .patterns
                                .push(value.clone());
                        }
                    } else {
                        Self::stage(config, *stage)
                            .patterns
                            .push(value.clone());
                    }
                }
                Edit::RemovePattern { id } => {
                    let (stage, index) = Self::pattern_index(config, id)?;
                    Self::stage(config, stage).patterns.remove(index);
                }
            }
            // An edited policy does not certify the previous rule checks.
            for stage in [
                &mut config.routing.judgment,
                &mut config.routing.response,
                &mut config.routing.execution,
            ] {
                for pattern in &mut stage.patterns {
                    pattern.verified = false;
                }
            }
            Ok(())
        })
        .await
    }
}
