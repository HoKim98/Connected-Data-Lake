//! Original modec execution-policy validation and canonical directory grants.
//!
//! Desktop/modec/src/config.rs:103-194,209-227. This is separate from the
//! settings editor's structural checks. Process paths retain the original
//! Unix sandbox contract; file operations use the existing eDMA interface.

use alloc::{
    boxed::Box, collections::BTreeSet, format, string::String, vec::Vec,
};
use core::fmt;

use serde_json::Value;

use crate::{
    config::{Access, Config, Pattern, Target},
    schema, template,
};

/// The root directory, which no sandbox mount or directory grant names.
#[cfg(not(windows))]
const ROOT: &str = "/";

#[cfg(not(windows))]
mod path;
#[cfg(windows)]
pub(crate) mod windows;

pub(crate) struct ResolvedPath {
    #[cfg(windows)]
    pub name: Vec<u8>,
    pub identity: Vec<u8>,
}

async fn resolved(
    path: &str,
) -> wasm_direct_core::result::Result<Option<ResolvedPath>> {
    cfg_select! {
        windows => self::windows::resolved(path).await,
        _ => Ok(self::path::canonical(path)
            .await?
            .map(|identity| ResolvedPath { identity })),
    }
}

/// Canonical file identity for the original execution context binding.
pub(crate) async fn canonical_file(path: &str) -> anyhow::Result<String> {
    let bytes = self::path::canonical(path)
        .await?
        .ok_or_else(|| anyhow::anyhow!("Execution context file is absent"))?;
    Ok(String::from_utf8(bytes)?)
}

#[derive(Debug)]
pub enum Error {
    Rule(String),
    Template(minijinja::Error),
    Schema(Box<schema::ValidationError<'static>>),
    Filesystem(wasm_direct_core::error::Error),
    Decode(serde_json::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rule(message) => f.write_str(message),
            Self::Template(error) => error.fmt(f),
            Self::Schema(error) => error.fmt(f),
            Self::Filesystem(error) => error.fmt(f),
            Self::Decode(error) => error.fmt(f),
        }
    }
}

impl core::error::Error for Error {}

impl From<minijinja::Error> for Error {
    fn from(error: minijinja::Error) -> Self {
        Self::Template(error)
    }
}
impl From<schema::ValidationError<'static>> for Error {
    fn from(error: schema::ValidationError<'static>) -> Self {
        Self::Schema(Box::new(error))
    }
}
impl From<wasm_direct_core::error::Error> for Error {
    fn from(error: wasm_direct_core::error::Error) -> Self {
        Self::Filesystem(error)
    }
}
impl From<serde_json::Error> for Error {
    fn from(error: serde_json::Error) -> Self {
        Self::Decode(error)
    }
}

type Result<T> = core::result::Result<T, Error>;

fn require(condition: bool, message: impl fmt::Display) -> Result<()> {
    if condition {
        Ok(())
    } else {
        Err(Error::Rule(format!("{message}")))
    }
}

/// Only the full compiler constructs this view. It borrows the configuration
/// immutably; resolving a process checks the current canonical grants again.
pub struct Policy<'a> {
    config: &'a Config,
}

/// A compiled configuration retained across a queued process request. Only a
/// Policy can construct it; the worker rechecks the live filesystem grants.
pub(crate) struct Invocation {
    config: Config,
    target: Target,
    roles: Vec<String>,
}

impl Invocation {
    pub(crate) async fn check(&self) -> Result<()> {
        Policy {
            config: &self.config,
        }
        .resolve_target(&self.target, &self.roles)
        .await?;
        Ok(())
    }
}

impl<'a> Policy<'a> {
    pub async fn compile(config: &'a Config) -> Result<Self> {
        let policy = Self { config };
        policy.validate().await?;
        Ok(policy)
    }

    pub fn config(&self) -> &'a Config {
        self.config
    }

    pub(crate) fn invocation(
        &self,
        target: &Target,
        roles: &[String],
    ) -> Invocation {
        Invocation {
            config: self.config.clone(),
            target: target.clone(),
            roles: roles.into(),
        }
    }

    pub fn directory(
        &self,
        name: &str,
        role: &str,
        access: Access,
    ) -> Result<&str> {
        let directory = self.config.directories.get(name).ok_or_else(|| {
            Error::Rule("Directory is not registered in config.yaml".into())
        })?;
        require(
            directory
                .permissions
                .get(role)
                .is_some_and(|grants| grants.contains(&access)),
            format_args!("Directory permission denied for role {role}: {name}"),
        )?;
        Ok(&directory.path)
    }

    pub fn directory_context(&self) -> Value {
        serde_json::to_value(&self.config.directories)
            .expect("Directory serialization")
    }

    pub async fn resolve_target(
        &self,
        target: &Target,
        roles: &[String],
    ) -> Result<Target> {
        let Target::SafeTool { name } = target else {
            require(
                matches!(target, Target::Context { .. }),
                "Executable targets must reference the safe_tools registry",
            )?;
            return Ok(target.clone());
        };
        let tool =
            self.config.safe_tools.get(name).ok_or_else(|| {
                Error::Rule(format!("Unknown safe tool: {name}"))
            })?;
        require(
            !roles.is_empty()
                && roles.iter().all(|role| tool.roles.contains(role)),
            format_args!("Safe tool role permission denied: {name}"),
        )?;
        let mut target = tool.target.clone();
        if let Target::Process {
            program,
            read_only,
            read_write,
            ..
        } = &mut target
        {
            let context =
                serde_json::json!({"directories": self.directory_context()});
            *program = template::render(program, &context)?;
            for (mount, access) in read_only
                .iter_mut()
                .map(|mount| (mount, Access::Read))
                .chain(
                    read_write.iter_mut().map(|mount| (mount, Access::Write)),
                )
            {
                *mount = template::render(mount, &context)?;
                cfg_select! {
                    windows => {
                        require(path::scoped(mount), "Unscoped sandbox mount")?;
                    }
                    _ => {
                        require(
                            mount.starts_with('/') && mount != ROOT,
                            "Unscoped sandbox mount",
                        )?;
                    }
                }
                let directory = self.config.directories.values()
                    .filter(|directory| path::contains(directory.path.as_bytes(), mount.as_bytes()))
                    .max_by_key(|directory| directory.path.len())
                    .ok_or_else(|| Error::Rule("Sandbox mount is outside the registered directories".into()))?;
                require(
                    roles.iter().all(|role| {
                        directory.permissions.get(role).is_some_and(|grants| {
                            grants.contains(&Access::Read)
                                && grants.contains(&access)
                        })
                    }),
                    format_args!(
                        "Sandbox directory permission denied: {mount}"
                    ),
                )?;
                if let Some(canonical) = resolved(mount).await? {
                    let mut grant = None;
                    for directory in self.config.directories.values() {
                        if let Ok(Some(root)) = resolved(&directory.path).await
                            && path::contains(
                                &root.identity,
                                &canonical.identity,
                            )
                            && grant.as_ref().is_none_or(|(_, length)| {
                                root.identity.len() >= *length
                            })
                        {
                            grant = Some((directory, root.identity.len()));
                        }
                    }
                    let (directory, _) = grant.ok_or_else(|| {
                        Error::Rule(
                            "Sandbox mount escaped the registered directories"
                                .into(),
                        )
                    })?;
                    require(
                        roles.iter().all(|role| {
                            directory.permissions.get(role).is_some_and(
                                |grants| {
                                    grants.contains(&Access::Read)
                                        && grants.contains(&access)
                                },
                            )
                        }),
                        format_args!(
                            "Resolved sandbox directory permission denied: {mount}"
                        ),
                    )?;
                    #[cfg(windows)]
                    {
                        *mount = String::from_utf8(canonical.name).map_err(
                            |_| Error::Rule("Sandbox path is not UTF-8".into()),
                        )?;
                    }
                }
            }
            cfg_select! {
                windows => {
                    if let Some(canonical) = resolved(program).await? {
                        let mut included = false;
                        for mount in read_only.iter().chain(read_write.iter()) {
                            if let Some(root) = resolved(mount).await?
                                && path::contains(
                                    &root.identity,
                                    &canonical.identity,
                                )
                            {
                                included = true;
                                break;
                            }
                        }
                        require(
                            included,
                            "Safe tool executable is outside its sandbox mounts",
                        )?;
                        *program = String::from_utf8(canonical.name).map_err(
                            |_| {
                                Error::Rule(
                                    "Executable path is not UTF-8".into(),
                                )
                            },
                        )?;
                    }
                    require(
                        path::scoped(program),
                        "Safe tool path must be absolute",
                    )?;
                }
                _ => {
                    let file = path::components(program.as_bytes())
                        .next_back()
                        .unwrap_or(b"");
                    let executable = file.rsplit(|byte| *byte == b'.').next()
                        == Some(b"exe")
                        && file.len() > 4;
                    require(
                        program.starts_with('/') && !executable,
                        "Safe tools require a Linux executable",
                    )?;
                }
            }
            require(
                read_only.iter().chain(read_write.iter()).any(|mount| {
                    path::contains(mount.as_bytes(), program.as_bytes())
                }),
                "Safe tool executable is outside its sandbox mounts",
            )?;
        }
        Ok(target)
    }

    pub async fn resolve_pattern(&self, pattern: &Pattern) -> Result<Pattern> {
        let mut resolved = pattern.clone();
        resolved.target =
            self.resolve_target(&pattern.target, &pattern.roles).await?;
        Ok(resolved)
    }

    async fn validate(&self) -> Result<()> {
        let config = self.config;
        require(
            config.routing.judgment.deadline_ms > 0
                && config.routing.judgment.deadline_ms <= 1000,
            "Judgment deadline must be within one second",
        )?;
        require(
            config.routing.response.deadline_ms > 0
                && config.routing.response.deadline_ms <= 10000,
            "Response deadline must be within ten seconds",
        )?;
        require(
            config.routing.execution.deadline_ms > 10000,
            "Execution stage requires a separate longer budget",
        )?;
        let mut identities = BTreeSet::new();
        for contact in &config.phonebook {
            require(
                !contact.identity.is_empty() && !contact.role.is_empty(),
                "Phonebook entry needs a verified identity and role",
            )?;
            for (transport, values) in &contact.identity {
                require(!values.is_empty(), "Empty transport identity list")?;
                for value in values {
                    require(
                        !value.is_empty()
                            && identities.insert((transport, value)),
                        "Duplicate or empty transport identity in phonebook",
                    )?;
                }
            }
        }
        for (name, directory) in &config.directories {
            let scoped = cfg_select! {
                windows => path::scoped(&directory.path),
                _ => directory.path.starts_with('/') && directory.path != ROOT,
            };
            require(
                !name.is_empty() && scoped,
                "Registered directories need a name and scoped absolute path",
            )?;
            require(
                !directory.permissions.is_empty()
                    && directory.permissions.iter().all(|(role, grants)| {
                        !role.is_empty() && !grants.is_empty()
                    }),
                "Directory permissions must grant explicit roles and access modes",
            )?;
        }
        for (name, tool) in &config.safe_tools {
            require(
                !name.is_empty()
                    && !tool.roles.is_empty()
                    && tool.roles.iter().all(|role| !role.is_empty()),
                "Safe tools require a name and explicit roles",
            )?;
            let target = self
                .resolve_target(
                    &Target::SafeTool { name: name.clone() },
                    &tool.roles,
                )
                .await?;
            validate_tool(&target)?;
        }
        if let Some(target) =
            config.routing.execution.parameters.get("contact_target")
        {
            let target: Target = serde_json::from_value(target.clone())?;
            let target =
                self.resolve_target(&target, &["service".into()]).await?;
            require(
                matches!(target, Target::Process { .. }),
                "Contact delivery requires a registry process target",
            )?;
        }
        let mut names = BTreeSet::new();
        for stage in [
            &config.routing.judgment,
            &config.routing.response,
            &config.routing.execution,
        ] {
            require(
                !stage.model.is_empty() && !stage.endpoint.is_empty(),
                "Routing target is required",
            )?;
            for pattern in &stage.patterns {
                require(
                    names.insert(&pattern.id),
                    "Duplicate routing pattern identifier",
                )?;
                template::environment()
                    .compile_expression(&pattern.condition)?;
                for check in &pattern.checks {
                    schema::validator_for(&check.output_schema)?;
                }
                require(
                    pattern
                        .examples
                        .iter()
                        .all(|example| !example.request.trim().is_empty()),
                    "Empty routing selection example",
                )?;
                if !pattern.examples.is_empty() {
                    require(
                        pattern.examples.iter().any(|example| example.selected)
                            && pattern
                                .examples
                                .iter()
                                .any(|example| !example.selected),
                        "Routing examples need both selections and exclusions",
                    )?;
                }
                if pattern.verified {
                    require(
                        pattern.checks.iter().any(|check| check.selected)
                            && pattern
                                .checks
                                .iter()
                                .any(|check| !check.selected),
                        "Verified route requires positive and negative selection checks",
                    )?;
                }
                match &pattern.target {
                    Target::Context { instruction } => { template::environment().template_from_str(instruction)?; }
                    Target::SafeTool { .. } => { self.resolve_pattern(pattern).await?; }
                    _ => return Err(Error::Rule("Routing patterns must reference safe_tools; inline tool definitions are forbidden".into())),
                }
            }
        }
        Ok(())
    }
}

fn validate_tool(target: &Target) -> Result<()> {
    match target {
        Target::Template { body, input_schema, schema } => {
            template::environment().template_from_str(body)?;
            schema::validator_for(input_schema)?;
            schema::validator_for(schema)?;
        }
        Target::Process { arguments, input, output, input_schema, output_schema, read_only, read_write, completion, .. } => {
            require(!read_only.is_empty() || !read_write.is_empty(), "Safe tools require an explicit scoped sandbox")?;
            for text in arguments.iter().chain([input, output]) { template::environment().template_from_str(text)?; }
            if let Some(body) = completion { template::environment().template_from_str(body)?; }
            schema::validator_for(input_schema)?;
            schema::validator_for(output_schema)?;
            if let Some(codes) = output_schema.get("x-process-exit-codes") {
                require(codes.as_array().is_some_and(|codes| codes.iter()
                    .all(|code| code.as_u64().is_some_and(|code| code <= 255))),
                    "Process exit codes must be an array of unsigned exit statuses")?;
            }
        }
        _ => return Err(Error::Rule("Safe tools must define a template or sandboxed process; aliases and context policies are forbidden".into())),
    }
    Ok(())
}

// Desktop/modec/src/safe_tools.rs::tools; same role and read-only grants.
impl Policy<'_> {
    pub async fn tools(
        &self,
        request: &crate::Request,
        read_only: bool,
    ) -> anyhow::Result<alloc::vec::Vec<Value>> {
        let config = self.config;
        let mut result = alloc::vec::Vec::new();
        let role = config
            .caller_role(&request.transport, &request.sender)
            .ok_or_else(|| anyhow::anyhow!("No configured caller role"))?;
        for (name, tool) in &config.safe_tools {
            if !tool.roles.iter().any(|candidate| candidate == role) {
                continue;
            }
            let target = self
                .resolve_target(
                    &Target::SafeTool { name: name.clone() },
                    &[role.into()],
                )
                .await?;
            let Target::Process {
                input_schema,
                output_schema,
                read_write,
                ..
            } = target
            else {
                continue;
            };
            if (read_only || request.read_only) && !read_write.is_empty() {
                continue;
            }
            let description=[&config.routing.judgment,&config.routing.response,&config.routing.execution].iter()
            .flat_map(|stage|&stage.patterns).find(|pattern|matches!(&pattern.target,Target::SafeTool{name:reference} if reference==name))
            .map(|pattern|pattern.description.as_str()).or_else(||output_schema["description"].as_str()).unwrap_or(name);
            result.push(serde_json::json!({"name":name,"description":description,"inputSchema":input_schema,"outputSchema":output_schema,
            "annotations":{"readOnlyHint":read_write.is_empty(),"destructiveHint":!read_write.is_empty(),"idempotentHint":read_write.is_empty()}}));
        }
        Ok(result)
    }
}
