//! Desktop/modec/src/router.rs::safe_process and process_target, retaining the
//! original bwrap mounts, environment, typed arguments and output contracts.

use alloc::string::{String, ToString};
#[cfg(not(windows))]
use alloc::vec::Vec;

use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};

use crate::{Request, config::Target, model::Budget, policy::Policy, template};

use super::{Client, Command};

impl Client {
    pub async fn safe_process(
        &self,
        policy: &Policy<'_>,
        request: &Request,
        name: &str,
        arguments: Value,
    ) -> Result<Value> {
        let config = policy.config();
        let contact = config.contact(&request.transport, &request.sender);
        let role = config
            .caller_role(&request.transport, &request.sender)
            .context("No configured caller role")?;
        ensure!(
            contact.is_none_or(|contact| !contact.permissions.is_empty()),
            "Safe process requires explicit principal capabilities"
        );
        let reference = Target::SafeTool { name: name.into() };
        let roles = [role.into()];
        let target = policy.resolve_target(&reference, &roles).await?;
        let Target::Process { read_write, .. } = &target else {
            bail!("Standalone safe execution requires a process target")
        };
        ensure!(
            !request.read_only || read_write.is_empty(),
            "Read-only request cannot execute a writable target"
        );
        let context = json!({"request":request,"contact":contact,"directories":policy.directory_context(),"arguments":arguments});
        self.process_target(
            &target,
            &context,
            Budget::for_stage(&config.routing.response).await?,
            Some(policy.invocation(&reference, &roles)),
        )
        .await
    }

    /// Resolve the original registry reference again at execution, instead of
    /// treating an earlier eligibility snapshot as permission to launch a tool.
    pub async fn execute(
        &self,
        policy: &Policy<'_>,
        reference: &Target,
        roles: &[String],
        context: &Value,
        read_only: bool,
        budget: Budget,
    ) -> Result<Value> {
        let target = policy.resolve_target(reference, roles).await?;
        if let Target::Process { read_write, .. } = &target {
            ensure!(
                !read_only || read_write.is_empty(),
                "Read-only request cannot execute a writable target"
            );
        }
        self.process_target(
            &target,
            context,
            budget,
            Some(policy.invocation(reference, roles)),
        )
        .await
    }

    async fn process_target(
        &self,
        target: &Target,
        context: &Value,
        budget: Budget,
        authorization: Option<crate::policy::Invocation>,
    ) -> Result<Value> {
        let Target::Process {
            program,
            arguments,
            input,
            output,
            input_schema,
            output_schema,
            read_only,
            read_write,
            network,
            ..
        } = target
        else {
            return match target {
                Target::Template { .. } => {
                    crate::response::template_target(target, context)
                }
                _ => bail!(
                    "Tool execution requires a resolved registry definition"
                ),
            };
        };
        cfg_select! {
            windows => {
                ensure!(
                    crate::policy::windows::scoped(program)
                        && (!read_only.is_empty() || !read_write.is_empty())
                        && read_only
                            .iter()
                            .chain(read_write.iter())
                            .all(|path| crate::policy::windows::scoped(path)),
                    "Safe route requires a scoped explicit sandbox"
                );
            }
            _ => {
                ensure!(
                    program.starts_with('/')
                        && (!read_only.is_empty() || !read_write.is_empty())
                        && read_only
                            .iter()
                            .chain(read_write.iter())
                            .all(|path| path != "/" && path.starts_with('/')),
                    "Safe route requires a scoped explicit sandbox"
                );
            }
        }
        let data = context
            .get("arguments")
            .context("Typed tool arguments are missing")?;
        crate::schema::validator_for(input_schema)?
            .validate(data)
            .map_err(|error| anyhow::anyhow!(error.to_string()))?;
        let result = cfg_select! {
            windows => {
                self.request(
                    super::Plan::Sandbox(
                        Command {
                            program: program.clone(),
                            arguments: arguments
                                .iter()
                                .map(|value| template::render(value, context))
                                .collect::<core::result::Result<_, _>>()?,
                            directory: String::new(),
                            input: template::render(input, context)?
                                .into_bytes(),
                        },
                        super::windows::sandbox::Scope {
                            read_only: read_only.clone(),
                            read_write: read_write.clone(),
                            network: *network,
                        },
                    ),
                    budget,
                    authorization,
                    None,
                    &mut super::stream::Ignore,
                )
                .await?
            }
            _ => {{
                ensure!(
                    !program.rsplit('/').next().unwrap_or("").ends_with(".exe"),
                    "Windows console tools cannot run directly in WSL"
                );
                let env = super::programs::system_program("env")
                    .context("No env on the system executable search path")?;
                let bwrap = super::programs::system_program("bwrap")
                    .context("No bwrap on the system executable search path")?;
                let mut argv = Vec::from([
                    String::from("-i"),
                    String::from("LANG=C.UTF-8"),
                    bwrap,
                ]);
                argv.extend(
                    [
                        "--die-with-parent",
                        "--new-session",
                        "--unshare-all",
                        "--cap-drop",
                        "ALL",
                    ]
                    .map(String::from),
                );
                if *network {
                    argv.push("--share-net".into());
                }
                argv.extend(
                    ["--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp"]
                        .map(String::from),
                );
                for mount in read_only {
                    argv.extend([
                        "--ro-bind".into(),
                        mount.clone(),
                        mount.clone(),
                    ]);
                }
                for mount in read_write {
                    argv.extend([
                        "--bind".into(),
                        mount.clone(),
                        mount.clone(),
                    ]);
                }
                argv.extend([
                    "--chdir".into(),
                    "/tmp".into(),
                    "--".into(),
                    program.clone(),
                ]);
                for argument in arguments {
                    argv.push(template::render(argument, context)?);
                }
                let input = template::render(input, context)?.into_bytes();
                let result = self
                    .submit(
                        Command {
                            program: env,
                            arguments: argv,
                            directory: "/".into(),
                            input,
                        },
                        budget,
                        authorization,
                    )
                    .await?;
                result
            }}
        };
        let accepted = result.code == 0
            || result.code >= 0
                && output_schema["x-process-exit-codes"]
                    .as_array()
                    .is_some_and(|codes| codes.contains(&json!(result.code)));
        ensure!(
            accepted,
            "Sandboxed route target failed: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        let stdout = String::from_utf8(result.stdout)
            .context("Route target output is not UTF-8")?;
        let value: Value = serde_json::from_str(&stdout)
            .unwrap_or_else(|_| Value::String(stdout.clone()));
        let result: Value = serde_json::from_str(&template::render(
            output,
            &json!({"value":value,"stdout":stdout,"context":context}),
        )?)?;
        crate::schema::validator_for(output_schema)?
            .validate(&result)
            .map_err(|error| anyhow::anyhow!(error.to_string()))?;
        Ok(result)
    }
}
