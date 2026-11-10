//! Desktop/modec/src/router.rs::commercial and execution, using the owned
//! process service and the response engine's durable async trace interface.

use alloc::{
    format,
    string::{String, ToString},
    vec::Vec,
};

use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};

use crate::{
    config::Stage, model::Budget, response::Trace, schema::validate_value,
};

use super::{Client, Command, Plan, Receiver, Scratch};

pub struct CommercialResult {
    pub value: Value,
    pub events: Vec<Value>,
}

pub struct ExecutionResult {
    pub outcome: crate::Outcome,
    pub events: Vec<Value>,
}

pub(super) struct Invocation {
    stage: Stage,
    context: Value,
    schema: Value,
    readonly: bool,
    directory: String,
}

impl Invocation {
    pub(super) async fn prepare(&self, scratch: &Scratch) -> Result<Command> {
        let stage = &self.stage;
        let context = &self.context;
        cfg_select! {
            windows => {
                ensure!(
                    super::windows::absolute(&stage.endpoint),
                    "Execution endpoint must be an absolute native CLI path"
                );
            }
            _ => {
                let filename = stage.endpoint.rsplit('/').next().unwrap_or("");
                ensure!(
                    stage.endpoint.starts_with('/')
                        && (filename == ".exe" || !filename.ends_with(".exe")),
                    "Execution endpoint must be the authenticated Linux CLI"
                );
            }
        }
        let schema_path = scratch.file("wire-schema")?;
        scratch
            .write("wire-schema", &serde_json::to_vec(&self.schema)?)
            .await?;
        let mut arguments: Vec<String> = [
            "exec",
            "--ephemeral",
            "--json",
            "--skip-git-repo-check",
            "--model",
            &stage.model,
            "--output-schema",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        arguments.extend([
            schema_path.to_string(),
            "--color".into(),
            "never".into(),
        ]);
        if self.readonly {
            arguments.extend(["--sandbox".into(), "read-only".into()]);
        } else {
            arguments.push("--dangerously-bypass-approvals-and-sandbox".into());
        }
        if let Some(features) =
            stage.parameters.get("features").and_then(Value::as_object)
        {
            for (name, enabled) in features {
                let value = if let Some(template) = enabled.as_str() {
                    serde_json::from_str::<Value>(&crate::template::render(
                        template, context,
                    )?)?
                } else {
                    enabled.clone()
                };
                ensure!(
                    value.is_boolean(),
                    "Execution feature must resolve to a boolean: {name}"
                );
                arguments
                    .extend(["-c".into(), format!("features.{name}={value}")]);
            }
        }
        if let Some(parameters) = stage
            .parameters
            .get("cli_config")
            .and_then(Value::as_object)
        {
            for (name, value) in parameters {
                arguments.extend([
                    "-c".into(),
                    format!("{name}={}", serde_json::to_string(value)?),
                ]);
            }
        }
        if let Some(server) = stage.parameters.get("safe_tool_server") {
            let name = server["name"]
                .as_str()
                .context("Safe-tool server name required")?;
            ensure!(
                !name.is_empty()
                    && name.bytes().all(
                        |byte| byte.is_ascii_alphanumeric() || byte == b'_'
                    ),
                "Invalid safe-tool server name"
            );
            let program = crate::template::render(
                server["program"]
                    .as_str()
                    .context("Safe-tool server program required")?,
                context,
            )?;
            cfg_select! {
                windows => {
                    ensure!(
                        super::windows::absolute(&program),
                        "Safe-tool server program must be absolute"
                    );
                }
                _ => {
                    ensure!(
                        program.starts_with('/'),
                        "Safe-tool server program must be absolute"
                    );
                }
            }
            let binding =
                json!({"request":context["request"],"read_only":self.readonly});
            scratch
                .write("safe-context", &serde_json::to_vec(&binding)?)
                .await?;
            let binding = crate::policy::canonical_file(
                &scratch.file("safe-context")?.to_string(),
            )
            .await?;
            let configuration = crate::template::render(
                server["configuration"]
                    .as_str()
                    .context("Safe-tool server configuration required")?,
                context,
            )?;
            let argv = json!([configuration, "safe-server", binding]);
            for (key, value) in [
                ("command", json!(program)),
                ("args", argv),
                ("startup_timeout_sec", server["startup_timeout_sec"].clone()),
                ("tool_timeout_sec", server["tool_timeout_sec"].clone()),
                (
                    "default_tools_approval_mode",
                    server["default_tools_approval_mode"].clone(),
                ),
                ("required", json!(true)),
            ] {
                arguments.extend([
                    "-c".into(),
                    format!("mcp_servers.{name}.{key}={value}"),
                ]);
            }
        }
        arguments.extend([
            "-c".into(),
            "approval_policy=\"never\"".into(),
            "-".into(),
        ]);
        let prompt = format!(
            "{}\n입력 문맥(JSON): {}\n현재 처리할 요청:\n{}",
            stage.instructions,
            context,
            context["request"]["text"]
                .as_str()
                .context("Execution request text absent")?
        );
        Ok(Command {
            program: stage.endpoint.clone(),
            arguments,
            directory: self.directory.clone(),
            input: prompt.into_bytes(),
        })
    }
}

impl Client {
    pub async fn commercial(
        &self,
        stage: &Stage,
        context: &Value,
        mut schema: Value,
        readonly: bool,
        directory: &str,
        deadline: Budget,
        trace: &impl Trace,
    ) -> Result<CommercialResult> {
        let validation_schema = schema.clone();
        commercial_wire_schema(&mut schema);
        let plan = Plan::Execution(Invocation {
            stage: stage.clone(),
            context: context.clone(),
            schema,
            readonly,
            directory: directory.into(),
        });
        let mut events = Events {
            trace,
            partial: Vec::new(),
            received: 0,
            final_text: None,
            values: Vec::new(),
        };
        let output = self
            .request(plan, deadline, None, Some(1024 * 1024), &mut events)
            .await?;
        let failure = events.values.iter().rev().find_map(|event| {
            if event["type"] == "error" {
                event["message"].as_str()
            } else if event["type"] == "turn.failed" {
                event["error"]["message"].as_str()
            } else {
                None
            }
        });
        ensure!(
            output.code == 0,
            "Execution failed with exit status: {}: {}",
            output.code,
            failure.map(String::from).unwrap_or_else(|| {
                String::from_utf8_lossy(&output.stderr).into_owned()
            })
        );
        let value: Value = serde_json::from_str(
            events
                .final_text
                .as_deref()
                .context("Execution produced no final result")?,
        )?;
        validate_value(&validation_schema, &value)?;
        Ok(CommercialResult {
            value,
            events: events.values,
        })
    }

    pub async fn execution(
        &self,
        stage: &Stage,
        context: &Value,
        directory: &str,
        deadline: Budget,
        trace: &impl Trace,
    ) -> Result<ExecutionResult> {
        let mut outcome = crate::response::request_schema(context);
        outcome["oneOf"]
            .as_array_mut()
            .context("Invalid outcome schema")?
            .retain(|branch| {
                branch["properties"]["status"]["const"] == "completed"
                    || branch["properties"]["status"]["const"] == "unable"
            });
        let known = context["observations"]
            .as_array()
            .context("Execution observations absent")?;
        let evidence = &mut outcome["oneOf"][0]["properties"]["evidence"];
        if known.is_empty() {
            evidence["maxItems"] = json!(0);
        } else {
            evidence["items"] = json!({"type":"string","enum":known.iter().map(|record| record["id"].clone()).collect::<Vec<_>>()});
        }
        let schema = json!({"type":"object","additionalProperties":false,"properties":{"result":outcome},"required":["result"]});
        let result = self
            .commercial(
                stage,
                context,
                schema,
                context["execution_read_only"] == true,
                directory,
                deadline,
                trace,
            )
            .await?;
        Ok(ExecutionResult {
            outcome: serde_json::from_value(result.value["result"].clone())?,
            events: result.events,
        })
    }
}

/// Preserve the original wire conversion; validation still uses the unmodified
/// schema, including oneOf and encoded-JSON constraints.
pub fn commercial_wire_schema(schema: &mut Value) {
    match schema {
        Value::Object(object) => {
            object.remove("contentMediaType");
            object.remove("contentSchema");
            if let Some(branches) = object.remove("oneOf") {
                object.insert("anyOf".into(), branches);
            }
            if !object.contains_key("type") {
                if let Some(constant) = object.get("const") {
                    let kind = match constant {
                        Value::Null => "null",
                        Value::Bool(_) => "boolean",
                        Value::Number(number)
                            if number.is_i64() || number.is_u64() =>
                        {
                            "integer"
                        }
                        Value::Number(_) => "number",
                        Value::String(_) => "string",
                        Value::Array(_) => "array",
                        Value::Object(_) => "object",
                    };
                    object.insert("type".into(), json!(kind));
                }
            }
            for (key, value) in object.iter_mut() {
                if !matches!(key.as_str(), "const" | "enum") {
                    commercial_wire_schema(value);
                }
            }
        }
        Value::Array(values) => {
            for value in values {
                commercial_wire_schema(value);
            }
        }
        _ => {}
    }
}

struct Events<'a, T> {
    trace: &'a T,
    partial: Vec<u8>,
    received: usize,
    final_text: Option<String>,
    values: Vec<Value>,
}

impl<T: Trace> Events<'_, T> {
    const LIMIT: usize = 16 * 1024 * 1024;

    async fn line(&mut self) -> Result<()> {
        self.received += self.partial.len();
        ensure!(
            self.received <= Self::LIMIT,
            "Execution event stream exceeded the protocol limit"
        );
        if self.partial.is_empty() {
            return Ok(());
        }
        let event: Value = serde_json::from_slice(&self.partial)
            .context("Execution returned invalid JSONL")?;
        self.trace.record(&event).await?;
        if event["type"] == "item.completed"
            && event["item"]["type"] == "agent_message"
        {
            self.final_text = event["item"]["text"].as_str().map(String::from);
        }
        self.values.push(event);
        self.partial.clear();
        Ok(())
    }
}

impl<T: Trace> Receiver for Events<'_, T> {
    async fn finish(&mut self) -> Result<()> {
        self.line().await
    }

    async fn receive(&mut self, bytes: &[u8]) -> Result<()> {
        for part in bytes.split_inclusive(|byte| *byte == b'\n') {
            self.partial.extend_from_slice(part);
            if self.partial.last() == Some(&b'\n') {
                self.partial.pop();
                if self.partial.last() == Some(&b'\r') {
                    self.partial.pop();
                }
                self.line().await?;
            } else {
                // A possible final CR is excluded only if an LF follows it.
                let length = self.partial.len()
                    - usize::from(self.partial.last() == Some(&b'\r'));
                ensure!(
                    self.received + length <= Self::LIMIT,
                    "Execution event stream exceeded the protocol limit"
                );
            }
        }
        Ok(())
    }
}
