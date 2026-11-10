//! Desktop/modec/src/router.rs::http: keep the explicitly selected GUI adapter
//! and direct local HTTP paths behind the same response-model interface.

use alloc::{format, string::String, vec::Vec};

use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};

use crate::{
    config::Stage,
    process::{Client, Command},
    response::Model,
};

use super::{Budget, Request, absolute_path, loopback};

pub struct Transport<'a> {
    pub processes: &'a Client,
    /// The service's working directory, passed explicitly to native adapters.
    pub directory: &'a str,
}

impl Model for Transport<'_> {
    async fn http(
        &self,
        stage: &Stage,
        method: &str,
        path: &str,
        body: Option<Value>,
        deadline: Budget,
    ) -> Result<Value> {
        let (authority, _, _) = loopback(&stage.endpoint)?;
        absolute_path(path)?;
        if let Some(adapter) =
            stage.parameters.get("gui_adapter").and_then(Value::as_str)
        {
            let mut payload = json!({"url":format!("http://{authority}{path}"),"method":method,"timeout_ms":deadline.remaining().await?.as_millis()});
            if let Some(body) = body {
                if body["stream"] == true
                    && stage
                        .parameters
                        .get("stream_json")
                        .and_then(Value::as_bool)
                        == Some(true)
                {
                    payload["stream_json"] = json!(true);
                }
                payload["body"] = body;
            }
            let output = self
                .processes
                .run(
                    Command {
                        program: String::from(adapter),
                        arguments: Vec::new(),
                        directory: self.directory.into(),
                        input: serde_json::to_vec(&payload)?,
                    },
                    deadline,
                )
                .await?;
            let result: Value = serde_json::from_slice(&output.stdout)
                .context("Invalid GUI HTTP adapter response")?;
            ensure!(
                output.code == 0,
                "Local HTTP adapter failed: {}",
                result["error"]
            );
            ensure!(
                result["visible_windows"]
                    .as_array()
                    .is_some_and(Vec::is_empty),
                "GUI adapter created a visible window"
            );
            Ok(result["body"].clone())
        } else {
            Ok(Request {
                endpoint: &stage.endpoint,
                method,
                path,
                body: body.as_ref(),
                stream_json: stage
                    .parameters
                    .get("stream_json")
                    .and_then(Value::as_bool)
                    == Some(true),
            }
            .send(deadline)
            .await?)
        }
    }
}
