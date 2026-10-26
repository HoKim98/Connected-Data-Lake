//! Desktop/modec/src/registry.rs: registered identities, node/session state,
//! and the original explicit probe over the owned eDMA process manager.

use alloc::{
    collections::BTreeMap,
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use serde_json::{Value, json};
use wasm_direct_core::{
    builtins,
    futures::{StreamExt, TryStreamExt, future::try_join3, stream},
};

use crate::{
    model::Budget,
    process::{Client, Command, Receiver},
};

// Registry listings are not bounded model frames. Preserve the original
// complete command output through the existing acknowledged stream path.
struct Output(Vec<u8>);
impl Receiver for Output {
    async fn receive(&mut self, bytes: &[u8]) -> Result<()> {
        self.0.try_reserve(bytes.len())?;
        self.0.extend_from_slice(bytes);
        Ok(())
    }
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub executable: String,
    pub kubeconfig: String,
    pub context: String,
    pub resource: String,
    pub namespace: String,
    pub selector: String,
    pub alias_label: String,
    pub alias_prefix: String,
    pub identity_pointer: String,
    pub container: String,
    pub probe: Vec<String>,
    pub concurrency: usize,
    pub timeout_ms: u64,
}

async fn command(
    binding: &Binding,
    processes: &Client,
    directory: &str,
    args: &[String],
) -> Result<Value> {
    let mut arguments = vec![
        "--kubeconfig".into(),
        binding.kubeconfig.clone(),
        "--context".into(),
        binding.context.clone(),
        format!("--request-timeout={}ms", binding.timeout_ms),
    ];
    arguments.extend_from_slice(args);
    let mut stdout = Output(Vec::new());
    let output = processes
        .stream(
            Command {
                program: binding.executable.clone(),
                arguments,
                directory: directory.into(),
                input: Vec::new(),
            },
            Budget::after(binding.timeout_ms).await?,
            usize::MAX,
            &mut stdout,
        )
        .await?;
    Ok(json!({"exit_code":output.code,
        "stdout":String::from_utf8(stdout.0)?,
        "stderr":String::from_utf8(output.stderr)?}))
}

async fn get(
    binding: &Binding,
    processes: &Client,
    directory: &str,
    args: &[&str],
) -> Result<Value> {
    let args: Vec<_> = args.iter().map(|value| value.to_string()).collect();
    let result = command(binding, processes, directory, &args).await?;
    ensure!(
        result["exit_code"] == 0,
        "Registry read failed: {}",
        result["stderr"]
    );
    Ok(serde_json::from_str(
        result["stdout"]
            .as_str()
            .context("Registry JSON output absent")?,
    )?)
}

fn ready(value: &Value) -> Option<bool> {
    value["status"]["conditions"]
        .as_array()?
        .iter()
        .find(|condition| condition["type"] == "Ready")
        .and_then(|condition| match condition["status"].as_str() {
            Some("True") => Some(true),
            Some("False") => Some(false),
            _ => None,
        })
}

/// Preserve the registered identity filter and actual probe contract. The
/// caller owns Manager::serve and joins it after this work ends or is dropped.
pub async fn observe(
    binding: &Binding,
    processes: &Client,
    directory: &str,
) -> Result<Value> {
    #[cfg(windows)]
    let absolute = crate::process::windows::absolute(&binding.executable);
    #[cfg(not(windows))]
    let absolute = binding.executable.starts_with('/');
    ensure!(
        absolute
            && binding.concurrency > 0
            && binding.concurrency <= 64
            && binding.timeout_ms > 0
            && !binding.probe.is_empty(),
        "Invalid typed registry transport binding"
    );
    let registry_args = ["get", binding.resource.as_str(), "-o", "json"];
    let pod_args = [
        "get",
        "pods",
        "-n",
        &binding.namespace,
        "-l",
        &binding.selector,
        "-o",
        "json",
    ];
    let node_args = ["get", "nodes", "-o", "json"];
    let (registry, pods, nodes) = try_join3(
        get(binding, processes, directory, &registry_args),
        get(binding, processes, directory, &pod_args),
        get(binding, processes, directory, &node_args),
    )
    .await?;
    let nodes: BTreeMap<_, _> = nodes["items"]
        .as_array()
        .context("Node list absent")?
        .iter()
        .filter_map(|node| {
            Some((node["metadata"]["name"].as_str()?.to_string(), ready(node)))
        })
        .collect();
    let pods = pods["items"].as_array().context("Session list absent")?;
    let mut work = Vec::new();
    for item in registry["items"]
        .as_array()
        .context("Registry list absent")?
    {
        let Some(alias) = item["metadata"]["labels"]
            .get(&binding.alias_label)
            .and_then(Value::as_str)
        else {
            continue;
        };
        if !alias.starts_with(&binding.alias_prefix) {
            continue;
        }
        let identity = item
            .pointer(&binding.identity_pointer)
            .and_then(Value::as_str)
            .context("Registered identity absent")?
            .to_string();
        let node_ready = nodes.get(&identity).copied().flatten();
        let sessions: Vec<_> = pods
            .iter()
            .filter(|pod| {
                pod["spec"]["nodeName"] == identity
                    && pod["metadata"]["deletionTimestamp"].is_null()
            })
            .cloned()
            .collect();
        let alias = alias.to_string();
        work.push(async move {
            let mut observations = Vec::new();
            for pod in sessions {
                let name = pod["metadata"]["name"]
                    .as_str()
                    .context("Session identifier absent")?;
                let ready = ready(&pod);
                let probe = if ready == Some(true) {
                    let mut args = vec![
                        "exec".into(),
                        "-n".into(),
                        binding.namespace.clone(),
                        name.into(),
                        "-c".into(),
                        binding.container.clone(),
                        "--".into(),
                    ];
                    args.extend(binding.probe.iter().cloned());
                    match command(binding, processes, directory, &args).await {
                        Ok(value) => value,
                        Err(error) => json!({"error":error.to_string()}),
                    }
                } else {
                    json!({"not_run":"session_not_ready"})
                };
                observations
                    .push(json!({"pod":name,"ready":ready,"probe":probe}));
            }
            Ok::<Value, anyhow::Error>(
                json!({"alias":alias,"identity":identity,
                "node_ready":node_ready,"sessions":observations}),
            )
        });
    }
    let mut records: Vec<_> = stream::iter(work)
        .buffer_unordered(binding.concurrency)
        .try_collect()
        .await?;
    records.sort_by(|a, b| a["alias"].as_str().cmp(&b["alias"].as_str()));
    Ok(
        json!({"at":builtins::clock::wall_clock_now().await?.to_string(),
        "scope":"registered identities joined to node/session readiness and actual read-only probe outputs",
        "records":records}),
    )
}
