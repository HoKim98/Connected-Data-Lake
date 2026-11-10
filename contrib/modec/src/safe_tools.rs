//! The original role-bound JSON-RPC tool server over eDMA input and output.

use alloc::{string::ToString, vec::Vec};

use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use serde_json::{Value, json};
use wasm_direct_core::{builtins, fd::RawFd};

use crate::{Request, policy::Policy, process::Client};

pub(crate) const FRAME_LIMIT: usize = 16 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub request: Request,
    pub read_only: bool,
}

pub async fn tools(
    policy: &Policy<'_>,
    binding: &Binding,
) -> Result<Vec<Value>> {
    policy.tools(&binding.request, binding.read_only).await
}

pub async fn dispatch(
    policy: &Policy<'_>,
    binding: &Binding,
    processes: &Client,
    message: &Value,
) -> Value {
    // Validate
    let id = message.get("id").cloned().unwrap_or(Value::Null);
    if message["jsonrpc"] != "2.0" {
        return json!({"jsonrpc":"2.0","id":id,"error":{
            "code":-32600,"message":"JSON-RPC 2.0 required",
        }});
    }

    // Dispatch
    let result = match message["method"].as_str().and_then(Method::of) {
        Some(Method::Initialize) => Ok(json!({
            "protocolVersion":"2025-06-18",
            "capabilities":{"tools":{"listChanged":false}},
            "serverInfo":{
                "name":"horuragi-safe-tools",
                "version":env!("CARGO_PKG_VERSION"),
            },
        })),
        Some(Method::Ping) => Ok(json!({})),
        Some(Method::ToolsList) => tools(policy, binding)
            .await
            .map(|tools| json!({"tools":tools})),
        Some(Method::ToolsCall) => {
            let call = async {
                let name = message["params"]["name"]
                    .as_str()
                    .context("Tool name required")?;
                ensure!(
                    tools(policy, binding)
                        .await?
                        .iter()
                        .any(|tool| tool["name"] == name),
                    "Tool is outside the caller's role or read-only scope"
                );
                let mut request = binding.request.clone();
                request.read_only |= binding.read_only;
                processes
                    .safe_process(
                        policy,
                        &request,
                        name,
                        message["params"]
                            .get("arguments")
                            .cloned()
                            .unwrap_or_else(|| json!({})),
                    )
                    .await
            }
            .await;
            Ok(match call {
                Ok(value) => json!({
                    "content":[{"type":"text","text":value.to_string()}],
                    "structuredContent":value,"isError":false,
                }),
                Err(error) => json!({
                    "content":[{"type":"text","text":error.to_string()}],
                    "isError":true,
                }),
            })
        }
        _ => {
            return json!({"jsonrpc":"2.0","id":id,"error":{
                "code":-32601,"message":"Method not implemented",
            }});
        }
    };
    match result {
        Ok(value) => json!({"jsonrpc":"2.0","id":id,"result":value}),
        Err(error) => json!({"jsonrpc":"2.0","id":id,"error":{
            "code":-32603,"message":error.to_string(),
        }}),
    }
}

/// Descriptors are borrowed from the caller. Drive Manager::serve alongside
/// this future, then close the client and join its cleanup on server exit.
pub async fn serve(
    policy: &Policy<'_>,
    binding: &Binding,
    processes: &Client,
    input: RawFd,
    output: RawFd,
) -> Result<()> {
    let mut frames = Frames::new(input);
    serve_frames(policy, binding, processes, &mut frames, output).await
}

/// Keep bytes read beyond the work's binding line in the same input buffer.
pub(crate) async fn serve_frames(
    policy: &Policy<'_>,
    binding: &Binding,
    processes: &Client,
    frames: &mut Frames,
    output: RawFd,
) -> Result<()> {
    while let Some(line) = frames.read().await? {
        let message =
            serde_json::from_str::<Value>(core::str::from_utf8(&line)?);
        let response = match message {
            Ok(message) if message.get("id").is_none() => continue,
            Ok(message) => dispatch(policy, binding, processes, &message).await,
            Err(error) => json!({"jsonrpc":"2.0","id":null,"error":{
                "code":-32700,"message":error.to_string(),
            }}),
        };
        let mut bytes = serde_json::to_vec(&response)?;
        bytes.push(b'\n');
        let mut rest = bytes.as_slice();
        while !rest.is_empty() {
            let count =
                builtins::pipe::write(rest, output, rest.len() as u64, false)
                    .await?;
            ensure!(
                count != 0,
                "RPC output closed before its response completed"
            );
            rest = rest
                .get(count as usize..)
                .context("Invalid RPC write count")?;
        }
    }
    Ok(())
}

/// Incremental newline framing. Consumed frames share the current read buffer;
/// compact only when another read is necessary, and bound incomplete frames.
pub(crate) struct Frames {
    input: RawFd,
    bytes: Vec<u8>,
    begin: usize,
    search: usize,
}

impl Frames {
    pub(crate) fn new(input: RawFd) -> Self {
        Self {
            input,
            bytes: Vec::new(),
            begin: 0,
            search: 0,
        }
    }

    pub(crate) async fn read(&mut self) -> Result<Option<Vec<u8>>> {
        loop {
            if let Some(offset) = self.bytes[self.search..]
                .iter()
                .position(|byte| *byte == b'\n')
            {
                let end = self.search + offset;
                let line = &self.bytes[self.begin..end];
                let line = line.strip_suffix(b"\r").unwrap_or(line);
                ensure!(
                    line.len() <= FRAME_LIMIT,
                    "RPC input exceeds the frame limit"
                );
                let line = line.to_vec();
                self.begin = end + 1;
                self.search = self.begin;
                return Ok(Some(line));
            }
            if self.begin != 0 {
                self.bytes.drain(..self.begin);
                self.begin = 0;
            }
            let length = self.bytes.len();
            // A final CR may be the first half of CRLF. It does not count
            // against the original line limit when the LF arrives.
            ensure!(
                length <= FRAME_LIMIT
                    || (length == FRAME_LIMIT + 1
                        && self.bytes.last() == Some(&b'\r')),
                "RPC input exceeds the frame limit"
            );
            self.search = length;
            // Return the first completed read, as process::stream does. A
            // request/response peer keeps stdin open while awaiting a reply.
            let count = match builtins::pipe::read(
                self.input,
                &mut self.bytes,
                65536,
                true,
            )
            .await
            {
                Ok(count) => count,
                // A closed Windows pipe completes with ERROR_BROKEN_PIPE.
                // Preserve the same final-frame/EOF contract as a zero read.
                #[cfg(windows)]
                Err(error)
                    if *error.kind()
                        == wasm_direct_core::error::ErrorKind::BrokenPipe =>
                {
                    0
                }
                Err(error) => return Err(error.into()),
            };
            if count == 0 {
                ensure!(
                    length <= FRAME_LIMIT,
                    "RPC input exceeds the frame limit"
                );
                if self.bytes.is_empty() {
                    return Ok(None);
                }
                self.search = 0;
                return Ok(Some(core::mem::take(&mut self.bytes)));
            }
        }
    }
}

/// A JSON-RPC method the safe tools answer.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Method {
    Initialize,
    Ping,
    ToolsList,
    ToolsCall,
}

impl Method {
    /// The method `name` names.
    fn of(name: &str) -> Option<Self> {
        match name {
            "initialize" => Some(Self::Initialize),
            "ping" => Some(Self::Ping),
            "tools/list" => Some(Self::ToolsList),
            "tools/call" => Some(Self::ToolsCall),
            _ => None,
        }
    }
}
