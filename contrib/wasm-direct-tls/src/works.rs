//! The work (`#[export]`, namespace `wasm-direct-tls`).
//!
//! `request` reads one JSON request from standard input, runs one https
//! request and prints `{"ok": {status, headers, size, text | base64}}` or
//! `{"error": {"kind": …}}` on standard output.

use alloc::{format, string::String, vec::Vec};

use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use wasm_direct_core::{
    builtins,
    error::{ErrorKind, bail},
    export,
    result::Result,
};

use crate::consts::works::CHUNK;
use crate::{Credentials, Request, Response};

/// Reads standard input to its end.
async fn read_stdin() -> Result<Vec<u8>> {
    let mut input = Vec::new();
    while builtins::pipe::read(0, &mut input, CHUNK, false).await? > 0 {}
    Ok(input)
}

/// Writes all bytes to standard output.
async fn write_stdout(bytes: &[u8]) -> Result<()> {
    let mut rest = bytes;
    while !rest.is_empty() {
        let count = u64::try_from(rest.len()).unwrap_or(u64::MAX);
        let written = builtins::pipe::write(rest, 1, count, false).await?;
        let Some(next) = usize::try_from(written)
            .ok()
            .filter(|written| *written > 0)
            .and_then(|written| rest.get(written..))
        else {
            bail!(WriteZero, "standard output took zero bytes");
        };
        rest = next;
    }
    Ok(())
}

/// One PEM field of the request: `<key>` as PEM text, or `<key>Data` as the
/// base64 of PEM text (the kubeconfig form); empty when both are absent.
fn pem(request: &Value, key: &str) -> Result<Vec<u8>> {
    if let Some(text) = request.get(key).and_then(Value::as_str) {
        return Ok(text.as_bytes().to_vec());
    }
    match request.get(format!("{key}Data")).and_then(Value::as_str) {
        Some(data) => STANDARD
            .decode(data)
            .map_err(|_| ErrorKind::InvalidInput.into()),
        None => Ok(Vec::new()),
    }
}

/// The request headers: `[[name, value], …]` or `{name: value, …}`.
fn headers(request: &Value) -> Result<Vec<(String, String)>> {
    let pair = |name: &str, value: &Value| -> Result<(String, String)> {
        match value.as_str() {
            Some(value) => Ok((String::from(name), String::from(value))),
            None => bail!(InvalidInput, "a header value is a string"),
        }
    };
    match request.get("headers") {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Object(map)) => {
            map.iter().map(|(name, value)| pair(name, value)).collect()
        }
        Some(Value::Array(list)) => list
            .iter()
            .map(|entry| match entry.as_array().map(Vec::as_slice) {
                Some([Value::String(name), value]) => pair(name, value),
                _ => bail!(InvalidInput, "a header is a [name, value] pair"),
            })
            .collect(),
        Some(_) => bail!(InvalidInput, "`headers` is a list or an object"),
    }
}

/// The JSON form of a response: `text` for a UTF-8 body, `base64` otherwise.
fn answer(response: Response) -> Value {
    let headers: Vec<Value> = response
        .headers
        .into_iter()
        .map(|(name, value)| json!([name, value]))
        .collect();
    let size = response.body.len();
    let mut answer =
        json!({ "status": response.status, "headers": headers, "size": size });
    match String::from_utf8(response.body) {
        Ok(text) => answer["text"] = Value::String(text),
        Err(error) => {
            answer["base64"] = Value::String(STANDARD.encode(error.as_bytes()))
        }
    }
    answer
}

/// Runs the request one JSON value describes and answers the JSON form of
/// its response.
async fn exchange(request: &Value) -> Result<Value> {
    let Some(url) = request.get("url").and_then(Value::as_str) else {
        bail!(InvalidInput, "the request requires `url`");
    };
    let method = request
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or("GET");
    let headers = headers(request)?;
    let headers: Vec<(&str, &str)> = headers
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    let body = request
        .get("text")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let outgoing = Request {
        method,
        url,
        headers: &headers,
        body: body.as_bytes(),
    };
    let ca = pem(request, "ca")?;
    let cert = pem(request, "cert")?;
    let key = pem(request, "key")?;
    let credentials = Credentials {
        ca_pem: &ca,
        client_cert_pem: &cert,
        client_key_pem: &key,
    };
    let response = match request.get("limit").and_then(Value::as_u64) {
        Some(limit) => {
            let limit = usize::try_from(limit).unwrap_or(usize::MAX);
            crate::request_bounded(outgoing, credentials, limit).await?
        }
        None => crate::request_with_credentials(outgoing, credentials).await?,
    };
    Ok(answer(response))
}

/// `request`: `{url, method?, headers?, text?, ca? | caData?, cert? |
/// certData?, key? | keyData?, limit?}` runs one https request; `ca` names
/// the authorities that anchor the server (the system trust bundle by
/// default), `cert` with `key` authenticates the client, and `limit` ends
/// the read once the decoded body grows past that many bytes, answering the
/// head with an empty body.
#[export(namespace = "wasm-direct-tls", name = "request")]
pub async fn request() -> Result<()> {
    let result = async {
        let input = read_stdin().await?;
        let request: Value = ::serde_json::from_slice(&input)?;
        exchange(&request).await
    }
    .await;
    let answer = match result {
        Ok(value) => json!({ "ok": value }),
        Err(error) => {
            json!({ "error": { "kind": format!("{:?}", error.kind()) } })
        }
    };
    let mut bytes = ::serde_json::to_vec(&answer)?;
    bytes.push(b'\n');
    write_stdout(&bytes).await
}

// 교시: "kubectl 사용을 금한다. wasm-direct-tls 가 있는데 감히?"
/// Opens the requested authenticated WebSocket and streams its messages.
/// The request uses the same URL, headers and PEM fields as `request`.
/// Optional `messages` carry UTF-8 `text` or binary `base64` frames first.
#[export(namespace = "wasm-direct-tls", name = "websocket")]
pub async fn websocket() -> Result<()> {
    let input = read_stdin().await?;
    let request: Value = ::serde_json::from_slice(&input)?;
    let url = request["url"].as_str().ok_or(ErrorKind::InvalidInput)?;
    let headers = headers(&request)?;
    let headers: Vec<(&str, &str)> = headers
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    let ca = pem(&request, "ca")?;
    let cert = pem(&request, "cert")?;
    let key = pem(&request, "key")?;
    let credentials = Credentials {
        ca_pem: &ca,
        client_cert_pem: &cert,
        client_key_pem: &key,
    };
    let mut socket = crate::websocket::Client::connect_with_headers(
        url,
        Some(&credentials),
        &headers,
    )
    .await?;
    let result = async {
        let (mut receiver, sender) = socket.split();
        if let Some(messages) = request["messages"].as_array() {
            for message in messages {
                if let Some(text) = message["text"].as_str() {
                    sender.send(true, text.as_bytes()).await?;
                } else {
                    let encoded = message["base64"]
                        .as_str()
                        .ok_or(ErrorKind::InvalidInput)?;
                    let bytes = STANDARD
                        .decode(encoded)
                        .map_err(|_| ErrorKind::InvalidInput)?;
                    sender.send(false, &bytes).await?;
                }
            }
        }
        while let Some(message) = receiver.recv().await? {
            let value = json!({
                "message": {
                    "text": message.text,
                    "base64": STANDARD.encode(&message.bytes),
                },
            });
            let mut bytes = ::serde_json::to_vec(&value)?;
            bytes.push(b'\n');
            write_stdout(&bytes).await?;
        }
        Ok(())
    }
    .await;
    result.and(socket.close().await)
}
