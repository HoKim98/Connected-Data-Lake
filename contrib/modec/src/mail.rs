//! Desktop/modec/src/mail.rs MIME originals and encrypted submission.
//! File reads and the SMTP process share the caller-owned eDMA Manager.

use alloc::{
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use core::time::Duration;

use anyhow::{Context, Result, ensure};
use base64::Engine;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use wasm_direct_core::{builtins, path::PathBuf};

use crate::{
    files::{self, Address},
    model::Budget,
    process::{Command, Receiver},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub endpoint: String,
    pub sender: String,
    pub credential: Option<String>,
    pub timeout_seconds: u64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Input {
    pub recipient: String,
    pub subject: String,
    pub text: String,
    pub attachments: Vec<Address>,
}
pub struct Prepared {
    pub bytes: Vec<u8>,
    pub receipt: Value,
}
fn mailbox(value: &str) -> Result<()> {
    ensure!(
        !value.is_empty()
            && !value
                .chars()
                .any(|c| c.is_whitespace() || "<>;,\r\n".contains(c))
            && value.matches('@').count() == 1,
        "One explicit mailbox address required"
    );
    let (local, domain) =
        value.split_once('@').context("Mailbox domain absent")?;
    ensure!(
        !local.is_empty()
            && domain.contains('.')
            && !domain.starts_with('.')
            && !domain.ends_with('.'),
        "Invalid mailbox address"
    );
    Ok(())
}
fn encode(bytes: &[u8]) -> String {
    let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
    encoded
        .as_bytes()
        .chunks(76)
        .map(|line| core::str::from_utf8(line).expect("Base64 ASCII"))
        .collect::<Vec<_>>()
        .join("\r\n")
}
fn parameter(value: &str) -> String {
    value
        .as_bytes()
        .iter()
        .map(|byte| {
            if byte.is_ascii_alphanumeric() || b"!#$&+-.^_`|~".contains(byte) {
                (*byte as char).to_string()
            } else {
                format!("%{byte:02X}")
            }
        })
        .collect()
}
fn digest(value: &[u8]) -> String {
    Sha256::digest(value)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}
pub async fn prepare(
    files: &files::Client<'_>,
    root: &str,
    binding: &Binding,
    input: &Input,
    budget: Budget,
) -> Result<Prepared> {
    mailbox(&binding.sender)?;
    mailbox(&input.recipient)?;
    ensure!(
        !input.attachments.is_empty(),
        "No requested originals selected"
    );
    ensure!(
        !input.subject.contains(['\r', '\n']),
        "Subject contains a header delimiter"
    );
    let now = builtins::clock::wall_clock_now().await?;
    let mut nonce = [0u8; 32];
    builtins::clock::fill_random(&mut nonce).await?;
    let id = digest(
        format!(
            "{}:{}:{}:{}",
            now,
            digest(&nonce),
            binding.sender,
            input.recipient
        )
        .as_bytes(),
    );
    let boundary = format!("mime-{id}");
    let message_id = format!(
        "<{id}@{}>",
        binding
            .sender
            .split_once('@')
            .context("Sender domain absent")?
            .1
    );
    let subject = base64::engine::general_purpose::STANDARD
        .encode(input.subject.as_bytes());
    let mut message = format!(
        "From: {}\r\nTo: {}\r\nSubject: =?UTF-8?B?{}?=\r\nDate: {}\r\nMessage-ID: {}\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"{}\"\r\n\r\n--{}\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\n\r\n{}\r\n",
        binding.sender,
        input.recipient,
        subject,
        jiff::fmt::rfc2822::to_string(&now.to_zoned(jiff::tz::TimeZone::UTC))
            .map_err(|error| anyhow::anyhow!("{error}"))?,
        message_id,
        boundary,
        boundary,
        encode(input.text.as_bytes())
    );
    let mut originals = Vec::new();
    for address in &input.attachments {
        let bytes = files.read(root, address, budget).await?;
        let name = address.parts.last().context("Original address absent")?;
        let filename = filename(name).context("Original filename absent")?;
        let filename = parameter(filename);
        message.push_str(&format!("--{boundary}\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename*=UTF-8''{filename}\r\nContent-Transfer-Encoding: base64\r\n\r\n{}\r\n",encode(&bytes)));
        originals.push(json!({"address":address,"bytes":bytes.len(),"sha256":digest(&bytes)}));
    }
    message.push_str(&format!("--{boundary}--\r\n"));
    Ok(Prepared {
        bytes: message.into_bytes(),
        receipt: json!({"recipient":input.recipient,"message_id":message_id,"originals":originals,"submitted":false,"inbox_delivery_verified":false}),
    })
}
// Preserve host path separators without treating a Unix backslash as a
// directory.
fn filename(name: &str) -> Option<&str> {
    name.split(|c| {
        c == '/'
            || cfg_select! {
                windows => c == '\\',
                _ => false,
            }
    })
    .filter(|part| !part.is_empty() && *part != ".")
    .next_back()
    .filter(|part| *part != "..")
}

fn endpoint(binding: &Binding) -> Result<()> {
    // model::loopback supplies the authority split; SMTP keeps its own scheme.
    let (scheme, rest) = binding
        .endpoint
        .split_once("://")
        .context("Explicit encrypted SMTP endpoint required")?;
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..end];
    ensure!(
        scheme.eq_ignore_ascii_case("smtps")
            && !authority.is_empty()
            && !authority.contains(['@', '\\'])
            && !binding
                .endpoint
                .chars()
                .any(|c| c.is_control() || c.is_whitespace())
            && binding.timeout_seconds > 0,
        "Explicit encrypted SMTP endpoint required"
    );
    Ok(())
}

// registry::Output retains complete process diagnostics and acknowledges each
// chunk.
struct Output(Vec<u8>);
impl Receiver for Output {
    async fn receive(&mut self, bytes: &[u8]) -> Result<()> {
        self.0.try_reserve(bytes.len())?;
        self.0.extend_from_slice(bytes);
        Ok(())
    }
}

/// The transport executable is an installed Host binding, never a shell
/// command. Acceptance of SMTP DATA is separate from verification of inbox
/// delivery.
pub async fn submit(
    files: &files::Client<'_>,
    root: &str,
    program: &str,
    binding: &Binding,
    input: &Input,
    budget: Budget,
) -> Result<Value> {
    endpoint(binding)?;
    let mut prepared = prepare(files, root, binding, input, budget).await?;
    let mut arguments = vec![
        "--silent".into(),
        "--show-error".into(),
        "--ssl-reqd".into(),
        "--url".into(),
        binding.endpoint.clone(),
        "--mail-from".into(),
        binding.sender.clone(),
        "--mail-rcpt".into(),
        input.recipient.clone(),
        "--upload-file".into(),
        "-".into(),
        "--write-out".into(),
        "%{response_code}".into(),
        "--max-time".into(),
        binding.timeout_seconds.to_string(),
    ];
    if let Some(path) = &binding.credential {
        let absolute = cfg_select! {
            windows => crate::process::windows::absolute(path),
            _ => path.starts_with('/'),
        };
        ensure!(absolute, "SMTP credential is not connected");
        let metadata =
            builtins::fs::statx(&PathBuf::try_from(path.as_str())?).await?;
        ensure!(metadata.is_file(), "SMTP credential is not connected");
        arguments.push("--netrc-file".into());
        arguments.push(path.clone());
    }
    // The configured transfer limit also bounds process cleanup. Curl's
    // protocol shutdown must not extend the caller's absolute deadline.
    let timeout = Duration::from_secs(binding.timeout_seconds);
    let budget = if budget.remaining().await? > timeout {
        Budget::after(timeout.as_millis().try_into()?).await?
    } else {
        budget
    };
    let mut stdout = Output(Vec::new());
    let output = files
        .processes
        .stream(
            Command {
                program: program.into(),
                arguments,
                directory: files.directory.into(),
                input: prepared.bytes,
            },
            budget,
            usize::MAX,
            &mut stdout,
        )
        .await?;
    ensure!(
        output.code == 0,
        "SMTP submission failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let code = String::from_utf8(stdout.0)?.trim().parse::<u16>()?;
    ensure!(code == 250, "SMTP server did not accept DATA: {code}");
    prepared.receipt["submitted"] = json!(true);
    prepared.receipt["smtp_status"] = json!(code);
    prepared.receipt["at"] =
        json!(builtins::clock::wall_clock_now().await?.to_string());
    Ok(prepared.receipt)
}
