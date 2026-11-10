//! Desktop/modec/src/files.rs, through one owned eDMA Host operation.
//! Archive addresses retain exact member names, including nested archives.

use alloc::{
    string::{String, ToString},
    vec,
    vec::Vec,
};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    archive::Frames,
    model::Budget,
    process::{self, Command, Receiver},
};

#[cfg(all(any(unix, windows), feature = "archive-host"))]
mod native;
#[cfg(all(feature = "archive-host", windows))]
pub use self::native::runtime;
#[cfg(all(any(unix, windows), feature = "archive-host"))]
pub use self::native::serve;

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Address {
    pub parts: Vec<String>,
}

/// Installed Host, archive library and PDF decoder selected by the caller.
/// The owned process manager retains the caller's concurrency and cadence.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub program: String,
    pub library: String,
    pub pdf: String,
}

#[derive(Serialize, Deserialize)]
struct Scan {
    root: String,
    records: Vec<Entry>,
}

#[derive(Serialize, Deserialize)]
struct Entry {
    address: Address,
    bytes: u64,
    matched: bool,
    excerpt: Option<String>,
    errors: Vec<String>,
    #[serde(default, skip_serializing_if = "not_pdf")]
    pdf: bool,
}

fn not_pdf(value: &bool) -> bool {
    !*value
}

impl Entry {
    fn text(&mut self, value: &str, query: &str) {
        if let Some(index) = value.to_lowercase().find(&query.to_lowercase()) {
            self.matched = true;
            let start = value
                .char_indices()
                .map(|(index, _)| index)
                .filter(|offset| *offset <= index)
                .next_back()
                .unwrap_or(0);
            self.excerpt = Some(value[start..].chars().take(240).collect());
        }
    }
}

#[derive(Default)]
struct Bytes(Vec<u8>);

impl Receiver for Bytes {
    async fn receive(&mut self, bytes: &[u8]) -> Result<()> {
        self.0.try_reserve(bytes.len())?;
        self.0.extend_from_slice(bytes);
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum Operation {
    Catalog { query: Option<String> },
    Read { address: Address },
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    binding: Binding,
    directory: String,
    root: String,
    operation: Operation,
    timeout_ms: u64,
}

pub struct Client<'a> {
    pub processes: &'a process::Client,
    pub binding: &'a Binding,
    pub directory: &'a str,
}

impl Client<'_> {
    pub async fn catalog(
        &self,
        root: &str,
        query: Option<&str>,
        budget: Budget,
    ) -> Result<Value> {
        let bytes = self
            .run(
                root,
                Operation::Catalog {
                    query: query.map(String::from),
                },
                budget,
            )
            .await?;
        let mut scan: Scan = serde_json::from_slice(&bytes)?;
        // The request's Manager owns PDF children, including their deadline
        // and cleanup. The traversal Host never starts another Manager.
        for entry in &mut scan.records {
            if !entry.pdf {
                continue;
            }
            entry.pdf = false;
            let query = query.context("PDF search query absent")?;
            let result: Result<String> = async {
                let bytes = self.read(root, &entry.address, budget).await?;
                let mut output = Bytes::default();
                let result = self
                    .processes
                    .stream(
                        Command {
                            program: self.binding.pdf.clone(),
                            arguments: vec![
                                "-enc".into(),
                                "UTF-8".into(),
                                "-".into(),
                                "-".into(),
                            ],
                            directory: self.directory.into(),
                            input: bytes,
                        },
                        budget,
                        usize::MAX,
                        &mut output,
                    )
                    .await?;
                ensure!(
                    result.code == 0,
                    "PDF decoder failed: {}",
                    String::from_utf8_lossy(&result.stderr)
                );
                Ok(String::from_utf8(output.0)?)
            }
            .await;
            match result {
                Ok(value) => entry.text(&value, query),
                Err(error) => entry.errors.insert(0, error.to_string()),
            }
            budget.remaining().await?;
        }
        let scanned = scan.records.len();
        let errors = scan
            .records
            .iter()
            .map(|entry| entry.errors.len())
            .sum::<usize>();
        let records: Vec<_> = scan
            .records
            .into_iter()
            .filter(|entry| entry.matched || !entry.errors.is_empty())
            .collect();
        Ok(
            serde_json::json!({"root":scan.root,"scope":"filesystem files and recursively decoded archive entries","scanned":scanned,"errors":errors,"matches":records}),
        )
    }

    pub async fn read(
        &self,
        root: &str,
        address: &Address,
        budget: Budget,
    ) -> Result<Vec<u8>> {
        self.run(
            root,
            Operation::Read {
                address: address.clone(),
            },
            budget,
        )
        .await
    }

    async fn run(
        &self,
        root: &str,
        operation: Operation,
        budget: Budget,
    ) -> Result<Vec<u8>> {
        let name = match operation {
            Operation::Catalog { .. } => "catalog.json",
            Operation::Read { .. } => "file",
        };
        let mut input = serde_json::to_vec(&Input {
            binding: self.binding.clone(),
            directory: self.directory.into(),
            root: root.into(),
            operation,
            timeout_ms: budget.remaining().await?.as_millis().try_into()?,
        })?;
        input.push(b'\n');
        // archive.rs::Decoder: acknowledge each binary chunk before reuse.
        let mut stream = Frames::default();
        let result = self
            .processes
            .stream(
                Command {
                    program: self.binding.program.clone(),
                    arguments: vec!["modec".into(), "files-codec".into()],
                    directory: self.directory.into(),
                    input,
                },
                budget,
                usize::MAX,
                &mut stream,
            )
            .await?;
        ensure!(
            result.code == 0,
            "File Host failed: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        let decoded = stream.decoded;
        ensure!(
            decoded.error.is_none(),
            "{}",
            decoded.error.unwrap_or_default()
        );
        ensure!(decoded.members.len() == 1, "File response count differs");
        let member = decoded
            .members
            .into_iter()
            .next()
            .context("File response absent")?;
        ensure!(member.name == name, "File response kind differs");
        ensure!(
            member.error.is_none(),
            "{}",
            member.error.unwrap_or_default()
        );
        Ok(member.bytes)
    }
}
