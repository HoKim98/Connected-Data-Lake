//! Desktop/modec/src/files.rs archive decoding through an owned Host process.
//! Headers describe raw following bytes; filenames and payloads stay lossless.

use alloc::{string::String, vec, vec::Vec};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};

use crate::{
    model::Budget,
    process::{Client, Command, Receiver},
};

#[cfg(all(any(unix, windows), feature = "archive-host"))]
pub(crate) mod native;
#[cfg(all(any(unix, windows), feature = "archive-host"))]
pub use self::native::serve;

#[derive(Deserialize, Serialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum Operation {
    Inspect,
    Read { member: String },
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Input {
    library: String,
    bytes: u64,
    operation: Operation,
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Frame {
    Member {
        name: String,
        bytes: u64,
        error: Option<String>,
    },
    End {
        error: Option<String>,
    },
}

/// Preserve members already read when the original decoder reports an error.
#[derive(Debug, Default)]
pub struct Decoded {
    pub members: Vec<Member>,
    pub error: Option<String>,
}

#[derive(Debug)]
pub struct Member {
    pub name: String,
    pub bytes: Vec<u8>,
    pub error: Option<String>,
}

/// The caller selects the installed Host and its library and owns the budget.
/// No provider, search root, tool deadline or process default is inferred here.
pub struct Decoder<'a> {
    pub processes: &'a Client,
    pub program: &'a str,
    pub library: &'a str,
    pub directory: &'a str,
}

impl Decoder<'_> {
    pub async fn inspect(
        &self,
        bytes: &[u8],
        budget: Budget,
    ) -> Result<Decoded> {
        self.decode(Operation::Inspect, bytes, budget).await
    }

    pub async fn read(
        &self,
        bytes: &[u8],
        member: &str,
        budget: Budget,
    ) -> Result<Vec<u8>> {
        let decoded = self
            .decode(
                Operation::Read {
                    member: member.into(),
                },
                bytes,
                budget,
            )
            .await?;
        ensure!(
            decoded.error.is_none(),
            "{}",
            decoded.error.unwrap_or_default()
        );
        let found = decoded
            .members
            .into_iter()
            .next()
            .context("Archive member not found")?;
        ensure!(found.name == member, "Archive returned a different member");
        ensure!(found.error.is_none(), "{}", found.error.unwrap_or_default());
        Ok(found.bytes)
    }

    async fn decode(
        &self,
        operation: Operation,
        bytes: &[u8],
        budget: Budget,
    ) -> Result<Decoded> {
        let mut input = serde_json::to_vec(&Input {
            library: self.library.into(),
            bytes: bytes.len().try_into()?,
            operation,
        })?;
        input.push(b'\n');
        input.extend_from_slice(bytes);
        let mut stream = Frames::default();
        let result = self
            .processes
            .stream(
                Command {
                    program: self.program.into(),
                    arguments: vec!["modec".into(), "archive-codec".into()],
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
            "Archive Host failed: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        Ok(stream.decoded)
    }
}

// process/stream.rs::Receiver acknowledges each chunk after it is consumed.
// A bounded JSON header is followed by exactly the declared binary payload.
#[derive(Default)]
pub(crate) struct Frames {
    header: Vec<u8>,
    remaining: usize,
    ended: bool,
    pub(crate) decoded: Decoded,
}

impl Receiver for Frames {
    async fn receive(&mut self, mut bytes: &[u8]) -> Result<()> {
        while !bytes.is_empty() {
            ensure!(!self.ended, "Archive bytes follow the end frame");
            if self.remaining > 0 {
                let count = self.remaining.min(bytes.len());
                let member = self
                    .decoded
                    .members
                    .last_mut()
                    .context("Archive member header absent")?;
                member.bytes.try_reserve(count)?;
                member.bytes.extend_from_slice(&bytes[..count]);
                self.remaining -= count;
                bytes = &bytes[count..];
                continue;
            }
            let count = bytes.iter().position(|byte| *byte == b'\n');
            let length = count.unwrap_or(bytes.len());
            ensure!(
                self.header.len() + length <= 16 * 1024 * 1024,
                "Archive header exceeds the frame limit"
            );
            self.header.extend_from_slice(&bytes[..length]);
            bytes = &bytes[length..];
            if count.is_none() {
                break;
            }
            bytes = &bytes[1..];
            let frame = serde_json::from_slice(&self.header)?;
            self.header.clear();
            match frame {
                Frame::Member { name, bytes, error } => {
                    self.remaining = usize::try_from(bytes)?;
                    ensure!(
                        error.is_none() || bytes == 0,
                        "Failed archive member includes payload"
                    );
                    self.decoded.members.push(Member {
                        name,
                        bytes: Vec::new(),
                        error,
                    });
                }
                Frame::End { error } => {
                    self.ended = true;
                    self.decoded.error = error;
                }
            }
        }
        Ok(())
    }

    async fn finish(&mut self) -> Result<()> {
        ensure!(
            self.ended && self.remaining == 0 && self.header.is_empty(),
            "Archive output ended before its frame completed"
        );
        Ok(())
    }
}
