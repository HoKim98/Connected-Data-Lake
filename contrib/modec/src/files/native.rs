//! The original catalog/read traversal, with core File and Directory works.
//! One library is held for the whole request; members are decoded in memory.

use alloc::{boxed::Box, collections::BTreeSet, format, string::ToString};

use wasm_direct_core::{builtins, futures::StreamExt, path::PathBuf};

use crate::{
    archive::{
        Frame,
        native::{Api, Archive, frame},
    },
    commands::write,
    safe_tools,
};

use super::*;

mod path;
#[cfg(windows)]
pub mod runtime;

struct Catalog<'a> {
    api: &'a Api,
    input: &'a Input,
    budget: Budget,
}

impl Catalog<'_> {
    fn entry(
        &self,
        address: Address,
        bytes: &[u8],
        query: Option<&str>,
    ) -> Entry {
        let mut result = Entry {
            address,
            bytes: bytes.len() as u64,
            matched: query.is_none(),
            excerpt: None,
            errors: Vec::new(),
            pdf: false,
        };
        if let Some(query) = query {
            let lower = query.to_lowercase();
            result.matched = result
                .address
                .parts
                .iter()
                .any(|part| part.to_lowercase().contains(&lower));
            result.pdf = bytes.starts_with(b"%PDF-");
            if !result.pdf
                && let Ok(value) = core::str::from_utf8(bytes)
            {
                result.text(value, query);
            }
        }
        result
    }

    async fn nested(
        &self,
        address: &Address,
        bytes: &[u8],
        query: Option<&str>,
        records: &mut Vec<Entry>,
    ) -> Result<()> {
        self.budget.remaining().await?;
        let Some(mut archive) = Archive::open(self.api, bytes)? else {
            return Ok(());
        };
        while let Some((name, directory)) = archive.next()? {
            self.budget.remaining().await?;
            if directory {
                continue;
            }
            let mut address = address.clone();
            address.parts.push(name);
            match archive.bytes() {
                Ok(data) => {
                    records.push(self.entry(address.clone(), &data, query));
                    if let Err(error) =
                        Box::pin(self.nested(&address, &data, query, records))
                            .await
                    {
                        records
                            .last_mut()
                            .context("Archive record absent")?
                            .errors
                            .push(error.to_string());
                    }
                }
                Err(error) => records.push(Entry {
                    address,
                    bytes: 0,
                    matched: false,
                    pdf: false,
                    excerpt: None,
                    errors: vec![error.to_string()],
                }),
            }
        }
        Ok(())
    }

    async fn walk(
        &self,
        root: &str,
        file: &str,
        relative: &str,
        query: Option<&str>,
        visited: &mut BTreeSet<String>,
        records: &mut Vec<Entry>,
    ) -> Result<()> {
        self.budget.remaining().await?;
        let (canonical, metadata, bytes) = path::read(root, file).await?;
        if metadata.is_dir() {
            if !visited.insert(canonical) {
                return Ok(());
            }
            let directory = PathBuf::try_from(file)?;
            let mut entries = builtins::fs_stream::listdir(&directory).await?;
            // Keep the core's entry order and close the directory stream before
            // descending. Names are relative labels, never normalized members.
            let mut names = Vec::new();
            while let Some(entry) = entries.next().await {
                let entry = entry?;
                let name = entry
                    .name()?
                    .to_str()
                    .context("Non-UTF-8 filesystem path")?;
                if !matches!(name, "." | "..") {
                    names.push(String::from(name));
                }
            }
            drop(entries);
            for name in names {
                let child = path::join(file, &name)?;
                let address = if relative.is_empty() {
                    name
                } else {
                    path::join(relative, &name)?
                };
                Box::pin(
                    self.walk(root, &child, &address, query, visited, records),
                )
                .await?;
            }
        } else if metadata.is_file() {
            let address = Address {
                parts: vec![relative.into()],
            };
            records.push(self.entry(address.clone(), &bytes, query));
            if let Err(error) =
                self.nested(&address, &bytes, query, records).await
            {
                records
                    .last_mut()
                    .context("File record absent")?
                    .errors
                    .push(error.to_string());
            }
        }
        Ok(())
    }

    async fn catalog(&self, query: Option<&str>) -> Result<Vec<u8>> {
        let root = path::canonical(&path::join(
            &self.input.directory,
            &self.input.root,
        )?)
        .await?;
        let mut records = Vec::new();
        let identity = path::identity(&root).await?;
        self.walk(
            &identity,
            &root,
            "",
            query,
            &mut BTreeSet::new(),
            &mut records,
        )
        .await?;
        self.budget.remaining().await?;
        Ok(serde_json::to_vec(&Scan { root, records })?)
    }

    async fn read(&self, address: &Address) -> Result<Vec<u8>> {
        ensure!(!address.parts.is_empty(), "File address is empty");
        let root = path::canonical(&path::join(
            &self.input.directory,
            &self.input.root,
        )?)
        .await?;
        let identity = path::identity(&root).await?;
        let (_, metadata, mut bytes) =
            path::read(&identity, &path::join(&root, &address.parts[0])?)
                .await?;
        ensure!(metadata.is_file(), "File address is not a regular file");
        for component in address.parts.iter().skip(1) {
            self.budget.remaining().await?;
            let mut archive = Archive::open(self.api, &bytes)?
                .context("Address component is not a supported archive")?;
            let mut found = None;
            while let Some((name, directory)) = archive.next()? {
                if !directory && name == *component {
                    found = Some(archive.bytes()?);
                    break;
                }
            }
            let extracted = found.context("Archive member not found")?;
            drop(archive);
            bytes = extracted;
        }
        self.budget.remaining().await?;
        Ok(bytes)
    }
}

/// File data is read by the existing Host filesystem works. No archive member
/// is extracted to disk; the caller owns the absolute process deadline.
pub async fn serve() -> wasm_direct_core::result::Result<()> {
    let work: Result<()> = async {
        let bytes = safe_tools::Frames::new(0)
            .read()
            .await?
            .context("File binding required")?;
        let input: Input = serde_json::from_slice(&bytes)?;
        let result: Result<(&str, Vec<u8>)> = async {
            let api = Api::load(&input.binding.library)?;
            let budget = Budget::after(input.timeout_ms).await?;
            let catalog = Catalog {
                api: &api,
                input: &input,
                budget,
            };
            match &input.operation {
                Operation::Catalog { query } => Ok((
                    "catalog.json",
                    catalog.catalog(query.as_deref()).await?,
                )),
                Operation::Read { address } => {
                    Ok(("file", catalog.read(address).await?))
                }
            }
        }
        .await;
        let error = match result {
            Ok((name, bytes)) => {
                frame(Frame::Member {
                    name: name.into(),
                    bytes: bytes.len().try_into()?,
                    error: None,
                })
                .await?;
                write(&bytes).await?;
                None
            }
            Err(error) => Some(format!("{error:#}")),
        };
        frame(Frame::End { error }).await
    }
    .await;
    work.map_err(|error| wasm_direct_core::error::error!(Other, "{error:#}"))
}
