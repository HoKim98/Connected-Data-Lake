//! controller::driver::ensure, with an explicit set of native decoder files.
//! Verified bytes remain in wasm-direct-fs; native loaders receive its view.

use alloc::{collections::BTreeSet, format, string::String, vec::Vec};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use wasm_direct_fs::Filesystem;

use crate::files::Binding;

use super::path;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Import {
    pub root: String,
    pub source: String,
    pub destination: String,
    pub program: String,
    pub sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    schema: u32,
    platform: String,
    arch: String,
    library: String,
    pdf: String,
    files: Vec<Asset>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Asset {
    path: String,
    kind: String,
    bytes: u64,
    sha256: String,
}

#[derive(Serialize)]
pub struct Installed {
    sha256: String,
    binding: Binding,
    files: usize,
    bytes: u64,
}

fn digest(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn relative(name: &str) -> bool {
    name.split('/').all(|part| {
        !part.is_empty()
            && part != "."
            && part != ".."
            && !part.ends_with('.')
            && part.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || b"._-+".contains(&byte)
            })
            && !matches!(
                part.split('.')
                    .next()
                    .unwrap_or("")
                    .to_ascii_lowercase()
                    .as_str(),
                "con"
                    | "prn"
                    | "aux"
                    | "nul"
                    | "com1"
                    | "com2"
                    | "com3"
                    | "com4"
                    | "com5"
                    | "com6"
                    | "com7"
                    | "com8"
                    | "com9"
                    | "lpt1"
                    | "lpt2"
                    | "lpt3"
                    | "lpt4"
                    | "lpt5"
                    | "lpt6"
                    | "lpt7"
                    | "lpt8"
                    | "lpt9"
            )
    })
}

fn hash(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

impl Manifest {
    fn validate(&self) -> Result<()> {
        ensure!(self.schema == 1, "Unknown file runtime manifest schema");
        ensure!(
            cfg_select! {
                target_os = "linux" => self.platform == "linux",
                target_os = "macos" => self.platform == "macos",
                windows => self.platform == "windows",
                _ => false,
            },
            "File runtime platform differs from this host"
        );
        ensure!(
            cfg_select! {
                target_arch = "aarch64" => self.arch == "aarch64",
                target_arch = "x86_64" => self.arch == "x86_64",
                _ => false,
            },
            "File runtime architecture differs from this host"
        );
        let mut names = BTreeSet::new();
        let mut kinds = BTreeSet::new();
        for asset in &self.files {
            ensure!(relative(&asset.path), "Invalid file runtime path");
            ensure!(
                !asset.path.eq_ignore_ascii_case("installation.json"),
                "File runtime asset occupies the installation record"
            );
            ensure!(hash(&asset.sha256), "Invalid file runtime SHA-256");
            ensure!(
                relative(&asset.kind) && !asset.kind.contains('/'),
                "Invalid file runtime release name"
            );
            ensure!(
                names.insert(asset.path.to_ascii_lowercase())
                    && kinds.insert(&asset.kind),
                "Duplicate file runtime asset"
            );
        }
        for name in &names {
            let mut parent = name.as_str();
            while let Some((directory, _)) = parent.rsplit_once('/') {
                ensure!(
                    !names.contains(directory),
                    "File runtime asset is also a directory"
                );
                parent = directory;
            }
        }
        for name in [&self.library, &self.pdf] {
            ensure!(
                self.files.iter().any(|asset| &asset.path == name),
                "File runtime entrypoint is absent"
            );
        }
        Ok(())
    }
}

/// Import one pinned release. An incomplete import never publishes a binding.
pub async fn install(input: Import) -> Result<Installed> {
    ensure!(hash(&input.sha256), "Invalid file runtime manifest SHA-256");
    ensure!(
        crate::process::windows::absolute(&input.destination),
        "Absolute file runtime destination required"
    );
    let source = path::canonical(&input.source).await?;
    let identity = path::identity(&source).await?;
    let (_, metadata, manifest) =
        path::read(&identity, &path::join(&source, "manifest.json")?).await?;
    ensure!(metadata.is_file(), "File runtime manifest is not a file");
    ensure!(
        digest(&manifest) == input.sha256,
        "File runtime manifest SHA-256 differs from its release"
    );
    let package: Manifest = serde_json::from_slice(&manifest)?;
    package.validate()?;
    let program = path::canonical(&input.program).await?;
    let fs = Filesystem::new(input.root.leak());
    let name = format!("modec/runtimes/{}", input.sha256);
    let destination = path::join(&input.destination, &input.sha256)?;
    let mut bytes = 0u64;
    for asset in &package.files {
        let (_, metadata, data) = path::read(
            &identity,
            &path::join(&source, &format!("payloads/{}", asset.sha256))?,
        )
        .await?;
        ensure!(metadata.is_file(), "File runtime asset is not a file");
        ensure!(
            data.len() as u64 == asset.bytes && digest(&data) == asset.sha256,
            "File runtime asset differs from its release: {}",
            asset.path
        );
        fs.write(&format!("{name}/files/{}", asset.path), &data)
            .await
            .with_context(|| {
                format!("Store file runtime asset: {}", asset.path)
            })?;
        bytes = bytes
            .checked_add(asset.bytes)
            .ok_or_else(|| anyhow::anyhow!("File runtime size overflow"))?;
    }
    fs.write(&format!("{name}/manifest.json"), &manifest)
        .await?;
    fs.flush().await?;
    for asset in &package.files {
        fs.export(
            &format!("{name}/files/{}", asset.path),
            &path::join(&destination, &asset.path)?.replace('\\', "/"),
        )
        .await
        .with_context(|| {
            format!("Export file runtime asset: {}", asset.path)
        })?;
    }
    let installed = Installed {
        sha256: input.sha256,
        binding: Binding {
            program,
            library: path::join(&destination, &package.library)?,
            pdf: path::join(&destination, &package.pdf)?,
        },
        files: package.files.len(),
        bytes,
    };
    fs.write(
        &format!("{name}/installation.json"),
        &serde_json::to_vec(&installed)?,
    )
    .await?;
    fs.flush().await?;
    fs.export(
        &format!("{name}/installation.json"),
        &path::join(&destination, "installation.json")?.replace('\\', "/"),
    )
    .await?;
    Ok(installed)
}
