//! Packet input is lent separately from each machine's linear memory.

use super::*;
use polytime_core::packet::{
    Context, ContextAddress, Identity, Storage, StorageAddress, StorageOffset,
};

#[derive(Debug, Args)]
#[group(skip)]
pub(super) struct Options {
    /// Packet supplied to eBPF/XDP, uBPF or a standalone x86_64 invocation.
    #[arg(long, value_name = "FILE")]
    machine_packet: Option<PathBuf>,
    /// Save packet bytes after successful execution.
    #[arg(long, value_name = "FILE")]
    machine_packet_output: Option<PathBuf>,
}

pub(super) struct ArtifactOutput<'a> {
    pub output: &'a Path,
    pub sources: &'a [PathBuf],
    pub memory: Option<&'a Path>,
}

impl Options {
    pub(super) fn validate_artifact_output(
        &self,
        artifact: ArtifactOutput<'_>,
    ) -> Result<()> {
        for input in artifact
            .sources
            .iter()
            .map(PathBuf::as_path)
            .chain(self.source())
            .chain(artifact.memory)
        {
            if aliases(artifact.output, input)? {
                bail!(
                    InvalidInput,
                    "machine artifact output must not replace an input"
                )
            }
        }
        Ok(())
    }

    pub(super) fn validate_files(
        &self,
        sources: &[PathBuf],
        memory: Option<&Path>,
        memory_output: Option<&Path>,
    ) -> Result<()> {
        if let Some(output) = &self.machine_packet_output {
            for input in sources
                .iter()
                .map(PathBuf::as_path)
                .chain(self.source())
                .chain(memory)
            {
                if aliases(output, input)? {
                    bail!(
                        InvalidInput,
                        "packet output must not replace an input"
                    )
                }
            }
            if let Some(memory_output) = memory_output {
                if aliases(output, memory_output)? {
                    bail!(
                        InvalidInput,
                        "packet and memory outputs must be distinct"
                    )
                }
            }
        }
        if let (Some(input), Some(output)) = (self.source(), memory_output) {
            if aliases(output, input)? {
                bail!(
                    InvalidInput,
                    "memory output must not replace packet input"
                )
            }
        }
        Ok(())
    }

    pub(super) fn validate(&self, target: Target) -> Result<()> {
        if self.machine_packet.is_some()
            && !matches!(
                target,
                Target::Ebpf | Target::Xdp | Target::Ubpf | Target::X86_64
            )
        {
            bail!(
                InvalidInput,
                "packet input requires ebpf, xdp, ubpf or x86_64"
            )
        }
        if self.output_selected()
            && !matches!(target, Target::Ebpf | Target::Xdp | Target::Ubpf)
        {
            bail!(InvalidInput, "packet output requires ebpf, xdp or ubpf")
        }
        if target == Target::Ubpf
            && self.output_selected()
            && self.machine_packet.is_none()
        {
            bail!(InvalidInput, "uBPF packet output requires a packet input")
        }
        Ok(())
    }

    pub(super) fn output_selected(&self) -> bool {
        self.machine_packet_output.is_some()
    }

    pub(super) fn input_selected(&self) -> bool {
        self.machine_packet.is_some()
    }

    pub(super) fn source(&self) -> Option<&Path> {
        self.machine_packet.as_deref()
    }

    pub(super) fn read(&self) -> Result<Option<Vec<u8>>> {
        Ok(self
            .machine_packet
            .as_deref()
            .map(std::fs::read)
            .transpose()?)
    }

    pub(super) fn save(&self, bytes: &[u8]) -> Result<()> {
        if let Some(output) = &self.machine_packet_output {
            std::fs::write(output, bytes)?;
        }
        Ok(())
    }

    pub(super) fn context<'a>(&self, bytes: &'a [u8]) -> Context<'a> {
        // The runtime resolves this opaque token through its borrowed context
        // table; guest code never dereferences the host options object.
        let token = self as *const Self as usize as u64;
        Context {
            identity: Identity { value: token },
            address: ContextAddress { value: token },
            storage: Storage {
                address: StorageAddress {
                    value: bytes.as_ptr() as usize as u64,
                },
                bytes,
            },
            data_start: StorageOffset { bytes: 0 },
            network_start: StorageOffset { bytes: 0 },
            mac_start: Some(StorageOffset { bytes: 0 }),
            fragments: &[],
        }
    }
}

// Resolve the parent too: two new output names can designate the same file
// through a symlinked directory before either file exists.
fn aliases(left: &Path, right: &Path) -> Result<bool> {
    fn resolved(path: &Path) -> Result<PathBuf> {
        match std::fs::canonicalize(path) {
            Ok(path) => Ok(path),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                if std::fs::symlink_metadata(path)
                    .is_ok_and(|metadata| metadata.file_type().is_symlink())
                {
                    bail!(
                        InvalidInput,
                        "packet output paths must not use dangling symlinks"
                    )
                }
                let parent = path
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or_else(|| Path::new("."));
                let name = path
                    .file_name()
                    .ok_or_else(|| Error::from_kind(ErrorKind::InvalidInput))?;
                Ok(std::fs::canonicalize(parent)?.join(name))
            }
            Err(error) => Err(error.into()),
        }
    }
    if resolved(left)? == resolved(right)? {
        return Ok(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let (Ok(left), Ok(right)) =
            (std::fs::metadata(left), std::fs::metadata(right))
        {
            return Ok(left.dev() == right.dev() && left.ino() == right.ino());
        }
    }
    Ok(false)
}
