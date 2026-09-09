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

impl Options {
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
