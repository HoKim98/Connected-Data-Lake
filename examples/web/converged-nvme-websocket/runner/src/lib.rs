//! A CNV1 namespace client over the example WebSocket transport.

use std::io;

use wasm_direct_example_web::{Client, invalid};
pub use wasm_direct_example_web_converged_nvme_websocket_guest::protocol;

/// One CNV1 namespace reached through a WebSocket connection.
pub struct Namespace {
    /// WebSocket connection to the backend.
    client: Client,
    /// Identifier of the latest request.
    next: u32,
    /// Namespace identifier.
    pub nsid: u32,
    /// Logical block size in bytes.
    pub block_size: u32,
}

impl Namespace {
    /// Connects to the CNV1 backend at `address`.
    pub fn connect(
        address: &str,
        nsid: u32,
        block_size: u32,
    ) -> io::Result<Self> {
        Ok(Self {
            client: Client::connect(
                address,
                "/nvme",
                Some("converged-nvme-v1"),
            )?,
            next: 0,
            nsid,
            block_size,
        })
    }

    /// Runs one request and answers its payload after matching every
    /// correlation field of the completion.
    pub fn exchange(
        &mut self,
        op: u8,
        lba: u64,
        blocks: u32,
        data: &[u8],
    ) -> io::Result<Vec<u8>> {
        self.next = self
            .next
            .checked_add(1)
            .ok_or_else(|| invalid("request ID exhausted"))?;
        let mut req = vec![0; 32];
        req[..4].copy_from_slice(b"CNV1");
        req[4] = op;
        req[8..12].copy_from_slice(&self.next.to_le_bytes());
        req[12..16].copy_from_slice(&self.nsid.to_le_bytes());
        req[16..24].copy_from_slice(&lba.to_le_bytes());
        req[24..28].copy_from_slice(&blocks.to_le_bytes());
        req[28..32].copy_from_slice(
            &(u32::try_from(data.len())
                .map_err(|_| invalid("payload too large"))?)
            .to_le_bytes(),
        );
        req.extend(data);
        let reply = self.client.exchange(&req)?;
        if reply.len() < 32
            || reply[..5] != req[..5]
            || reply[6..28] != req[6..28]
            || u32::from_le_bytes(reply[28..32].try_into().unwrap()) as usize
                != reply.len() - 32
        {
            return Err(invalid("CNV1 correlation or length mismatch"));
        }
        if reply[5] != 0 {
            return Err(io::Error::other(format!("CNV1 status {}", reply[5])));
        }
        let expected = if op == protocol::READ {
            u64::from(blocks) * u64::from(self.block_size)
        } else {
            0
        };
        if (reply.len() - 32) as u64 != expected {
            return Err(invalid("CNV1 payload length mismatch"));
        }
        Ok(reply[32..].to_vec())
    }
}
