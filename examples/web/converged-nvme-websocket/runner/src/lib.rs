//! A CNV1 namespace client over the example WebSocket transport.

use std::io;

use wasm_direct_example_web::{Client, invalid};
pub use wasm_direct_example_web_converged_nvme_websocket_guest::protocol;

use self::protocol::{HEADER, OK, READ, Request};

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
        let request = Request {
            op,
            id: self.next,
            nsid: self.nsid,
            lba,
            blocks,
            len: u32::try_from(data.len())
                .map_err(|_| invalid("payload too large"))?,
        };
        // A request reads as its own completion with the status byte clear.
        let req = request.response(OK, data);
        let reply = self.client.exchange(&req)?;
        let Some(payload) = reply.get(HEADER..) else {
            return Err(invalid("CNV1 completion shorter than its header"));
        };
        if reply[..5] != req[..5]
            || reply[6..28] != req[6..28]
            || u32::try_from(payload.len()).ok()
                != Some(u32::from_le_bytes([
                    reply[28], reply[29], reply[30], reply[31],
                ]))
        {
            return Err(invalid("CNV1 correlation or length mismatch"));
        }
        if reply[5] != OK {
            return Err(io::Error::other(format!("CNV1 status {}", reply[5])));
        }
        let expected = if op == READ {
            u64::from(blocks) * u64::from(self.block_size)
        } else {
            0
        };
        if u64::try_from(payload.len()).ok() != Some(expected) {
            return Err(invalid("CNV1 payload length mismatch"));
        }
        Ok(payload.to_vec())
    }
}
