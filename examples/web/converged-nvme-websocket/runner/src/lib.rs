//! A CNV1 namespace client over the example WebSocket transport.

use std::io;

use wasm_direct_example_web::{Client, invalid};
pub use wasm_direct_example_web_converged_nvme_websocket_guest::protocol;

use self::protocol::{HEADER, OK, Request};

/// One CNV1 namespace reached through a WebSocket connection.
pub struct Namespace {
    /// WebSocket connection to the backend.
    client: Client,
    /// Identifier of the last request.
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

    /// Runs one request and answers the payload of its completion.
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
        let reply = self.client.exchange(&request.response(OK, data))?;
        let Some(payload) = reply.get(HEADER..) else {
            return Err(invalid("a CNV1 completion carries a 32-byte header"));
        };
        if reply[5] != OK {
            return Err(io::Error::other(format!("CNV1 status {}", reply[5])));
        }
        Ok(payload.to_vec())
    }
}
