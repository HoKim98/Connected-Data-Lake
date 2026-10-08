//! SHA-256 object keys. The compression function carries the host placement
//! hint (`marker::<Accelerator, arch::Host, _>`): a host that admits it
//! against the PolyASM interpreter runs the rounds natively, and every other
//! host runs the guest body. Both give the same key.

use crate::consts::key::{BLOCK, INITIAL};
use polyasm::property::{Accelerator, arch, marker};

/// Runs the compression function over whole 64-byte blocks: one hinted call
/// per run of blocks, so a host serves a 1 MiB part in one call.
fn compress(state: &mut [u32; 8], bytes: &[u8]) {
    let count = bytes.len() / BLOCK;
    if count == 0 {
        return;
    }
    // SAFETY: the block type `compress256` names holds exactly `[u8; 64]`
    // with alignment 1, and `count` blocks lie inside `bytes`.
    let blocks =
        unsafe { core::slice::from_raw_parts(bytes.as_ptr().cast(), count) };
    marker::<Accelerator, arch::Host, _>(sha2::compress256)(state, blocks);
}

/// A running SHA-256 over the bytes of one object.
#[derive(Clone)]
pub struct ContentKey {
    state: [u32; 8],
    block: [u8; BLOCK],
    filled: usize,
    total: u64,
}

impl Default for ContentKey {
    fn default() -> Self {
        Self::new()
    }
}

impl ContentKey {
    /// An empty running sum.
    pub const fn new() -> Self {
        Self {
            state: INITIAL,
            block: [0; BLOCK],
            filled: 0,
            total: 0,
        }
    }

    /// Feeds the next piece.
    pub fn update(&mut self, mut bytes: &[u8]) {
        self.total = self
            .total
            .wrapping_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
        if self.filled > 0 {
            let take = (BLOCK - self.filled).min(bytes.len());
            self.block[self.filled..self.filled + take]
                .copy_from_slice(&bytes[..take]);
            self.filled += take;
            bytes = &bytes[take..];
            if self.filled < BLOCK {
                return;
            }
            let block = self.block;
            compress(&mut self.state, &block);
            self.filled = 0;
        }
        let whole = bytes.len() - bytes.len() % BLOCK;
        compress(&mut self.state, &bytes[..whole]);
        let rest = &bytes[whole..];
        self.block[..rest.len()].copy_from_slice(rest);
        self.filled = rest.len();
    }

    /// The 32 key bytes: the padded final blocks, then the state words in
    /// big-endian order.
    pub fn finish(mut self) -> [u8; 32] {
        let mut tail = [0u8; 2 * BLOCK];
        tail[..self.filled].copy_from_slice(&self.block[..self.filled]);
        tail[self.filled] = 0x80;
        let length = if self.filled + 9 <= BLOCK {
            BLOCK
        } else {
            2 * BLOCK
        };
        tail[length - 8..length]
            .copy_from_slice(&self.total.wrapping_mul(8).to_be_bytes());
        compress(&mut self.state, &tail[..length]);
        let mut key = [0u8; 32];
        for (bytes, word) in
            key.as_chunks_mut::<4>().0.iter_mut().zip(self.state)
        {
            bytes.copy_from_slice(&word.to_be_bytes());
        }
        key
    }

    /// The key of one whole object.
    pub fn of(bytes: &[u8]) -> [u8; 32] {
        let mut key = Self::new();
        key.update(bytes);
        key.finish()
    }
}
