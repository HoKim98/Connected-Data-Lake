#![no_std]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

pub mod compute;
#[cfg(feature = "subring-api")]
pub mod frame;
#[cfg(feature = "subring-api")]
pub mod receive;
mod consts;
#[cfg(all(feature = "kernel", target_os = "linux"))]
pub mod kernel;
#[cfg(all(feature = "qemu", target_os = "linux"))]
mod qemu;
pub mod slm;
#[cfg(all(feature = "subring", target_os = "linux"))]
pub mod subring;
pub mod wire;

use wasm_direct_core::primitive::{Primitive, U64Primitive};

/// Namespace storage supplied by the owning PCI or sub-ring endpoint.
/// The returned slice borrows the endpoint's existing memory allocation.
pub trait Memory {
    fn length(&self, namespace: u32) -> Option<u64>;
    fn bytes(
        &mut self,
        namespace: u32,
        start: u64,
        length: usize,
    ) -> Option<&mut [u8]>;

    fn reachable(&self, source: u32, destination: u32) -> bool {
        self.length(source).is_some() && self.length(destination).is_some()
    }

    fn copy(
        &mut self,
        source: u32,
        start: u64,
        destination: u32,
        target: u64,
        length: usize,
    ) -> Option<()> {
        if source == destination {
            let left = start.min(target);
            let right = start.max(target).checked_add(length.to_u64())?;
            self.bytes(source, left, usize::try_from(right - left).ok()?)?
                .copy_within(
                    (start - left).to_usize_or_max()
                        ..(start - left).to_usize_or_max() + length,
                    (target - left).to_usize_or_max(),
                );
        } else {
            let mut buffer = [0u8; 4096];
            let mut offset = 0;
            while offset < length {
                let count = (length - offset).min(buffer.len());
                buffer[..count].copy_from_slice(self.bytes(
                    source,
                    start.checked_add(offset.to_u64())?,
                    count,
                )?);
                self.bytes(
                    destination,
                    target.checked_add(offset.to_u64())?,
                    count,
                )?
                .copy_from_slice(&buffer[..count]);
                offset += count;
            }
        }
        Some(())
    }
}
