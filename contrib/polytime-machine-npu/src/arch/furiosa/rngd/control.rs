//! Firmware core-interrupt block arguments, separate from TUC opcode words.
//!
//! Recovered from the pinned embedded TUC runtime. These encode shared-memory
//! software messages; a scheduler must reserve resources, publish their block,
//! and emit `Instruction::Interrupt` in the corresponding command stream.
//! This module neither dereferences addresses nor submits device work.
use crate::{Error, Result};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoreCommand {
    Release,
    PcieDma { request_mask: u32 },
    /// The producer calls the clock-preparation callback with its command tail
    /// before publishing the associated hardware interrupt command.
    PrepareTuClock,
    /// Publication takes the unsigned maximum with the current TUC timestamp.
    TucTimestamp { timestamp: u64 },
    /// Publication stores the timestamp directly; callers own monotonicity.
    IpcTimestamp { destination: u64, timestamp: u64 },
    /// Zero destinations are skipped by both publication and dependency wait.
    IpcTimestampTriple { destinations: [u64; 3], timestamp: u64 },
}

/// Words to append to the core-argument ring in the returned order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Arguments {
    kind: u8,
    words: [u64; 4],
    count: u8,
}

/// Software completion record and its separately queued argument words.
/// Publish both before the associated TUC interrupt command becomes visible.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompletionBlock {
    pub record: [u8; 32],
    pub arguments: Arguments,
}

/// Software dependency record and its separately queued timestamp arguments.
/// The record's tail is published only after the dependency becomes ready.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Dependency {
    pub record: [u8; 8],
    pub arguments: Arguments,
}

impl Arguments {
    pub const fn kind(self) -> u8 { self.kind }

    pub fn words(&self) -> &[u64] { &self.words[..usize::from(self.count)] }

    /// Encode only the active words as little-endian u64 values.
    pub fn encode(&self, destination: &mut [u8]) -> Result<usize> {
        let required = usize::from(self.count) * 8;
        if destination.len() < required {
            return Err(Error::BufferTooSmall { required, available: destination.len() });
        }
        for (word, bytes) in self.words().iter().zip(destination[..required].chunks_exact_mut(8)) {
            bytes.copy_from_slice(&word.to_le_bytes());
        }
        Ok(required)
    }
}

impl CoreCommand {
    /// Encode the pinned `tuc_block_t` layout with zeroed padding.
    /// Counts describe resources reserved for this block; their validity
    /// depends on the scheduler's live allocations, not merely their width.
    pub fn completion_block(self, interrupt_index: u32, used_registers: u64,
                            used_descriptors: u64) -> Result<CompletionBlock> {
        let arguments = self.arguments()?;
        let mut record = [0; 32];
        record[..4].copy_from_slice(&interrupt_index.to_le_bytes());
        record[8..16].copy_from_slice(&used_registers.to_le_bytes());
        record[16..24].copy_from_slice(&used_descriptors.to_le_bytes());
        record[24] = arguments.kind;
        Ok(CompletionBlock { record, arguments })
    }

    /// Encode the pinned `command_batch_t` layout with zeroed padding.
    /// Keep the full u32 software tail here; the publisher masks it to six
    /// bits only when writing the hardware TUC queue-tail register.
    pub fn dependency(self, new_tail: u32) -> Result<Dependency> {
        let arguments = self.wait_arguments()?;
        let mut record = [0; 8];
        record[..4].copy_from_slice(&new_tail.to_le_bytes());
        record[4] = arguments.kind;
        Ok(Dependency { record, arguments })
    }

    /// Kind and argument words for a core-interrupt publication.
    /// Pointer fields are device addresses of live aligned u64 locations;
    /// encoding checks alignment/null rules, while the caller owns mapping,
    /// access permissions, lifetime and inter-PE visibility.
    pub fn arguments(self) -> Result<Arguments> {
        let (kind, words, count) = match self {
            Self::Release => (0, [0; 4], 0),
            Self::PcieDma { request_mask } => (1, [u64::from(request_mask), 0, 0, 0], 1),
            Self::PrepareTuClock => (2, [0; 4], 0),
            Self::TucTimestamp { timestamp } => (3, [timestamp, 0, 0, 0], 1),
            Self::IpcTimestamp { destination, timestamp } => {
                address(destination, false)?;
                (4, [destination, timestamp, 0, 0], 2)
            }
            Self::IpcTimestampTriple { destinations, timestamp } => {
                for destination in destinations { address(destination, true)?; }
                (5, [destinations[0], destinations[1], destinations[2], timestamp], 4)
            }
        };
        Ok(Arguments { kind, words, count })
    }

    /// Encode a timestamp dependency for the software batch-publication queue.
    /// Enqueueing this dependency returns before its predicate is satisfied.
    /// The scheduler publishes the saved TUC tail after all earlier batches
    /// and this unsigned timestamp predicate become ready.
    pub fn wait_arguments(self) -> Result<Arguments> {
        match self {
            Self::TucTimestamp { .. } | Self::IpcTimestamp { .. }
            | Self::IpcTimestampTriple { .. } => self.arguments(),
            _ => Err(Error::Invalid("core command has no timestamp wait predicate")),
        }
    }
}

fn address(value: u64, nullable: bool) -> Result<()> {
    if (!nullable && value == 0) || value & 7 != 0 {
        return Err(Error::Invalid("core timestamp pointer must address an aligned u64"));
    }
    Ok(())
}
