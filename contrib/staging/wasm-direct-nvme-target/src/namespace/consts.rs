//! The namespace of an NVMe target: the values of the NVM Command Set
//! Specification and of the NVM Express Base Specification it answers with.

/// The bytes a Read of more than one logical block reads ahead behind its
/// end, thirty-two Reads of 1 MiB, the largest Read a host hands, so the
/// next Read of a run finds its blocks in the page cache of the device.
pub(super) const AHEAD: u64 = 32 << 20;

/// The bits of Command Dword 12 that name the Number of Logical Blocks (NLB)
/// of a Read or a Write, a 0's based value.
pub(super) const BLOCKS: u32 = 0xFFFF;

/// The offset of the Namespace Capacity (NCAP) in the Identify Namespace data
/// structure.
pub(super) const CAPACITY_AT: usize = 8;

/// The bits of Command Dword 10 that name the Controller or Namespace
/// Structure (CNS) of an Identify.
pub(super) const CNS: u32 = 0xFF;

/// The offset of the LBA Data Size (LBADS) in an LBA Format, bits 23:16.
pub(super) const DATA_SIZE_AT: u32 = 16;

/// The offset of the LBA Format 0 Support (LBAF0) in the Identify Namespace
/// data structure.
pub(super) const FORMAT_AT: usize = 128;

/// The offset of the Namespace Globally Unique Identifier (NGUID) in the
/// Identify Namespace data structure.
pub(super) const GUID_AT: usize = 104;

/// The bytes of an Identify data structure.
pub(super) const IDENTIFY: usize = 4096;

/// The Status Field of a command whose opcode the namespace leaves aside:
/// Invalid Command Opcode (00h/01h) with Do Not Retry.
pub(super) const INVALID_OPCODE: u16 = 0x8000 | 0x01 << 1;

/// The Status Field of an Identify of a structure the namespace leaves aside:
/// Invalid Field in Command (00h/02h) with Do Not Retry.
pub(super) const INVALID_FIELD: u16 = 0x8000 | 0x02 << 1;

/// The Status Field of a work of wasm-direct-core that answered an error:
/// Internal Error (00h/06h), which the host retries.
pub(super) const INTERNAL: u16 = 0x06 << 1;

/// The Status Field of a Write whose in-capsule data differs from its
/// blocks: Data SGL Length Invalid (00h/0Fh) with Do Not Retry.
pub(super) const LENGTH: u16 = 0x8000 | 0x0F << 1;

/// The Status Field of a range past the last logical block: LBA Out of Range
/// (00h/80h) with Do Not Retry.
pub(super) const RANGE: u16 = 0x8000 | 0x80 << 1;

/// The CNS value of the Identify Namespace data structure (CNS 00h).
pub(super) const NAMESPACE: u32 = 0x00;

/// The bytes of one read ahead, the 1 MiB of the largest Read a host hands,
/// so each read ahead in flight moves the blocks of one Read of a run.
pub(super) const PART: u64 = 1 << 20;

/// The runs of Reads whose read ahead marks the namespace keeps at most,
/// four, so readers of distinct ranges side by side each find the next blocks
/// of their own run read ahead, and a run past them gives way to the newest.
pub(super) const RUNS: usize = 4;

/// The bits of the size of one logical block, 4096 bytes, the page of the
/// host the block layer of a kernel moves.
pub(super) const SHIFT: u32 = 12;

/// The offset of the Namespace Size (NSZE) in the Identify Namespace data
/// structure.
pub(super) const SIZE_AT: usize = 0;

/// The sink of the read ahead, the null device, which takes every byte it
/// receives.
#[cfg(not(target_os = "linux"))]
pub(super) const SINK: &str = cfg_select! {
    windows => "NUL",
    _ => "/dev/null",
};

/// The offset `copy_piped` of wasm-direct-core takes for a socket, which
/// reads and writes at its stream position.
pub(super) const STREAM: i64 = -1;

/// The Status Field of a command that completed successfully.
pub(super) const SUCCESS: u16 = 0;

/// The offset of the Namespace Utilization (NUSE) in the Identify Namespace
/// data structure.
pub(super) const USED_AT: usize = 16;

/// The read aheads in flight at most, thirty-two of `PART` bytes, so the
/// `AHEAD` bytes behind a Read move into the page cache of the device as
/// thirty-two splices side by side.
pub(super) const WORKS: usize = 32;

/// The bytes of Writes to the device after which one fsync work starts its
/// writeback, one thousand and twenty-four Writes of 1 MiB.
pub(super) const WRITEBACK: u64 = 1 << 30;
