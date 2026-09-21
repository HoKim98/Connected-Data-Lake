//! RNGD Tensor Unit Controller encodings recovered from embedded `tuc.h`.
//! See `REVERSE_ENGINEERING.md` for provenance and verification boundaries.
//! Execution commands require separately configured tensor-unit SFRs.

use crate::{Error, Result};

pub const BASE: u64 = 0x0c00_0000;
pub const QUEUE_HEAD: u64 = BASE + 0x20;
pub const QUEUE_TAIL: u64 = BASE + 0x28;
pub const QUEUE_ENTRIES: u64 = BASE + 0x100;
pub const REGISTERS: u64 = BASE + 0x200;
pub const QUEUE_SIZE: usize = 64;

/// Execute a configured tensor unit context. This word alone does not set
/// tensor addresses, arithmetic modes, iteration bounds or completion waits.
/// Field placement is verified against the pinned instruction serializer's
/// execution branch and opcode table; see `verify-rngd-execute-word.py`.
pub const fn execute_tensor_unit(
    context: bool,
    main_context_id: u8,
    subunit_bitmap: u16,
) -> [u8; 4] {
    ((16_u32 << 25)
        | ((context as u32) << 24)
        | ((main_context_id as u32) << 16)
        | subunit_bitmap as u32)
        .to_le_bytes()
}

/// DMA_W consumes four previously populated TUC registers, in PE order.
pub fn dma_write(registers: [u8; 4]) -> Result<[u8; 4]> {
    if registers.iter().any(|&r| r >= 64) {
        return Err(Error::Invalid("TUC register index exceeds 63"));
    }
    Ok(((22_u32 << 25)
        | (u32::from(registers[0]) << 19)
        | (u32::from(registers[1]) << 13)
        | (u32::from(registers[2]) << 7)
        | (u32::from(registers[3]) << 1))
        .to_le_bytes())
}

/// The exact DMA-tag-zero wait used by embedded `run_tdma_and_wait`.
pub const fn wait_dma_zero() -> [u8; 4] {
    ((17_u32 << 25) | (1 << 16)).to_le_bytes()
}

/// Wait for tensor execution in the selected context. The execution/DMA
/// selector and unused DMA ID are zero; context occupies bit 24.
pub const fn wait_tensor_unit(context: bool) -> [u8; 4] {
    ((17_u32 << 25) | ((context as u32) << 24)).to_le_bytes()
}

/// Wait for one of the runtime's 32 Tensor DMA completion IDs.
pub fn wait_dma(tag: u8) -> Result<[u8; 4]> {
    if tag >= 32 {
        return Err(Error::Invalid(
            "TUC runtime supports 32 DMA completion IDs",
        ));
    }
    Ok(((17_u32 << 25) | (1 << 16) | u32::from(tag)).to_le_bytes())
}

/// Exact interrupt word emitted by the recovered completion-block commit.
/// Completion metadata must be published separately before queue submission.
pub const fn interrupt() -> [u8; 4] {
    (18_u32 << 25).to_le_bytes()
}

/// Load SFR bytes using a register containing `sfr::LoadFromMemory`.
/// The source field must already refer to a valid device-side buffer.
pub fn load_sfr_from_memory(register: u8) -> Result<[u8; 4]> {
    if register >= 64 {
        return Err(Error::Invalid("TUC register index exceeds 63"));
    }
    Ok(((4_u32 << 25) | (u32::from(register) << 19)).to_le_bytes())
}

/// First DMA_W register. The descriptor address is a device address.
pub fn dma_operand(
    descriptor: u64,
    tag: u8,
    profile: bool,
    profile_id: u16,
) -> Result<[u8; 8]> {
    if descriptor >= (1_u64 << 40) || descriptor & 255 != 0 {
        return Err(Error::Invalid(
            "TUC descriptor must be aligned and fit 40 bits",
        ));
    }
    if tag >= 32 {
        return Err(Error::Invalid(
            "TUC runtime supports 32 DMA completion IDs",
        ));
    }
    Ok((descriptor
        | (u64::from(tag) << 40)
        | (u64::from(profile) << 47)
        | (u64::from(profile_id) << 48))
        .to_le_bytes())
}

/// TensorLoop descriptor. Limits and signed byte strides describe eight axes.
/// This is separate from the host PCI DMA scatter descriptor.
#[derive(Clone, Copy, Debug)]
pub struct TensorDma {
    pub source: u64,
    pub destination: u64,
    pub source_limits: [u16; 8],
    pub source_strides: [i32; 8],
    pub destination_limits: [u16; 8],
    pub destination_strides: [i32; 8],
}

impl TensorDma {
    /// Emit 256 bytes; the caller must place them at a 256-byte device address.
    /// Reserved and unused indirect-index fields are initialized to zero.
    pub fn encode(&self) -> Result<[u8; 256]> {
        if self.source_limits.contains(&0)
            || self.destination_limits.contains(&0)
        {
            return Err(Error::Invalid("Tensor DMA limits must be nonzero"));
        }
        let mut bytes = [0; 256];
        bytes[16..24].copy_from_slice(&self.source.to_le_bytes());
        bytes[24..32].copy_from_slice(&self.destination.to_le_bytes());
        for i in 0..8 {
            bytes[32 + 2 * i..34 + 2 * i]
                .copy_from_slice(&self.source_limits[i].to_le_bytes());
            bytes[48 + 4 * i..52 + 4 * i]
                .copy_from_slice(&self.source_strides[i].to_le_bytes());
            bytes[80 + 2 * i..82 + 2 * i]
                .copy_from_slice(&self.destination_limits[i].to_le_bytes());
            bytes[96 + 4 * i..100 + 4 * i]
                .copy_from_slice(&self.destination_strides[i].to_le_bytes());
        }
        Ok(bytes)
    }
}
