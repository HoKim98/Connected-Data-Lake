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

/// Derive the main-context execution mask from a serialized MainRegisterMap.
/// All eight limits must be nonzero to enable a fetch, dot-product or commit
/// path. Vector routing modes 0..=5 are recognized; mode 0 disables that path.
/// This reproduces the pinned register-map helper, not configuration
/// validation: enabled units still require mutually compatible routes and
/// transfer counts. Context-specific extra bits added by the higher-level
/// scheduler are separate.
pub fn main_subunit_bitmap(register_map: &[u8; 0x528]) -> Result<u16> {
    let vector_mode = register_map[0x160] & 0xf;
    if vector_mode >= 6 {
        return Err(Error::Invalid("unrecognized main vector routing mode"));
    }
    let active = |offset: usize| {
        register_map[offset..offset + 16]
            .as_chunks::<2>()
            .0
            .iter()
            .all(|limit| *limit != [0, 0])
    };
    Ok(if active(0x20) { 3 } else { 0 }
        | if active(0xa0) { 4 } else { 0 }
        | if vector_mode != 0 { 8 } else { 0 }
        | if register_map[0xfa] != 0 { 16 } else { 0 }
        | if active(0x110) { 32 } else { 0 })
}

/// Execute a configured tensor unit context. This word alone does not set
/// tensor addresses, arithmetic modes, iteration bounds or completion waits.
/// Field placement is verified against the pinned instruction serializer's
/// execution branch and opcode table; see `verify-rngd-execute-word.py`.
pub const fn execute_tensor_unit(
    context: bool,
    main_context_id: u8,
    subunit_bitmap: u16,
) -> [u8; 4] {
    let bitmap = subunit_bitmap.to_le_bytes();
    [
        bitmap[0],
        bitmap[1],
        main_context_id,
        0x20 | if context { 1 } else { 0 },
    ]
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
    [0, 0, 0, 0x22 | if context { 1 } else { 0 }]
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

/// Stall using the value in a TUC register. The pinned producer uses this
/// before execution for configured scheduling delays. The value's precise
/// timing unit is not established; this is not tensor completion or a fence.
pub fn stall(register: u8) -> Result<[u8; 4]> {
    if register >= 64 {
        return Err(Error::Invalid("TUC register index exceeds 63"));
    }
    Ok(((7_u32 << 25) | (u32::from(register) << 19)).to_le_bytes())
}

/// Descriptor opcode in `dma_desc_t.metadata` bits [1:0].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Indirection {
    /// Source addresses come from `indirect_indices`.
    Source,
    /// Destination addresses come from `indirect_indices`.
    Destination,
}

impl Indirection {
    /// The value the embedded `dma_desc_t` comment assigns to each opcode.
    pub const fn opcode(self) -> u64 {
        match self {
            Self::Source => 1,
            Self::Destination => 2,
        }
    }
}

/// Entry kind in `dma_desc_t.indirect_access` bit 8.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IndirectEntry {
    /// Each index carries an address.
    Address,
    /// Each index carries the address of an address list.
    ListAddress,
}

impl IndirectEntry {
    /// The bit the embedded `dma_desc_t` comment assigns to each kind.
    pub const fn bit(self) -> u64 {
        match self {
            Self::Address => 0,
            Self::ListAddress => 1,
        }
    }
}

/// Indirect Tensor DMA descriptor. The loop descriptor supplies bases, limits
/// and strides; the indirection selects which side reads `indirect_indices`,
/// and `dimension` names the axis the indices replace.
#[derive(Clone, Copy, Debug)]
pub struct IndirectDma {
    pub loop_descriptor: TensorDma,
    pub indirection: Indirection,
    pub dimension: u8,
    pub entry: IndirectEntry,
    pub indices: [i32; 32],
}

impl IndirectDma {
    /// Emit 256 bytes; the caller must place them at a 256-byte device address.
    ///
    /// # Errors
    /// Rejects a dimension outside the three-bit field and a loop descriptor
    /// the direct encoder rejects.
    pub fn encode(&self) -> Result<[u8; 256]> {
        if self.dimension >= 8 {
            return Err(Error::Invalid(
                "Tensor DMA dimension exceeds three bits",
            ));
        }
        let mut bytes = self.loop_descriptor.encode()?;
        bytes[..8].copy_from_slice(&self.indirection.opcode().to_le_bytes());
        let access = u64::from(self.dimension) | (self.entry.bit() << 8);
        bytes[8..16].copy_from_slice(&access.to_le_bytes());
        for (index, value) in self.indices.iter().enumerate() {
            bytes[128 + 4 * index..132 + 4 * index]
                .copy_from_slice(&value.to_le_bytes());
        }
        Ok(bytes)
    }
}

#[cfg(test)]
mod indirect_tests {
    use super::*;

    fn loop_descriptor() -> TensorDma {
        TensorDma {
            source: 0xc010_8000_00,
            destination: 0xc010_8100_00,
            source_limits: [1; 8],
            source_strides: [32, 0, 0, 0, 0, 0, 0, 0],
            destination_limits: [1; 8],
            destination_strides: [32, 0, 0, 0, 0, 0, 0, 0],
        }
    }

    #[test]
    fn indirection_selects_the_descriptor_opcode_the_header_names() {
        let mut descriptor = IndirectDma {
            loop_descriptor: loop_descriptor(),
            indirection: Indirection::Source,
            dimension: 0,
            entry: IndirectEntry::Address,
            indices: [0; 32],
        };
        assert_eq!(descriptor.encode().expect("bytes")[0], 1);
        descriptor.indirection = Indirection::Destination;
        assert_eq!(descriptor.encode().expect("bytes")[0], 2);
        // The direct encoder keeps opcode zero for a TensorLoop descriptor.
        assert_eq!(loop_descriptor().encode().expect("bytes")[0], 0);
    }

    #[test]
    fn indirect_access_packs_the_dimension_and_the_entry_kind() {
        for dimension in 0..8_u8 {
            for (entry, bit) in
                [(IndirectEntry::Address, 0), (IndirectEntry::ListAddress, 1)]
            {
                let bytes = IndirectDma {
                    loop_descriptor: loop_descriptor(),
                    indirection: Indirection::Source,
                    dimension,
                    entry,
                    indices: [0; 32],
                }
                .encode()
                .expect("bytes");
                let access = u64::from_le_bytes(
                    bytes[8..16].try_into().expect("access word"),
                );
                assert_eq!(access & 7, u64::from(dimension));
                assert_eq!((access >> 8) & 1, bit);
            }
        }
        assert!(
            IndirectDma {
                loop_descriptor: loop_descriptor(),
                indirection: Indirection::Source,
                dimension: 8,
                entry: IndirectEntry::Address,
                indices: [0; 32],
            }
            .encode()
            .is_err()
        );
    }

    #[test]
    fn indices_occupy_the_final_128_descriptor_bytes() {
        let mut indices = [0_i32; 32];
        for (slot, value) in indices.iter_mut().enumerate() {
            *value = i32::try_from(slot).expect("index") * -3;
        }
        let bytes = IndirectDma {
            loop_descriptor: loop_descriptor(),
            indirection: Indirection::Destination,
            dimension: 1,
            entry: IndirectEntry::ListAddress,
            indices,
        }
        .encode()
        .expect("bytes");
        for (slot, expected) in indices.iter().enumerate() {
            let value = i32::from_le_bytes(
                bytes[128 + 4 * slot..132 + 4 * slot]
                    .try_into()
                    .expect("index word"),
            );
            assert_eq!(value, *expected);
        }
        // The loop descriptor's bases and strides survive the indirect fields.
        assert_eq!(
            u64::from_le_bytes(bytes[16..24].try_into().expect("source")),
            loop_descriptor().source
        );
    }
}
