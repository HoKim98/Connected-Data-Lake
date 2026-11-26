//! The management address space of a card and the group words of its
//! processing elements.
//!
//! Read Word and Write Word reach the mappings of the management core: the
//! loaded firmware image at `IMAGE_BASE`, whose fields name the PE local
//! memory records, the endpoint configuration of each PE, the state entries
//! of the clusters and the NEC control block.

use ::alloc::vec::Vec;

use ::polytime_core::Result;
use ::wasm_direct_core::error::{bail, error};

use crate::{
    arch::rngd::management::Command,
    consts::{
        FIRMWARE_FIELDS, IMAGE_BASE, MANAGEMENT_ADDRESSES, NEC_WINDOWS,
        PE_STRIDE, SPM_BASE, SPM_BYTES, TENSOR_DMA_LOCAL, TENSOR_DMA_REMOTE,
    },
};

use super::{Card, resident::Controls};

/// The offsets of the fields of a firmware release inside its image.
#[derive(Copy, Clone)]
pub(crate) struct FirmwareFields {
    pub(crate) mailbox: u64,
    pub(crate) silicon: u64,
    pub(crate) pe_config: u64,
    pub(crate) nec: u64,
    pub(crate) state: u64,
    pub(crate) spm: u64,
    /// The PEC base pointers, one per PE.
    #[expect(
        dead_code,
        reason = "the image fields of each release stand whole beside the fields the session reads"
    )]
    pub(crate) pec: u64,
    /// The transfer engine register mappings, one per PE.
    #[expect(
        dead_code,
        reason = "the image fields of each release stand whole beside the fields the session reads"
    )]
    pub(crate) tdma: u64,
}

/// An address of the management core, apart from the PCI BAR offsets.
#[derive(Copy, Clone, Debug)]
pub(super) struct ManagementAddress(u64);

impl ManagementAddress {
    pub(super) fn new(address: u64) -> Result<Self> {
        if address & 3 != 0 || !MANAGEMENT_ADDRESSES.contains(&address) {
            bail!(
                InvalidInput,
                "{address:#x} lies outside the management core"
            )
        }
        Ok(Self(address))
    }

    pub(super) fn offset(self, bytes: u64) -> Result<Self> {
        let address = self.0.checked_add(bytes);
        Self::new(address.ok_or_else(|| error!(InvalidInput, "{bytes}"))?)
    }
}

/// The Read Word and Write Word commands over the mappings of the
/// management core of one card.
pub(super) struct ManagementBus<'a> {
    card: &'a Card,
}

impl<'a> ManagementBus<'a> {
    pub(super) fn new(card: &'a Card) -> Self {
        Self { card }
    }

    pub(super) fn read32(&self, address: ManagementAddress) -> Result<u32> {
        let words = [address.0 as u32, (address.0 >> 32) as u32];
        let reply = self.card.manage(Command::ReadWord, &words)?;
        let Some(&word) = reply.first() else {
            bail!(InvalidData, "a Read Word of {:#x} answers empty", address.0)
        };
        Ok(word)
    }

    /// Answers the data pointer the management core holds at `address`.
    pub(super) fn pointer(
        &self,
        address: ManagementAddress,
    ) -> Result<ManagementAddress> {
        let low = self.read32(address)?;
        let high = self.read32(address.offset(4)?)?;
        ManagementAddress::new(u64::from(low) | (u64::from(high) << 32))
    }

    /// Writes `value` at `address`; the caller owns the control register
    /// throughout.
    pub(super) fn write32(
        &self,
        address: ManagementAddress,
        value: u32,
    ) -> Result<()> {
        let words = [address.0 as u32, (address.0 >> 32) as u32, value];
        self.card.manage(Command::WriteWord, &words).map(|_| ())
    }

    pub(super) fn update32(
        &self,
        address: ManagementAddress,
        clear: u32,
        set: u32,
    ) -> Result<u32> {
        let value = (self.read32(address)? & !clear) | set;
        self.write32(address, value)?;
        Ok(value)
    }

    /// Answers the fields of the firmware release the card runs.
    fn firmware_fields(&self) -> Result<FirmwareFields> {
        let reply = self.card.manage(Command::IdentifyFirmwareRelease, &[])?;
        let bytes: Vec<u8> =
            reply.iter().flat_map(|word| word.to_le_bytes()).collect();
        let known = FIRMWARE_FIELDS
            .iter()
            .find(|(release, _)| bytes.starts_with(release));
        let Some(&(_, fields)) = known else {
            bail!(
                Unsupported,
                "the firmware release of the card has no fields"
            )
        };
        Ok(fields)
    }

    /// Answers the silicon bank of the card.
    fn bank(&self, fields: &FirmwareFields) -> Result<u32> {
        self.read32(ManagementAddress::new(IMAGE_BASE + fields.silicon)?)
    }

    /// Answers the base of the shared region of the management core.
    pub(super) fn management_mailbox_base(&self) -> Result<ManagementAddress> {
        let fields = self.firmware_fields()?;
        self.pointer(ManagementAddress::new(IMAGE_BASE + fields.mailbox)?)
    }

    /// Answers the fusion mask of `mask` in the bank encoding of the secure
    /// ATU.
    pub(super) fn atu_fusion_mask(&self, mask: u8) -> Result<u32> {
        let fields = self.firmware_fields()?;
        match self.bank(&fields)? {
            0 => Ok(u32::from(mask)),
            1 => Ok(u32::from(mask) << 4),
            bank => bail!(InvalidData, "the silicon bank {bank}"),
        }
    }

    /// Answers the silicon bank and, per PE of `mask`, the NEC window and
    /// the local engine bit of its mode-one transfer engine.
    fn tensor_dma_setup(&self, mask: u8) -> Result<(u32, Endpoints)> {
        let fields = self.firmware_fields()?;
        let bank = self.bank(&fields)?;
        if mask == 0 || bank > 1 || (bank == 1 && mask & 0xf0 != 0) {
            bail!(InvalidInput, "the PEs {mask:#x} on the silicon bank {bank}")
        }
        let mut enables = [None; 8];
        for pe in (0..8_u64).filter(|pe| mask & (1 << pe) != 0) {
            let endpoint = pe + u64::from(bank) * 4;
            let config = IMAGE_BASE + fields.pe_config + endpoint * 8 + 4;
            let mode = self.read32(ManagementAddress::new(config)?)?;
            let selector = (mode >> 3) & 0x7f;
            if mode & 1 != 0 || mode & 2 == 0 || selector > 31 {
                continue;
            }
            let mut geometry = None;
            for index in 0..8 {
                let state = IMAGE_BASE + fields.state + index * 48;
                let state = ManagementAddress::new(state)?;
                if self.read32(state)? != pe as u32 {
                    continue;
                }
                let local = self.read32(state.offset(4)?)?;
                let cluster = self.read32(state.offset(8)?)?;
                if local >= 4 || cluster >= 2 {
                    bail!(
                        InvalidData,
                        "PE {pe} at {local} of cluster {cluster}"
                    )
                }
                let selector = if bank == 0 { cluster } else { selector };
                let window = NEC_WINDOWS[usize::from(selector != 0)];
                geometry = Some((window, 1 << local));
                break;
            }
            let Some(geometry) = geometry else {
                bail!(InvalidData, "PE {pe} holds zero state entries")
            };
            enables[pe as usize] = Some(geometry);
        }
        Ok((bank, enables))
    }

    /// Answers the management mapping of the local memory of PE `pe` from
    /// the `{physical, mapped, length}` record of the image.
    pub(super) fn spm(&self, pe: u8) -> Result<ManagementAddress> {
        let fields = self.firmware_fields()?;
        let record = IMAGE_BASE + fields.spm + u64::from(pe) * 24;
        let record = ManagementAddress::new(record)?;
        let word = |offset: u64| -> Result<u64> {
            let low = u64::from(self.read32(record.offset(offset)?)?);
            let high = u64::from(self.read32(record.offset(offset + 4)?)?);
            Ok(low | (high << 32))
        };
        let physical = SPM_BASE + u64::from(pe) * PE_STRIDE;
        if pe >= 8 || word(0)? != physical || word(16)? != SPM_BYTES {
            bail!(InvalidData, "the local memory record of PE {pe}")
        }
        ManagementAddress::new(word(8)?)
    }

    /// Answers the NEC control block the image maps at boot.
    fn nec(&self) -> Result<ManagementAddress> {
        let fields = self.firmware_fields()?;
        self.pointer(ManagementAddress::new(IMAGE_BASE + fields.nec)?)
    }
}

/// Answers the group words of every PE of `mask`, the spare slice of each in
/// `reserved`, and sets the NEC mode-one bits through Write Word.
pub(super) fn group_controls(
    card: &Card,
    mask: u8,
    reserved: &[u32; 8],
) -> Result<[Option<Controls>; 8]> {
    let bus = ManagementBus::new(card);
    let (bank, enables) = bus.tensor_dma_setup(mask)?;
    let count = mask.count_ones();
    let mut controls = [None; 8];
    for (ordinal, pe) in
        (0..8_u8).filter(|pe| mask & (1 << pe) != 0).enumerate()
    {
        let geometry = Geometry {
            ordinal: ordinal as u32,
            count,
        };
        let enable = enables[usize::from(pe)];
        if let Some((offset, bit)) = enable {
            bus.update32(bus.nec()?.offset(u64::from(offset))?, 0, bit)?;
        }
        // bank 0 reaches the transfer engine of the PE itself, bank 1 the
        // endpoint `pe + 4` of the card
        let dma_base = match bank {
            0 => TENSOR_DMA_LOCAL,
            _ => TENSOR_DMA_REMOTE + (u64::from(pe) + 4) * PE_STRIDE,
        };
        controls[usize::from(pe)] = Some(Controls {
            reserved_slice: reserved[usize::from(pe)],
            control_word: geometry.control_word(),
            fusion_word: geometry.fusion_word(),
            dma_base,
            dma_enable: enable.is_some(),
        });
    }
    Ok(controls)
}

/// The place of one PE in its fused group.
#[derive(Copy, Clone, Debug)]
struct Geometry {
    /// The position of the PE among the PEs of the group, lowest first.
    ordinal: u32,
    count: u32,
}

impl Geometry {
    /// Answers the slice control word `+8`: the ordinal and the fused flag.
    fn control_word(self) -> u64 {
        u64::from(self.ordinal) | (u64::from(self.count > 1) << 32)
    }

    /// Answers the TUC and transfer engine word `+8`: the ordinal and the
    /// bits of the neighbour ahead and the neighbour behind.
    fn fusion_word(self) -> u64 {
        u64::from(self.ordinal)
            | (u64::from(self.ordinal > 0) << 32)
            | (u64::from(self.ordinal + 1 < self.count) << 33)
    }
}

/// Per PE of a mask, the NEC window and the local engine bit of its transfer
/// engine.
type Endpoints = [Option<(u32, u32)>; 8];
