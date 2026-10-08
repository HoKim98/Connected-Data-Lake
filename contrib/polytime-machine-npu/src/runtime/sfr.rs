//! RNGD management-address transport and the PE group control words.

use std::io;

use super::{driver::RngdSession, pe_bootstrap::PeControls};
use crate::consts::runtime::sfr::{FIELDS_2026_2, FIELDS_2026_3, IMAGE_BASE};

#[derive(Copy, Clone)]
struct FirmwareFields {
    mailbox: u64,
    silicon: u64,
    pe_config: u64,
    nec: u64,
    state: u64,
    spm: u64,
    /// Per-PE PEC base pointers.
    pec: u64,
    /// Per-PE tensor-DMA register mappings.
    tdma: u64,
}

fn input(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

/// A management CPU address. PCI BAR offsets use a separate address space.
#[derive(Copy, Clone, Debug)]
pub struct ManagementAddress(u64);

impl ManagementAddress {
    pub fn new(address: u64) -> io::Result<Self> {
        if address & 3 != 0
            || !(0xffff_ff80_0000_0000..0xffff_ffff_ffff_f000)
                .contains(&address)
        {
            return Err(input("RNGD management address alignment and extent"));
        }
        Ok(Self(address))
    }

    pub fn value(self) -> u64 {
        self.0
    }

    pub fn offset(self, bytes: u64) -> io::Result<Self> {
        Self::new(
            self.0
                .checked_add(bytes)
                .ok_or_else(|| input("RNGD SFR extent"))?,
        )
    }
}

/// Commands 100 and 101 operate on management CPU mappings.
pub struct ManagementBus<'a> {
    session: &'a RngdSession,
}

impl<'a> ManagementBus<'a> {
    pub fn new(session: &'a RngdSession) -> Self {
        Self { session }
    }

    fn command(
        &self,
        command: u32,
        payload: &[u32],
        count: usize,
    ) -> io::Result<Vec<u32>> {
        let reply = self.session.admin(command, payload)?;
        let status = (reply.raw >> 16) as u16 as i16;
        if status != 0 {
            return Err(io::Error::from_raw_os_error(-i32::from(status)));
        }
        if reply.raw as u16 != command as u16 || reply.data.len() != count {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "RNGD SFR reply framing",
            ));
        }
        Ok(reply.data)
    }

    pub fn read32(&self, address: ManagementAddress) -> io::Result<u32> {
        Ok(self
            .command(100, &[address.0 as u32, (address.0 >> 32) as u32], 1)
            .map_err(|error| {
                io::Error::new(
                    error.kind(),
                    format!("management read32 {:#x}: {error}", address.0),
                )
            })?[0])
    }

    /// Read a stable data pointer stored by the management CPU.
    pub fn pointer(
        &self,
        address: ManagementAddress,
    ) -> io::Result<ManagementAddress> {
        let low = self.read32(address)?;
        let high = self.read32(address.offset(4)?)?;
        ManagementAddress::new(u64::from(low) | (u64::from(high) << 32))
    }

    /// The caller owns the addressed control register throughout the operation.
    pub fn write32(
        &mut self,
        address: ManagementAddress,
        value: u32,
    ) -> io::Result<()> {
        self.command(
            101,
            &[address.0 as u32, (address.0 >> 32) as u32, value],
            0,
        )?;
        Ok(())
    }

    pub fn update32(
        &mut self,
        address: ManagementAddress,
        clear: u32,
        set: u32,
    ) -> io::Result<u32> {
        let value = (self.read32(address)? & !clear) | set;
        self.write32(address, value)?;
        Ok(value)
    }

    fn firmware_fields(&self) -> io::Result<FirmwareFields> {
        let reply = self.session.admin(113, &[])?;
        if reply.raw != 113 || reply.data.len() < 3 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "RNGD firmware identity framing",
            ));
        }
        let bytes: Vec<u8> = reply
            .data
            .iter()
            .flat_map(|word| word.to_le_bytes())
            .collect();
        if bytes.starts_with(b"2026.2.2") {
            Ok(FIELDS_2026_2)
        } else if bytes.starts_with(b"2026.3.0") {
            Ok(FIELDS_2026_3)
        } else {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "RNGD management field layout",
            ))
        }
    }

    /// The firmware release, silicon bank, and per selected PE the endpoint
    /// mode word and the state entry `{local, cluster}`, as one line.
    pub fn describe(&self, mask: u8) -> io::Result<String> {
        let reply = self.session.admin(113, &[])?;
        let release = reply
            .data
            .iter()
            .flat_map(|word| word.to_le_bytes())
            .take_while(|&byte| byte != 0)
            .map(char::from)
            .collect::<String>();
        let fields = self.firmware_fields()?;
        let bank =
            self.read32(ManagementAddress::new(IMAGE_BASE + fields.silicon)?)?;
        let mut line = format!("release {release} bank {bank}");
        for pe in (0..8u64).filter(|pe| mask >> pe & 1 == 1) {
            let endpoint = pe + u64::from(bank) * 4;
            let low = self.read32(ManagementAddress::new(
                IMAGE_BASE + fields.pe_config + endpoint * 8,
            )?)?;
            let high = self.read32(ManagementAddress::new(
                IMAGE_BASE + fields.pe_config + endpoint * 8 + 4,
            )?)?;
            let mut entry = None;
            for index in 0..8 {
                let state = ManagementAddress::new(
                    IMAGE_BASE + fields.state + index * 48,
                )?;
                if self.read32(state)? != pe as u32 {
                    continue;
                }
                entry = Some((
                    self.read32(state.offset(4)?)?,
                    self.read32(state.offset(8)?)?,
                ));
                break;
            }
            let pec = self.pointer(ManagementAddress::new(
                IMAGE_BASE + fields.pec + pe * 8,
            )?)?;
            let words = [
                0xc00u64, 0xc04, 0xc08, 0xc10, 0xc28, 0xc30, 0xc34, 0xc38,
                0xc90, 0xcb8, 0xd24, 0xd28,
            ]
            .iter()
            .map(|&offset| pec.offset(offset).and_then(|at| self.read32(at)))
            .collect::<io::Result<Vec<_>>>()?;
            line.push_str(&format!(" pe{pe} config {high:#010x}{low:08x} state {entry:?} pec {words:x?}"));
        }
        let nec =
            self.pointer(ManagementAddress::new(IMAGE_BASE + fields.nec)?)?;
        let necs = [
            0x10u64, 0x14, 0x2000, 0x2004, 0x2008, 0x2040, 0x2400, 0x2404,
            0x2408, 0x2440,
        ]
        .iter()
        .map(|&offset| nec.offset(offset).and_then(|at| self.read32(at)))
        .collect::<io::Result<Vec<_>>>()?;
        let clocks = self
            .session
            .admin(120, &[])
            .map(|reply| reply.data)
            .unwrap_or_default();
        line.push_str(&format!(" nec {necs:x?} clocks {clocks:x?}"));
        Ok(line)
    }

    /// The nonzero words of each selected PE's tensor-DMA register block
    /// (0x400 B), read through the management mapping.
    pub fn engines(&self, mask: u8) -> io::Result<String> {
        let fields = self.firmware_fields()?;
        let mut line = String::new();
        for pe in (0..8u64).filter(|pe| mask >> pe & 1 == 1) {
            for (name, table) in [("tdma", fields.tdma)] {
                let base = self.pointer(ManagementAddress::new(
                    IMAGE_BASE + table + pe * 8,
                )?)?;
                line.push_str(&format!(" pe{pe} {name}"));
                for offset in (0..0x400u64).step_by(4) {
                    let word = self.read32(base.offset(offset)?)?;
                    if word != 0 {
                        line.push_str(&format!(" {offset:x}={word:x}"));
                    }
                }
            }
        }
        Ok(line)
    }

    /// The management shared-region base is a pointer in the loaded Image.
    pub fn management_mailbox_base(&self) -> io::Result<ManagementAddress> {
        self.pointer(ManagementAddress::new(
            IMAGE_BASE + self.firmware_fields()?.mailbox,
        )?)
    }

    /// The secure ATU uses the board's fusion-mask bank encoding.
    pub fn atu_fusion_mask(&self, mask: u8) -> io::Result<u32> {
        let fields = self.firmware_fields()?;
        match self
            .read32(ManagementAddress::new(IMAGE_BASE + fields.silicon)?)?
        {
            0 => Ok(u32::from(mask)),
            1 => Ok(u32::from(mask) << 4),
            _ => Err(input("RNGD ATU silicon bank")),
        }
    }

    /// Board configuration selects the tensor-DMA endpoint and mode-one
    /// control.
    pub(crate) fn tensor_dma_setup(
        &self,
        mask: u8,
    ) -> io::Result<(u32, [Option<(u32, u32)>; 8])> {
        let fields = self.firmware_fields()?;
        let bank =
            self.read32(ManagementAddress::new(IMAGE_BASE + fields.silicon)?)?;
        if mask == 0 || bank > 1 || (bank == 1 && mask & 0xf0 != 0) {
            return Err(input("RNGD tensor DMA geometry"));
        }
        let mut enables = [None; 8];
        for pe in 0..8u64 {
            if mask & (1 << pe) == 0 {
                continue;
            }
            let endpoint = pe + u64::from(bank) * 4;
            let mode = self.read32(ManagementAddress::new(
                IMAGE_BASE + fields.pe_config + endpoint * 8 + 4,
            )?)?;
            if mode & 1 != 0 {
                continue;
            }
            if mode & 2 == 0 {
                continue;
            }
            let selector = (mode >> 3) & 0x7f;
            if selector > 31 {
                continue;
            }
            let mut geometry = None;
            for index in 0..8 {
                let state = ManagementAddress::new(
                    IMAGE_BASE + fields.state + index * 48,
                )?;
                if self.read32(state)? != pe as u32 {
                    continue;
                }
                let local = self.read32(state.offset(4)?)?;
                let cluster = self.read32(state.offset(8)?)?;
                if local >= 4 || cluster >= 2 {
                    return Err(input("RNGD tensor DMA PE geometry"));
                }
                let selector = if bank == 0 { cluster } else { selector };
                geometry = Some((
                    if selector == 0 { 0x2040 } else { 0x2440 },
                    1 << local,
                ));
                break;
            }
            enables[pe as usize] = Some(
                geometry.ok_or_else(|| input("RNGD tensor DMA PE entry"))?,
            );
        }
        Ok((bank, enables))
    }

    /// Management mapping of PE `pe`'s SPM from the Image's
    /// `{physical,mapped_va,length}` record.
    pub fn spm(&self, pe: u8) -> io::Result<ManagementAddress> {
        let (base, length) = (0x1_0000_0000u64, 0x38_0000u64);
        let record = ManagementAddress::new(
            IMAGE_BASE + self.firmware_fields()?.spm + u64::from(pe) * 24,
        )?;
        let word = |offset: u64| -> io::Result<u64> {
            Ok(u64::from(self.read32(record.offset(offset)?)?)
                | (u64::from(self.read32(record.offset(offset + 4)?)?) << 32))
        };
        if pe >= 8
            || word(0)? != base + u64::from(pe) * 0x2000_0000
            || word(16)? != length
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "RNGD PE resource record",
            ));
        }
        ManagementAddress::new(word(8)?)
    }

    /// The NEC control block pointer the management Image maps at boot.
    pub fn nec(&self) -> io::Result<ManagementAddress> {
        let fields = self.firmware_fields()?;
        self.pointer(ManagementAddress::new(IMAGE_BASE + fields.nec)?)
    }
}

/// Group words for every PE of `mask`; NEC mode-one bits go out here through
/// command 101.
pub fn group_controls(
    session: &RngdSession,
    mask: u8,
    reserved: &[u32; 8],
) -> io::Result<[Option<PeControls>; 8]> {
    let mut bus = ManagementBus::new(session);
    let (bank, enables) = bus.tensor_dma_setup(mask)?;
    let count = mask.count_ones();
    let mut controls = [None; 8];
    let mut ordinal = 0;
    for pe in 0..8u8 {
        if mask & (1 << pe) == 0 {
            continue;
        }
        let geometry = PeGeometry {
            ordinal,
            count,
            reserved_slice: reserved[usize::from(pe)],
        };
        if let Some((offset, bit)) = enables[usize::from(pe)] {
            let nec = bus.nec()?.offset(u64::from(offset))?;
            bus.update32(nec, 0, bit)?;
        }
        // Bank 0 uses the PE's own tensor DMA; bank 1 reaches the endpoint
        // `pe+4` globally.
        let dma_base = if bank == 0 {
            0x00c0_0000
        } else {
            0x1_00c0_0000 + (u64::from(pe) + 4) * 0x2000_0000
        };
        controls[usize::from(pe)] = Some(PeControls {
            reserved_slice: geometry.reserved_slice,
            control_word: geometry.control_word(),
            fusion_word: geometry.fusion_word()?,
            dma_base,
            dma_enable: enables[usize::from(pe)].is_some(),
        });
        ordinal += 1;
    }
    Ok(controls)
}

/// Words one selected PE of a fused group publishes before its runtime starts.
#[derive(Copy, Clone, Debug)]
pub(crate) struct PeGeometry {
    /// Position of the PE among the group's physical PEs in ascending order.
    pub ordinal: u32,
    pub count: u32,
    /// Physical slice the board reserves as the spare.
    pub reserved_slice: u32,
}

impl PeGeometry {
    /// Slice-control `+8`: group ordinal and the fused flag.
    pub fn control_word(self) -> u64 {
        u64::from(self.ordinal) | (u64::from(self.count > 1) << 32)
    }

    /// Physical SRAM slice 0..64 maps to logical slice 0..63 and spare 64.
    pub(crate) fn logical_slice(self, physical: u32) -> io::Result<u32> {
        if physical > 64 || self.reserved_slice > 64 {
            return Err(input("RNGD physical slice index"));
        }
        Ok(if physical == self.reserved_slice {
            64
        } else if physical > self.reserved_slice {
            physical - 1
        } else {
            physical
        })
    }

    /// TUC and tensor-DMA `+8`: ordinal plus the previous and next neighbour
    /// bits.
    pub fn fusion_word(self) -> io::Result<u64> {
        if self.count == 0 || self.count > 8 || self.ordinal >= self.count {
            return Err(input("RNGD fused PE geometry"));
        }
        Ok(u64::from(self.ordinal)
            | (u64::from(self.ordinal > 0) << 32)
            | (u64::from(self.ordinal + 1 < self.count) << 33))
    }
}
