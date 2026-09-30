//! RNGD management-address transport and PE control-register maps.

use std::io;

use super::driver::RngdSession;

const IMAGE_BASE: u64 = 0xffff_ffc0_1000_0000;

fn input(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

/// A management CPU address. PCI BAR offsets use a separate address space.
#[derive(Clone, Copy, Debug)]
pub struct ManagementAddress(u64);

impl ManagementAddress {
    pub fn new(address: u64) -> io::Result<Self> {
        if address & 3 != 0 || !(0xffff_ff80_0000_0000..0xffff_ffff_ffff_f000).contains(&address) {
            return Err(input("RNGD management address alignment and extent"));
        }
        Ok(Self(address))
    }

    pub fn value(self) -> u64 { self.0 }

    pub fn offset(self, bytes: u64) -> io::Result<Self> {
        Self::new(self.0.checked_add(bytes).ok_or_else(|| input("RNGD SFR extent"))?)
    }
}

/// Commands 100 and 101 operate on management CPU mappings.
pub struct ManagementBus<'a> {
    session: &'a RngdSession,
}

impl<'a> ManagementBus<'a> {
    pub fn new(session: &'a RngdSession) -> Self { Self { session } }

    fn command(&self, command: u32, payload: &[u32], count: usize) -> io::Result<Vec<u32>> {
        let reply = self.session.admin(command, payload)?;
        let status = (reply.raw >> 16) as u16 as i16;
        if status != 0 { return Err(io::Error::from_raw_os_error(-i32::from(status))); }
        if reply.raw as u16 != command as u16 || reply.data.len() != count {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "RNGD SFR reply framing"));
        }
        Ok(reply.data)
    }

    pub fn read32(&self, address: ManagementAddress) -> io::Result<u32> {
        Ok(self.command(100, &[address.0 as u32, (address.0 >> 32) as u32], 1)?[0])
    }

    /// Read a stable data pointer stored by the management CPU.
    pub fn pointer(&self, address: ManagementAddress) -> io::Result<ManagementAddress> {
        let low = self.read32(address)?;
        let high = self.read32(address.offset(4)?)?;
        ManagementAddress::new(u64::from(low) | (u64::from(high) << 32))
    }

    /// The caller owns the addressed control register throughout the operation.
    pub fn write32(&mut self, address: ManagementAddress, value: u32) -> io::Result<()> {
        self.command(101, &[address.0 as u32, (address.0 >> 32) as u32, value], 0)?;
        Ok(())
    }

    pub fn update32(&mut self, address: ManagementAddress, clear: u32, set: u32) -> io::Result<u32> {
        let value = (self.read32(address)? & !clear) | set;
        self.write32(address, value)?;
        Ok(value)
    }

    /// Resolve the mapped addresses from the device's own board data.
    pub fn control_map(&self) -> io::Result<ControlMap> {
        let reply = self.session.admin(113, &[])?;
        let bytes: Vec<u8> = reply.data.iter().flat_map(|word| word.to_le_bytes()).collect();
        let end = bytes.iter().position(|byte| *byte == 0).unwrap_or(bytes.len());
        if reply.raw != 113 || &bytes[..end] != b"2026.2.2, c96cc0d" {
            return Err(io::Error::new(io::ErrorKind::Unsupported,
                "RNGD management control map requires 2026.2.2 c96cc0d"));
        }
        let at = |offset| ManagementAddress::new(IMAGE_BASE + offset);
        let silicon_bank = self.read32(at(0x834250)?)?;
        if silicon_bank > 1 { return Err(input("RNGD silicon bank")); }
        let nec = self.pointer(at(0x834268)?)?;
        let reserved = self.pointer(at(0x836f80)?)?;
        let config = self.command(120, &[], 9)?;
        let mut pes = Vec::with_capacity(8);
        for index in 0..8u64 {
            let state = at(0x838178 + 48 * index)?;
            let physical = self.read32(state)?;
            let local = self.read32(state.offset(4)?)?;
            let cluster = self.read32(state.offset(8)?)?;
            let reserved_slice = self.read32(reserved.offset(index * 4)?)?;
            if physical >= 8 || local >= 4 || cluster >= 2 || reserved_slice > 64 {
                return Err(input("RNGD PE board geometry"));
            }
            pes.push(PeControl {
                physical,
                local,
                cluster: if silicon_bank == 0 { cluster } else { 1 },
                reserved_slice,
                clock_selection: config[physical as usize] & 0x3ff,
                pec: self.pointer(at(0x836d70 + physical as u64 * 8)?)?,
                core: self.pointer(at(0x836db8 + physical as u64 * 8)?)?,
                slice: self.pointer(at(0x836f88 + physical as u64 * 8)?)?,
                slice_control: self.pointer(at(0x836fc8 + physical as u64 * 8)?)?,
                tuc: self.pointer(at(0x8380d8 + physical as u64 * 8)?)?,
                tensor_dma: self.pointer(at(0x838120 + physical as u64 * 8)?)?,
            });
        }
        Ok(ControlMap { nec, pes })
    }
}

#[derive(Clone, Debug)]
pub struct ControlMap {
    pub nec: ManagementAddress,
    pub pes: Vec<PeControl>,
}

#[derive(Clone, Copy, Debug)]
pub struct PeControl {
    pub physical: u32,
    pub local: u32,
    pub cluster: u32,
    pub reserved_slice: u32,
    pub clock_selection: u32,
    pub pec: ManagementAddress,
    pub core: ManagementAddress,
    pub slice: ManagementAddress,
    pub slice_control: ManagementAddress,
    pub tuc: ManagementAddress,
    pub tensor_dma: ManagementAddress,
}

impl PeControl {
    pub fn nec_clock_bit(self) -> u32 { 1 << (self.cluster * 5 + self.local) }
    pub fn nec_idle_bit(self) -> u32 { 1 << self.local }
    pub fn nec_idle_base(self) -> u64 { 0x2000 + u64::from(self.cluster) * 0x400 }

    /// Physical SRAM slice 0..64 maps to logical slice 0..63 and spare 64.
    pub fn logical_slice(self, physical: u32) -> io::Result<u32> {
        if physical > 64 { return Err(input("RNGD physical slice index")); }
        Ok(if physical == self.reserved_slice { 64 }
            else if physical > self.reserved_slice { physical - 1 }
            else { physical })
    }

    pub fn fusion_word(ordinal: u32, count: u32) -> io::Result<u64> {
        if count == 0 || count > 8 || ordinal >= count {
            return Err(input("RNGD fused PE geometry"));
        }
        Ok(u64::from(ordinal) | (u64::from(ordinal > 0) << 32)
            | (u64::from(ordinal + 1 < count) << 33))
    }
}
