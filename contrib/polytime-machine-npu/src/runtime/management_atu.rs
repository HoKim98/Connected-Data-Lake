//! Authored management-CPU loader for the secure PE address windows.

use std::{io, thread, time::{Duration, Instant}};
use super::{driver::RngdSession, pe_bootstrap, sfr::{ManagementAddress, ManagementBus}};

struct Mailbox<'a> {
    bus: ManagementBus<'a>,
    control: ManagementAddress,
    data: ManagementAddress,
}

impl<'a> Mailbox<'a> {
    fn open(session: &'a RngdSession) -> io::Result<Self> {
        let bus = ManagementBus::new(session);
        let base = bus.pointer(ManagementAddress::new(0xffff_ffc0_1083_4260)?)?;
        let region = |kind: u32, minimum: u32| -> io::Result<ManagementAddress> {
            let reply = session.admin(128, &[kind])?;
            if reply.raw != 128 || reply.data.len() != 3 || reply.data[2] < minimum {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "management shared region"));
            }
            base.offset(u64::from(reply.data[0]) | (u64::from(reply.data[1]) << 32))
        };
        let control = region(4, 0x62000)?;
        let data = region(5, 0x1000)?;
        Ok(Self { bus, control, data })
    }

    fn execute(&mut self, command: &str) -> io::Result<String> {
        if command.len() >= 256 || command.as_bytes().contains(&0) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "management command extent"));
        }
        let head = self.bus.read32(self.control)?;
        let tail = self.bus.read32(self.control.offset(4)?)?;
        let cq_head = self.bus.read32(self.control.offset(8)?)?;
        let cq_tail = self.bus.read32(self.control.offset(12)?)?;
        if head != tail || cq_head != cq_tail || tail >= 1024 || cq_tail >= 1024 {
            return Err(io::Error::new(io::ErrorKind::WouldBlock, "management command channel occupied"));
        }
        let mut packet = [0u8; 264];
        packet[..4].copy_from_slice(&12u32.to_le_bytes());
        packet[4..8].copy_from_slice(&(command.len() as u32).to_le_bytes());
        packet[8..8 + command.len()].copy_from_slice(command.as_bytes());
        for (index, bytes) in packet.chunks_exact(4).enumerate() {
            self.bus.write32(self.control.offset(0x1000 + index as u64 * 4)?,
                u32::from_le_bytes(bytes.try_into().unwrap()))?;
        }
        self.bus.write32(self.control.offset(4)?, (tail + 1) & 1023)?;
        let deadline = Instant::now() + Duration::from_secs(15);
        while self.bus.read32(self.control.offset(12)?)? == cq_tail {
            if Instant::now() >= deadline {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "management command completion"));
            }
            thread::sleep(Duration::from_millis(20));
        }
        let status = self.bus.read32(self.control.offset(0x61008)?)? as i32;
        self.bus.write32(self.control.offset(8)?, (cq_head + 1) & 1023)?;
        if status != 0 { return Err(io::Error::from_raw_os_error(status.unsigned_abs() as i32)); }
        let magic = self.bus.read32(self.data)?;
        let size = self.bus.read32(self.data.offset(4)?)?;
        if magic != 0xf254_2022 || !(320..=4096).contains(&size) {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "management command output extent"));
        }
        let mut bytes = Vec::with_capacity(size as usize - 320);
        for at in (320..size).step_by(4) {
            bytes.extend_from_slice(&self.bus.read32(self.data.offset(u64::from(at))?)?.to_le_bytes());
        }
        bytes.truncate(size as usize - 320);
        bytes.retain(|byte| *byte != 0);
        String::from_utf8(bytes).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
    }
}

/// Stage and execute the syscall-only AArch64 program during session preparation.
pub fn prepare(session: &RngdSession, mask: u8, virtual_id: u32) -> io::Result<()> {
    let image = pe_bootstrap::emit_management_atu(mask, virtual_id)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut encoded = String::with_capacity(image.len().div_ceil(3) * 4);
    for chunk in image.chunks(3) {
        let word = (u32::from(chunk[0]) << 16) | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        for index in 0..4 {
            encoded.push(if index > chunk.len() { '=' }
                else { alphabet[((word >> (18 - index * 6)) & 63) as usize] as char });
        }
    }
    let mut mailbox = Mailbox::open(session)?;
    let name = format!("/tmp/polytime-atu-{mask}-{virtual_id}");
    for (index, chunk) in encoded.as_bytes().chunks(160).enumerate() {
        let text = std::str::from_utf8(chunk).unwrap();
        let redirect = if index == 0 { ">" } else { ">>" };
        mailbox.execute(&format!("printf %s '{text}' {redirect}{name}.b64"))?;
    }
    let output = mailbox.execute(&format!(
        "base64 -d {name}.b64 >{name} && chmod 700 {name} && {name} 2>&1"))?;
    let cleanup = mailbox.execute(&format!("rm -f {name}.b64 {name}"));
    if output.trim() != "PTATU 0 00000000" {
        return Err(io::Error::other(format!("management PE ATU: {}", output.trim())));
    }
    cleanup?;
    Ok(())
}
